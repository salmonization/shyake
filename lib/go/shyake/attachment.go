package shyake

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"math"
)

// Limits of SPEC.md §6.6.
const (
	MaxAttachments       = 64
	MaxAttachmentNameLen = 255
	maxMediaTypeNameLen  = 127
)

// MediaTypeOctetStream is the media type of a file whose type the sender does
// not know (SPEC.md §6.6).
const MediaTypeOctetStream = "application/octet-stream"

// FileID names one file sent in parts (SPEC.md §6.6).
type FileID [16]byte

// Part says which part of a file an attachment carries (SPEC.md §6.6).
type Part struct {
	FileID   FileID
	Index    uint16
	Count    uint16
	FileSize uint64
	FileHash [32]byte
}

// Attachment is a file, or one part of a file, in Sealed Content (SPEC.md
// §6.6). Part is nil for a whole file.
type Attachment struct {
	Name      string
	MediaType string
	Part      *Part
	Data      []byte
}

func (a *Attachment) reason() string {
	if reason := attachmentNameReason([]byte(a.Name)); reason != "" {
		return reason
	}
	if !isPrintableASCII([]byte(a.MediaType)) || len(a.MediaType) > 255 {
		return ReasonASCII
	}
	if !ValidMediaType(a.MediaType) {
		return ReasonMediaType
	}
	if a.Part != nil && (a.Part.Count < 2 || a.Part.Index >= a.Part.Count) {
		return ReasonAttachmentPart
	}
	return ""
}

func (w *writer) attachment(a *Attachment) {
	w.var16([]byte(a.Name))
	w.ascii8(a.MediaType)
	if a.Part == nil {
		w.u8(0)
	} else {
		w.u8(1)
		w.raw(a.Part.FileID[:])
		w.u16(a.Part.Index)
		w.u16(a.Part.Count)
		w.u64(a.Part.FileSize)
		w.raw(a.Part.FileHash[:])
	}
	w.var32(a.Data)
}

func (r *reader) attachment() Attachment {
	var a Attachment
	name := r.var16("name")
	if r.err != nil {
		return a
	}
	if reason := attachmentNameReason(name); reason != "" {
		r.fail(reason, "name")
		return a
	}
	a.Name = string(name)
	a.MediaType = r.ascii8("media_type")
	if r.err == nil && !ValidMediaType(a.MediaType) {
		r.fail(ReasonMediaType, "media_type")
		return a
	}
	if r.optional("part") {
		p := &Part{}
		r.fixed(p.FileID[:], "file_id")
		p.Index = r.u16("index")
		p.Count = r.u16("count")
		p.FileSize = r.u64("file_size")
		r.fixed(p.FileHash[:], "file_hash")
		if r.err == nil && (p.Count < 2 || p.Index >= p.Count) {
			r.fail(ReasonAttachmentPart, "part")
			return a
		}
		a.Part = p
	}
	a.Data = bytes.Clone(r.var32("data"))
	return a
}

// attachmentNameReason checks a name against SPEC.md §6.6: a text16 of 1 to
// 255 bytes, not "." or "..", without a control character, "/", or "\".
func attachmentNameReason(b []byte) string {
	if reason := checkText(b); reason != "" {
		return reason
	}
	if len(b) == 0 || len(b) > MaxAttachmentNameLen || string(b) == "." || string(b) == ".." {
		return ReasonAttachmentName
	}
	for _, c := range b {
		if c < 0x20 || c == 0x7f || c == '/' || c == '\\' {
			return ReasonAttachmentName
		}
	}
	return ""
}

// ValidMediaType reports whether s matches media-type of SPEC.md §6.6: a
// lowercase type and subtype of RFC 6838, without parameters.
func ValidMediaType(s string) bool {
	typ, sub, ok := bytes.Cut([]byte(s), []byte("/"))
	return ok && validMediaTypeName(typ) && validMediaTypeName(sub)
}

func validMediaTypeName(b []byte) bool {
	if len(b) == 0 || len(b) > maxMediaTypeNameLen || (!isLower(b[0]) && !isDigit(b[0])) {
		return false
	}
	for _, c := range b[1:] {
		if !isLower(c) && !isDigit(c) && bytes.IndexByte([]byte("!#$&-^_.+"), c) < 0 {
			return false
		}
	}
	return true
}

// SplitFile returns the attachments that carry a file of data in parts of at
// most partSize bytes, with a new random file_id (SPEC.md §6.6). A file that
// fits in one part is one attachment without a part.
func SplitFile(name, mediaType string, data []byte, partSize int) ([]Attachment, error) {
	id, err := randomBytes(len(FileID{}))
	if err != nil {
		return nil, err
	}
	return splitFile(FileID(id), name, mediaType, data, partSize)
}

func splitFile(
	id FileID, name, mediaType string, data []byte, partSize int,
) ([]Attachment, error) {
	whole := Attachment{Name: name, MediaType: mediaType, Data: data}
	if partSize < 1 || whole.reason() != "" {
		return nil, ErrInvalid
	}
	if len(data) <= partSize {
		return []Attachment{whole}, nil
	}
	n := (uint64(len(data)) + uint64(partSize) - 1) / uint64(partSize)
	if n > math.MaxUint16 {
		return nil, ErrInvalid
	}
	count := uint16(n)
	hash := sha256.Sum256(data)
	out := make([]Attachment, count)
	for i := range count {
		start := int(i) * partSize
		end := min(start+partSize, len(data))
		out[i] = Attachment{
			Name:      name,
			MediaType: mediaType,
			Part: &Part{
				FileID:   id,
				Index:    i,
				Count:    count,
				FileSize: uint64(len(data)),
				FileHash: hash,
			},
			Data: data[start:end],
		}
	}
	return out, nil
}

// ErrJoin matches every JoinError.
var ErrJoin = errors.New("shyake: file parts do not join")

// Reasons of a JoinError. conformance/README.md uses the same names.
const (
	JoinNotParts     = "not_parts"
	JoinDisagree     = "parts_disagree"
	JoinMissing      = "part_missing"
	JoinFileSize     = "file_size"
	JoinFileHash     = "file_hash"
	JoinInvalidField = "part_invalid"
)

// JoinError is a set of parts that a client MUST NOT offer as a file (SPEC.md
// §6.6). Reason is one of the Join constants.
type JoinError struct{ Reason string }

func (e *JoinError) Error() string { return "shyake: file parts do not join: " + e.Reason }

// Is makes every JoinError match ErrJoin.
func (e *JoinError) Is(target error) bool { return target == ErrJoin }

// JoinParts joins the parts of one file into a whole-file attachment (SPEC.md
// §6.6). The caller passes the parts of one sender and one file_id, in any
// order. Every part must agree on name, media_type, file_id, count, file_size,
// and file_hash, two parts with the same index must have the same data, every
// index must be there, and the joined data must have file_size bytes and the
// SHA-256 file_hash.
func JoinParts(parts []Attachment) (*Attachment, error) {
	fail := func(reason string) (*Attachment, error) { return nil, &JoinError{reason} }
	if len(parts) == 0 || parts[0].Part == nil {
		return fail(JoinNotParts)
	}
	first := parts[0]
	byIndex := make([][]byte, first.Part.Count)
	seen := make([]bool, first.Part.Count)
	distinct := 0
	var size uint64
	for i := range parts {
		a := &parts[i]
		if a.Part == nil {
			return fail(JoinNotParts)
		}
		if a.reason() != "" {
			return fail(JoinInvalidField)
		}
		p, q := a.Part, first.Part
		if a.Name != first.Name || a.MediaType != first.MediaType || p.FileID != q.FileID ||
			p.Count != q.Count || p.FileSize != q.FileSize || p.FileHash != q.FileHash {
			return fail(JoinDisagree)
		}
		if seen[p.Index] {
			if !bytes.Equal(byIndex[p.Index], a.Data) {
				return fail(JoinDisagree)
			}
			continue
		}
		seen[p.Index] = true
		distinct++
		byIndex[p.Index] = a.Data
		size += uint64(len(a.Data))
	}
	if distinct != int(first.Part.Count) {
		return fail(JoinMissing)
	}
	if size != first.Part.FileSize {
		return fail(JoinFileSize)
	}
	data := bytes.Join(byIndex, nil)
	if sha256.Sum256(data) != first.Part.FileHash {
		return fail(JoinFileHash)
	}
	return &Attachment{Name: first.Name, MediaType: first.MediaType, Data: data}, nil
}
