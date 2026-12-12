package shyake

import (
	"bytes"
	"crypto/sha256"
	"errors"
	"fmt"
	"strings"
	"testing"
)

type partFields struct {
	FileID   hexb   `json:"file_id"`
	Index    uint16 `json:"index"`
	Count    uint16 `json:"count"`
	FileSize uint64 `json:"file_size"`
	FileHash hexb   `json:"file_hash"`
}

type attachmentFields struct {
	Name      string      `json:"name"`
	MediaType string      `json:"media_type"`
	Part      *partFields `json:"part"`
	Data      hexb        `json:"data"`
}

func attachmentJSON(a *Attachment) attachmentFields {
	f := attachmentFields{Name: a.Name, MediaType: a.MediaType, Data: a.Data}
	if p := a.Part; p != nil {
		f.Part = &partFields{p.FileID[:], p.Index, p.Count, p.FileSize, p.FileHash[:]}
	}
	return f
}

func attachmentsJSON(list []Attachment) []attachmentFields {
	out := []attachmentFields{}
	for i := range list {
		out = append(out, attachmentJSON(&list[i]))
	}
	return out
}

func attachmentFrom(f attachmentFields) Attachment {
	a := Attachment{Name: f.Name, MediaType: f.MediaType, Data: f.Data}
	if p := f.Part; p != nil {
		a.Part = &Part{
			FileID:   FileID(p.FileID),
			Index:    p.Index,
			Count:    p.Count,
			FileSize: p.FileSize,
			FileHash: [32]byte(p.FileHash),
		}
	}
	return a
}

func attachmentsFrom(list []attachmentFields) []Attachment {
	var out []Attachment
	for _, f := range list {
		out = append(out, attachmentFrom(f))
	}
	return out
}

func sameAttachments(a, b []Attachment) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		x, y := &a[i], &b[i]
		px, py := x.Part, y.Part
		samePart := (px == nil) == (py == nil) && (px == nil || *px == *py)
		if x.Name != y.Name || x.MediaType != y.MediaType || !bytes.Equal(x.Data, y.Data) ||
			!samePart {
			return false
		}
	}
	return true
}

func rawPart(index, count uint16, size uint64, hash [32]byte) []byte {
	w := writer{}
	w.raw(testFileID[:])
	w.u16(index)
	w.u16(count)
	w.u64(size)
	w.raw(hash[:])
	return w.b
}

func rawAttachment(name, mediaType string, tag byte, part, data []byte) []byte {
	w := writer{}
	w.u16(uint16(len(name)))
	w.raw([]byte(name))
	w.u8(uint8(len(mediaType)))
	w.raw([]byte(mediaType))
	w.u8(tag)
	w.raw(part)
	w.u32(uint32(len(data)))
	w.raw(data)
	return w.b
}

// rawContentAttachments is text/plain content with an empty subject and body,
// a count of n, and the given attachment bytes, padded for its length.
func rawContentAttachments(n uint16, atts ...[]byte) []byte {
	w := writer{}
	w.raw(rawFields(1, []byte(ContentTypeText), nil, 0, nil, nil))
	w.u16(n)
	for _, a := range atts {
		w.raw(a)
	}
	return append(w.b, make([]byte, PaddedLen(uint64(len(w.b)))-uint64(len(w.b)))...)
}

var testFileID = FileID{
	0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07,
	0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d, 0x0e, 0x0f,
}

func (g *gen) genContentAttachments(f *contentFile) {
	hash := sha256.Sum256([]byte("the whole file"))
	part := &Part{FileID: testFileID, Index: 1, Count: 3, FileSize: 14, FileHash: hash}
	note := Attachment{Name: "notes.txt", MediaType: ContentTypeText, Data: []byte("beans\n")}
	var many []Attachment
	for i := range MaxAttachments {
		many = append(many, Attachment{
			Name: fmt.Sprintf("%02d.bin", i), MediaType: MediaTypeOctetStream,
			Data: []byte{byte(i)},
		})
	}
	sym := strings.Repeat("a", 118) + "!#$&-^_.+"
	octet, name255, zeros := MediaTypeOctetStream, strings.Repeat("n", 255), make([]byte, 963)
	cases := []struct {
		name, desc string
		atts       []Attachment
		body       string
	}{
		{"one_attachment", "One attachment of 6 bytes.", []Attachment{note}, "See notes."},
		{"attachments_64", "64 attachments of 1 byte, the most allowed.", many, ""},
		{
			"attachment_part",
			"A part: index 1 of 3 of a file of 14 bytes. Its data is 5 bytes.",
			[]Attachment{{
				Name: "beans.txt", MediaType: ContentTypeText, Part: part,
				Data: []byte("whole"),
			}},
			"",
		},
		{
			"attachment_empty_data", "An attachment whose data is empty.",
			[]Attachment{{Name: "empty", MediaType: octet, Data: []byte{}}}, "",
		},
		{
			"attachment_names",
			"Names of 255 bytes, of UTF-8, and with dots and spaces, not . or ..",
			[]Attachment{
				{Name: name255, MediaType: "image/png", Data: []byte{1}},
				{Name: "コーヒー ☕.txt", MediaType: "text/plain", Data: []byte{2}},
				{Name: "...", MediaType: "text/plain", Data: []byte{3}},
				{Name: ".coffee rc", MediaType: "text/plain", Data: []byte{4}},
			},
			"",
		},
		{
			"media_type_symbols",
			"A media type of 255 bytes: two names of 127 characters, with every " +
				"symbol of mt-name, and one that starts with a digit.",
			[]Attachment{
				{Name: "a", MediaType: sym + "/" + sym, Data: []byte{1}},
				{Name: "b", MediaType: "3gpp/vnd.shyake+json", Data: []byte{2}},
			},
			"",
		},
		{
			"attachments_padding",
			"The fields end 1025 bytes in, inside an attachment: padded to 1088 " +
				"(L runs through attachments).",
			[]Attachment{{Name: "pad", MediaType: ContentTypeText, Data: zeros}},
			"",
		},
	}
	for _, v := range cases {
		c := Content{
			ContentType: ContentTypeText, MessageID: testMessageID(v.name),
			Body: v.body, Attachments: v.atts,
		}
		f.Valid = append(
			f.Valid, contentValid{v.name, v.desc, contentJSON(&c), must(c.Marshal())},
		)
	}
	inv := func(name, desc, reason string, atts ...[]byte) {
		f.Invalid = append(f.Invalid, invalidBytes{
			name, desc, rawContentAttachments(uint16(len(atts)), atts...), reason,
		})
	}
	tp := ContentTypeText
	one := rawAttachment("a", tp, 0, nil, []byte{1})
	var list65 [][]byte
	for range MaxAttachments + 1 {
		list65 = append(list65, one)
	}
	inv("attachments_65", "65 attachments.", ReasonListLength, list65...)
	for _, v := range [][3]string{
		{"name_empty", "An empty name.", ""},
		{"name_256", "A name of 256 bytes.", strings.Repeat("n", 256)},
		{"name_dot", "The name .", "."},
		{"name_dot_dot", "The name ..", ".."},
		{"name_slash", "A name with /.", "beans/notes.txt"},
		{"name_backslash", `A name with \.`, `beans\notes.txt`},
		{"name_del", "A name with U+007F.", "notes\x7f.txt"},
		{"name_newline", "A name with U+000A.", "notes\n.txt"},
		{"name_escape", "A name with a terminal escape sequence.", "\x1b[31mred.txt"},
	} {
		inv(v[0], v[1], ReasonAttachmentName, rawAttachment(v[2], tp, 0, nil, nil))
	}
	inv(
		"name_nul", "A name with a NUL byte: the text16 rule.", ReasonNUL,
		rawAttachment("a\x00b", tp, 0, nil, nil),
	)
	inv(
		"name_invalid_utf8", "A name with the byte 0xff: the text16 rule.", ReasonUTF8,
		rawAttachment("caf\xff", tp, 0, nil, nil),
	)
	long := strings.Repeat("a", 128)
	for _, v := range [][3]string{
		{"media_type_uppercase", "The media type Text/Plain.", "Text/Plain"},
		{"media_type_uppercase_inner", "The media type text/pLain.", "text/pLain"},
		{
			"media_type_parameter", "A parameter, without a space.",
			"text/plain;charset=utf-8",
		},
		{"media_type_empty", "An empty media type.", ""},
		{"media_type_no_slash", "No /.", "text"},
		{"media_type_two_slashes", "Two /.", "text/plain/x"},
		{"media_type_empty_subtype", "An empty subtype.", "text/"},
		{"media_type_empty_type", "An empty type.", "/plain"},
		{"media_type_symbol_first", "A subtype that starts with +.", "application/+json"},
		{"media_type_star", "A wildcard.", "text/*"},
		{"media_type_128", "A type of 128 characters.", long + "/plain"},
	} {
		inv(v[0], v[1], ReasonMediaType, rawAttachment("a", v[2], 0, nil, nil))
	}
	for c := byte(0x21); c <= 0x7e; c++ {
		if isLower(c) || isDigit(c) || (c >= 'A' && c <= 'Z') ||
			strings.IndexByte("!#$&-^_.+/", c) >= 0 {
			continue
		}
		mt := "application/vnd" + string(c) + "x"
		inv(
			fmt.Sprintf("media_type_char_%02x", c),
			fmt.Sprintf("The byte 0x%02x inside the subtype: not in mt-name.", c),
			ReasonMediaType, rawAttachment("a", mt, 0, nil, nil),
		)
	}
	inv(
		"media_type_space", "A parameter with a space: not printable ASCII.", ReasonASCII,
		rawAttachment("a", "text/plain; charset=utf-8", 0, nil, nil),
	)
	for _, v := range []struct {
		name, desc   string
		index, count uint16
	}{
		{"part_count_1", "count 1.", 0, 1},
		{"part_count_0", "count 0.", 0, 0},
		{"part_index_count", "index 3 of count 3.", 3, 3},
		{"part_index_above", "index 9 of count 3.", 9, 3},
	} {
		inv(
			v.name, v.desc, ReasonAttachmentPart,
			rawAttachment("a", tp, 1, rawPart(v.index, v.count, 14, hash), nil),
		)
	}
	inv(
		"part_tag_2", "The part tag is 2.", ReasonOptionalTag,
		rawAttachment("a", tp, 2, nil, nil),
	)
	overrun := rawAttachment("a", tp, 0, nil, nil)
	overrun[len(overrun)-2] = 0xff
	inv("data_length_overrun", "The data length runs past the end.", ReasonTruncated, overrun)
}

type partsSplit struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	File        attachmentFields   `json:"file"`
	PartSize    int                `json:"part_size"`
	FileID      hexb               `json:"file_id"`
	Parts       []attachmentFields `json:"parts"`
}

type partsJoinValid struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Parts       []attachmentFields `json:"parts"`
	File        attachmentFields   `json:"file"`
}

type partsJoinInvalid struct {
	Name        string             `json:"name"`
	Description string             `json:"description"`
	Parts       []attachmentFields `json:"parts"`
	Reason      string             `json:"reason"`
}

type partsFile struct {
	fileHeader
	Split       []partsSplit       `json:"split"`
	JoinValid   []partsJoinValid   `json:"join_valid"`
	JoinInvalid []partsJoinInvalid `json:"join_invalid"`
}

func (g *gen) genParts() partsFile {
	f := partsFile{fileHeader: header(
		"file_parts", "SPEC.md §6.6",
		"Files in several mails. split: file in parts of at most part_size bytes, "+
			"with file_id, gives parts; a file that fits in one part is one "+
			"attachment without a part. join_valid: parts, of one sender and one "+
			"file_id and in any order, join to file. A part that repeats with the "+
			"same data counts once. join_invalid: a client MUST "+
			"NOT offer a file from parts, for reason. data, file_id, and "+
			"file_hash are hex.",
		generated,
	)}
	file := Attachment{
		Name: "beans.txt", MediaType: ContentTypeText,
		Data: []byte("Flat white, salmon, and eee.coffee in three parts.\n"),
	}
	split := func(name, desc string, a Attachment, size int) []Attachment {
		parts := must(splitFile(testFileID, a.Name, a.MediaType, a.Data, size))
		f.Split = append(f.Split, partsSplit{
			name, desc, attachmentJSON(&a), size, testFileID[:], attachmentsJSON(parts),
		})
		return parts
	}
	three := split(
		"three_parts", "51 bytes in parts of 20: 20, 20, and 11 bytes.", file, 20,
	)
	split(
		"exact_parts", "51 bytes in parts of 17: three parts of 17 bytes.", file, 17,
	)
	split("one_part", "51 bytes in parts of 51: one attachment, no part.", file, 51)
	jv := func(name, desc string, parts []Attachment) {
		f.JoinValid = append(f.JoinValid, partsJoinValid{
			name, desc, attachmentsJSON(parts), attachmentJSON(&file),
		})
	}
	jv("in_order", "The parts of three_parts in order.", three)
	jv(
		"out_of_order", "The parts of three_parts as 2, 0, 1.",
		[]Attachment{three[2], three[0], three[1]},
	)
	jv(
		"part_repeated", "The parts of three_parts with part 1 twice: 0, 1, 1, 2.",
		[]Attachment{three[0], three[1], three[1], three[2]},
	)
	jv(
		"parts_repeated", "Every part of three_parts twice, as 2, 0, 1, 0, 2, 1.",
		[]Attachment{three[2], three[0], three[1], three[0], three[2], three[1]},
	)
	edit := func(fn func(i int, a *Attachment)) []Attachment {
		out := make([]Attachment, len(three))
		for i, a := range three {
			p := *a.Part
			a.Part = &p
			a.Data = bytes.Clone(a.Data)
			fn(i, &a)
			out[i] = a
		}
		return out
	}
	ji := func(name, desc, reason string, parts []Attachment) {
		f.JoinInvalid = append(f.JoinInvalid, partsJoinInvalid{
			name, desc, attachmentsJSON(parts), reason,
		})
	}
	ji(
		"part_missing", "Parts 0 and 2 of three_parts: part 1 is missing.", JoinMissing,
		[]Attachment{three[0], three[2]},
	)
	ji(
		"repeat_for_missing",
		"Parts 0, 1, and 1 of three_parts: the second part 1 does not stand in for part 2.",
		JoinMissing, []Attachment{three[0], three[1], three[1]},
	)
	other := edit(func(i int, a *Attachment) {
		if i == 1 {
			a.Data[0] ^= 1
		}
	})
	ji(
		"repeat_differs",
		"The parts of three_parts, then part 1 again with one byte of its data changed.",
		JoinDisagree, []Attachment{three[0], three[1], three[2], other[1]},
	)
	ji(
		"file_hash", "Every part names another file_hash.", JoinFileHash,
		edit(func(_ int, a *Attachment) { a.Part.FileHash[0] ^= 1 }),
	)
	ji(
		"data_changed",
		"One byte of part 1's data changed: the length holds, the hash does not.",
		JoinFileHash, edit(func(i int, a *Attachment) {
			if i == 1 {
				a.Data[0] ^= 1
			}
		}),
	)
	ji(
		"file_size", "Every part names a file_size of 52.", JoinFileSize,
		edit(func(_ int, a *Attachment) { a.Part.FileSize = 52 }),
	)
	ji(
		"name_differs", "Part 2 names another file.", JoinDisagree,
		edit(func(i int, a *Attachment) {
			if i == 2 {
				a.Name = "beans.md"
			}
		}),
	)
	ji(
		"media_type_differs", "Part 0 has another media type.", JoinDisagree,
		edit(func(i int, a *Attachment) {
			if i == 0 {
				a.MediaType = MediaTypeOctetStream
			}
		}),
	)
	ji(
		"file_id_differs", "Part 1 has another file_id.", JoinDisagree,
		edit(func(i int, a *Attachment) {
			if i == 1 {
				a.Part.FileID[15] ^= 1
			}
		}),
	)
	ji(
		"count_differs", "Part 0 says count 4.", JoinDisagree,
		edit(func(i int, a *Attachment) {
			if i == 0 {
				a.Part.Count = 4
			}
		}),
	)
	return f
}

func checkParts(t *testing.T) {
	var f partsFile
	load(t, "file_parts.json", &f)
	for _, v := range f.Split {
		file := attachmentFrom(v.File)
		parts, err := splitFile(
			FileID(v.FileID), file.Name, file.MediaType, file.Data, v.PartSize,
		)
		if err != nil || !sameAttachments(parts, attachmentsFrom(v.Parts)) {
			t.Errorf("%s: split differs: %v", v.Name, err)
		}
	}
	for _, v := range f.JoinValid {
		got, err := JoinParts(attachmentsFrom(v.Parts))
		want := attachmentFrom(v.File)
		if err != nil || !sameAttachments([]Attachment{*got}, []Attachment{want}) {
			t.Errorf("%s: join: %v", v.Name, err)
		}
	}
	for _, v := range f.JoinInvalid {
		_, err := JoinParts(attachmentsFrom(v.Parts))
		var je *JoinError
		if !errors.As(err, &je) || je.Reason != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
}

type notifyFields struct {
	Host      string `json:"host"`
	Address   string `json:"address"`
	Challenge hexb   `json:"challenge"`
}

type notifyValid struct {
	Name            string       `json:"name"`
	Description     string       `json:"description"`
	Login           notifyFields `json:"login"`
	SigningBytes    hexb         `json:"signing_bytes"`
	Signer          string       `json:"signer"`
	Signature       hexb         `json:"signature"`
	SignatureMember string       `json:"signature_member"`
}

type notifyInvalid struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Login       notifyFields `json:"login"`
}

type notifyInvalidVerify struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Login       notifyFields `json:"login"`
	Signer      string       `json:"signer"`
	Signature   hexb         `json:"signature"`
	Reason      string       `json:"reason"`
}

type notifyFile struct {
	fileHeader
	Valid         []notifyValid         `json:"valid"`
	InvalidEncode []notifyInvalid       `json:"invalid_encode"`
	InvalidVerify []notifyInvalidVerify `json:"invalid_verify"`
}

func notifyJSON(n *NotifyLogin) notifyFields {
	return notifyFields{n.Host, n.Address.String(), n.Challenge[:]}
}

func notifyFrom(f notifyFields) (*NotifyLogin, bool) {
	a, err := ParseAddress(f.Address)
	if err != nil || len(f.Challenge) != NotifyChallengeSize {
		return nil, false
	}
	return &NotifyLogin{f.Host, a, [NotifyChallengeSize]byte(f.Challenge)}, true
}

func (g *gen) genNotify() notifyFile {
	f := notifyFile{fileHeader: header(
		"notify", "SPEC.md §9.6",
		"Notification channel logins. valid: login encodes to signing_bytes, "+
			"and signer's deterministic ML-DSA signature with the context "+
			"shyake/v1/notify is signature, which is signature_member in "+
			"base64url. invalid_encode: a client MUST NOT sign these fields, "+
			"because the host or the address is not canonical or the challenge "+
			"is not 32 bytes. invalid_verify: signature does not verify for "+
			"login with signer's public key. challenge is in hex.",
		generated,
	)}
	challenge := func(b byte) [NotifyChallengeSize]byte {
		return sha256.Sum256([]byte{'c', b})
	}
	for _, v := range []struct {
		name, desc, signer string
		n                  NotifyLogin
	}{
		{
			"salmon", "salmon logs in on eee.coffee.", "salmon_identity",
			NotifyLogin{"eee.coffee", addr(addrSalmon), challenge(1)},
		},
		{
			"flat_white", "flat_white logs in on its workers.dev instance.",
			"flat_white_identity",
			NotifyLogin{"shyake-latte.workers.dev", addr(addrFlat), challenge(2)},
		},
		{
			"port", "An instance on a port.", "salmon_identity",
			NotifyLogin{"127.0.0.1:8787", addr("salmon@127.0.0.1:8787"), challenge(3)},
		},
	} {
		sb := must(v.n.SigningBytes())
		sig := must(signNotifyLogin(g.det(v.signer), &v.n))
		f.Valid = append(f.Valid, notifyValid{
			v.name, v.desc, notifyJSON(&v.n), sb, v.signer, sig[:],
			EncodeBase64(sig[:]),
		})
	}
	base := f.Valid[0].Login
	other := func(edit func(*notifyFields)) notifyFields {
		r := base
		r.Challenge = bytes.Clone(base.Challenge)
		edit(&r)
		return r
	}
	ie := func(name, desc string, edit func(*notifyFields)) {
		f.InvalidEncode = append(f.InvalidEncode, notifyInvalid{name, desc, other(edit)})
	}
	ie("host_uppercase", "The host is not canonical.", func(r *notifyFields) {
		r.Host = "EEE.coffee"
	})
	ie("host_port_443", "The host has the default port.", func(r *notifyFields) {
		r.Host = "eee.coffee:443"
	})
	ie("host_address", "An address is not a host.", func(r *notifyFields) {
		r.Host = addrSalmon
	})
	ie("address_uppercase", "The address is not canonical.", func(r *notifyFields) {
		r.Address = "Salmon@eee.coffee"
	})
	ie("challenge_31", "A challenge of 31 bytes.", func(r *notifyFields) {
		r.Challenge = r.Challenge[:31]
	})
	sig0 := f.Valid[0].Signature
	iv := func(name, desc, signer string, r notifyFields, sig []byte) {
		f.InvalidVerify = append(
			f.InvalidVerify,
			notifyInvalidVerify{name, desc, r, signer, sig, "signature_invalid"},
		)
	}
	iv(
		"other_host",
		"The signature of salmon, for another host: one instance cannot pass on "+
			"another's challenge.",
		"salmon_identity", other(func(r *notifyFields) { r.Host = "shyake.example" }), sig0,
	)
	iv(
		"other_challenge", "The signature of salmon, for another challenge.",
		"salmon_identity", other(func(r *notifyFields) { r.Challenge[0] ^= 1 }), sig0,
	)
	iv(
		"other_address", "The signature of salmon, for another address.",
		"salmon_identity",
		other(func(r *notifyFields) { r.Address = "salmon2@eee.coffee" }), sig0,
	)
	n0, _ := notifyFrom(base)
	rec := must(signNotifyLogin(g.det("salmon_recovery"), n0))
	iv(
		"recovery_key",
		"Signed with salmon's recovery key. The login is checked with the identity key.",
		"salmon_identity", base, rec[:],
	)
	ctx := must(g.det("salmon_identity").sign(labelRequest, must(n0.SigningBytes())))
	iv(
		"request_context", "The signing bytes of salmon, signed with the context "+
			"shyake/v1/request.",
		"salmon_identity", base, ctx[:],
	)
	return f
}

func checkNotify(t *testing.T, keys *vkeys) {
	var f notifyFile
	load(t, "notify.json", &f)
	for _, v := range f.Valid {
		n, ok := notifyFrom(v.Login)
		if !ok {
			t.Fatalf("%s: fields", v.Name)
		}
		b, err := n.SigningBytes()
		if err != nil || !bytes.Equal(b, v.SigningBytes) {
			t.Errorf("%s: signing bytes differ: %v", v.Name, err)
		}
		sig, err := signNotifyLogin(detSigner{keys.dsa[v.Signer]}, n)
		if err != nil || !bytes.Equal(sig[:], v.Signature) ||
			EncodeBase64(sig[:]) != v.SignatureMember {
			t.Errorf("%s: signature differs: %v", v.Name, err)
		}
		member, err := DecodeBase64(v.SignatureMember)
		if err != nil || VerifyNotifyLogin(keys.pub(t, v.Signer), n, member) != nil {
			t.Errorf("%s: verify: %v", v.Name, err)
		}
	}
	for _, v := range f.InvalidEncode {
		n, ok := notifyFrom(v.Login)
		if !ok {
			continue
		}
		if _, err := n.SigningBytes(); err == nil {
			t.Errorf("%s: encoded", v.Name)
		}
	}
	for _, v := range f.InvalidVerify {
		n, ok := notifyFrom(v.Login)
		if !ok {
			t.Fatalf("%s: fields", v.Name)
		}
		err := VerifyNotifyLogin(keys.pub(t, v.Signer), n, v.Signature)
		if codeOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
}
