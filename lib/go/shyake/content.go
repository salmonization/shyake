package shyake

import "slices"

// Content types of SPEC.md §4.1.6.
const (
	ContentTypeText = "text/plain"
	ContentTypeJSON = "application/json"
)

// MaxSubjectLen is the largest subject in bytes (SPEC.md §4.1.6).
const MaxSubjectLen = 256

// MaxRecipients is the largest number of addresses in to and cc together
// (SPEC.md §6.6).
const MaxRecipients = 64

// MessageID names a message, the same in every envelope of it (SPEC.md
// §4.1.6).
type MessageID [16]byte

// String returns the lowercase hex form.
func (id MessageID) String() string { return EncodeHex(id[:]) }

// Content is decoded Sealed Content (SPEC.md §6.6). InReplyTo is nil for a
// message that starts a thread.
type Content struct {
	ContentType string
	MessageID   MessageID
	To          []Address
	Cc          []Address
	Subject     string
	InReplyTo   *MessageID
	Body        string
	Attachments []Attachment
}

// Marshal returns the padded plaintext (SPEC.md §6.6). It refuses a value
// that the decoder would reject.
func (c *Content) Marshal() ([]byte, error) {
	if !allowedContentType(c.ContentType) || subjectReason([]byte(c.Subject)) != "" ||
		len(c.Attachments) > MaxAttachments || recipientsReason(c.To, c.Cc) != "" {
		return nil, ErrInvalid
	}
	for i := range c.Attachments {
		if c.Attachments[i].reason() != "" {
			return nil, ErrInvalid
		}
	}
	w := writer{}
	w.u8(1)
	w.ascii8(c.ContentType)
	w.raw(c.MessageID[:])
	for _, list := range [][]Address{c.To, c.Cc} {
		w.len16(len(list))
		for _, a := range list {
			w.address(a)
		}
	}
	w.var16([]byte(c.Subject))
	if c.InReplyTo == nil {
		w.u8(0)
	} else {
		w.u8(1)
		w.raw(c.InReplyTo[:])
	}
	w.text32(c.Body)
	w.len16(len(c.Attachments))
	for i := range c.Attachments {
		w.attachment(&c.Attachments[i])
	}
	b, err := w.bytes()
	if err != nil {
		return nil, err
	}
	padded := PaddedLen(lenU64(b))
	if padded > maxSealedPlaintext {
		return nil, ErrInvalid
	}
	return append(b, make([]byte, padded-lenU64(b))...), nil
}

// maxSealedPlaintext keeps the sealed content, plaintext and tag, inside a
// var32 (SPEC.md §6.5).
const maxSealedPlaintext = 1<<32 - 1 - tagSize

// ParseContent decodes padded plaintext strictly, padding and content type
// included (SPEC.md §6.6).
func ParseContent(b []byte) (*Content, error) {
	r := reader{b: b}
	r.version()
	c := &Content{}
	c.ContentType = r.ascii8("content_type")
	if r.err == nil && !allowedContentType(c.ContentType) {
		return nil, malformed(ReasonContentType, "content_type")
	}
	r.fixed(c.MessageID[:], "message_id")
	c.To = r.recipients("to", 0)
	c.Cc = r.recipients("cc", len(c.To))
	if r.err == nil {
		if reason := recipientsReason(c.To, c.Cc); reason != "" {
			return nil, malformed(reason, "recipients")
		}
	}
	subject := r.var16("subject")
	if r.err == nil {
		if reason := subjectReason(subject); reason != "" {
			return nil, malformed(reason, "subject")
		}
		c.Subject = string(subject)
	}
	if r.optional("in_reply_to") {
		var id MessageID
		r.fixed(id[:], "in_reply_to")
		c.InReplyTo = &id
	}
	c.Body = r.text32("body")
	n := r.u16("attachments")
	if r.err == nil && n > MaxAttachments {
		return nil, malformed(ReasonListLength, "attachments")
	}
	for range n {
		if r.err != nil {
			break
		}
		c.Attachments = append(c.Attachments, r.attachment())
	}
	if r.err != nil {
		return nil, r.err
	}
	padding := r.b
	if lenU64(b) != PaddedLen(lenU64(b)-lenU64(padding)) {
		return nil, malformed(ReasonPaddingLength, "padding")
	}
	for _, x := range padding {
		if x != 0 {
			return nil, malformed(ReasonPaddingNonzero, "padding")
		}
	}
	return c, nil
}

// recipients reads a list of to or cc. before is the number of addresses
// read already, and the two lists hold at most MaxRecipients together
// (SPEC.md §6.6).
func (r *reader) recipients(field string, before int) []Address {
	n := r.u16(field)
	if r.err != nil {
		return nil
	}
	if before+int(n) > MaxRecipients {
		r.fail(ReasonListLength, field)
		return nil
	}
	list := make([]Address, 0, n)
	for range n {
		a := r.address(field)
		if r.err != nil {
			return nil
		}
		list = append(list, a)
	}
	return list
}

// recipientsReason checks to and cc against SPEC.md §6.6: at most
// MaxRecipients addresses together, each a canonical address, and none twice.
func recipientsReason(to, cc []Address) string {
	if len(to)+len(cc) > MaxRecipients {
		return ReasonListLength
	}
	seen := make(map[Address]bool, len(to)+len(cc))
	for _, a := range append(slices.Clip(to), cc...) {
		if a.s == "" {
			return ReasonAddress
		}
		if seen[a] {
			return ReasonRecipientRepeated
		}
		seen[a] = true
	}
	return ""
}

// ReplyAll returns the to and cc of an answer to every recipient of c, which
// sender sent and self received (SPEC.md §6.6): the sender and the addresses
// of c.To in to, the addresses of c.Cc in cc, and self in neither. An address
// that is already in the answer is not added again. It returns ErrInvalid
// when the answer would name more than MaxRecipients addresses.
func ReplyAll(c *Content, sender, self Address) (to, cc []Address, err error) {
	seen := map[Address]bool{self: true}
	add := func(list []Address, a Address) []Address {
		if seen[a] {
			return list
		}
		seen[a] = true
		return append(list, a)
	}
	to = add([]Address{}, sender)
	for _, a := range c.To {
		to = add(to, a)
	}
	cc = []Address{}
	for _, a := range c.Cc {
		cc = add(cc, a)
	}
	if len(to)+len(cc) > MaxRecipients {
		return nil, nil, ErrInvalid
	}
	return to, cc, nil
}

func lenU64(b []byte) uint64 { return uint64(len(b)) }

func allowedContentType(s string) bool {
	return s == ContentTypeText || s == ContentTypeJSON
}

// subjectReason checks a subject against SPEC.md §4.1.6. U+0000 to U+001F and
// U+007F are single bytes in valid UTF-8, so a byte scan finds them.
func subjectReason(b []byte) string {
	if reason := checkText(b); reason != "" {
		return reason
	}
	if len(b) > MaxSubjectLen {
		return ReasonSubjectLength
	}
	for _, c := range b {
		if c < 0x20 || c == 0x7f {
			return ReasonSubjectControl
		}
	}
	return ""
}
