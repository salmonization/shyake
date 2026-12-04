package shyake

// Content types of SPEC.md §4.1.6.
const (
	ContentTypeText = "text/plain"
	ContentTypeJSON = "application/json"
)

// MaxSubjectLen is the largest subject in bytes (SPEC.md §4.1.6).
const MaxSubjectLen = 256

// Content is decoded Sealed Content (SPEC.md §6.6). InReplyTo is nil for a
// mail that starts a thread.
type Content struct {
	ContentType string
	Subject     string
	InReplyTo   *MailID
	Body        string
	Attachments []Attachment
}

// Marshal returns the padded plaintext (SPEC.md §6.6). It refuses a value
// that the decoder would reject.
func (c *Content) Marshal() ([]byte, error) {
	if !allowedContentType(c.ContentType) || subjectReason([]byte(c.Subject)) != "" ||
		len(c.Attachments) > MaxAttachments {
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
	subject := r.var16("subject")
	if r.err == nil {
		if reason := subjectReason(subject); reason != "" {
			return nil, malformed(reason, "subject")
		}
		c.Subject = string(subject)
	}
	if r.optional("in_reply_to") {
		var id MailID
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
