package shyake

// Sealed Content plaintext (SPEC.md §6.6):
//
//	version       u8                   1
//	content_type  ascii8               "text/plain" or "application/json"
//	subject       text16               at most 256 bytes, no control characters
//	in_reply_to   optional<bytes[32]>  Mail ID of the answered mail
//	body          text32
//	padding       remaining bytes      all zero, up to padme(max(L, 1024))

// Content types of SPEC.md §4.1.6.
const (
	ContentTypeText = "text/plain"
	ContentTypeJSON = "application/json"
)

// MaxSubjectLen is the largest subject, in bytes.
const MaxSubjectLen = 256

// Content is decoded Sealed Content. InReplyTo is nil for a mail that starts
// a thread.
type Content struct {
	ContentType string
	Subject     string
	InReplyTo   *MailID
	Body        string
}

// Marshal returns the padded plaintext. It refuses a value that the decoder
// would reject.
func (c *Content) Marshal() ([]byte, error) {
	if !allowedContentType(c.ContentType) || subjectReason([]byte(c.Subject)) != "" {
		return nil, ErrInvalid
	}
	w := writer{}
	w.u8(1)
	w.ascii8(c.ContentType)
	w.text16(c.Subject)
	if c.InReplyTo == nil {
		w.u8(0)
	} else {
		w.u8(1)
		w.raw(c.InReplyTo[:])
	}
	w.text32(c.Body)
	b, err := w.bytes()
	if err != nil {
		return nil, err
	}
	padded := PaddedLen(uint64(len(b)))
	if padded > 0xffffffff-16 {
		return nil, ErrInvalid
	}
	return append(b, make([]byte, padded-uint64(len(b)))...), nil
}

// ParseContent decodes padded plaintext strictly, padding and content type
// included.
func ParseContent(b []byte) (*Content, error) {
	r := reader{b: b}
	if v := r.u8("version"); r.err == nil && v != 1 {
		return nil, malformed(ReasonVersion, "version")
	}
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
	if r.err != nil {
		return nil, r.err
	}

	// Everything after body is padding.
	l := uint64(len(b) - len(r.b))
	if uint64(len(b)) != PaddedLen(l) {
		return nil, malformed(ReasonPaddingLength, "padding")
	}
	for _, x := range r.b {
		if x != 0 {
			return nil, malformed(ReasonPaddingNonzero, "padding")
		}
	}
	return c, nil
}

func allowedContentType(s string) bool {
	return s == ContentTypeText || s == ContentTypeJSON
}

// subjectReason checks the text16 rule, the length limit, and control
// characters, in that order. Control characters are single bytes in UTF-8,
// so a byte scan finds them once the bytes are valid UTF-8.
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
