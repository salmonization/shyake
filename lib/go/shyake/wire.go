package shyake

import (
	"encoding/binary"
	"unicode/utf8"
)

// Encoding rules of SPEC.md §6.1.
//
//	u8, u16, u32, u64     unsigned, big-endian
//	bytes[N]              exactly N bytes
//	var8, var16, var32    u8, u16, or u32 length n, then n bytes
//	text16, text32        var16 or var32 of valid UTF-8 with no NUL
//	ascii8                var8 of printable ASCII (0x21 to 0x7E)
//	address               ascii8 holding a canonical address
//	optional<T>           u8 tag 0, or tag 1 followed by T
//	list16<T>, list32<T>  u16 or u32 count n, then n values

// reader decodes strictly. The first failure sticks and later reads return
// zero values, so a decoder checks r.err once at the end.
type reader struct {
	b   []byte
	err error
}

func (r *reader) fail(reason, field string) {
	if r.err == nil {
		r.err = malformed(reason, field)
	}
}

// take returns the next n bytes, copied so that the result never aliases
// the input.
func (r *reader) take(n uint64, field string) []byte {
	if r.err != nil {
		return nil
	}
	if n > uint64(len(r.b)) {
		r.fail(ReasonTruncated, field)
		return nil
	}
	out := make([]byte, n)
	copy(out, r.b[:n])
	r.b = r.b[n:]
	return out
}

func (r *reader) fixed(dst []byte, field string) {
	if b := r.take(uint64(len(dst)), field); b != nil {
		copy(dst, b)
	}
}

func (r *reader) u8(field string) uint8 {
	b := r.take(1, field)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16(field string) uint16 {
	b := r.take(2, field)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *reader) u32(field string) uint32 {
	b := r.take(4, field)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) u64(field string) uint64 {
	b := r.take(8, field)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (r *reader) var8(field string) []byte  { return r.take(uint64(r.u8(field)), field) }
func (r *reader) var16(field string) []byte { return r.take(uint64(r.u16(field)), field) }
func (r *reader) var32(field string) []byte { return r.take(uint64(r.u32(field)), field) }

func (r *reader) text16(field string) string { return r.text(r.var16(field), field) }
func (r *reader) text32(field string) string { return r.text(r.var32(field), field) }

func (r *reader) text(b []byte, field string) string {
	if r.err != nil {
		return ""
	}
	if reason := checkText(b); reason != "" {
		r.fail(reason, field)
		return ""
	}
	return string(b)
}

func (r *reader) ascii8(field string) string {
	b := r.var8(field)
	if r.err != nil {
		return ""
	}
	if !isPrintableASCII(b) {
		r.fail(ReasonASCII, field)
		return ""
	}
	return string(b)
}

func (r *reader) address(field string) Address {
	s := r.ascii8(field)
	if r.err != nil {
		return Address{}
	}
	a, err := ParseAddress(s)
	if err != nil {
		r.fail(ReasonAddress, field)
		return Address{}
	}
	return a
}

// optional reads an optional tag and reports whether a value follows.
func (r *reader) optional(field string) bool {
	switch r.u8(field) {
	case 0:
		return false
	case 1:
		return r.err == nil
	default:
		r.fail(ReasonOptionalTag, field)
		return false
	}
}

func (r *reader) magic(want string) {
	var m [4]byte
	r.fixed(m[:], "magic")
	if r.err == nil && string(m[:]) != want {
		r.fail(ReasonMagic, "magic")
	}
}

func (r *reader) version() {
	if v := r.u8("version"); r.err == nil && v != 1 {
		r.fail(ReasonVersion, "version")
	}
}

// end fails when bytes are left over after the last field.
func (r *reader) end() error {
	if r.err == nil && len(r.b) != 0 {
		r.fail(ReasonTrailingBytes, "")
	}
	return r.err
}

// checkText returns the reason a text16 or text32 value is invalid, or "".
func checkText(b []byte) string {
	if !utf8.Valid(b) {
		return ReasonUTF8
	}
	for _, c := range b {
		if c == 0 {
			return ReasonNUL
		}
	}
	return ""
}

func isPrintableASCII(b []byte) bool {
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

// writer encodes. Encoders check their values before writing, so the writer
// only checks lengths.
type writer struct {
	b   []byte
	err error
}

func (w *writer) fail() {
	if w.err == nil {
		w.err = ErrInvalid
	}
}

func (w *writer) raw(b []byte) { w.b = append(w.b, b...) }
func (w *writer) u8(v uint8)   { w.b = append(w.b, v) }
func (w *writer) u16(v uint16) { w.b = binary.BigEndian.AppendUint16(w.b, v) }
func (w *writer) u32(v uint32) { w.b = binary.BigEndian.AppendUint32(w.b, v) }
func (w *writer) u64(v uint64) { w.b = binary.BigEndian.AppendUint64(w.b, v) }

func (w *writer) var8(b []byte) {
	if len(b) > 0xff {
		w.fail()
		return
	}
	w.u8(uint8(len(b)))
	w.raw(b)
}

func (w *writer) var16(b []byte) {
	if len(b) > 0xffff {
		w.fail()
		return
	}
	w.u16(uint16(len(b)))
	w.raw(b)
}

func (w *writer) var32(b []byte) {
	if uint64(len(b)) > 0xffffffff {
		w.fail()
		return
	}
	w.u32(uint32(len(b)))
	w.raw(b)
}

func (w *writer) text16(s string) {
	if checkText([]byte(s)) != "" {
		w.fail()
		return
	}
	w.var16([]byte(s))
}

func (w *writer) text32(s string) {
	if checkText([]byte(s)) != "" {
		w.fail()
		return
	}
	w.var32([]byte(s))
}

func (w *writer) ascii8(s string) {
	if !isPrintableASCII([]byte(s)) {
		w.fail()
		return
	}
	w.var8([]byte(s))
}

func (w *writer) address(a Address) {
	if a.s == "" {
		w.fail()
		return
	}
	w.var8([]byte(a.s))
}

func (w *writer) header(magic string) {
	w.raw([]byte(magic))
	w.u8(1)
}

func (w *writer) bytes() ([]byte, error) {
	if w.err != nil {
		return nil, w.err
	}
	return w.b, nil
}
