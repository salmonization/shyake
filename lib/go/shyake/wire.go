package shyake

import (
	"encoding/binary"
	"math"
	"unicode/utf8"
)

// reader decodes by the rules of SPEC.md §6.1. The first failure sticks,
// later reads return zero values, and the decoder checks r.err at the end.
type reader struct {
	b   []byte
	err error
}

func (r *reader) fail(reason, field string) {
	if r.err == nil {
		r.err = malformed(reason, field)
	}
}

// next returns the next n bytes of the input itself, not a copy.
func (r *reader) next(n uint64, field string) []byte {
	if r.err != nil {
		return nil
	}
	if n > uint64(len(r.b)) {
		r.fail(ReasonTruncated, field)
		return nil
	}
	out := r.b[:n:n]
	r.b = r.b[n:]
	return out
}

func (r *reader) fixed(dst []byte, field string) {
	copy(dst, r.next(uint64(len(dst)), field))
}

func (r *reader) u8(field string) uint8 {
	b := r.next(1, field)
	if b == nil {
		return 0
	}
	return b[0]
}

func (r *reader) u16(field string) uint16 {
	b := r.next(2, field)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint16(b)
}

func (r *reader) u32(field string) uint32 {
	b := r.next(4, field)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint32(b)
}

func (r *reader) u64(field string) uint64 {
	b := r.next(8, field)
	if b == nil {
		return 0
	}
	return binary.BigEndian.Uint64(b)
}

func (r *reader) var8(field string) []byte  { return r.next(uint64(r.u8(field)), field) }
func (r *reader) var16(field string) []byte { return r.next(uint64(r.u16(field)), field) }
func (r *reader) var32(field string) []byte { return r.next(uint64(r.u32(field)), field) }

func (r *reader) text32(field string) string {
	b := r.var32(field)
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

func (r *reader) end() error {
	if r.err == nil && len(r.b) != 0 {
		r.fail(ReasonTrailingBytes, "")
	}
	return r.err
}

// checkText returns why b is not a valid text16 or text32 (SPEC.md §6.1), or
// "".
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

// writer encodes by the rules of SPEC.md §6.1. Every length and count goes
// through a range check, and the first failure sticks.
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

func (w *writer) len8(n int) {
	if n < 0 || n > math.MaxUint8 {
		w.fail()
		return
	}
	w.u8(uint8(n))
}

func (w *writer) len16(n int) {
	if n < 0 || n > math.MaxUint16 {
		w.fail()
		return
	}
	w.u16(uint16(n))
}

func (w *writer) len32(n int) {
	if n < 0 || uint64(n) > math.MaxUint32 {
		w.fail()
		return
	}
	w.u32(uint32(n))
}

func (w *writer) var8(b []byte)  { w.len8(len(b)); w.raw(b) }
func (w *writer) var16(b []byte) { w.len16(len(b)); w.raw(b) }
func (w *writer) var32(b []byte) { w.len32(len(b)); w.raw(b) }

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
