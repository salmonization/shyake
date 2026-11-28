package shyake

import (
	"errors"
	"strings"
)

// ErrAddress reports an address or host that is not valid or not canonical
// (SPEC.md §4.1.1).
var ErrAddress = errors.New("shyake: address invalid")

// MaxAddressLen is the largest encoded address, in bytes.
const MaxAddressLen = 255

// Address is a canonical address, local@host (SPEC.md §4.1.1). Only
// ParseAddress and CanonicalizeAddress produce one. The zero Address is not
// valid and does not encode.
type Address struct{ s string }

// ParseAddress accepts an address only in canonical form.
func ParseAddress(s string) (Address, error) {
	if len(s) > MaxAddressLen {
		return Address{}, ErrAddress
	}
	at := strings.IndexByte(s, '@')
	if at < 0 || !validLocal(s[:at]) || !validHost(s[at+1:]) {
		return Address{}, ErrAddress
	}
	return Address{s}, nil
}

// CanonicalizeAddress lowercases ASCII letters and drops the default port
// 443, then requires the result to be canonical.
func CanonicalizeAddress(s string) (Address, error) {
	s = lowerASCII(s)
	if at := strings.IndexByte(s, '@'); at >= 0 {
		s = s[:at+1] + stripDefaultPort(s[at+1:])
	}
	return ParseAddress(s)
}

// String returns the canonical text form.
func (a Address) String() string { return a.s }

// IsZero reports whether a is the zero Address.
func (a Address) IsZero() bool { return a.s == "" }

// Local returns the part before "@".
func (a Address) Local() string {
	at := strings.IndexByte(a.s, '@')
	if at < 0 {
		return ""
	}
	return a.s[:at]
}

// Host returns the canonical host, with its port when the port is not 443.
func (a Address) Host() string {
	at := strings.IndexByte(a.s, '@')
	if at < 0 {
		return ""
	}
	return a.s[at+1:]
}

// ParseHost accepts a host only in canonical form.
func ParseHost(s string) (string, error) {
	if len(s) > MaxAddressLen || !validHost(s) {
		return "", ErrAddress
	}
	return s, nil
}

// CanonicalizeHost lowercases ASCII letters and drops the default port 443,
// then requires the result to be canonical.
func CanonicalizeHost(s string) (string, error) {
	return ParseHost(stripDefaultPort(lowerASCII(s)))
}

// local = 4*32( lc / DIGIT / "_" ), with at least one letter.
func validLocal(s string) bool {
	if len(s) < 4 || len(s) > 32 {
		return false
	}
	letter := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case c >= 'a' && c <= 'z':
			letter = true
		case c >= '0' && c <= '9', c == '_':
		default:
			return false
		}
	}
	return letter
}

// host = name [ ":" port ]
func validHost(s string) bool {
	name, port, hasPort := strings.Cut(s, ":")
	if hasPort && !validPort(port) {
		return false
	}
	return validName(name)
}

// name = label *( "." label ), label = 1*63( lc / DIGIT / "-" ), no "-" at
// either end of a label.
func validName(s string) bool {
	if s == "" {
		return false
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) < 1 || len(label) > 63 {
			return false
		}
		if label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			c := label[i]
			if !(c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-') {
				return false
			}
		}
	}
	return true
}

// port = %x31-39 0*4DIGIT, from 1 to 65535, never 443.
func validPort(s string) bool {
	if len(s) < 1 || len(s) > 5 || s[0] < '1' || s[0] > '9' {
		return false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return false
		}
		n = n*10 + int(s[i]-'0')
	}
	return n <= 65535 && n != 443
}

func stripDefaultPort(host string) string {
	if name, ok := strings.CutSuffix(host, ":443"); ok {
		return name
	}
	return host
}

// lowerASCII lowercases A-Z only. strings.ToLower would also map non-ASCII
// letters such as U+212A KELVIN SIGN onto ASCII.
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
