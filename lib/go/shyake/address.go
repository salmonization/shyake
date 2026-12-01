package shyake

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
)

// ErrAddress reports an address or host that is not valid or not canonical
// (SPEC.md §4.1.1).
var ErrAddress = errors.New("shyake: address invalid")

// MaxAddressLen is the largest address, in bytes (SPEC.md §4.1.1).
const MaxAddressLen = 255

// Address is a canonical address (SPEC.md §4.1.1). Only ParseAddress and
// CanonicalizeAddress make one. The zero Address does not encode.
type Address struct{ s string }

// ParseAddress accepts an address only in canonical form (SPEC.md §4.1.1).
func ParseAddress(s string) (Address, error) {
	if len(s) > MaxAddressLen {
		return Address{}, ErrAddress
	}
	local, host, ok := strings.Cut(s, "@")
	if !ok || !validLocal(local) || !validHost(host) {
		return Address{}, ErrAddress
	}
	return Address{s}, nil
}

// CanonicalizeAddress lowercases ASCII letters and drops the port 443, then
// requires the canonical form (SPEC.md §4.2).
func CanonicalizeAddress(s string) (Address, error) {
	s = lowerASCII(s)
	if local, host, ok := strings.Cut(s, "@"); ok {
		s = local + "@" + stripDefaultPort(host)
	}
	return ParseAddress(s)
}

// String returns the canonical text form.
func (a Address) String() string { return a.s }

// IsZero reports whether a is the zero Address.
func (a Address) IsZero() bool { return a.s == "" }

// Local returns the part before "@".
func (a Address) Local() string {
	local, _, _ := strings.Cut(a.s, "@")
	return local
}

// Host returns the canonical host, with its port when the port is not 443.
func (a Address) Host() string {
	_, host, _ := strings.Cut(a.s, "@")
	return host
}

// ParseHost accepts a host only in canonical form (SPEC.md §4.1.1).
func ParseHost(s string) (string, error) {
	if len(s) > MaxAddressLen || !validHost(s) {
		return "", ErrAddress
	}
	return s, nil
}

// CanonicalizeHost lowercases ASCII letters and drops the port 443, then
// requires the canonical form (SPEC.md §4.2).
func CanonicalizeHost(s string) (string, error) {
	return ParseHost(stripDefaultPort(lowerASCII(s)))
}

func isLower(c byte) bool { return c >= 'a' && c <= 'z' }
func isDigit(c byte) bool { return c >= '0' && c <= '9' }

func validLocal(s string) bool {
	if len(s) < 4 || len(s) > 32 {
		return false
	}
	letter := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case isLower(c):
			letter = true
		case isDigit(c), c == '_':
		default:
			return false
		}
	}
	return letter
}

func validHost(s string) bool {
	name, port, hasPort := strings.Cut(s, ":")
	if hasPort && !validPort(port) {
		return false
	}
	return validName(name)
}

var ipv4Hosts = prefixes("10.0.0.0/8", "127.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16")

func validName(s string) bool {
	if s == "" {
		return false
	}
	last := s[strings.LastIndexByte(s, '.')+1:]
	if last != "" && strings.Trim(last, "0123456789") == "" {
		return validIPv4Host(s)
	}
	for label := range strings.SplitSeq(s, ".") {
		if len(label) < 1 || len(label) > 63 ||
			label[0] == '-' || label[len(label)-1] == '-' {
			return false
		}
		for i := 0; i < len(label); i++ {
			if c := label[i]; !isLower(c) && !isDigit(c) && c != '-' {
				return false
			}
		}
	}
	return true
}

// validIPv4Host accepts a name whose last label is all digits only as dotted
// decimal in the blocks of SPEC.md §4.1.1. net/netip rejects leading zeros.
func validIPv4Host(s string) bool {
	ip, err := netip.ParseAddr(s)
	if err != nil || !ip.Is4() {
		return false
	}
	return slices.ContainsFunc(ipv4Hosts, func(p netip.Prefix) bool { return p.Contains(ip) })
}

func validPort(s string) bool {
	if len(s) < 1 || len(s) > 5 || s[0] == '0' {
		return false
	}
	n := 0
	for i := 0; i < len(s); i++ {
		if !isDigit(s[i]) {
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

// lowerASCII maps A-Z only. Unicode lowercasing would also map letters such
// as U+212A KELVIN SIGN onto ASCII (SPEC.md §4.1.1 allows ASCII only).
func lowerASCII(s string) string {
	b := []byte(s)
	for i, c := range b {
		if c >= 'A' && c <= 'Z' {
			b[i] = c + 'a' - 'A'
		}
	}
	return string(b)
}
