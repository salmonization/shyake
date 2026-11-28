package shyake

import (
	"encoding/base64"
	"encoding/hex"
)

// Text forms of SPEC.md §6.2.

var b64 = base64.RawURLEncoding.Strict()

// EncodeBase64 returns base64url without padding.
func EncodeBase64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeBase64 decodes base64url without padding. It rejects padding,
// characters outside the alphabet (line breaks included, which the standard
// decoder would skip), and unused trailing bits that are not zero.
func DecodeBase64(s string) ([]byte, error) {
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' ||
			c == '-' || c == '_') {
			return nil, malformed(ReasonTextForm, "base64url")
		}
	}
	b, err := b64.DecodeString(s)
	if err != nil {
		return nil, malformed(ReasonTextForm, "base64url")
	}
	return b, nil
}

// EncodeHex returns lowercase hex.
func EncodeHex(b []byte) string { return hex.EncodeToString(b) }

// DecodeHex decodes lowercase hex of exactly n bytes. It rejects uppercase
// digits.
func DecodeHex(s string, n int) ([]byte, error) {
	if len(s) != 2*n {
		return nil, malformed(ReasonTextForm, "hex")
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return nil, malformed(ReasonTextForm, "hex")
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, malformed(ReasonTextForm, "hex")
	}
	return b, nil
}
