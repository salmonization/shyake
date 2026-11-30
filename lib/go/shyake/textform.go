package shyake

import (
	"encoding/base64"
	"encoding/hex"
)

// EncodeBase64 returns base64url without padding (SPEC.md §6.2).
func EncodeBase64(b []byte) string { return base64.RawURLEncoding.EncodeToString(b) }

// DecodeBase64 decodes base64url without padding (SPEC.md §6.2). It rejects
// padding, characters outside the alphabet, and unused bits in the last
// character that are not zero.
func DecodeBase64(s string) ([]byte, error) {
	// encoding/base64 skips CR and LF even in Strict mode (Go 1.26
	// documentation), so the alphabet is checked here.
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isLower(c) && !isDigit(c) && (c < 'A' || c > 'Z') &&
			c != '-' && c != '_' {
			return nil, malformed(ReasonTextForm, "base64url")
		}
	}
	b, err := base64.RawURLEncoding.Strict().DecodeString(s)
	if err != nil {
		return nil, malformed(ReasonTextForm, "base64url")
	}
	return b, nil
}

// EncodeHex returns lowercase hex (SPEC.md §6.2).
func EncodeHex(b []byte) string { return hex.EncodeToString(b) }

// DecodeHex decodes lowercase hex of exactly n bytes (SPEC.md §6.2).
func DecodeHex(s string, n int) ([]byte, error) {
	if len(s) != 2*n {
		return nil, malformed(ReasonTextForm, "hex")
	}
	for i := 0; i < len(s); i++ {
		if c := s[i]; !isDigit(c) && (c < 'a' || c > 'f') {
			return nil, malformed(ReasonTextForm, "hex")
		}
	}
	b, err := hex.DecodeString(s)
	if err != nil {
		return nil, malformed(ReasonTextForm, "hex")
	}
	return b, nil
}
