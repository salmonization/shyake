package shyake

import "math/bits"

// MinPaddedLen is the smallest sealed content plaintext (SPEC.md §6.6).
const MinPaddedLen = 1024

// Padme is the Padmé function of SPEC.md §6.6:
//
//	E = floor(log2(L)), S = floor(log2(E)) + 1, z = E - S
//	padme(L) = (L + 2^z - 1) rounded down to a multiple of 2^z
//
// It is defined for L >= 2 and returns L unchanged below that. The result
// fits in a uint64 for every L below 2^63.
func Padme(l uint64) uint64 {
	if l < 2 {
		return l
	}
	e := uint(bits.Len64(l) - 1)
	s := uint(bits.Len(e))
	mask := uint64(1)<<(e-s) - 1
	return (l + mask) &^ mask
}

// PaddedLen returns the plaintext length for fields of encoded length l:
// padme(max(l, 1024)).
func PaddedLen(l uint64) uint64 { return Padme(max(l, MinPaddedLen)) }

// ValidPaddedLen is the envelope rule of SPEC.md §6.5: p >= 1024 and
// padme(p) == p, where p is the sealed content length minus the 16-byte tag.
func ValidPaddedLen(p uint64) bool { return p >= MinPaddedLen && Padme(p) == p }
