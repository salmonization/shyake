package shyake

import "math/bits"

// MinPaddedLen is the smallest Sealed Content plaintext (SPEC.md §6.6).
const MinPaddedLen = 1024

// Padme is the Padmé function of SPEC.md §6.6, for l >= 2. It returns l
// unchanged below 2.
func Padme(l uint64) uint64 {
	if l < 2 {
		return l
	}
	e := uint(bits.Len64(l) - 1)
	s := uint(bits.Len(e))
	mask := uint64(1)<<(e-s) - 1
	return (l + mask) &^ mask
}

// PaddedLen returns padme(max(l, 1024)), the plaintext length for fields of
// encoded length l (SPEC.md §6.6).
func PaddedLen(l uint64) uint64 { return Padme(max(l, MinPaddedLen)) }

// ValidPaddedLen is the rule of SPEC.md §6.5 for p, the sealed content length
// minus the tag.
func ValidPaddedLen(p uint64) bool { return p >= MinPaddedLen && Padme(p) == p }
