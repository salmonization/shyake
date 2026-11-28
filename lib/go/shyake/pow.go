package shyake

import (
	"context"
	"encoding/binary"
	"math/bits"
)

// PowNonceSize is the size of a proof-of-work nonce (SPEC.md §13.1).
const PowNonceSize = 16

// PowNonce is a proof-of-work nonce.
type PowNonce [PowNonceSize]byte

// RegistrationChallenge is the registration challenge of SPEC.md §13.1.
func RegistrationChallenge(fp Fingerprint, a Address) []byte {
	return append(fp[:], a.String()...)
}

// MailChallenge is the mail challenge of SPEC.md §13.1.
func MailChallenge(id MailID) []byte { return id[:] }

// PowHash returns h of SPEC.md §13.1.
func PowHash(challenge []byte, nonce PowNonce) [32]byte {
	return sha256Sum([]byte(labelPow), challenge, nonce[:])
}

// LeadingZeroBits counts zero bits from the most significant bit of h[0]
// (SPEC.md §13.1).
func LeadingZeroBits(h [32]byte) int {
	n := 0
	for _, b := range h {
		if b != 0 {
			return n + bits.LeadingZeros8(b)
		}
		n += 8
	}
	return n
}

// PowValid reports whether nonce meets powBits for challenge.
func PowValid(challenge []byte, nonce PowNonce, powBits int) bool {
	return LeadingZeroBits(PowHash(challenge, nonce)) >= powBits
}

// ParsePowNonce decodes the text form of a nonce (SPEC.md §6.2, §13.1).
func ParsePowNonce(s string) (PowNonce, error) {
	b, err := DecodeBase64(s)
	if err != nil {
		return PowNonce{}, err
	}
	if len(b) != PowNonceSize {
		return PowNonce{}, malformed(ReasonNonceLength, "nonce")
	}
	return PowNonce(b), nil
}

// MintPow searches for a nonce that meets powBits, from a random start,
// until ctx is done. Refusing powBits above 28 (SPEC.md §13.1) is the
// caller's choice.
func MintPow(ctx context.Context, challenge []byte, powBits int) (PowNonce, error) {
	var nonce PowNonce
	if powBits < 0 || powBits > 256 {
		return nonce, ErrInvalid
	}
	r, err := randomBytes(PowNonceSize)
	if err != nil {
		return nonce, err
	}
	copy(nonce[:], r)
	prefix := append([]byte(labelPow), challenge...)
	for i := uint64(0); ; i++ {
		if i%(1<<16) == 0 {
			if err := ctx.Err(); err != nil {
				return PowNonce{}, err
			}
		}
		binary.BigEndian.PutUint64(nonce[8:], binary.BigEndian.Uint64(r[8:])+i)
		if LeadingZeroBits(sha256Sum(prefix, nonce[:])) >= powBits {
			return nonce, nil
		}
	}
}
