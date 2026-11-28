package shyake

import (
	"context"
	"encoding/binary"
	"math/bits"
)

// Proof of work (SPEC.md §13.1):
//
//	h = SHA-256("shyake/v1/pow" ‖ challenge ‖ nonce)
//
// valid when the first pow_bits bits of h are zero, from the most
// significant bit of h[0]. The nonce is 16 bytes.

// PowNonceSize is the size of a proof-of-work nonce.
const PowNonceSize = 16

// PowNonce is a proof-of-work nonce.
type PowNonce [PowNonceSize]byte

// RegistrationChallenge is the fingerprint of the new identity followed by
// the canonical address in ASCII.
func RegistrationChallenge(fp Fingerprint, a Address) []byte {
	return append(fp[:], a.String()...)
}

// MailChallenge is the Mail ID.
func MailChallenge(id MailID) []byte { return id[:] }

// PowHash returns h.
func PowHash(challenge []byte, nonce PowNonce) [32]byte {
	return sha256Sum([]byte(labelPow), challenge, nonce[:])
}

// LeadingZeroBits counts the zero bits of h from the most significant bit of
// h[0].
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

// ParsePowNonce decodes the base64url text form and requires exactly 16
// bytes.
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

// MintPow searches for a nonce that meets powBits. It starts from a random
// nonce and stops when ctx is done. A client MAY refuse powBits above 28
// (SPEC.md §13.1). That choice is the caller's.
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
