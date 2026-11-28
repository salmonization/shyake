package shyake

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// MailID is SHA-256 over a complete encoded envelope (SPEC.md §4.1.7, §5.7).
type MailID [32]byte

// KeyID is the first 8 bytes of SHA-256 over an encryption key (SPEC.md §5.7).
type KeyID [8]byte

// Fingerprint identifies an identity (SPEC.md §5.7, §8.5).
type Fingerprint [32]byte

// MailIDOf hashes envelope bytes without decoding them, as the proof-of-work
// check of SPEC.md §10.1 needs.
func MailIDOf(envelope []byte) MailID { return sha256Sum(envelope) }

// KeyIDOf returns the key ID of an encryption key.
func KeyIDOf(pub KEMPublicKey) KeyID {
	h := sha256Sum(pub[:])
	return KeyID(h[:8])
}

// FingerprintOf returns the fingerprint of an identity.
func FingerprintOf(identity, recovery DSAPublicKey) Fingerprint {
	return sha256Sum([]byte(labelFingerprint), identity[:], recovery[:])
}

// String returns the lowercase hex form (SPEC.md §6.2).
func (id MailID) String() string { return EncodeHex(id[:]) }

// String returns the lowercase hex form (SPEC.md §6.2).
func (id KeyID) String() string { return EncodeHex(id[:]) }

// String returns the lowercase hex form (SPEC.md §6.2).
func (fp Fingerprint) String() string { return EncodeHex(fp[:]) }

// ParseMailID decodes the full lowercase hex form (SPEC.md §4.1.7).
func ParseMailID(s string) (MailID, error) {
	b, err := DecodeHex(s, 32)
	if err != nil {
		return MailID{}, err
	}
	return MailID(b), nil
}

// ParseKeyID decodes the lowercase hex form.
func ParseKeyID(s string) (KeyID, error) {
	b, err := DecodeHex(s, 8)
	if err != nil {
		return KeyID{}, err
	}
	return KeyID(b), nil
}

// ParseFingerprint decodes the lowercase hex form.
func ParseFingerprint(s string) (Fingerprint, error) {
	b, err := DecodeHex(s, 32)
	if err != nil {
		return Fingerprint{}, err
	}
	return Fingerprint(b), nil
}

// Display returns the display form of SPEC.md §8.5.
func (fp Fingerprint) Display() string {
	var groups [6]string
	for i := range groups {
		var buf [8]byte
		copy(buf[3:], fp[5*i:5*i+5])
		groups[i] = fmt.Sprintf("%05d", binary.BigEndian.Uint64(buf[:])%100000)
	}
	return strings.Join(groups[:], " ")
}

// VerificationURI returns the verification URI (SPEC.md §8.6).
func VerificationURI(a Address, fp Fingerprint) string {
	return "shyake:" + a.String() + "?fp=" + fp.String()
}

// ParseVerificationURI decodes a verification URI strictly (SPEC.md §8.6).
func ParseVerificationURI(s string) (Address, Fingerprint, error) {
	rest, ok := strings.CutPrefix(s, "shyake:")
	if !ok {
		return Address{}, Fingerprint{}, malformed(ReasonVerificationURI, "scheme")
	}
	addr, fpHex, ok := strings.Cut(rest, "?fp=")
	if !ok {
		return Address{}, Fingerprint{}, malformed(ReasonVerificationURI, "fp")
	}
	a, err := ParseAddress(addr)
	if err != nil {
		return Address{}, Fingerprint{}, malformed(ReasonAddress, "address")
	}
	fp, err := ParseFingerprint(fpHex)
	if err != nil {
		return Address{}, Fingerprint{}, err
	}
	return a, fp, nil
}
