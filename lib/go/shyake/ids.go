package shyake

import (
	"encoding/binary"
	"fmt"
	"strings"
)

// Hashes and derived identifiers of SPEC.md §5.7.

// MailID is SHA-256 over a complete encoded envelope.
type MailID [32]byte

// KeyID is the first 8 bytes of SHA-256 over an encryption key.
type KeyID [8]byte

// Fingerprint is SHA-256("shyake/v1/fingerprint" ‖ identity_key ‖
// recovery_key).
type Fingerprint [32]byte

// MailIDOf hashes envelope bytes. It does not decode them, so an instance can
// check the proof of work first (SPEC.md §10.1).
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

func (id MailID) String() string      { return EncodeHex(id[:]) }
func (id KeyID) String() string       { return EncodeHex(id[:]) }
func (fp Fingerprint) String() string { return EncodeHex(fp[:]) }

// ParseMailID decodes the full lowercase hex form. Resolving a prefix is
// client behavior (SPEC.md §4.1.7) and needs the client's own list of mail.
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

// Display returns the display form of SPEC.md §8.5: six groups of five
// digits, each group the 5 bytes fp[5i .. 5i+4] read big-endian, mod 100000.
func (fp Fingerprint) Display() string {
	var groups [6]string
	for i := range groups {
		var buf [8]byte
		copy(buf[3:], fp[5*i:5*i+5])
		groups[i] = fmt.Sprintf("%05d", binary.BigEndian.Uint64(buf[:])%100000)
	}
	return strings.Join(groups[:], " ")
}

// VerificationURI returns shyake:<address>?fp=<hex> (SPEC.md §8.6).
func VerificationURI(a Address, fp Fingerprint) string {
	return "shyake:" + a.String() + "?fp=" + fp.String()
}

// ParseVerificationURI decodes a verification URI. The address must be
// canonical and the fingerprint must be 64 lowercase hex digits.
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
