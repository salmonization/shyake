package shyake

import (
	"errors"
	"testing"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/sha3"
)

// withField returns sk with the 3-bit field of s1 or s2 at byte at set to v,
// and its public key, tr, and t0 recomputed from rho, s1, and s2.
func withField(sk []byte, at int, v byte) (DSAPublicKey, []byte) {
	out := append([]byte(nil), sk...)
	out[at] = out[at]&^7 | v
	var priv mldsa87.PrivateKey
	priv.Unpack((*[DSASecretKeySize]byte)(out))
	var pub DSAPublicKey
	priv.Public().(*mldsa87.PublicKey).Pack((*[DSAPublicKeySize]byte)(&pub))
	sha3.ShakeSum256(out[64:128], pub[:])
	copy(out[dsaT0At:], dsaT0(out))
	return pub, out
}

func TestParseSigningKeyT0(t *testing.T) {
	k := SigningKeyFromSeed([DSASeedSize]byte{1})
	sk, pub := k.SecretBytes(), k.PublicKey()
	if _, err := ParseSigningKey(sk, pub); err != nil {
		t.Fatal(err)
	}
	for _, at := range []int{dsaT0At, DSASecretKeySize - 1} {
		bad := append([]byte(nil), sk...)
		bad[at] ^= 1
		if _, err := ParseSigningKey(bad, pub); !errors.Is(err, ErrKeyMismatch) {
			t.Errorf("t0 byte %d flipped: %v", at, err)
		}
	}
}

func TestParseSigningKeyRange(t *testing.T) {
	sk := SigningKeyFromSeed([DSASeedSize]byte{2}).SecretBytes()
	for _, at := range []int{dsaS1At, dsaS1At + 3*dsaEtaBytes, dsaS2At, dsaT0At - dsaEtaBytes} {
		for v := byte(0); v < 8; v++ {
			pub, k := withField(sk, at, v)
			_, err := ParseSigningKey(k, pub)
			if v <= 2*dsaEta && err != nil {
				t.Errorf("byte %d, field %d: %v", at, v, err)
			}
			if v > 2*dsaEta && !errors.Is(err, ErrKeyMismatch) {
				t.Errorf("byte %d, field %d accepted", at, v)
			}
		}
	}
}
