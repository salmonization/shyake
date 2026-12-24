package shyake

import (
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"fmt"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
	"golang.org/x/crypto/sha3"
)

// Sizes in bytes (SPEC.md §5.1).
const (
	KEMPublicKeySize  = mlkem1024.PublicKeySize
	KEMSecretKeySize  = mlkem1024.PrivateKeySize
	KEMCiphertextSize = mlkem1024.CiphertextSize
	KEMSeedSize       = mlkem1024.KeySeedSize
	DSAPublicKeySize  = mldsa87.PublicKeySize
	DSASecretKeySize  = mldsa87.PrivateKeySize
	DSASignatureSize  = mldsa87.SignatureSize
	DSASeedSize       = mldsa87.SeedSize
)

// Labels of SPEC.md §5.3.
const (
	labelEndorsement = "shyake/v1/endorsement"
	labelEnvelope    = "shyake/v1/envelope"
	labelBurn        = "shyake/v1/burn"
	labelReplace     = "shyake/v1/replace"
	labelRequest     = "shyake/v1/request"
	labelNotify      = "shyake/v1/notify"
	labelLink        = "shyake/v1/link"
	labelKeySlot     = "shyake/v1/key-slot"
	labelFingerprint = "shyake/v1/fingerprint"
	labelPow         = "shyake/v1/pow"
)

// DSAPublicKey is an ML-DSA-87 public key: an identity key or a recovery key
// (SPEC.md §4.1.2).
type DSAPublicKey [DSAPublicKeySize]byte

// KEMPublicKey is an ML-KEM-1024 encapsulation key (SPEC.md §4.1.3).
type KEMPublicKey [KEMPublicKeySize]byte

// Signature is an ML-DSA-87 signature (SPEC.md §5.6).
type Signature [DSASignatureSize]byte

func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("shyake: random: %w", err)
	}
	return b, nil
}

func wipe(b []byte) { clear(b) }

// SigningKey is an ML-DSA-87 key pair: an identity key, or a recovery key
// while a client holds it (SPEC.md §5.8).
type SigningKey struct {
	priv mldsa87.PrivateKey
	pub  DSAPublicKey
}

// NewSigningKey generates an identity key pair from the operating system's
// CSPRNG (SPEC.md §5.2, §7.1).
func NewSigningKey() (*SigningKey, error) {
	seed, err := randomBytes(DSASeedSize)
	if err != nil {
		return nil, err
	}
	defer wipe(seed)
	return SigningKeyFromSeed([DSASeedSize]byte(seed)), nil
}

// SigningKeyFromSeed is ML-DSA-87.KeyGen_internal(seed) of FIPS 204,
// Algorithm 6. It derives the recovery key from the recovery seed (SPEC.md
// §5.8).
func SigningKeyFromSeed(seed [DSASeedSize]byte) *SigningKey {
	pub, priv := mldsa87.NewKeyFromSeed(&seed)
	wipe(seed[:])
	k := &SigningKey{priv: *priv}
	pub.Pack((*[DSAPublicKeySize]byte)(&k.pub))
	*priv = mldsa87.PrivateKey{}
	return k
}

// ParseSigningKey decodes an ML-DSA-87 secret key in the FIPS 204 encoding
// and checks that it belongs to pub (SPEC.md §14.3 step 2).
func ParseSigningKey(secret []byte, pub DSAPublicKey) (*SigningKey, error) {
	if len(secret) != DSASecretKeySize {
		return nil, ErrKeyMismatch
	}
	k := &SigningKey{pub: pub}
	k.priv.Unpack((*[DSASecretKeySize]byte)(secret))

	var got DSAPublicKey
	k.priv.Public().(*mldsa87.PublicKey).Pack((*[DSAPublicKeySize]byte)(&got))

	// FIPS 204 skEncode: tr = H(pk, 64) is bytes 64 to 127.
	var tr [64]byte
	sha3.ShakeSum256(tr[:], pub[:])

	again := k.SecretBytes()
	defer wipe(again)

	inRange := dsaSecretInRange(secret)
	t0 := dsaT0Matches(secret)
	if subtle.ConstantTimeCompare(got[:], pub[:]) != 1 ||
		subtle.ConstantTimeCompare(tr[:], secret[64:128]) != 1 ||
		subtle.ConstantTimeCompare(again, secret) != 1 || !inRange || !t0 {
		k.Wipe()
		return nil, ErrKeyMismatch
	}
	return k, nil
}

// PublicKey returns the public key.
func (k *SigningKey) PublicKey() DSAPublicKey { return k.pub }

// SecretBytes returns the secret key in the FIPS 204 encoding. The caller
// should wipe it.
func (k *SigningKey) SecretBytes() []byte {
	b := make([]byte, DSASecretKeySize)
	k.priv.Pack((*[DSASecretKeySize]byte)(b))
	return b
}

// Wipe overwrites the secret key.
func (k *SigningKey) Wipe() { k.priv = mldsa87.PrivateKey{} }

// signer makes the ML-DSA-87 signatures of SPEC.md §5.6. *SigningKey signs
// hedged (SPEC.md §5.2). Only test code has a deterministic signer.
type signer interface {
	sign(ctx string, msg []byte) (Signature, error)
	PublicKey() DSAPublicKey
}

func (k *SigningKey) sign(ctx string, msg []byte) (Signature, error) {
	var sig Signature
	if ctx == "" {
		return sig, ErrInvalid
	}
	if err := mldsa87.SignTo(&k.priv, msg, []byte(ctx), true, sig[:]); err != nil {
		return sig, fmt.Errorf("shyake: sign: %w", err)
	}
	return sig, nil
}

// verifySignature never verifies with an empty context (SPEC.md §5.3).
func verifySignature(pub *DSAPublicKey, ctx string, msg []byte, sig *Signature) bool {
	if ctx == "" {
		return false
	}
	var pk mldsa87.PublicKey
	pk.Unpack((*[DSAPublicKeySize]byte)(pub))
	return mldsa87.Verify(&pk, msg, []byte(ctx), sig[:])
}

// KEMKey is an ML-KEM-1024 key pair: one encryption key of an account
// (SPEC.md §7.2).
type KEMKey struct {
	priv mlkem1024.PrivateKey
	pub  KEMPublicKey
}

// NewKEMKey generates an encryption key pair from the operating system's
// CSPRNG (SPEC.md §5.2, §7.2).
func NewKEMKey() (*KEMKey, error) {
	seed, err := randomBytes(KEMSeedSize)
	if err != nil {
		return nil, err
	}
	defer wipe(seed)
	return kemKeyFromSeed(seed), nil
}

// kemKeyFromSeed is ML-KEM-1024.KeyGen_internal(d, z) of FIPS 203, with
// seed = d ‖ z.
func kemKeyFromSeed(seed []byte) *KEMKey {
	pub, priv := mlkem1024.NewKeyFromSeed(seed)
	k := &KEMKey{priv: *priv}
	pub.Pack(k.pub[:])
	return k
}

// ParseKEMKey decodes an ML-KEM-1024 decapsulation key in the FIPS 203
// encoding. It runs the FIPS 203 hash check and accepts only the canonical
// encoding: a coefficient of q or more does not pack back to itself.
func ParseKEMKey(secret []byte) (*KEMKey, error) {
	if len(secret) != KEMSecretKeySize {
		return nil, ErrKeyMismatch
	}
	k := &KEMKey{}
	if err := k.priv.Unpack(secret); err != nil {
		return nil, ErrKeyMismatch
	}
	again := k.SecretBytes()
	defer wipe(again)
	if subtle.ConstantTimeCompare(again, secret) != 1 {
		k.Wipe()
		return nil, ErrKeyMismatch
	}
	// FIPS 203 dk = dk_PKE (1536 bytes) ‖ ek ‖ H(ek) ‖ z.
	copy(k.pub[:], secret[1536:1536+KEMPublicKeySize])
	return k, nil
}

// PublicKey returns the encapsulation key.
func (k *KEMKey) PublicKey() KEMPublicKey { return k.pub }

// KeyID returns the key ID of the encapsulation key.
func (k *KEMKey) KeyID() KeyID { return KeyIDOf(k.pub) }

// SecretBytes returns the decapsulation key in the FIPS 203 encoding. The
// caller should wipe it.
func (k *KEMKey) SecretBytes() []byte {
	b := make([]byte, KEMSecretKeySize)
	k.priv.Pack(b)
	return b
}

// Wipe drops the secret key. circl v1.6.5 keeps part of an ML-KEM key behind
// pointers that this package cannot overwrite, so this is best effort.
func (k *KEMKey) Wipe() { k.priv = mlkem1024.PrivateKey{} }

func (k *KEMKey) decapsulate(ct []byte) [32]byte {
	var ss [32]byte
	k.priv.DecapsulateTo(ss[:], ct)
	return ss
}

// unpackKEMPublicKey runs the encapsulation key check of FIPS 203, Section
// 7.2 (SPEC.md §6.4).
func unpackKEMPublicKey(pub *KEMPublicKey) (*mlkem1024.PublicKey, error) {
	var pk mlkem1024.PublicKey
	if err := pk.Unpack(pub[:]); err != nil {
		return nil, malformed(ReasonKEMKey, "kem_key")
	}
	return &pk, nil
}

// encapsulate is ML-KEM-1024.Encaps_internal(pk, m) of FIPS 203. Production
// code passes a random m.
func encapsulate(pub *KEMPublicKey, m []byte) (ct [KEMCiphertextSize]byte, ss [32]byte, err error) {
	pk, err := unpackKEMPublicKey(pub)
	if err != nil {
		return ct, ss, err
	}
	pk.EncapsulateTo(ct[:], ss[:], m)
	return ct, ss, nil
}

// checkKEMPair is the second half of SPEC.md §14.3 step 2: k decapsulates
// what is encapsulated to pub.
func checkKEMPair(k *KEMKey, pub *KEMPublicKey) error {
	if subtle.ConstantTimeCompare(k.pub[:], pub[:]) != 1 {
		return ErrKeyMismatch
	}
	m, err := randomBytes(32)
	if err != nil {
		return err
	}
	ct, ss, err := encapsulate(pub, m)
	wipe(m)
	if err != nil {
		return err
	}
	got := k.decapsulate(ct[:])
	ok := subtle.ConstantTimeCompare(got[:], ss[:]) == 1
	wipe(got[:])
	wipe(ss[:])
	if !ok {
		return ErrKeyMismatch
	}
	return nil
}

func sha256Sum(parts ...[]byte) [32]byte {
	h := sha256.New()
	for _, p := range parts {
		h.Write(p)
	}
	return [32]byte(h.Sum(nil))
}
