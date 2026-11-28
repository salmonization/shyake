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

// Sizes of SPEC.md §5.1, in bytes.
const (
	KEMPublicKeySize  = mlkem1024.PublicKeySize  // 1568
	KEMSecretKeySize  = mlkem1024.PrivateKeySize // 3168
	KEMCiphertextSize = mlkem1024.CiphertextSize // 1568
	KEMSeedSize       = mlkem1024.KeySeedSize    // 64: d ‖ z of FIPS 203
	DSAPublicKeySize  = mldsa87.PublicKeySize    // 2592
	DSASecretKeySize  = mldsa87.PrivateKeySize   // 4896
	DSASignatureSize  = mldsa87.SignatureSize    // 4627
	DSASeedSize       = mldsa87.SeedSize         // 32
)

// Domain separation labels of SPEC.md §5.3.
const (
	labelEndorsement = "shyake/v1/endorsement"
	labelEnvelope    = "shyake/v1/envelope"
	labelBurn        = "shyake/v1/burn"
	labelReplace     = "shyake/v1/replace"
	labelRequest     = "shyake/v1/request"
	labelKeySlot     = "shyake/v1/key-slot"
	labelFingerprint = "shyake/v1/fingerprint"
	labelPow         = "shyake/v1/pow"
)

// DSAPublicKey is an ML-DSA-87 public key: an identity key or a recovery key.
type DSAPublicKey [DSAPublicKeySize]byte

// KEMPublicKey is an ML-KEM-1024 encapsulation key.
type KEMPublicKey [KEMPublicKeySize]byte

// Signature is an ML-DSA-87 signature.
type Signature [DSASignatureSize]byte

// randomBytes fills a new buffer from the operating system's CSPRNG, and
// fails rather than return a partly filled buffer (SPEC.md §5.2).
func randomBytes(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return nil, fmt.Errorf("shyake: random: %w", err)
	}
	return b, nil
}

func wipe(b []byte) { clear(b) }

// SigningKey is an ML-DSA-87 key pair: an identity key, or a recovery key
// while the client holds it.
type SigningKey struct {
	priv mldsa87.PrivateKey
	pub  DSAPublicKey
}

// NewSigningKey generates an identity key pair from fresh randomness.
func NewSigningKey() (*SigningKey, error) {
	seed, err := randomBytes(DSASeedSize)
	if err != nil {
		return nil, err
	}
	defer wipe(seed)
	return SigningKeyFromSeed([DSASeedSize]byte(seed)), nil
}

// SigningKeyFromSeed is ML-DSA-87.KeyGen_internal(seed) (FIPS 204,
// Algorithm 6). It derives the recovery key pair from the recovery seed
// (SPEC.md §5.8).
func SigningKeyFromSeed(seed [DSASeedSize]byte) *SigningKey {
	pub, priv := mldsa87.NewKeyFromSeed(&seed)
	wipe(seed[:])
	k := &SigningKey{priv: *priv}
	pub.Pack((*[DSAPublicKeySize]byte)(&k.pub))
	*priv = mldsa87.PrivateKey{}
	return k
}

// ParseSigningKey decodes an ML-DSA-87 secret key in the FIPS 204 encoding
// and checks that it belongs to pub: the public key computed from the secret
// key, and the hash tr that the secret key holds, must both match pub.
func ParseSigningKey(secret []byte, pub DSAPublicKey) (*SigningKey, error) {
	if len(secret) != DSASecretKeySize {
		return nil, ErrKeyMismatch
	}
	k := &SigningKey{pub: pub}
	k.priv.Unpack((*[DSASecretKeySize]byte)(secret))

	// Recompute t1 from s1 and s2.
	var got DSAPublicKey
	k.priv.Public().(*mldsa87.PublicKey).Pack((*[DSAPublicKeySize]byte)(&got))

	// tr is bytes 64 to 127 of the secret key: SHAKE256(pk, 64).
	var tr [64]byte
	sha3.ShakeSum256(tr[:], pub[:])

	// Repacking must give the same bytes back.
	again := k.SecretBytes()
	defer wipe(again)

	if subtle.ConstantTimeCompare(got[:], pub[:]) != 1 ||
		subtle.ConstantTimeCompare(tr[:], secret[64:128]) != 1 ||
		subtle.ConstantTimeCompare(again, secret) != 1 {
		k.Wipe()
		return nil, ErrKeyMismatch
	}
	return k, nil
}

// PublicKey returns the public key.
func (k *SigningKey) PublicKey() DSAPublicKey { return k.pub }

// SecretBytes returns the secret key in the FIPS 204 encoding. The caller
// owns the buffer and should wipe it.
func (k *SigningKey) SecretBytes() []byte {
	b := make([]byte, DSASecretKeySize)
	k.priv.Pack((*[DSASecretKeySize]byte)(b))
	return b
}

// Wipe overwrites the secret key.
func (k *SigningKey) Wipe() { k.priv = mldsa87.PrivateKey{} }

// signer makes ML-DSA-87 signatures with a context string. Production code
// signs with *SigningKey, which uses hedged signing (SPEC.md §5.2). Tests
// substitute a deterministic signer to build the conformance vectors.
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

// verifySignature checks an ML-DSA-87 signature with a non-empty context
// string (SPEC.md §5.3, §5.6). The array types fix both lengths.
func verifySignature(pub *DSAPublicKey, ctx string, msg []byte, sig *Signature) bool {
	if ctx == "" {
		return false
	}
	var pk mldsa87.PublicKey
	pk.Unpack((*[DSAPublicKeySize]byte)(pub))
	return mldsa87.Verify(&pk, msg, []byte(ctx), sig[:])
}

// KEMKey is an ML-KEM-1024 key pair: one encryption key of an account.
type KEMKey struct {
	priv mlkem1024.PrivateKey
	pub  KEMPublicKey
}

// NewKEMKey generates an encryption key pair from fresh randomness.
func NewKEMKey() (*KEMKey, error) {
	seed, err := randomBytes(KEMSeedSize)
	if err != nil {
		return nil, err
	}
	defer wipe(seed)
	return kemKeyFromSeed(seed), nil
}

// kemKeyFromSeed is ML-KEM-1024.KeyGen_internal(d, z) with seed = d ‖ z.
func kemKeyFromSeed(seed []byte) *KEMKey {
	pub, priv := mlkem1024.NewKeyFromSeed(seed)
	k := &KEMKey{priv: *priv}
	pub.Pack(k.pub[:])
	return k
}

// ParseKEMKey decodes an ML-KEM-1024 decapsulation key in the FIPS 203
// encoding. It runs the FIPS 203 hash check on the embedded encapsulation
// key.
func ParseKEMKey(secret []byte) (*KEMKey, error) {
	if len(secret) != KEMSecretKeySize {
		return nil, ErrKeyMismatch
	}
	k := &KEMKey{}
	if err := k.priv.Unpack(secret); err != nil {
		return nil, ErrKeyMismatch
	}
	// The encapsulation key follows the 1536-byte dk_PKE.
	copy(k.pub[:], secret[1536:1536+KEMPublicKeySize])
	return k, nil
}

// PublicKey returns the encapsulation key.
func (k *KEMKey) PublicKey() KEMPublicKey { return k.pub }

// KeyID returns the key ID of the encapsulation key.
func (k *KEMKey) KeyID() KeyID { return KeyIDOf(k.pub) }

// SecretBytes returns the decapsulation key in the FIPS 203 encoding. The
// caller owns the buffer and should wipe it.
func (k *KEMKey) SecretBytes() []byte {
	b := make([]byte, KEMSecretKeySize)
	k.priv.Pack(b)
	return b
}

// Wipe drops the secret key. circl keeps parts of an ML-KEM key behind
// pointers that this package cannot overwrite, so this is best effort.
func (k *KEMKey) Wipe() { k.priv = mlkem1024.PrivateKey{} }

func (k *KEMKey) decapsulate(ct []byte) [32]byte {
	var ss [32]byte
	k.priv.DecapsulateTo(ss[:], ct)
	return ss
}

// encapsulate is ML-KEM-1024.Encaps_internal(pk, m). It runs the FIPS 203
// modulus check on pk first. Production code passes a random m.
func encapsulate(pub *KEMPublicKey, m []byte) (ct [KEMCiphertextSize]byte, ss [32]byte, err error) {
	var pk mlkem1024.PublicKey
	if err := pk.Unpack(pub[:]); err != nil {
		return ct, ss, malformed(ReasonKEMKey, "kem_key")
	}
	pk.EncapsulateTo(ct[:], ss[:], m)
	return ct, ss, nil
}

// checkKEMPair reports whether k decapsulates what is encapsulated to pub.
// It uses fresh randomness.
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
