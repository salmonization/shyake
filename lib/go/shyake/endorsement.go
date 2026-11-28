package shyake

// Key Endorsement (SPEC.md §6.4):
//
//	magic       bytes[4]     "SHYN"
//	version     u8           1
//	kem_key     bytes[1568]  ML-KEM-1024 public key
//	not_before  u64
//	not_after   u64          greater than not_before
//	signature   bytes[4627]  identity key, context "shyake/v1/endorsement"

const (
	// EndorsementSize is the encoded size of a Key Endorsement.
	EndorsementSize = 4 + 1 + KEMPublicKeySize + 8 + 8 + DSASignatureSize // 6216

	// MaxValidity is max_validity of SPEC.md §7.2: 90 days.
	MaxValidity = 90 * 24 * 60 * 60

	// ClockSkew is the clock difference every time check allows (SPEC.md
	// §7.2, §13.2).
	ClockSkew = 300
)

// Endorsement is a decoded Key Endorsement. NotAfter is always greater than
// NotBefore.
type Endorsement struct {
	KEMKey    KEMPublicKey
	NotBefore uint64
	NotAfter  uint64
	Signature Signature
}

// SignEndorsement endorses an encryption key with an identity key. It refuses
// a period that is empty, reversed, or longer than MaxValidity.
func SignEndorsement(identity *SigningKey, kemKey KEMPublicKey, notBefore, notAfter uint64) (*Endorsement, error) {
	return signEndorsement(identity, kemKey, notBefore, notAfter)
}

func signEndorsement(s signer, kemKey KEMPublicKey, notBefore, notAfter uint64) (*Endorsement, error) {
	if notAfter <= notBefore || notAfter-notBefore > MaxValidity {
		return nil, ErrInvalid
	}
	e := &Endorsement{KEMKey: kemKey, NotBefore: notBefore, NotAfter: notAfter}
	sig, err := s.sign(labelEndorsement, e.signed())
	if err != nil {
		return nil, err
	}
	e.Signature = sig
	return e, nil
}

func (e *Endorsement) signed() []byte {
	w := writer{b: make([]byte, 0, EndorsementSize)}
	w.header("SHYN")
	w.raw(e.KEMKey[:])
	w.u64(e.NotBefore)
	w.u64(e.NotAfter)
	return w.b
}

// Marshal returns the encoding.
func (e *Endorsement) Marshal() []byte { return append(e.signed(), e.Signature[:]...) }

// ParseEndorsement decodes strictly.
func ParseEndorsement(b []byte) (*Endorsement, error) {
	r := reader{b: b}
	r.magic("SHYN")
	r.version()
	e := &Endorsement{}
	r.fixed(e.KEMKey[:], "kem_key")
	e.NotBefore = r.u64("not_before")
	e.NotAfter = r.u64("not_after")
	r.fixed(e.Signature[:], "signature")
	if err := r.end(); err != nil {
		return nil, err
	}
	if e.NotAfter <= e.NotBefore {
		return nil, malformed(ReasonValidityOrder, "not_after")
	}
	return e, nil
}

// KeyID returns the key ID of the endorsed key.
func (e *Endorsement) KeyID() KeyID { return KeyIDOf(e.KEMKey) }

// Verify checks the signature with an identity key, and that the validity
// period is not longer than MaxValidity. It does not look at the clock: see
// ValidAt.
func (e *Endorsement) Verify(identity DSAPublicKey) error {
	if e.NotAfter-e.NotBefore > MaxValidity {
		return ErrValidity
	}
	if !verifySignature(&identity, labelEndorsement, e.signed(), &e.Signature) {
		return ErrSignature
	}
	return nil
}

// ValidAt reports whether a sender may encrypt to the key at time now,
// allowing ClockSkew seconds on both ends (SPEC.md §7.2).
func (e *Endorsement) ValidAt(now uint64) bool {
	started := e.NotBefore <= now || e.NotBefore-now <= ClockSkew
	ended := now > e.NotAfter && now-e.NotAfter > ClockSkew
	return started && !ended
}
