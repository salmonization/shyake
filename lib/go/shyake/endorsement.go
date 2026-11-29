package shyake

const (
	// EndorsementSize is the encoded size of a Key Endorsement (SPEC.md §6.4).
	EndorsementSize = 4 + 1 + KEMPublicKeySize + 8 + 8 + DSASignatureSize

	// MaxValidity is max_validity in seconds (SPEC.md §7.2).
	MaxValidity = 90 * 24 * 60 * 60

	// ClockSkew is the clock difference in seconds that every time check
	// allows (SPEC.md §7.2, §13.2).
	ClockSkew = 300
)

// Endorsement is a decoded Key Endorsement (SPEC.md §6.4). It is not trusted
// until Verify returns a VerifiedEndorsement.
type Endorsement struct {
	KEMKey    KEMPublicKey
	NotBefore uint64
	NotAfter  uint64
	Signature Signature
}

// VerifiedEndorsement is a Key Endorsement whose signature and validity
// period passed Verify, with the identity key that signed it. It is the only
// form of an encryption key that SealEnvelope accepts (SPEC.md §8.3). The
// library cannot tell whose identity that is: a sender compares IdentityKey
// with the identity key it holds for the recipient (SPEC.md §8.3).
type VerifiedEndorsement struct {
	e        Endorsement
	identity DSAPublicKey
}

// SignEndorsement endorses an encryption key with an identity key (SPEC.md
// §6.4, §7.2). It refuses a key that fails the FIPS 203 check and a period
// that is empty, reversed, or longer than MaxValidity.
func SignEndorsement(identity *SigningKey, kemKey KEMPublicKey, notBefore, notAfter uint64) (*VerifiedEndorsement, error) {
	e, err := signEndorsement(identity, kemKey, notBefore, notAfter)
	if err != nil {
		return nil, err
	}
	return &VerifiedEndorsement{*e, identity.PublicKey()}, nil
}

func signEndorsement(s signer, kemKey KEMPublicKey, notBefore, notAfter uint64) (*Endorsement, error) {
	if notAfter <= notBefore || notAfter-notBefore > MaxValidity {
		return nil, ErrInvalid
	}
	if _, err := unpackKEMPublicKey(&kemKey); err != nil {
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

// Marshal returns the encoding (SPEC.md §6.4).
func (e *Endorsement) Marshal() []byte { return append(e.signed(), e.Signature[:]...) }

// ParseEndorsement decodes strictly, including the FIPS 203 check of the
// encryption key (SPEC.md §6.1, §6.4).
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
	if _, err := unpackKEMPublicKey(&e.KEMKey); err != nil {
		return nil, err
	}
	return e, nil
}

// KeyID returns the key ID of the endorsed key.
func (e *Endorsement) KeyID() KeyID { return KeyIDOf(e.KEMKey) }

// Verify checks the signature with an identity key and the period against
// MaxValidity (SPEC.md §6.4). It does not look at the clock: see
// VerifiedEndorsement.ValidAt.
func (e *Endorsement) Verify(identity DSAPublicKey) (*VerifiedEndorsement, error) {
	if e.NotAfter <= e.NotBefore {
		return nil, malformed(ReasonValidityOrder, "not_after")
	}
	if e.NotAfter-e.NotBefore > MaxValidity {
		return nil, ErrValidity
	}
	if _, err := unpackKEMPublicKey(&e.KEMKey); err != nil {
		return nil, err
	}
	if !verifySignature(&identity, labelEndorsement, e.signed(), &e.Signature) {
		return nil, ErrSignature
	}
	return &VerifiedEndorsement{*e, identity}, nil
}

// Endorsement returns a copy of the endorsement.
func (v *VerifiedEndorsement) Endorsement() Endorsement { return v.e }

// Marshal returns the encoding (SPEC.md §6.4).
func (v *VerifiedEndorsement) Marshal() []byte { return v.e.Marshal() }

// IdentityKey returns the identity key that signed the endorsement.
func (v *VerifiedEndorsement) IdentityKey() DSAPublicKey { return v.identity }

// KEMKey returns the endorsed encryption key.
func (v *VerifiedEndorsement) KEMKey() KEMPublicKey { return v.e.KEMKey }

// KeyID returns the key ID of the endorsed key.
func (v *VerifiedEndorsement) KeyID() KeyID { return v.e.KeyID() }

// NotBefore returns not_before.
func (v *VerifiedEndorsement) NotBefore() uint64 { return v.e.NotBefore }

// NotAfter returns not_after.
func (v *VerifiedEndorsement) NotAfter() uint64 { return v.e.NotAfter }

// ValidAt reports whether a sender may encrypt to the key at time now, with
// ClockSkew allowed on both ends (SPEC.md §7.2).
func (v *VerifiedEndorsement) ValidAt(now uint64) bool {
	return validAt(v.e.NotBefore, v.e.NotAfter, now)
}

func validAt(notBefore, notAfter, now uint64) bool {
	started := notBefore <= now || notBefore-now <= ClockSkew
	ended := now > notAfter && now-notAfter > ClockSkew
	return started && !ended
}
