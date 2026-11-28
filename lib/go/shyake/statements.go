package shyake

// Burn Statement (SPEC.md §6.7):
//
//	magic      bytes[4]     "SHYB"
//	version    u8           1
//	mail_id    bytes[32]
//	actor      address      the sender or the recipient of the mail
//	issued_at  u64
//	signature  bytes[4627]  actor's identity key, context "shyake/v1/burn"
//
// Identity Replacement Statement (SPEC.md §6.8):
//
//	magic             bytes[4]     "SHYR"
//	version           u8           1
//	address           address      the account
//	old_fingerprint   bytes[32]
//	new_identity_key  bytes[2592]
//	new_recovery_key  bytes[2592]
//	issued_at         u64
//	signature         bytes[4627]  old recovery key, context "shyake/v1/replace"

// BurnStatement is a decoded Burn Statement.
type BurnStatement struct {
	MailID    MailID
	Actor     Address
	IssuedAt  uint64
	Signature Signature
}

// SignBurn signs a Burn Statement with the actor's identity key.
func SignBurn(identity *SigningKey, id MailID, actor Address, issuedAt uint64) (*BurnStatement, error) {
	return signBurn(identity, id, actor, issuedAt)
}

func signBurn(s signer, id MailID, actor Address, issuedAt uint64) (*BurnStatement, error) {
	b := &BurnStatement{MailID: id, Actor: actor, IssuedAt: issuedAt}
	signed, err := b.signed()
	if err != nil {
		return nil, err
	}
	if b.Signature, err = s.sign(labelBurn, signed); err != nil {
		return nil, err
	}
	return b, nil
}

func (b *BurnStatement) signed() ([]byte, error) {
	w := writer{}
	w.header("SHYB")
	w.raw(b.MailID[:])
	w.address(b.Actor)
	w.u64(b.IssuedAt)
	return w.bytes()
}

// Marshal returns the encoding. It fails only for a statement built by hand
// with a zero Address.
func (b *BurnStatement) Marshal() ([]byte, error) {
	s, err := b.signed()
	if err != nil {
		return nil, err
	}
	return append(s, b.Signature[:]...), nil
}

// ParseBurnStatement decodes strictly.
func ParseBurnStatement(in []byte) (*BurnStatement, error) {
	r := reader{b: in}
	r.magic("SHYB")
	r.version()
	b := &BurnStatement{}
	r.fixed(b.MailID[:], "mail_id")
	b.Actor = r.address("actor")
	b.IssuedAt = r.u64("issued_at")
	r.fixed(b.Signature[:], "signature")
	if err := r.end(); err != nil {
		return nil, err
	}
	return b, nil
}

// Verify checks the signature with the actor's identity key.
func (b *BurnStatement) Verify(identity DSAPublicKey) error {
	signed, err := b.signed()
	if err != nil {
		return err
	}
	if !verifySignature(&identity, labelBurn, signed, &b.Signature) {
		return ErrSignature
	}
	return nil
}

// ReplacementStatement is a decoded Identity Replacement Statement.
type ReplacementStatement struct {
	Address        Address
	OldFingerprint Fingerprint
	NewIdentityKey DSAPublicKey
	NewRecoveryKey DSAPublicKey
	IssuedAt       uint64
	Signature      Signature
}

// SignReplacement signs an Identity Replacement Statement with the old
// recovery key.
func SignReplacement(oldRecovery *SigningKey, a Address, old Fingerprint,
	newIdentity, newRecovery DSAPublicKey, issuedAt uint64) (*ReplacementStatement, error) {
	return signReplacement(oldRecovery, a, old, newIdentity, newRecovery, issuedAt)
}

func signReplacement(s signer, a Address, old Fingerprint,
	newIdentity, newRecovery DSAPublicKey, issuedAt uint64) (*ReplacementStatement, error) {
	st := &ReplacementStatement{
		Address:        a,
		OldFingerprint: old,
		NewIdentityKey: newIdentity,
		NewRecoveryKey: newRecovery,
		IssuedAt:       issuedAt,
	}
	signed, err := st.signed()
	if err != nil {
		return nil, err
	}
	if st.Signature, err = s.sign(labelReplace, signed); err != nil {
		return nil, err
	}
	return st, nil
}

func (st *ReplacementStatement) signed() ([]byte, error) {
	w := writer{}
	w.header("SHYR")
	w.address(st.Address)
	w.raw(st.OldFingerprint[:])
	w.raw(st.NewIdentityKey[:])
	w.raw(st.NewRecoveryKey[:])
	w.u64(st.IssuedAt)
	return w.bytes()
}

// Marshal returns the encoding. It fails only for a statement built by hand
// with a zero Address.
func (st *ReplacementStatement) Marshal() ([]byte, error) {
	s, err := st.signed()
	if err != nil {
		return nil, err
	}
	return append(s, st.Signature[:]...), nil
}

// ParseReplacementStatement decodes strictly.
func ParseReplacementStatement(in []byte) (*ReplacementStatement, error) {
	r := reader{b: in}
	r.magic("SHYR")
	r.version()
	st := &ReplacementStatement{}
	st.Address = r.address("address")
	r.fixed(st.OldFingerprint[:], "old_fingerprint")
	r.fixed(st.NewIdentityKey[:], "new_identity_key")
	r.fixed(st.NewRecoveryKey[:], "new_recovery_key")
	st.IssuedAt = r.u64("issued_at")
	r.fixed(st.Signature[:], "signature")
	if err := r.end(); err != nil {
		return nil, err
	}
	return st, nil
}

// Verify checks the signature with the old recovery key.
func (st *ReplacementStatement) Verify(oldRecovery DSAPublicKey) error {
	signed, err := st.signed()
	if err != nil {
		return err
	}
	if !verifySignature(&oldRecovery, labelReplace, signed, &st.Signature) {
		return ErrSignature
	}
	return nil
}

// NewFingerprint returns the fingerprint of the identity the statement
// introduces.
func (st *ReplacementStatement) NewFingerprint() Fingerprint {
	return FingerprintOf(st.NewIdentityKey, st.NewRecoveryKey)
}
