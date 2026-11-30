package shyake

import (
	"bytes"
	"errors"
	"slices"
)

// FailureCode names a verification failure on the client (SPEC.md §17.1).
type FailureCode string

// Failure codes of SPEC.md §17.1.
const (
	FailEnvelopeMalformed  FailureCode = "envelope_malformed"
	FailMailIDMismatch     FailureCode = "mail_id_mismatch"
	FailNotAddressedToMe   FailureCode = "not_addressed_to_me"
	FailIdentityChanged    FailureCode = "identity_changed"
	FailSignatureInvalid   FailureCode = "signature_invalid"
	FailSignedByReplaced   FailureCode = "signed_by_replaced_key"
	FailSlotUnopenable     FailureCode = "slot_unopenable"
	FailContentMalformed   FailureCode = "content_malformed"
	FailEndorsementInvalid FailureCode = "endorsement_invalid"
)

// VerificationError is a failure of SPEC.md §8.2, §8.3, or §8.4, named by its
// §17.1 code. Err is the cause.
type VerificationError struct {
	Code FailureCode
	Err  error
}

func (e *VerificationError) Error() string {
	if e.Err == nil {
		return "shyake: " + string(e.Code)
	}
	return "shyake: " + string(e.Code) + ": " + e.Err.Error()
}

func (e *VerificationError) Unwrap() error { return e.Err }

func failure(code FailureCode, err error) error { return &VerificationError{Code: code, Err: err} }

// CodeOf returns the §17.1 code of the VerificationError in err's chain, or
// "".
func CodeOf(err error) FailureCode {
	var v *VerificationError
	if errors.As(err, &v) {
		return v.Code
	}
	return ""
}

// Fingerprint returns the fingerprint of the pinned identity (SPEC.md §5.7).
func (c *Contact) Fingerprint() Fingerprint { return FingerprintOf(c.IdentityKey, c.RecoveryKey) }

// PinIdentity returns a new contact in state tofu for a fetched identity
// (SPEC.md §8.1).
func PinIdentity(id *Identity, now uint64) Contact {
	return Contact{
		Address:      id.Address,
		IdentityKey:  id.IdentityKey,
		RecoveryKey:  id.RecoveryKey,
		ReplacedKeys: []DSAPublicKey{},
		State:        ContactTOFU,
		FirstSeen:    now,
	}
}

// FollowIdentity compares a fetched identity with the pinned contact
// (SPEC.md §8.4). It returns the contact unchanged when the identity is the
// same, and the updated contact when a valid chain of Identity Replacement
// Statements leads to it. Otherwise it returns identity_changed, and the
// caller keeps the pinned contact. The fetched identity must be for the
// contact's address.
func FollowIdentity(pinned Contact, fetched *Identity) (Contact, error) {
	c := pinned
	c.ReplacedKeys = slices.Clone(pinned.ReplacedKeys)
	if fetched.Address != pinned.Address {
		return c, ErrInvalid
	}
	if fetched.Fingerprint() == pinned.Fingerprint() {
		return c, nil
	}
	chain, err := replacementChain(&pinned, fetched)
	if err != nil {
		return c, failure(FailIdentityChanged, err)
	}
	old := pinned.IdentityKey
	for _, st := range chain {
		c.ReplacedKeys = append(c.ReplacedKeys, old)
		old = st.NewIdentityKey
	}
	c.IdentityKey = fetched.IdentityKey
	c.RecoveryKey = fetched.RecoveryKey
	return c, nil
}

// replacementChain returns the chain from the pinned fingerprint, checked by
// rules 1 to 6 of SPEC.md §8.4.
func replacementChain(pinned *Contact, fetched *Identity) ([]*ReplacementStatement, error) {
	list := fetched.Replacements
	if len(list) > MaxStatements {
		return nil, malformed(ReasonListLength, "replacements")
	}
	pinnedFP := pinned.Fingerprint()
	start := -1
	for i, st := range list {
		if st.OldFingerprint != pinnedFP {
			continue
		}
		if start >= 0 {
			return nil, ErrChain
		}
		start = i
	}
	if start < 0 {
		return nil, ErrChain
	}
	chain := list[start:]
	if len(pinned.ReplacedKeys)+len(chain) > MaxReplaced {
		return nil, ErrChain
	}
	seen := map[DSAPublicKey]bool{pinned.IdentityKey: true}
	for _, k := range pinned.ReplacedKeys {
		if seen[k] {
			return nil, ErrChain
		}
		seen[k] = true
	}
	recovery := pinned.RecoveryKey
	for i, st := range chain {
		if st.Address != pinned.Address {
			return nil, ErrChain
		}
		if i > 0 && st.OldFingerprint != chain[i-1].NewFingerprint() {
			return nil, ErrChain
		}
		if err := st.Verify(recovery); err != nil {
			return nil, err
		}
		if seen[st.NewIdentityKey] {
			return nil, ErrChain
		}
		seen[st.NewIdentityKey] = true
		recovery = st.NewRecoveryKey
	}
	if chain[len(chain)-1].NewFingerprint() != fetched.Fingerprint() {
		return nil, ErrChain
	}
	return chain, nil
}

// CheckRecipientKey runs SPEC.md §8.3 steps 3 and 4: it verifies a fetched
// Key Endorsement with the contact's identity key and checks that now is
// inside its validity period. Any failure is endorsement_invalid. The
// result's IdentityKey is identity.
func CheckRecipientKey(
	identity DSAPublicKey, endorsement []byte, now uint64,
) (*VerifiedEndorsement, error) {
	e, err := ParseEndorsement(endorsement)
	if err != nil {
		return nil, failure(FailEndorsementInvalid, err)
	}
	v, err := e.Verify(identity)
	if err != nil {
		return nil, failure(FailEndorsementInvalid, err)
	}
	if !v.ValidAt(now) {
		return nil, failure(FailEndorsementInvalid, ErrExpired)
	}
	return v, nil
}

// OwnRecord is what a client keeps about its own account for self-monitoring
// (SPEC.md §7.7): its keys, and every Key Endorsement and Identity
// Replacement Statement it created, encoded.
type OwnRecord struct {
	IdentityKey  DSAPublicKey
	RecoveryKey  DSAPublicKey
	Endorsements [][]byte
	Statements   [][]byte
}

// ForeignItem names what a self-monitoring check found that the client did
// not make.
type ForeignItem uint8

// Items of a ForeignError.
const (
	ForeignIdentityKey ForeignItem = iota + 1
	ForeignRecoveryKey
	ForeignEndorsement
	ForeignStatement
)

// ForeignError reports a published item that the client did not make
// (SPEC.md §7.7). For ForeignStatement, Index is the statement's position in
// the published list.
type ForeignError struct {
	Item  ForeignItem
	Index int
}

func (e *ForeignError) Error() string {
	switch e.Item {
	case ForeignIdentityKey:
		return "shyake: published identity key is not the client's own"
	case ForeignRecoveryKey:
		return "shyake: published recovery key is not the client's own"
	case ForeignEndorsement:
		return "shyake: published endorsement was not made by the client"
	}
	return "shyake: published replacement statement was not made by the client"
}

// CheckOwnIdentity compares the identity an instance publishes for the
// client's own account with what the client made (SPEC.md §7.7). It returns
// nil, or a *ForeignError for the first item the client did not make.
func CheckOwnIdentity(own *OwnRecord, published *Identity) error {
	if published.Endorsement == nil {
		return ErrInvalid
	}
	if published.IdentityKey != own.IdentityKey {
		return &ForeignError{Item: ForeignIdentityKey}
	}
	if published.RecoveryKey != own.RecoveryKey {
		return &ForeignError{Item: ForeignRecoveryKey}
	}
	if !containsBytes(own.Endorsements, published.Endorsement.Marshal()) {
		return &ForeignError{Item: ForeignEndorsement}
	}
	for i, st := range published.Replacements {
		b, err := st.Marshal()
		if err != nil || !containsBytes(own.Statements, b) {
			return &ForeignError{Item: ForeignStatement, Index: i}
		}
	}
	return nil
}

func containsBytes(list [][]byte, b []byte) bool {
	return slices.ContainsFunc(list, func(x []byte) bool { return bytes.Equal(x, b) })
}
