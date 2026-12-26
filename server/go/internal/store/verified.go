package store

import (
	"bytes"
	"errors"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/auth"
)

// SPEC.md §7.5, §9.5.5.
var (
	ErrStatementMalformed = errors.New("store: replacement statement malformed")
	ErrStatementAddress   = errors.New("store: replacement statement of another address")
	ErrStatementIdentity  = errors.New("store: replacement statement of another identity")
	ErrStatementSignature = errors.New("store: replacement statement signature invalid")
)

var errOtherKey = errors.New("store: an object is signed by another key or account")

// KeysAtAuth are the address and public keys of an account when it signed a
// request (SPEC.md §9.3). A write that takes them fails once they changed.
type KeysAtAuth struct {
	addr     string
	identity shyake.DSAPublicKey
	recovery shyake.DSAPublicKey

	replacements [][]byte
}

// AtAuth returns the account's keys when one of them made s (SPEC.md §9.3).
func (a *Account) AtAuth(s auth.Signer) (KeysAtAuth, error) {
	key := s.Key()
	if s.Address().String() != a.addr ||
		(!bytes.Equal(key[:], a.IdentityKey) && !bytes.Equal(key[:], a.RecoveryKey)) {
		return KeysAtAuth{}, errOtherKey
	}
	k := KeysAtAuth{addr: a.addr, replacements: a.Replacements}
	copy(k.identity[:], a.IdentityKey)
	copy(k.recovery[:], a.RecoveryKey)
	return k, nil
}

func (k KeysAtAuth) Identity() shyake.DSAPublicKey { return k.identity }

func (k KeysAtAuth) Recovery() shyake.DSAPublicKey { return k.recovery }

func (k KeysAtAuth) current(a *Account) bool { return sameKeys(a, &k.identity, &k.recovery) }

func sameKeys(a *Account, identity, recovery *shyake.DSAPublicKey) bool {
	return bytes.Equal(identity[:], a.IdentityKey) && bytes.Equal(recovery[:], a.RecoveryKey)
}

// Registration is a registration request that passed its signature checks
// (SPEC.md §9.5.3).
type Registration struct {
	addr        string
	recovery    shyake.DSAPublicKey
	endorsement *shyake.VerifiedEndorsement
	invite      string
}

// NewRegistration requires that the key that signed the request also signed
// the endorsement (SPEC.md §9.5.3).
func NewRegistration(
	s auth.Signer, recovery shyake.DSAPublicKey,
	endorsement *shyake.VerifiedEndorsement, invite string,
) (Registration, error) {
	if endorsement.IdentityKey() != s.Key() {
		return Registration{}, errOtherKey
	}
	return Registration{s.Address().String(), recovery, endorsement, invite}, nil
}

// Statement is a verified Identity Replacement Statement, with the keys it
// replaces (SPEC.md §7.5).
type Statement struct {
	keys KeysAtAuth
	raw  []byte
	st   *shyake.ReplacementStatement
}

// VerifyStatement checks that raw replaces k (SPEC.md §7.5, §9.5.5).
func (k KeysAtAuth) VerifyStatement(raw []byte) (Statement, error) {
	st, err := shyake.ParseReplacementStatement(raw)
	switch {
	case err != nil:
		return Statement{}, ErrStatementMalformed
	case st.Address.String() != k.addr:
		return Statement{}, ErrStatementAddress
	case st.OldFingerprint != shyake.FingerprintOf(k.identity, k.recovery):
		return Statement{}, ErrStatementIdentity
	case st.Verify(k.recovery) != nil:
		return Statement{}, ErrStatementSignature
	}
	return Statement{k, raw, st}, nil
}

func (s Statement) NewIdentityKey() shyake.DSAPublicKey { return s.st.NewIdentityKey }

// Replacement is a verified identity replacement (SPEC.md §7.5, §9.5.5).
type Replacement struct {
	statement   Statement
	endorsement *shyake.VerifiedEndorsement
}

// NewReplacement requires that the new identity key signed the endorsement
// (SPEC.md §9.5.5).
func NewReplacement(
	s Statement, endorsement *shyake.VerifiedEndorsement,
) (Replacement, error) {
	if endorsement.IdentityKey() != s.NewIdentityKey() {
		return Replacement{}, errOtherKey
	}
	return Replacement{s, endorsement}, nil
}

// CheckedLinks are links that passed the checks of SPEC.md §9.5.12 against the
// account that signed the request.
type CheckedLinks struct {
	keys  KeysAtAuth
	links []Link
}

// CheckLinks returns an error that is shyake.ErrLink when a link fails the
// checks of SPEC.md §9.5.12.
func (k KeysAtAuth) CheckLinks(links []shyake.Link) (CheckedLinks, error) {
	addr, err := shyake.ParseAddress(k.addr)
	if err != nil {
		return CheckedLinks{}, err
	}
	statements := make([]*shyake.ReplacementStatement, len(k.replacements))
	for i, raw := range k.replacements {
		if statements[i], err = shyake.ParseReplacementStatement(raw); err != nil {
			return CheckedLinks{}, err
		}
	}
	current := shyake.FingerprintOf(k.identity, k.recovery)
	for i := range links {
		err := shyake.CheckLinkToStore(addr, &links[i], current, statements)
		if err != nil {
			return CheckedLinks{}, err
		}
	}
	return CheckedLinks{k, storedLinks(links)}, nil
}

type envelope struct {
	id     shyake.MailID
	raw    []byte
	header shyake.Header
}

// Envelope is an envelope whose signature verified (SPEC.md §10.1, §10.4).
type Envelope struct{ e envelope }

// NewEnvelope takes the envelope as shyake.Envelope.Verify returns it
// (SPEC.md §10.1 step 7, §10.4 step 8).
func NewEnvelope(v *shyake.VerifiedEnvelope) (Envelope, error) {
	raw, err := v.Marshal()
	if err != nil {
		return Envelope{}, err
	}
	return Envelope{envelope{shyake.MailIDOf(raw), raw, v.Header()}}, nil
}

func (e Envelope) Raw() []byte { return e.e.raw }

func (e Envelope) Header() shyake.Header { return e.e.header }
