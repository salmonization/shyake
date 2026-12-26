package store

import (
	"errors"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/auth"
)

func (p *party) signer(t testing.TB, kind shyake.KeyKind) auth.Signer {
	t.Helper()
	k := p.identity
	if kind == shyake.KeyRecovery {
		k = p.recovery
	}
	r := &shyake.Request{
		Method: "GET", Host: dumpHost, Path: "blocks",
		Address: p.addr, Key: kind, Time: dumpNow,
	}
	sig, err := shyake.SignRequest(k, r)
	must(t, err)
	s, err := auth.Verify(k.PublicKey(), r, sig[:])
	must(t, err)
	return s
}

func (p *party) keysAtAuth(t testing.TB, s *Store, kind shyake.KeyKind) KeysAtAuth {
	t.Helper()
	a, err := s.Account(p.addr.String())
	must(t, err)
	k, err := a.AtAuth(p.signer(t, kind))
	must(t, err)
	return k
}

func (p *party) registration(t testing.TB) Registration {
	t.Helper()
	r, err := NewRegistration(
		p.signer(t, shyake.KeyIdentity), p.recovery.PublicKey(), p.end, "",
	)
	must(t, err)
	return r
}

func registered(t testing.TB, s *Store, p *party) KeysAtAuth {
	t.Helper()
	_, err := s.Register(
		p.registration(t), Policy{Mode: shyake.RegistrationOpen}, dumpNow,
	)
	must(t, err)
	return p.keysAtAuth(t, s, shyake.KeyIdentity)
}

func verifiedMail(t *testing.T, from, to *party, at uint64) Envelope {
	t.Helper()
	env, err := shyake.ParseEnvelope(seal(t, from, to, at))
	must(t, err)
	v, err := env.Verify(from.identity.PublicKey())
	must(t, err)
	e, err := NewEnvelope(v)
	must(t, err)
	return e
}

// SPEC.md §9.3.
func TestAtAuthNeedsTheAccountsSignature(t *testing.T) {
	s := openStore(t)
	salmon, flat := newParty(t, "salmon@"+dumpHost), newParty(t, "flat_white@"+dumpHost)
	registered(t, s, salmon)
	registered(t, s, flat)
	a, err := s.Account(salmon.addr.String())
	must(t, err)
	impostor := newParty(t, salmon.addr.String())
	identity := salmon.identity.PublicKey()
	salmonSigned := salmon.signer(t, shyake.KeyIdentity)
	made := &Account{IdentityKey: identity[:]}
	for _, tc := range []struct {
		name string
		a    *Account
		by   auth.Signer
		ok   bool
	}{
		{"identity key", a, salmonSigned, true},
		{"recovery key", a, salmon.signer(t, shyake.KeyRecovery), true},
		{"another account", a, flat.signer(t, shyake.KeyIdentity), false},
		{"another key for the address", a, impostor.signer(t, shyake.KeyIdentity), false},
		{"no request", a, auth.Signer{}, false},
		{"account not read from the store", made, salmonSigned, false},
	} {
		if _, err := tc.a.AtAuth(tc.by); (err == nil) != tc.ok {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
}

// SPEC.md §7.5, §9.5.3 to §9.5.5, §10.1.
func TestVerifiedValuesNeedTheRightKey(t *testing.T) {
	s := openStore(t)
	salmon, flat := newParty(t, "salmon@"+dumpHost), newParty(t, "flat_white@"+dumpHost)
	keys := registered(t, s, salmon)
	flatKeys := registered(t, s, flat)
	_, err := NewRegistration(
		salmon.signer(t, shyake.KeyIdentity), salmon.recovery.PublicKey(), flat.end, "",
	)
	if !errors.Is(err, errOtherKey) {
		t.Errorf("registration with another key's endorsement: %v", err)
	}
	if err := s.PutEndorsement(keys, flat.end); !errors.Is(err, errOtherKey) {
		t.Errorf("endorsement of another key: %v", err)
	}
	mail := verifiedMail(t, salmon, flat, dumpNow)
	_, err = s.DeliverLocal(mail, flatKeys, Quota{}, dumpNow)
	if !errors.Is(err, errOtherKey) {
		t.Errorf("delivery for another account: %v", err)
	}
	if _, err := s.StoreSent(mail, flatKeys, dumpNow); !errors.Is(err, errOtherKey) {
		t.Errorf("sent copy for another account: %v", err)
	}

	old := *salmon
	raw, _ := salmon.replace(t)
	st, err := keys.VerifyStatement(raw)
	must(t, err)
	if _, err := NewReplacement(st, old.end); !errors.Is(err, errOtherKey) {
		t.Errorf("replacement with the old key's endorsement: %v", err)
	}
	forged := append([]byte(nil), raw...)
	forged[len(forged)-1] ^= 1
	r, err := NewReplacement(st, salmon.end)
	must(t, err)
	must(t, s.Replace(r))
	current := salmon.keysAtAuth(t, s, shyake.KeyRecovery)
	for _, tc := range []struct {
		name string
		keys KeysAtAuth
		raw  []byte
		want error
	}{
		{"malformed", keys, raw[1:], ErrStatementMalformed},
		{"another address", flatKeys, raw, ErrStatementAddress},
		{"another identity", current, raw, ErrStatementIdentity},
		{"forged", keys, forged, ErrStatementSignature},
	} {
		if _, err := tc.keys.VerifyStatement(tc.raw); !errors.Is(err, tc.want) {
			t.Errorf("%s: %v", tc.name, err)
		}
	}
	if err := s.Replace(r); !errors.Is(err, ErrKeyChanged) {
		t.Errorf("replacement of keys that changed: %v", err)
	}
}
