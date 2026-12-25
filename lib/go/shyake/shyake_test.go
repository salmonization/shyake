package shyake

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"math"
	"testing"
	"time"
)

// bitcoin/bips, bip-0039/english.txt.
const bip39EnglishSHA256 = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"

func TestWordList(t *testing.T) {
	sum := sha256.Sum256([]byte(wordListText))
	short := 0
	for _, w := range wordList {
		if len(w) <= 4 {
			short++
		}
	}
	if hex.EncodeToString(sum[:]) != bip39EnglishSHA256 ||
		len(wordList) != 2048 || len(abbrIndex) != 2048-short {
		t.Fatal("word list is not the BIP-39 English list")
	}
}

func TestPadmeDefinition(t *testing.T) {
	ref := func(l uint64) uint64 {
		e := math.Floor(math.Log2(float64(l)))
		s := math.Floor(math.Log2(e)) + 1
		mask := uint64(1)<<uint64(e-s) - 1
		return (l + mask) &^ mask
	}
	check := func(l uint64) {
		if got, want := Padme(l), ref(l); got != want {
			t.Fatalf("padme(%d) = %d, want %d", l, got, want)
		}
		if p := Padme(l); Padme(p) != p {
			t.Fatalf("padme(%d) = %d is not a fixed point", l, p)
		}
	}
	for l := uint64(2); l <= 1<<20; l++ {
		check(l)
	}
	for k := 21; k < 40; k++ {
		for d := -3; d <= 3; d++ {
			check(uint64(int64(1)<<k + int64(d)))
		}
	}
}

type party struct {
	id      *SigningKey
	kem     *KEMKey
	endorse *VerifiedEndorsement
}

func newParty(t *testing.T, now uint64) party {
	t.Helper()
	p := party{id: must(NewSigningKey()), kem: must(NewKEMKey())}
	e := must(SignEndorsement(p.id, p.kem.PublicKey(), now-day, now+43*day))
	p.endorse = must(must(ParseEndorsement(e.Marshal())).Verify(p.id.PublicKey()))
	return p
}

func TestMailRoundTrip(t *testing.T) {
	now := uint64(time.Now().Unix())
	salmon, flat := newParty(t, now), newParty(t, now)

	end := must(ParseEndorsement(flat.endorse.Marshal()))
	if _, err := end.Verify(salmon.id.PublicKey()); !errors.Is(err, ErrSignature) {
		t.Fatalf("endorsement verified with another key: %v", err)
	}

	c := &Content{ContentType: ContentTypeText, Subject: "Coffee?", Body: "At 3?"}
	h := Header{Sender: addr(addrSalmon), Recipient: addr(addrFlat), CreatedAt: now}
	e := must(SealEnvelope(salmon.id, h, flat.endorse, salmon.endorse, c))
	b := must(e.Marshal())

	got := must(ParseEnvelope(b))
	if _, err := got.Verify(flat.id.PublicKey()); !errors.Is(err, ErrSignature) {
		t.Fatalf("verified with the recipient's key: %v", err)
	}
	ve := must(got.Verify(salmon.id.PublicKey()))
	for _, o := range []struct {
		role Role
		k    *KEMKey
	}{{RoleRecipient, flat.kem}, {RoleSender, salmon.kem}} {
		out, err := ve.Open(o.role, o.k)
		if err != nil || !sameContent(out, c) {
			t.Fatalf("open role %d: %v", o.role, err)
		}
	}
	if _, err := ve.Open(RoleRecipient, salmon.kem); !errors.Is(err, ErrSlot) {
		t.Fatalf("recipient slot opened with the sender's key: %v", err)
	}

	got.SealedContent[0] ^= 1
	got.Header.CreatedAt++
	if out, err := ve.Open(RoleRecipient, flat.kem); err != nil ||
		!sameContent(out, c) || ve.Header().CreatedAt != now {
		t.Fatalf("verified envelope changed with its source: %v", err)
	}
	copied := ve.Envelope()
	copied.SealedContent[0] ^= 1
	if _, err := ve.Open(RoleRecipient, flat.kem); err != nil {
		t.Fatalf("verified envelope changed with a copy: %v", err)
	}

	again := must(SealEnvelope(salmon.id, h, flat.endorse, salmon.endorse, c))
	if again.RecipientSlot.Ciphertext == e.RecipientSlot.Ciphertext ||
		again.SenderSlot.Ciphertext == e.SenderSlot.Ciphertext ||
		bytes.Equal(again.SealedContent, e.SealedContent) {
		t.Fatal("two envelopes share an encapsulation or a content key")
	}

	burn := must(SignBurn(flat.id, MailIDOf(b), addr(addrFlat), now))
	if err := must(ParseBurnStatement(must(burn.Marshal()))).Verify(
		flat.id.PublicKey(),
	); err != nil {
		t.Fatal(err)
	}
}

func TestSealRefusesExpiredKeys(t *testing.T) {
	now := uint64(time.Now().Unix())
	salmon, flat := newParty(t, now), newParty(t, now)
	c := &Content{ContentType: ContentTypeText}
	for _, at := range []uint64{now - day - ClockSkew - 1, now + 43*day + ClockSkew + 1} {
		h := Header{Sender: addr(addrSalmon), Recipient: addr(addrFlat), CreatedAt: at}
		_, err := SealEnvelope(salmon.id, h, flat.endorse, salmon.endorse, c)
		if !errors.Is(err, ErrExpired) {
			t.Errorf("created_at %d: %v", at, err)
		}
	}
}

func TestSealRefusesOtherOwnEndorsement(t *testing.T) {
	now := uint64(time.Now().Unix())
	salmon, flat := newParty(t, now), newParty(t, now)
	if salmon.endorse.IdentityKey() != salmon.id.PublicKey() {
		t.Fatal("IdentityKey is not the key that verified the endorsement")
	}
	signed := must(SignEndorsement(flat.id, flat.kem.PublicKey(), now-day, now+day))
	if signed.IdentityKey() != flat.id.PublicKey() {
		t.Fatal("IdentityKey is not the key that signed the endorsement")
	}
	c := &Content{ContentType: ContentTypeText}
	h := Header{Sender: addr(addrSalmon), Recipient: addr(addrFlat), CreatedAt: now}
	for name, ends := range map[string][2]*VerifiedEndorsement{
		"recipient's endorsement as own": {flat.endorse, flat.endorse},
		"arguments swapped":              {salmon.endorse, flat.endorse},
	} {
		_, err := SealEnvelope(salmon.id, h, ends[0], ends[1], c)
		if !errors.Is(err, ErrKeyMismatch) {
			t.Errorf("%s: %v", name, err)
		}
	}
	self := Header{Sender: addr(addrSalmon), Recipient: addr(addrSalmon), CreatedAt: now}
	if _, err := SealEnvelope(salmon.id, self, salmon.endorse, salmon.endorse, c); err != nil {
		t.Fatalf("mail to oneself: %v", err)
	}
}

func TestValidTarget(t *testing.T) {
	for _, s := range []string{
		"blocks", "blocks/...", "a/b?c=d&e=f",
		"accounts/salmon@eee.coffee:8443", "x?.=..", "~",
	} {
		if !ValidTarget(s) {
			t.Errorf("%q refused", s)
		}
	}
	for _, s := range []string{
		"", "/", "a/", "/a", "a//b", ".", "..", "a/./b", "a/..", "a?", "a?b", "a?b=",
		"a?=b", "a?b=c=d", "a?b=c&", "a?&b=c", "a?b=c&&d=e", "a?b=c?d=e", "a?b=c/d",
		"a=b", "a&b", "a#b", "a b", "a%40b", "a\x00", "ä",
	} {
		if ValidTarget(s) {
			t.Errorf("%q accepted", s)
		}
	}
}

func TestReplacementAndExport(t *testing.T) {
	var seed [32]byte
	copy(seed[:], must(randomBytes(32)))
	recovery := SigningKeyFromSeed(must(ParsePhrase(EncodePhrase(seed))))
	if recovery.PublicKey() != SigningKeyFromSeed(seed).PublicKey() {
		t.Fatal("phrase does not give the same recovery key")
	}
	identity := must(NewSigningKey())
	identity2 := must(NewSigningKey())
	a := addr(addrSalmon)
	old := FingerprintOf(identity.PublicKey(), recovery.PublicKey())
	st := must(SignReplacement(
		recovery, a, old, identity2.PublicKey(), recovery.PublicKey(), 1,
	))
	if err := must(ParseReplacementStatement(must(st.Marshal()))).Verify(
		recovery.PublicKey(),
	); err != nil {
		t.Fatal(err)
	}

	current, retired := must(NewKEMKey()), must(NewKEMKey())
	ce := must(SignEndorsement(identity2, current.PublicKey(), 100, 200)).Endorsement()
	re := must(SignEndorsement(identity, retired.PublicKey(), 10, 20)).Endorsement()
	p := &ExportPayload{
		Address:     a,
		IdentityKey: identity2.PublicKey(),
		RecoveryKey: recovery.PublicKey(),
		KEMKeys:     []KEMEntry{{Endorsement: &ce}, {Endorsement: &re}},
		Statements:  []*ReplacementStatement{st},
		ExportedAt:  300,
	}
	copy(p.IdentitySecret[:], identity2.SecretBytes())
	copy(p.KEMKeys[0].Secret[:], current.SecretBytes())
	copy(p.KEMKeys[1].Secret[:], retired.SecretBytes())
	x := must(SealExport(p, "a long passphrase", MinLog2N))
	out, err := OpenExport(x, "a long passphrase")
	if err != nil {
		t.Fatal(err)
	}
	if err := out.Check(); err != nil {
		t.Fatal(err)
	}
	if _, err := OpenExport(x, "another passphrase"); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("wrong passphrase: %v", err)
	}
	if _, err := SealExport(p, "", MinLog2N); err == nil {
		t.Fatal("empty passphrase accepted")
	}
	if _, err := SealExport(p, "x", MaxLog2N+1); err == nil {
		t.Fatal("log2_n 21 accepted")
	}
	p.KEMKeys[0], p.KEMKeys[1] = p.KEMKeys[1], p.KEMKeys[0]
	if _, err := p.Marshal(); !errors.Is(err, ErrInvalid) {
		t.Fatalf("oldest-first kem_keys encoded: %v", err)
	}
	out.Wipe()
	if out.IdentitySecret != ([DSASecretKeySize]byte{}) {
		t.Fatal("Wipe left the identity secret")
	}
}

func TestSignRefusals(t *testing.T) {
	k := must(NewSigningKey())
	good := must(NewKEMKey()).PublicKey()
	for _, p := range [][2]uint64{{10, 10}, {10, 9}, {0, MaxValidity + 1}} {
		if _, err := SignEndorsement(k, good, p[0], p[1]); err == nil {
			t.Errorf("period %v accepted", p)
		}
	}
	if _, err := SignEndorsement(k, badKEMKey(), 0, 1); err == nil {
		t.Error("key that fails the FIPS 203 check endorsed")
	}
	if _, err := k.sign("", []byte("x")); err == nil {
		t.Error("empty context accepted")
	}
	var sig Signature
	pk := k.PublicKey()
	if verifySignature(&pk, "", nil, &sig) {
		t.Error("empty context verified")
	}
	if _, err := (&Content{ContentType: "text/html"}).Marshal(); err == nil {
		t.Error("content type text/html encoded")
	}
	if _, err := (&Content{
		ContentType: ContentTypeText, Subject: "a\x1bb",
	}).Marshal(); err == nil {
		t.Error("subject with ESC encoded")
	}
	if _, err := (&Header{}).Marshal(); err == nil {
		t.Error("zero address encoded")
	}
}

func TestParseKEMKeyCanonical(t *testing.T) {
	k := must(NewKEMKey())
	sk := k.SecretBytes()
	if _, err := ParseKEMKey(sk); err != nil {
		t.Fatal(err)
	}
	if _, err := ParseKEMKey(noncanonicalKEMSecret(sk)); !errors.Is(err, ErrKeyMismatch) {
		t.Fatalf("coefficient of q or more accepted: %v", err)
	}
}

func TestReaderFixedDoesNotCopy(t *testing.T) {
	in := []byte{1, 2, 3, 4}
	r := reader{b: in}
	var dst [4]byte
	r.fixed(dst[:], "x")
	if r.err != nil || dst != [4]byte{1, 2, 3, 4} {
		t.Fatal(r.err)
	}
	allocs := testing.AllocsPerRun(100, func() {
		r := reader{b: in}
		r.fixed(dst[:], "x")
	})
	if allocs != 0 {
		t.Fatalf("fixed allocates %v times", allocs)
	}
}

func TestValidAtExtremes(t *testing.T) {
	if !validAt(math.MaxUint64-10, math.MaxUint64, math.MaxUint64) ||
		validAt(math.MaxUint64-10, math.MaxUint64, 0) {
		t.Fatal("validAt near the top of the range")
	}
	if !validAt(0, 10, 0) || !validAt(0, 10, 310) || validAt(0, 10, 311) {
		t.Fatal("validAt near zero")
	}
}

func TestMintPow(t *testing.T) {
	ch := MailChallenge(MailIDOf([]byte("x")))
	n, err := MintPow(context.Background(), ch, 12)
	if err != nil || !PowValid(ch, n, 12) {
		t.Fatalf("MintPow: %v", err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, err := MintPow(ctx, ch, 200); !errors.Is(err, context.Canceled) {
		t.Fatalf("cancelled MintPow: %v", err)
	}
}

func TestRequestSignature(t *testing.T) {
	k := must(NewSigningKey())
	q := &Request{
		Method: "GET", Host: "eee.coffee", Path: "blocks",
		Address: addr(addrSalmon), Key: KeyIdentity, Time: 1,
	}
	sig := must(SignRequest(k, q))
	if err := VerifyRequest(k.PublicKey(), q, sig[:]); err != nil {
		t.Fatal(err)
	}
	if err := VerifyRequest(k.PublicKey(), q, sig[:100]); !errors.Is(err, ErrSignature) {
		t.Fatalf("short signature: %v", err)
	}
}

func TestRandomartFrame(t *testing.T) {
	var fp Fingerprint
	art := RandomartFramed(fp)
	if want := "+---[ML-DSA-87]---+\n"; art[:len(want)] != want {
		t.Fatalf("top border %q", art[:len(want)])
	}
}
