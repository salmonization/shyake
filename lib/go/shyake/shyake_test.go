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

// Tests of the production paths, which take their randomness from the
// operating system. The conformance vectors cover the deterministic cores.

func TestWordList(t *testing.T) {
	// SHA-256 of the BIP-39 English word list, bitcoin/bips bip-0039/english.txt.
	const want = "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda"
	sum := sha256.Sum256([]byte(wordListText))
	if hex.EncodeToString(sum[:]) != want || len(wordList) != 2048 || len(abbrIndex) != 2048-countShort() {
		t.Fatal("word list is not the BIP-39 English list")
	}
}

func countShort() int {
	n := 0
	for _, w := range wordList {
		if len(w) <= 4 {
			n++
		}
	}
	return n
}

// TestPadmeDefinition compares Padme with the floating-point pseudo-code of
// SPEC.md §6.6 for every length up to 2^20 and around every power of two.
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

func TestMailRoundTrip(t *testing.T) {
	salmon := must(NewSigningKey())
	flat := must(NewSigningKey())
	salmonKEM := must(NewKEMKey())
	flatKEM := must(NewKEMKey())
	now := uint64(time.Now().Unix())

	// The recipient's endorsement, checked as SPEC.md §8.3 says.
	end := must(SignEndorsement(flat, flatKEM.PublicKey(), now, now+44*day))
	parsed := must(ParseEndorsement(end.Marshal()))
	if err := parsed.Verify(flat.PublicKey()); err != nil || !parsed.ValidAt(now) {
		t.Fatalf("endorsement: %v", err)
	}
	if err := parsed.Verify(salmon.PublicKey()); !errors.Is(err, ErrSignature) {
		t.Fatalf("endorsement verified with another key: %v", err)
	}

	c := &Content{ContentType: ContentTypeText, Subject: "Coffee?", Body: "At 3?"}
	h := Header{Sender: addr(addrSalmon), Recipient: addr(addrFlat), CreatedAt: now}
	e := must(SealEnvelope(salmon, h, parsed.KEMKey, salmonKEM.PublicKey(), c))
	b := must(e.Marshal())

	got := must(ParseEnvelope(b))
	if err := got.Verify(salmon.PublicKey()); err != nil {
		t.Fatal(err)
	}
	for _, o := range []struct {
		role Role
		k    *KEMKey
	}{{RoleRecipient, flatKEM}, {RoleSender, salmonKEM}} {
		out, err := got.Open(o.role, o.k)
		if err != nil || !sameContent(out, c) {
			t.Fatalf("open role %d: %v", o.role, err)
		}
	}
	if _, err := got.Open(RoleRecipient, salmonKEM); !errors.Is(err, ErrSlot) {
		t.Fatalf("recipient slot opened with the sender's key: %v", err)
	}

	// Two envelopes of the same content differ: fresh K and encapsulations.
	again := must(must(SealEnvelope(salmon, h, parsed.KEMKey, salmonKEM.PublicKey(), c)).Marshal())
	if bytes.Equal(again, b) {
		t.Fatal("two envelopes are equal")
	}

	// Burn it.
	id := MailIDOf(b)
	burn := must(SignBurn(flat, id, addr(addrFlat), now))
	pb := must(ParseBurnStatement(must(burn.Marshal())))
	if err := pb.Verify(flat.PublicKey()); err != nil {
		t.Fatal(err)
	}
}

func TestReplacementAndExport(t *testing.T) {
	var seed [32]byte
	copy(seed[:], must(randomBytes(32)))
	phrase := EncodePhrase(seed)
	back := must(ParsePhrase(phrase))
	recovery := SigningKeyFromSeed(back)
	if recovery.PublicKey() != SigningKeyFromSeed(seed).PublicKey() {
		t.Fatal("phrase does not give the same recovery key")
	}
	identity := must(NewSigningKey())
	identity2 := must(NewSigningKey())
	a := addr(addrSalmon)
	old := FingerprintOf(identity.PublicKey(), recovery.PublicKey())
	st := must(SignReplacement(recovery, a, old, identity2.PublicKey(), recovery.PublicKey(), 1))
	if err := must(ParseReplacementStatement(must(st.Marshal()))).Verify(recovery.PublicKey()); err != nil {
		t.Fatal(err)
	}

	kem := must(NewKEMKey())
	p := &ExportPayload{
		Address:     a,
		IdentityKey: identity2.PublicKey(),
		RecoveryKey: recovery.PublicKey(),
		KEMKeys:     []KEMEntry{{Endorsement: must(SignEndorsement(identity2, kem.PublicKey(), 10, 20))}},
		Statements:  []*ReplacementStatement{st},
		ExportedAt:  30,
	}
	copy(p.IdentitySecret[:], identity2.SecretBytes())
	copy(p.KEMKeys[0].Secret[:], kem.SecretBytes())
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
	out.Wipe()
	if out.IdentitySecret != ([DSASecretKeySize]byte{}) {
		t.Fatal("Wipe left the identity secret")
	}
}

func TestSignRefusals(t *testing.T) {
	k := must(NewSigningKey())
	var pub KEMPublicKey
	for _, p := range [][2]uint64{{10, 10}, {10, 9}, {0, MaxValidity + 1}} {
		if _, err := SignEndorsement(k, pub, p[0], p[1]); err == nil {
			t.Errorf("period %v accepted", p)
		}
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
	if _, err := (&Content{ContentType: ContentTypeText, Subject: "a\x1bb"}).Marshal(); err == nil {
		t.Error("subject with ESC encoded")
	}
	if _, err := (&Header{}).Marshal(); err == nil {
		t.Error("zero address encoded")
	}
}

func TestValidAtExtremes(t *testing.T) {
	e := &Endorsement{NotBefore: math.MaxUint64 - 10, NotAfter: math.MaxUint64}
	if !e.ValidAt(math.MaxUint64) || e.ValidAt(0) {
		t.Fatal("ValidAt near the top of the range")
	}
	e = &Endorsement{NotBefore: 0, NotAfter: 10}
	if !e.ValidAt(0) || !e.ValidAt(310) || e.ValidAt(311) {
		t.Fatal("ValidAt near zero")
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
	q := &Request{Method: "GET", Host: "eee.coffee", Path: "blocks", Address: addr(addrSalmon), Key: KeyIdentity, Time: 1}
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
