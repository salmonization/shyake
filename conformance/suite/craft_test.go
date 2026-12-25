package suite

import (
	"errors"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func TestCraftEndorsementMatchesLib(t *testing.T) {
	acct, err := NewNamedAccount("127.0.0.1:18080", "salmon")
	if err != nil {
		t.Fatalf("NewNamedAccount: %v", err)
	}
	now := NowUnix()

	raw, err := CraftEndorsement(acct.Identity, acct.KEM.PublicKey(), now-60, now+3600)
	if err != nil {
		t.Fatalf("CraftEndorsement valid: %v", err)
	}
	parsed, err := shyake.ParseEndorsement(raw)
	if err != nil {
		t.Fatalf("ParseEndorsement: %v", err)
	}
	if _, err := parsed.Verify(acct.Identity.PublicKey()); err != nil {
		t.Fatalf("Verify valid crafted endorsement: %v", err)
	}

	tooLong, err := CraftEndorsement(
		acct.Identity, acct.KEM.PublicKey(), now, now+shyake.MaxValidity+1,
	)
	if err != nil {
		t.Fatalf("CraftEndorsement too long: %v", err)
	}
	parsedLong, err := shyake.ParseEndorsement(tooLong)
	if err != nil {
		t.Fatalf("ParseEndorsement too long: %v", err)
	}
	if _, err := parsedLong.Verify(acct.Identity.PublicKey()); !errors.Is(
		err, shyake.ErrValidity,
	) {
		t.Fatalf("Verify too long: got %v, want ErrValidity", err)
	}
}

func TestCraftEnvelopeMatchesLib(t *testing.T) {
	sender, err := NewNamedAccount("127.0.0.1:18080", "salmon")
	if err != nil {
		t.Fatalf("NewNamedAccount sender: %v", err)
	}
	recip, err := NewNamedAccount("127.0.0.1:18080", "flat_white")
	if err != nil {
		t.Fatalf("NewNamedAccount recip: %v", err)
	}
	now := NowUnix()

	validSealed := CraftValidPaddedSealedContent(1024)
	raw, err := CraftEnvelope(
		sender.Identity, sender.Address, recip.Address, now,
		DummyKeySlot(), DummyKeySlot(), validSealed,
	)
	if err != nil {
		t.Fatalf("CraftEnvelope valid: %v", err)
	}
	env, err := shyake.ParseEnvelope(raw)
	if err != nil {
		t.Fatalf("ParseEnvelope: %v", err)
	}
	if _, err := env.Verify(sender.Identity.PublicKey()); err != nil {
		t.Fatalf("Verify valid crafted envelope: %v", err)
	}

	badPad := make([]byte, 1025+poly1305TagSize)
	rawBad, err := CraftEnvelope(
		sender.Identity, sender.Address, recip.Address, now,
		DummyKeySlot(), DummyKeySlot(), badPad,
	)
	if err != nil {
		t.Fatalf("CraftEnvelope bad pad: %v", err)
	}
	if _, err := shyake.ParseEnvelope(rawBad); shyake.ReasonOf(
		err,
	) != shyake.ReasonSealedLength {
		t.Fatalf(
			"ParseEnvelope bad pad: got %v, want reason %s",
			err, shyake.ReasonSealedLength,
		)
	}
}

func TestCraftRequestSignatureMatchesLib(t *testing.T) {
	acct, err := NewNamedAccount("127.0.0.1:18080", "salmon")
	if err != nil {
		t.Fatalf("NewNamedAccount: %v", err)
	}
	now := NowUnix()
	body := []byte(`{"test":true}`)

	sig, err := CraftRequestSignature(
		acct.Identity, "POST", "127.0.0.1:18080", "mail",
		acct.Address, shyake.KeyIdentity, now, body,
	)
	if err != nil {
		t.Fatalf("CraftRequestSignature: %v", err)
	}
	req := &shyake.Request{
		Method:  "POST",
		Host:    "127.0.0.1:18080",
		Path:    "mail",
		Address: acct.Address,
		Key:     shyake.KeyIdentity,
		Time:    now,
		Body:    body,
	}
	if err := shyake.VerifyRequest(acct.Identity.PublicKey(), req, sig[:]); err != nil {
		t.Fatalf("VerifyRequest: %v", err)
	}
}

func TestCraftBurnStatementMatchesLib(t *testing.T) {
	acct, err := NewNamedAccount("127.0.0.1:18080", "salmon")
	if err != nil {
		t.Fatalf("NewNamedAccount: %v", err)
	}
	var id shyake.MailID
	id[0] = 0x42
	raw, err := CraftBurnStatement(acct.Identity, id, acct.Address, NowUnix())
	if err != nil {
		t.Fatalf("CraftBurnStatement: %v", err)
	}
	st, err := shyake.ParseBurnStatement(raw)
	if err != nil {
		t.Fatalf("ParseBurnStatement: %v", err)
	}
	if err := st.Verify(acct.Identity.PublicKey()); err != nil {
		t.Fatalf("Verify burn statement: %v", err)
	}
}
