package shyake

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/cloudflare/circl/kem/mlkem/mlkem1024"
	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

func load(t *testing.T, name string, v any) {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(vectorDir, name))
	if err != nil {
		t.Fatal(err)
	}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(v); err != nil {
		t.Fatalf("%s: %v", name, err)
	}
}

type vkeys struct {
	dsa map[string]*SigningKey
	kem map[string]*KEMKey
}

func (k *vkeys) pub(t *testing.T, name string) DSAPublicKey {
	t.Helper()
	s, ok := k.dsa[name]
	if !ok {
		t.Fatalf("unknown key %q", name)
	}
	return s.PublicKey()
}

func (k *vkeys) kemKey(t *testing.T, name string) *KEMKey {
	t.Helper()
	s, ok := k.kem[name]
	if !ok {
		t.Fatalf("unknown key %q", name)
	}
	return s
}

func loadKeys(t *testing.T) *vkeys {
	var f keysFile
	load(t, "keys.json", &f)
	k := &vkeys{dsa: map[string]*SigningKey{}, kem: map[string]*KEMKey{}}
	for _, v := range f.MLDSA87 {
		s := SigningKeyFromSeed([DSASeedSize]byte(v.Seed))
		pub := s.PublicKey()
		if !bytes.Equal(pub[:], v.PublicKey) || !bytes.Equal(s.SecretBytes(), v.SecretKey) {
			t.Errorf("%s: key generation from seed differs", v.Name)
		}
		parsed, err := ParseSigningKey(v.SecretKey, DSAPublicKey(v.PublicKey))
		if err != nil {
			t.Errorf("%s: ParseSigningKey: %v", v.Name, err)
		} else if !bytes.Equal(parsed.SecretBytes(), v.SecretKey) {
			t.Errorf("%s: ParseSigningKey round trip differs", v.Name)
		}
		k.dsa[v.Name] = s
	}
	for _, v := range f.MLKEM1024 {
		s := kemKeyFromSeed(v.Seed)
		pub := s.PublicKey()
		kid := s.KeyID()
		if !bytes.Equal(pub[:], v.PublicKey) ||
			!bytes.Equal(s.SecretBytes(), v.SecretKey) ||
			!bytes.Equal(kid[:], v.KeyID) {
			t.Errorf("%s: key generation from seed differs", v.Name)
		}
		parsed, err := ParseKEMKey(v.SecretKey)
		if err != nil || parsed.PublicKey() != pub {
			t.Errorf("%s: ParseKEMKey: %v", v.Name, err)
		}
		k.kem[v.Name] = s
	}
	return k
}

func wantReason(t *testing.T, name string, err error, reason string) {
	t.Helper()
	if err == nil {
		t.Errorf("%s: accepted, want %s", name, reason)
		return
	}
	if !errors.Is(err, ErrMalformed) {
		t.Errorf("%s: %v, want a decoding failure %s", name, err, reason)
		return
	}
	if got := ReasonOf(err); got != reason {
		t.Errorf("%s: reason %s, want %s", name, got, reason)
	}
}

func codeOf(err error) string {
	switch {
	case err == nil:
		return ""
	case errors.Is(err, ErrSignature):
		return "signature_invalid"
	case errors.Is(err, ErrValidity):
		return "validity_too_long"
	case errors.Is(err, ErrSlot):
		return "slot_unopenable"
	case errors.Is(err, ErrKeyMismatch):
		return "key_mismatch"
	case errors.Is(err, ErrChain):
		return "chain_invalid"
	case errors.Is(err, ErrExpired):
		return "endorsement_invalid"
	case errors.Is(err, ErrDecrypt):
		return "decrypt_failed"
	case errors.Is(err, ErrMalformed):
		return ReasonOf(err)
	}
	return err.Error()
}

func TestConformance(t *testing.T) {
	keys := loadKeys(t)
	t.Run("primitives", func(t *testing.T) { checkPrimitives(t) })
	t.Run("address", func(t *testing.T) { checkAddress(t) })
	t.Run("text_form", func(t *testing.T) { checkTextForm(t) })
	t.Run("padme", func(t *testing.T) { checkPadme(t) })
	t.Run("sealed_content", func(t *testing.T) { checkContent(t) })
	t.Run("key_slot", func(t *testing.T) { checkSlot(t, keys) })
	t.Run("content_encryption", func(t *testing.T) { checkSeal(t) })
	t.Run("envelope", func(t *testing.T) { checkEnvelope(t, keys) })
	t.Run("endorsement", func(t *testing.T) { checkEndorsement(t, keys) })
	t.Run("burn", func(t *testing.T) { checkBurn(t, keys) })
	t.Run("replacement", func(t *testing.T) { checkReplacement(t, keys) })
	t.Run("export", func(t *testing.T) { checkExport(t, keys) })
	t.Run("fingerprint", func(t *testing.T) { checkFingerprint(t, keys) })
	t.Run("recovery_phrase", func(t *testing.T) { checkPhrase(t, keys) })
	t.Run("randomart", func(t *testing.T) { checkRandomart(t) })
	t.Run("request", func(t *testing.T) { checkRequest(t, keys) })
	t.Run("pow", func(t *testing.T) { checkPow(t) })
	t.Run("identity_change", func(t *testing.T) { checkIdentityChange(t, keys) })
	t.Run("mail_verification", func(t *testing.T) { checkMailVerification(t, keys) })
	t.Run("json_bodies", func(t *testing.T) { checkJSONBodies(t, keys) })
	t.Run("reserved_addresses", func(t *testing.T) { checkReserved(t) })
	t.Run("file_parts", func(t *testing.T) { checkParts(t) })
	t.Run("notify", func(t *testing.T) { checkNotify(t, keys) })
	t.Run("reply_all", func(t *testing.T) { checkReplyAll(t) })
	t.Run("link", func(t *testing.T) { checkLink(t, keys) })
}

func checkPrimitives(t *testing.T) {
	var f primitivesFile
	load(t, "primitives.json", &f)
	for _, v := range f.MLKEMKeyGen {
		k := kemKeyFromSeed(append(bytes.Clone(v.D), v.Z...))
		pub := k.PublicKey()
		if !bytes.Equal(pub[:], v.EK) || !bytes.Equal(k.SecretBytes(), v.DK) {
			t.Errorf("%s: ML-KEM key generation differs", v.Name)
		}
	}
	for _, v := range f.MLKEMEncaps {
		ct, ss, err := encapsulateWith(v.M)((*KEMPublicKey)(v.EK))
		if err != nil || !bytes.Equal(ct[:], v.C) || !bytes.Equal(ss[:], v.K) {
			t.Errorf("%s: ML-KEM encapsulation differs: %v", v.Name, err)
		}
	}
	for _, v := range f.MLKEMDKCheck {
		if _, err := ParseKEMKey(v.DK); (err == nil) != v.Valid {
			t.Errorf(
				"%s: decapsulation key check: %v, want valid %v",
				v.Name, err, v.Valid,
			)
		}
	}
	for _, v := range f.MLKEMEKCheck {
		_, _, err := encapsulate((*KEMPublicKey)(v.EK))
		if (err == nil) != v.Valid {
			t.Errorf(
				"%s: encapsulation key check: %v, want valid %v",
				v.Name, err, v.Valid,
			)
		}
	}
	for _, v := range f.MLDSAKeyGen {
		k := SigningKeyFromSeed([DSASeedSize]byte(v.Seed))
		pub := k.PublicKey()
		if !bytes.Equal(pub[:], v.PK) || !bytes.Equal(k.SecretBytes(), v.SK) {
			t.Errorf("%s: ML-DSA key generation differs", v.Name)
		}
	}
	for _, v := range f.MLDSASign {
		k, err := ParseSigningKey(v.SK, DSAPublicKey(v.PK))
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		var sig [DSASignatureSize]byte
		const randomized = false
		err = mldsa87.SignTo(&k.priv, v.Message, v.Context, randomized, sig[:])
		if err != nil || !bytes.Equal(sig[:], v.Signature) {
			t.Errorf("%s: deterministic ML-DSA signature differs", v.Name)
		}
		var pk mldsa87.PublicKey
		pk.Unpack((*[DSAPublicKeySize]byte)(v.PK))
		if !mldsa87.Verify(&pk, v.Message, v.Context, v.Signature) {
			t.Errorf("%s: signature does not verify", v.Name)
		}
	}
	_ = mlkem1024.PublicKeySize
}

func checkAddress(t *testing.T) {
	var f addressFile
	load(t, "address.json", &f)
	for _, list := range [][]addressValid{f.Valid, f.NonCanonical} {
		for _, v := range list {
			a, err := CanonicalizeAddress(v.Input)
			if err != nil || a.String() != v.Canonical {
				t.Errorf(
					"%s: canonicalize %q = %q, %v; want %q",
					v.Name, v.Input, a, err, v.Canonical,
				)
			}
			_, err = ParseAddress(v.Input)
			if (err == nil) != (v.Input == v.Canonical) {
				t.Errorf("%s: ParseAddress(%q): %v", v.Name, v.Input, err)
			}
		}
	}
	for _, v := range f.Invalid {
		if _, err := CanonicalizeAddress(v.Input); err == nil {
			t.Errorf("%s: %q accepted", v.Name, v.Input)
		}
		if _, err := ParseAddress(v.Input); err == nil {
			t.Errorf("%s: %q accepted", v.Name, v.Input)
		}
	}
	for _, v := range f.HostValid {
		h, err := CanonicalizeHost(v.Input)
		if err != nil || h != v.Canonical {
			t.Errorf("%s: canonicalize %q = %q, %v", v.Name, v.Input, h, err)
		}
		if _, err := ParseHost(v.Input); (err == nil) != (v.Input == v.Canonical) {
			t.Errorf("%s: ParseHost(%q): %v", v.Name, v.Input, err)
		}
	}
	for _, v := range f.HostInvalid {
		if _, err := CanonicalizeHost(v.Input); err == nil {
			t.Errorf("%s: %q accepted", v.Name, v.Input)
		}
		if _, err := ParseHost(v.Input); err == nil {
			t.Errorf("%s: ParseHost(%q) accepted", v.Name, v.Input)
		}
	}
}

func checkTextForm(t *testing.T) {
	var f textFormFile
	load(t, "text_form.json", &f)
	for _, v := range f.Base64Valid {
		b, err := DecodeBase64(v.Text)
		if err != nil || !bytes.Equal(b, v.Bytes) || EncodeBase64(v.Bytes) != v.Text {
			t.Errorf("%s: base64url %q: %x, %v", v.Name, v.Text, b, err)
		}
	}
	for _, v := range f.Base64Invalid {
		if _, err := DecodeBase64(v.Text); ReasonOf(err) != v.Reason {
			t.Errorf("%s: base64url %q: %v, want %s", v.Name, v.Text, err, v.Reason)
		}
	}
	for _, v := range f.HexValid {
		b, err := DecodeHex(v.Text, len(v.Bytes))
		if err != nil || !bytes.Equal(b, v.Bytes) || EncodeHex(v.Bytes) != v.Text {
			t.Errorf("%s: hex %q: %x, %v", v.Name, v.Text, b, err)
		}
	}
	for _, v := range f.HexInvalid {
		if _, err := DecodeHex(v.Text, v.Length); ReasonOf(err) != v.Reason {
			t.Errorf("%s: hex %q: %v, want %s", v.Name, v.Text, err, v.Reason)
		}
	}
}

func checkPadme(t *testing.T) {
	var f padmeFile
	load(t, "padme.json", &f)
	for _, v := range f.Padme {
		if got := Padme(v.Length); got != v.Padded {
			t.Errorf("%s: padme(%d) = %d, want %d", v.Name, v.Length, got, v.Padded)
		}
	}
	for _, v := range f.PaddedLen {
		if got := PaddedLen(v.Length); got != v.Padded {
			t.Errorf(
				"%s: padded length of %d = %d, want %d",
				v.Name, v.Length, got, v.Padded,
			)
		}
	}
	for _, v := range f.ValidRule {
		if got := ValidPaddedLen(v.P); got != v.Valid {
			t.Errorf("%s: rule(%d) = %v", v.Name, v.P, got)
		}
	}
}

func contentFrom(t *testing.T, f contentFields) *Content {
	c := &Content{
		ContentType: f.ContentType, MessageID: MessageID(f.MessageID),
		To: addressesFrom(t, f.To), Cc: addressesFrom(t, f.Cc),
		Subject: f.Subject, Body: f.Body,
		Attachments: attachmentsFrom(f.Attachments),
	}
	if f.InReplyTo != nil {
		b, err := DecodeHex(*f.InReplyTo, len(MessageID{}))
		if err != nil {
			t.Fatalf("in_reply_to: %v", err)
		}
		id := MessageID(b)
		c.InReplyTo = &id
	}
	return c
}

func addressesFrom(t *testing.T, list []string) []Address {
	out := []Address{}
	for _, s := range list {
		a, err := ParseAddress(s)
		if err != nil {
			t.Fatalf("%q: %v", s, err)
		}
		out = append(out, a)
	}
	return out
}

func sameContent(a, b *Content) bool {
	if a.ContentType != b.ContentType || a.MessageID != b.MessageID ||
		!slices.Equal(a.To, b.To) || !slices.Equal(a.Cc, b.Cc) ||
		a.Subject != b.Subject || a.Body != b.Body ||
		!sameAttachments(a.Attachments, b.Attachments) {
		return false
	}
	if (a.InReplyTo == nil) != (b.InReplyTo == nil) {
		return false
	}
	return a.InReplyTo == nil || *a.InReplyTo == *b.InReplyTo
}

func checkContent(t *testing.T) {
	var f contentFile
	load(t, "sealed_content.json", &f)
	for _, v := range f.Valid {
		c := contentFrom(t, v.Content)
		b, err := c.Marshal()
		if err != nil || !bytes.Equal(b, v.Encoded) {
			t.Errorf("%s: encoding differs: %v", v.Name, err)
		}
		got, err := ParseContent(v.Encoded)
		if err != nil || !sameContent(got, c) {
			t.Errorf("%s: decoding: %v", v.Name, err)
		}
	}
	for _, v := range f.Invalid {
		_, err := ParseContent(v.Encoded)
		wantReason(t, v.Name, err, v.Reason)
	}
}

func checkSlot(t *testing.T, keys *vkeys) {
	var f slotFile
	load(t, "key_slot.json", &f)
	for _, v := range f.Valid {
		pub := keys.kemKey(t, v.KEMKey).PublicKey()
		encaps := encapsulateWith(v.EncapsM)
		slot, err := sealSlot(Role(v.Role), &pub, v.Header, v.ContentKey, encaps)
		if err != nil || !bytes.Equal(slot.KeyID[:], v.KeyID) ||
			!bytes.Equal(slot.Ciphertext[:], v.Ciphertext) ||
			!bytes.Equal(slot.WrappedKey[:], v.WrappedKey) {
			t.Errorf("%s: slot differs: %v", v.Name, err)
		}
		ss := keys.kemKey(t, v.KEMKey).decapsulate(v.Ciphertext)
		wk := slotWrappingKey(ss[:], Role(v.Role), KeyID(v.KeyID), v.Ciphertext)
		if !bytes.Equal(ss[:], v.SharedSecret) || !bytes.Equal(wk[:], v.WrappingKey) {
			t.Errorf("%s: shared secret or wrapping key differs", v.Name)
		}
		key, err := openSlot(Role(v.Role), &slot, keys.kemKey(t, v.KEMKey), v.Header)
		if err != nil || !bytes.Equal(key[:], v.ContentKey) {
			t.Errorf("%s: open: %v", v.Name, err)
		}
	}
	for _, v := range f.Invalid {
		slot := KeySlot{
			KeyID:      KeyID(v.KeyID),
			Ciphertext: [KEMCiphertextSize]byte(v.Ciphertext),
			WrappedKey: [wrappedKeySize]byte(v.WrappedKey),
		}
		_, err := openSlot(Role(v.Role), &slot, keys.kemKey(t, v.KEMKey), v.Header)
		if codeOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
}

func checkSeal(t *testing.T) {
	var f sealFile
	load(t, "content_encryption.json", &f)
	for _, v := range f.Valid {
		if got := sealContent(v.ContentKey, v.Header, v.Plaintext); !bytes.Equal(
			got, v.SealedContent,
		) {
			t.Errorf("%s: sealed content differs", v.Name)
		}
		pt, err := openContent(v.ContentKey, v.Header, v.SealedContent)
		if err != nil || !bytes.Equal(pt, v.Plaintext) {
			t.Errorf("%s: open: %v", v.Name, err)
		}
	}
	for _, v := range f.Invalid {
		if _, err := openContent(v.ContentKey, v.Header, v.SealedContent); err == nil {
			t.Errorf("%s: opened", v.Name)
		}
	}
}

func checkEnvelope(t *testing.T, keys *vkeys) {
	var f envelopeFile
	load(t, "envelope.json", &f)
	for _, v := range f.Valid {
		c := contentFrom(t, v.Content)
		sender, err1 := ParseAddress(v.Sender)
		recipient, err2 := ParseAddress(v.Recipient)
		if err1 != nil || err2 != nil {
			t.Fatalf("%s: addresses", v.Name)
		}
		h := Header{Sender: sender, Recipient: recipient, CreatedAt: v.CreatedAt}
		rk := keys.kemKey(t, v.RecipientKEMKey).PublicKey()
		sk := keys.kemKey(t, v.SenderKEMKey).PublicKey()
		mR, mS := encapsulateWith(v.RecipientEncapsM), encapsulateWith(v.SenderEncapsM)
		e, err := sealEnvelope(
			detSigner{keys.dsa[v.SenderIdentity]}, h, &rk, &sk, c, v.ContentKey, mR, mS,
		)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		b, _ := e.Marshal()
		hb, _ := h.Marshal()
		pt, _ := c.Marshal()
		if !bytes.Equal(b, v.Envelope) || !bytes.Equal(hb, v.Header) ||
			!bytes.Equal(pt, v.Plaintext) {
			t.Errorf("%s: envelope differs", v.Name)
		}
		if id := MailIDOf(v.Envelope); id.String() != v.MailID {
			t.Errorf("%s: mail ID differs", v.Name)
		}
		d, err := ParseEnvelope(v.Envelope)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if id, _ := d.MailID(); id.String() != v.MailID || d.Header != h {
			t.Errorf("%s: decoded envelope differs", v.Name)
		}
		ve, err := d.Verify(keys.pub(t, v.SenderIdentity))
		if err != nil {
			t.Errorf("%s: verify: %v", v.Name, err)
			continue
		}
		for _, o := range []struct {
			role Role
			key  string
		}{{RoleRecipient, v.RecipientKEMKey}, {RoleSender, v.SenderKEMKey}} {
			got, err := ve.Open(o.role, keys.kemKey(t, o.key))
			if err != nil || !sameContent(got, c) {
				t.Errorf("%s: open role %d: %v", v.Name, o.role, err)
			}
		}
	}
	for _, v := range f.InvalidDecode {
		_, err := ParseEnvelope(v.Encoded)
		wantReason(t, v.Name, err, v.Reason)
	}
	for _, v := range f.InvalidVerify {
		e, err := ParseEnvelope(v.Encoded)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if _, err := e.Verify(keys.pub(t, v.Key)); codeOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
	for _, v := range f.InvalidOpen {
		e, err := ParseEnvelope(v.Envelope)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		ve, err := e.Verify(keys.pub(t, v.Signer))
		if err != nil {
			t.Errorf("%s: verify: %v", v.Name, err)
			continue
		}
		_, err = ve.Open(Role(v.Role), keys.kemKey(t, v.KEMKey))
		got := codeOf(err)
		if errors.Is(err, ErrMalformed) || errors.Is(err, ErrDecrypt) {
			got = "content_malformed"
		}
		if got != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
}

func checkEndorsement(t *testing.T, keys *vkeys) {
	var f endorsementFile
	load(t, "endorsement.json", &f)
	for _, v := range f.Valid {
		pub := keys.kemKey(t, v.KEMKey).PublicKey()
		e, err := signEndorsement(
			detSigner{keys.dsa[v.Identity]}, pub, v.NotBefore, v.NotAfter,
		)
		if err != nil || !bytes.Equal(e.Marshal(), v.Encoded) {
			t.Errorf("%s: encoding differs: %v", v.Name, err)
		}
		d, err := ParseEndorsement(v.Encoded)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if d.KEMKey != pub || d.NotBefore != v.NotBefore ||
			d.NotAfter != v.NotAfter || d.KeyID().String() != v.KeyID {
			t.Errorf("%s: decoded fields differ", v.Name)
		}
		ve, err := d.Verify(keys.pub(t, v.Identity))
		if err != nil || ve.KeyID().String() != v.KeyID ||
			ve.NotAfter() != v.NotAfter || !bytes.Equal(ve.Marshal(), v.Encoded) {
			t.Errorf("%s: verify: %v", v.Name, err)
		}
	}
	for _, v := range f.InvalidDecode {
		_, err := ParseEndorsement(v.Encoded)
		wantReason(t, v.Name, err, v.Reason)
	}
	for _, v := range f.InvalidVerify {
		e, err := ParseEndorsement(v.Encoded)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if _, err := e.Verify(keys.pub(t, v.Key)); codeOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
	for _, v := range f.ValidityWindow {
		e := &VerifiedEndorsement{
			e: Endorsement{NotBefore: v.NotBefore, NotAfter: v.NotAfter},
		}
		if e.ValidAt(v.Now) != v.Valid {
			t.Errorf("%s: ValidAt(%d) = %v", v.Name, v.Now, !v.Valid)
		}
	}
}

func checkBurn(t *testing.T, keys *vkeys) {
	var f burnFile
	load(t, "burn.json", &f)
	for _, v := range f.Valid {
		id, _ := ParseMailID(v.MailID)
		actor, _ := ParseAddress(v.Actor)
		b, err := signBurn(detSigner{keys.dsa[v.Identity]}, id, actor, v.IssuedAt)
		if err != nil {
			t.Fatal(err)
		}
		if enc, _ := b.Marshal(); !bytes.Equal(enc, v.Encoded) {
			t.Errorf("%s: encoding differs", v.Name)
		}
		d, err := ParseBurnStatement(v.Encoded)
		if err != nil || d.MailID != id || d.Actor != actor || d.IssuedAt != v.IssuedAt {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if err := d.Verify(keys.pub(t, v.Identity)); err != nil {
			t.Errorf("%s: verify: %v", v.Name, err)
		}
	}
	for _, v := range f.InvalidDecode {
		_, err := ParseBurnStatement(v.Encoded)
		wantReason(t, v.Name, err, v.Reason)
	}
	for _, v := range f.InvalidVerify {
		b, err := ParseBurnStatement(v.Encoded)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if err := b.Verify(keys.pub(t, v.Key)); codeOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
}

func checkReplacement(t *testing.T, keys *vkeys) {
	var f replacementFile
	load(t, "replacement.json", &f)
	for _, v := range f.Valid {
		a, _ := ParseAddress(v.Address)
		old, _ := ParseFingerprint(v.OldFingerprint)
		if old != FingerprintOf(
			keys.pub(t, "salmon_identity"), keys.pub(t, v.OldRecovery),
		) {
			t.Errorf("%s: old fingerprint differs", v.Name)
		}
		st, err := signReplacement(
			detSigner{keys.dsa[v.OldRecovery]}, a, old,
			keys.pub(t, v.NewIdentity), keys.pub(t, v.NewRecovery), v.IssuedAt,
		)
		if err != nil {
			t.Fatal(err)
		}
		if enc, _ := st.Marshal(); !bytes.Equal(enc, v.Encoded) {
			t.Errorf("%s: encoding differs", v.Name)
		}
		d, err := ParseReplacementStatement(v.Encoded)
		if err != nil || d.Address != a || d.OldFingerprint != old ||
			d.IssuedAt != v.IssuedAt {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if err := d.Verify(keys.pub(t, v.OldRecovery)); err != nil {
			t.Errorf("%s: verify: %v", v.Name, err)
		}
		if d.NewFingerprint().String() != v.NewFingerprint {
			t.Errorf("%s: new fingerprint differs", v.Name)
		}
	}
	for _, v := range f.InvalidDecode {
		_, err := ParseReplacementStatement(v.Encoded)
		wantReason(t, v.Name, err, v.Reason)
	}
	for _, v := range f.InvalidVerify {
		st, err := ParseReplacementStatement(v.Encoded)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if err := st.Verify(keys.pub(t, v.Key)); codeOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
}

func payloadFrom(t *testing.T, keys *vkeys, f exportFields) *ExportPayload {
	a, err := ParseAddress(f.Address)
	if err != nil {
		t.Fatal(err)
	}
	p := &ExportPayload{
		Address:     a,
		IdentityKey: keys.pub(t, f.IdentityKey),
		RecoveryKey: keys.pub(t, f.RecoveryKey),
		ExportedAt:  f.ExportedAt,
	}
	copy(p.IdentitySecret[:], keys.dsa[f.IdentityKey].SecretBytes())
	for _, k := range f.KEMKeys {
		var e KEMEntry
		copy(e.Secret[:], keys.kemKey(t, k.KEMKey).SecretBytes())
		if e.Endorsement, err = ParseEndorsement(k.Endorsement); err != nil {
			t.Fatal(err)
		}
		p.KEMKeys = append(p.KEMKeys, e)
	}
	for _, c := range f.Contacts {
		ca, err := ParseAddress(c.Address)
		if err != nil {
			t.Fatal(err)
		}
		pc := Contact{
			Address:     ca,
			IdentityKey: keys.pub(t, c.IdentityKey),
			RecoveryKey: keys.pub(t, c.RecoveryKey),
			State:       ContactState(c.State),
			FirstSeen:   c.FirstSeen,
		}
		for _, r := range c.ReplacedKeys {
			pc.ReplacedKeys = append(pc.ReplacedKeys, keys.pub(t, r))
		}
		p.Contacts = append(p.Contacts, pc)
	}
	for _, s := range f.Statements {
		st, err := ParseReplacementStatement(s)
		if err != nil {
			t.Fatal(err)
		}
		p.Statements = append(p.Statements, st)
	}
	return p
}

func checkExport(t *testing.T, keys *vkeys) {
	var f exportFile
	load(t, "export.json", &f)
	for _, v := range f.Valid {
		p := payloadFrom(t, keys, v.Fields)
		pb, err := p.Marshal()
		if err != nil || !bytes.Equal(pb, v.Payload) {
			t.Errorf("%s: payload differs: %v", v.Name, err)
		}
		key, err := exportKey(v.Passphrase, v.Salt, v.Log2N)
		if err != nil || !bytes.Equal(key, v.Key) {
			t.Errorf("%s: scrypt key differs: %v", v.Name, err)
		}
		x, err := sealExport(p, v.Passphrase, v.Log2N, v.Salt, v.Nonce)
		if err != nil || !bytes.Equal(x, v.Export) {
			t.Errorf("%s: export differs: %v", v.Name, err)
		}
		got, err := OpenExport(v.Export, v.Passphrase)
		if err != nil {
			t.Errorf("%s: open: %v", v.Name, err)
			continue
		}
		if again, _ := got.Marshal(); !bytes.Equal(again, v.Payload) {
			t.Errorf("%s: opened payload differs", v.Name)
		}
		if err := got.Check(); err != nil {
			t.Errorf("%s: import check: %v", v.Name, err)
		}
	}
	for _, v := range f.ValidImport {
		p := payloadFrom(t, keys, v.Fields)
		if pb, err := p.Marshal(); err != nil || !bytes.Equal(pb, v.Payload) {
			t.Errorf("%s: payload differs: %v", v.Name, err)
		}
		got, err := ParseExportPayload(v.Payload)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if err := got.Check(); err != nil {
			t.Errorf("%s: import check: %v", v.Name, err)
		}
	}
	for _, v := range f.Open {
		got, err := OpenExport(v.Export, v.Passphrase)
		if err != nil {
			t.Errorf("%s: open: %v", v.Name, err)
			continue
		}
		if again, _ := got.Marshal(); !bytes.Equal(again, v.Payload) {
			t.Errorf("%s: opened payload differs", v.Name)
		}
	}
	for _, v := range f.InvalidOpen {
		_, err := OpenExport(v.Export, v.Passphrase)
		got := codeOf(err)
		if errors.Is(err, ErrInvalid) && v.Passphrase == "" {
			got = "empty_passphrase"
		}
		if got != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
	for _, v := range f.InvalidPayload {
		_, err := ParseExportPayload(v.Encoded)
		wantReason(t, v.Name, err, v.Reason)
	}
	for _, v := range f.InvalidImport {
		p, err := ParseExportPayload(v.Encoded)
		if err != nil {
			t.Errorf("%s: decode: %v", v.Name, err)
			continue
		}
		if err := p.Check(); codeOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
}

func checkFingerprint(t *testing.T, keys *vkeys) {
	var f fingerprintFile
	load(t, "fingerprint.json", &f)
	for _, v := range f.Valid {
		fp := FingerprintOf(keys.pub(t, v.IdentityKey), keys.pub(t, v.RecoveryKey))
		a, _ := ParseAddress(v.Address)
		if fp.String() != v.Fingerprint || fp.Display() != v.Display ||
			VerificationURI(a, fp) != v.VerificationURI {
			t.Errorf("%s: fingerprint differs", v.Name)
		}
		ga, gfp, err := ParseVerificationURI(v.VerificationURI)
		if err != nil || ga != a || gfp != fp {
			t.Errorf("%s: parse URI: %v", v.Name, err)
		}
	}
	for _, v := range f.Display {
		fp, err := ParseFingerprint(v.Fingerprint)
		if err != nil || fp.Display() != v.Display {
			t.Errorf("%s: display %q, want %q", v.Name, fp.Display(), v.Display)
		}
	}
	for _, v := range f.URIInvalid {
		if _, _, err := ParseVerificationURI(v.URI); ReasonOf(err) != v.Reason {
			t.Errorf("%s: %q: %v, want %s", v.Name, v.URI, err, v.Reason)
		}
	}
}

func checkPhrase(t *testing.T, keys *vkeys) {
	var f phraseFile
	load(t, "recovery_phrase.json", &f)
	for _, v := range f.Valid {
		if got := EncodePhrase([32]byte(v.Seed)); got != v.Phrase {
			t.Errorf("%s: encode = %q", v.Name, got)
		}
		seed, err := ParsePhrase(v.Phrase)
		if err != nil || !bytes.Equal(seed[:], v.Seed) {
			t.Errorf("%s: decode: %v", v.Name, err)
		}
	}
	for _, v := range f.Abbreviated {
		seed, err := ParsePhraseAbbreviated(v.Phrase)
		if err != nil || !bytes.Equal(seed[:], v.Seed) {
			t.Errorf("%s: decode: %v", v.Name, err)
		}
	}
	for _, v := range f.Invalid {
		_, err := ParsePhrase(v.Phrase)
		wantReason(t, v.Name, err, v.Reason)
		_, err = ParsePhraseAbbreviated(v.Phrase)
		wantReason(t, v.Name+" (abbreviated)", err, v.Reason)
	}
	for _, v := range f.Valid {
		if v.Name == "salmon_recovery" {
			if SigningKeyFromSeed([32]byte(v.Seed)).PublicKey() !=
				keys.pub(t, "salmon_recovery") {
				t.Errorf("salmon_recovery: phrase does not give the recovery key")
			}
		}
	}
}

func checkRandomart(t *testing.T) {
	var f randomartFile
	load(t, "randomart.json", &f)
	for _, v := range f.Valid {
		rows := Randomart(Fingerprint(v.Fingerprint))
		for i := range rows {
			if rows[i] != v.Rows[i] {
				t.Errorf("%s: row %d = %q, want %q", v.Name, i, rows[i], v.Rows[i])
			}
		}
	}
}

func requestFrom(t *testing.T, f requestFields) (*Request, bool) {
	a, err := ParseAddress(f.Address)
	if err != nil {
		return nil, false
	}
	k, err := ParseKeyKind(f.Key)
	if err != nil {
		return nil, false
	}
	return &Request{f.Method, f.Host, f.Path, a, k, f.Time, f.Body}, true
}

func checkRequest(t *testing.T, keys *vkeys) {
	var f requestFile
	load(t, "request.json", &f)
	for _, v := range f.Valid {
		q, ok := requestFrom(t, v.Request)
		if !ok {
			t.Fatalf("%s: fields", v.Name)
		}
		b, err := q.SigningBytes()
		if err != nil || !bytes.Equal(b, v.SigningBytes) || !ValidTarget(q.Path) {
			t.Errorf("%s: signing bytes differ: %v", v.Name, err)
		}
		sig, err := signRequest(detSigner{keys.dsa[v.Signer]}, q)
		if err != nil || !bytes.Equal(sig[:], v.Signature) ||
			EncodeBase64(sig[:]) != v.SignatureHeader {
			t.Errorf("%s: signature differs: %v", v.Name, err)
		}
		hdr, err := DecodeBase64(v.SignatureHeader)
		if err != nil || VerifyRequest(keys.pub(t, v.Signer), q, hdr) != nil {
			t.Errorf("%s: verify: %v", v.Name, err)
		}
	}
	for _, v := range f.InvalidEncode {
		q, ok := requestFrom(t, v.Request)
		if !ok {
			continue
		}
		if _, err := q.SigningBytes(); err == nil {
			t.Errorf("%s: encoded", v.Name)
		}
		if strings.HasPrefix(v.Name, "path_") || strings.HasPrefix(v.Name, "query_") {
			if ValidTarget(q.Path) {
				t.Errorf("%s: ValidTarget(%q)", v.Name, q.Path)
			}
		}
	}
	for _, v := range f.InvalidVerify {
		q, ok := requestFrom(t, v.Request)
		if !ok {
			t.Fatalf("%s: fields", v.Name)
		}
		err := VerifyRequest(keys.pub(t, v.Signer), q, v.Signature)
		if codeOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
}

func checkPow(t *testing.T) {
	var f powFile
	load(t, "pow.json", &f)
	for _, v := range f.Hash {
		h := PowHash(v.Challenge, PowNonce(v.Nonce))
		if !bytes.Equal(h[:], v.Hash) || LeadingZeroBits(h) != v.LeadingZeroBits {
			t.Errorf("%s: hash differs", v.Name)
		}
	}
	for _, v := range f.Check {
		if PowValid(v.Challenge, PowNonce(v.Nonce), v.PowBits) != v.Valid {
			t.Errorf("%s: want valid %v", v.Name, v.Valid)
		}
	}
	for _, v := range f.RegistrationChallenge {
		fp, _ := ParseFingerprint(v.Fingerprint)
		a, _ := ParseAddress(v.Address)
		if !bytes.Equal(RegistrationChallenge(fp, a), v.Challenge) {
			t.Errorf("%s: challenge differs", v.Name)
		}
	}
	for _, v := range f.NonceValid {
		n, err := ParsePowNonce(v.Text)
		if err != nil || !bytes.Equal(n[:], v.Nonce) {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
	for _, v := range f.NonceInvalid {
		if _, err := ParsePowNonce(v.Text); ReasonOf(err) != v.Reason {
			t.Errorf("%s: %q: %v, want %s", v.Name, v.Text, err, v.Reason)
		}
	}
}
