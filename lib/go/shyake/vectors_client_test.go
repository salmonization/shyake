package shyake

import (
	"fmt"
	"maps"
	"slices"
	"testing"
)

type clientContact struct {
	Address      string   `json:"address"`
	IdentityKey  string   `json:"identity_key"`
	RecoveryKey  string   `json:"recovery_key"`
	ReplacedKeys []string `json:"replaced_keys"`
	State        string   `json:"state"`
}

type fetchedIdentity struct {
	IdentityKey  string `json:"identity_key"`
	RecoveryKey  string `json:"recovery_key"`
	Replacements []hexb `json:"replacements"`
}

type identityChangeValid struct {
	Name         string          `json:"name"`
	Description  string          `json:"description"`
	Contact      clientContact   `json:"contact"`
	Fetched      fetchedIdentity `json:"fetched"`
	ContactAfter clientContact   `json:"contact_after"`
}

type identityChangeInvalid struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Contact     clientContact   `json:"contact"`
	Fetched     fetchedIdentity `json:"fetched"`
	Code        string          `json:"code"`
	Reason      string          `json:"reason"`
}

type extraKey struct {
	Name      string `json:"name"`
	Seed      hexb   `json:"seed"`
	PublicKey hexb   `json:"public_key"`
}

type identityChangeFile struct {
	fileHeader
	ExtraKeys []extraKey              `json:"extra_keys"`
	Valid     []identityChangeValid   `json:"valid"`
	Invalid   []identityChangeInvalid `json:"invalid"`
}

type mailCase struct {
	Name         string           `json:"name"`
	Description  string           `json:"description"`
	Envelope     hexb             `json:"envelope"`
	AskedMailID  *string          `json:"asked_mail_id"`
	OwnAddress   string           `json:"own_address"`
	OwnKEMKeys   []string         `json:"own_kem_keys"`
	Sender       *clientContact   `json:"sender_contact"`
	Fetched      *fetchedIdentity `json:"fetched"`
	Code         string           `json:"code,omitempty"`
	Sent         *bool            `json:"sent,omitempty"`
	Content      *contentFields   `json:"content,omitempty"`
	ContactAfter *clientContact   `json:"contact_after,omitempty"`
}

type mailVerificationFile struct {
	fileHeader
	Valid               []mailCase `json:"valid"`
	SignedByReplacedKey []mailCase `json:"signed_by_replaced_key"`
	Invalid             []mailCase `json:"invalid"`
}

const clientGenerated = generated +
	" The expected results follow SPEC.md §8.2 and §8.4 rule by rule. " +
	"Each invalid vector breaks one rule."

func contactJSON(a, id, rec string, replaced []string, state string) clientContact {
	if replaced == nil {
		replaced = []string{}
	}
	return clientContact{a, id, rec, replaced, state}
}

func fetchedJSON(id, rec string, sts ...*ReplacementStatement) fetchedIdentity {
	return fetchedIdentity{id, rec, stmts(sts...)}
}

func (g *gen) genIdentityChange() identityChangeFile {
	f := identityChangeFile{fileHeader: header(
		"identity_change", "SPEC.md §8.4, §19.2",
		"Client Conformance. A client pinned contact and then fetched the "+
			"identity fetched, with its replacements oldest first. Keys are "+
			"names from keys.json, or from extra_keys: ML-DSA-87 public keys "+
			"from KeyGen_internal(seed), used only as replaced keys. valid: "+
			"the client accepts fetched and stores contact_after: the same "+
			"state, and the replaced identity keys appended to replaced_keys "+
			"oldest first. A fetched identity equal to the pinned one leaves "+
			"the contact as it is. invalid: the client reports code "+
			"(identity_changed, SPEC.md §17.1) and keeps contact. reason names "+
			"the rule of §8.4 that fails: chain_invalid (no statement or more "+
			"than one starts at the pinned fingerprint, an address, a link, "+
			"an identity key that appears twice, or a last statement that "+
			"does not introduce fetched), signature_invalid (rules 2 and 3), "+
			"or list_too_long (more than 64 statements). Rule 6 is "+
			"chain_invalid too: replaced_keys and the chain together number "+
			"more than 64. Rule 4 counts identity keys: the pinned one, "+
			"replaced_keys, and each new_identity_key.",
		clientGenerated,
	)}
	const (
		a, b, c       = "salmon_identity", "salmon_identity_2", "salmon_identity_3"
		ra, rb, rc    = "salmon_recovery", "salmon_recovery_2", "salmon_recovery_3"
		other         = "salmon@127.0.0.1:8787"
		atB, atC, atD = t0 + 40*day, t0 + 50*day, t0 + 60*day
	)
	ab := g.statement(ra, addrSalmon, a, ra, b, rb, atB)
	bc := g.statement(rb, addrSalmon, b, rb, c, rc, atC)
	cb := g.statement(rc, addrSalmon, c, rc, b, rb, atD)
	foreign := g.statement(
		"flat_white_recovery", other, "flat_white_identity",
		"flat_white_recovery", a, ra, t0,
	)
	pinA := contactJSON(addrSalmon, a, ra, nil, "tofu")
	pinB := contactJSON(addrSalmon, b, rb, []string{a}, "verified")

	var fillers []string
	for i := range MaxReplaced - 1 {
		name := fmt.Sprintf("replaced_%02d", i+1)
		seed := testSeed("identity_change "+name, DSASeedSize)
		pub := SigningKeyFromSeed([DSASeedSize]byte(seed)).PublicKey()
		f.ExtraKeys = append(f.ExtraKeys, extraKey{name, seed, pub[:]})
		fillers = append(fillers, name)
	}
	withFillers := func(n int) clientContact {
		return contactJSON(addrSalmon, a, ra, slices.Clone(fillers[:n]), "tofu")
	}
	valid := func(
		name, desc string, pinned clientContact,
		fetched fetchedIdentity, after clientContact,
	) {
		f.Valid = append(f.Valid, identityChangeValid{name, desc, pinned, fetched, after})
	}
	valid(
		"unchanged",
		"The fetched identity is the pinned one. The statements are not looked at.",
		pinB, fetchedJSON(b, rb, ab), pinB,
	)
	valid(
		"one_replacement",
		"One statement from the pinned identity. The verified state stays.",
		contactJSON(addrSalmon, a, ra, nil, "verified"), fetchedJSON(b, rb, ab),
		contactJSON(addrSalmon, b, rb, []string{a}, "verified"),
	)
	valid(
		"two_replacements",
		"Two statements. Both replaced identity keys are appended, oldest first.",
		pinA, fetchedJSON(c, rc, ab, bc),
		contactJSON(addrSalmon, c, rc, []string{a, b}, "tofu"),
	)
	valid(
		"earlier_statements_ignored",
		"The contact pinned the second identity. The statement before the one "+
			"that starts at the pinned fingerprint is ignored, and replaced_keys "+
			"keeps its earlier entry.",
		pinB, fetchedJSON(c, rc, ab, bc),
		contactJSON(addrSalmon, c, rc, []string{a, b}, "verified"),
	)
	valid(
		"earlier_foreign_statement_ignored",
		"The first statement is for another address and another identity. "+
			"It comes before the chain, so it is ignored.",
		pinB, fetchedJSON(c, rc, foreign, bc),
		contactJSON(addrSalmon, c, rc, []string{a, b}, "verified"),
	)

	valid(
		"replaced_keys_64",
		"The contact holds 62 replaced keys, and the chain has 2 statements: "+
			"replaced_keys reaches 64 (rule 6).",
		withFillers(MaxReplaced-2), fetchedJSON(c, rc, ab, bc),
		contactJSON(
			addrSalmon, c, rc,
			append(slices.Clone(fillers[:MaxReplaced-2]), a, b), "tofu",
		),
	)
	invalid := func(
		name, desc string, pinned clientContact, fetched fetchedIdentity, reason string,
	) {
		f.Invalid = append(f.Invalid, identityChangeInvalid{
			name, desc, pinned, fetched, string(FailIdentityChanged), reason,
		})
	}
	invalid(
		"no_chain", "The identity changed and there are no statements.",
		pinA, fetchedJSON(b, rb), "chain_invalid",
	)
	invalid(
		"recovery_key_changed",
		"Only the recovery key changed, without a statement. The fingerprint differs.",
		pinA, fetchedJSON(a, rb), "chain_invalid",
	)
	invalid(
		"pinned_not_found", "No statement names the pinned fingerprint.",
		pinA, fetchedJSON(c, rc, bc), "chain_invalid",
	)
	invalid(
		"pinned_twice",
		"Two statements name the pinned fingerprint, "+
			"so it is not clear where the chain starts.",
		pinA, fetchedJSON(c, rc, ab, g.statement(ra, addrSalmon, a, ra, c, rc, atC)),
		"chain_invalid",
	)
	invalid(
		"first_wrong_address", "The statement is for salmon@127.0.0.1:8787 (rule 1).",
		pinA, fetchedJSON(b, rb, g.statement(ra, other, a, ra, b, rb, atB)),
		"chain_invalid",
	)
	invalid(
		"later_wrong_address",
		"The second statement is for salmon@127.0.0.1:8787 (rule 1).",
		pinA, fetchedJSON(c, rc, ab, g.statement(rb, other, b, rb, c, rc, atC)),
		"chain_invalid",
	)
	invalid(
		"first_wrong_signer",
		"The first statement is signed by salmon_recovery_2, "+
			"not the pinned recovery key (rule 2).",
		pinA, fetchedJSON(b, rb, g.statement(rb, addrSalmon, a, ra, b, rb, atB)),
		"signature_invalid",
	)
	invalid(
		"broken_link",
		"The second statement names flat_white's fingerprint, "+
			"not the one the first introduced (rule 3).",
		pinA,
		fetchedJSON(
			c, rc, ab,
			g.statement(
				rb, addrSalmon, "flat_white_identity",
				"flat_white_recovery", c, rc, atC,
			),
		),
		"chain_invalid",
	)
	invalid(
		"later_wrong_signer",
		"The second statement is signed by the pinned recovery key, "+
			"not by the first statement's new_recovery_key (rule 3).",
		pinA, fetchedJSON(c, rc, ab, g.statement(ra, addrSalmon, b, rb, c, rc, atC)),
		"signature_invalid",
	)
	invalid(
		"loop",
		"The chain goes A, B, C, and back to B: a fingerprint appears twice (rule 4).",
		pinA, fetchedJSON(b, rb, ab, bc, cb), "chain_invalid",
	)
	invalid(
		"identity_key_reused",
		"The chain goes (K1, R1), (K2, R2), (K1, R3). The fingerprints differ, "+
			"and the identity key K1 comes back (rule 4, D30).",
		pinA, fetchedJSON(a, rc, ab, g.statement(rb, addrSalmon, b, rb, a, rc, atC)),
		"chain_invalid",
	)
	invalid(
		"replaced_key_reintroduced",
		"The contact pinned the second identity and keeps the first identity key in "+
			"replaced_keys. The chain brings that key back with a new recovery key "+
			"(rule 4).",
		pinB, fetchedJSON(a, rc, g.statement(rb, addrSalmon, b, rb, a, rc, atC)),
		"chain_invalid",
	)
	invalid(
		"last_not_fetched",
		"The chain ends at the second identity, "+
			"and the fetched identity is the third (rule 5).",
		pinA, fetchedJSON(c, rc, ab), "chain_invalid",
	)
	invalid(
		"replaced_keys_65",
		"The contact holds 63 replaced keys, and the chain has 2 statements: "+
			"replaced_keys would hold 65 (rule 6).",
		withFillers(MaxReplaced-1), fetchedJSON(c, rc, ab, bc), "chain_invalid",
	)
	many := make([]*ReplacementStatement, 0, MaxStatements+1)
	for range MaxStatements {
		many = append(many, ab)
	}
	invalid(
		"statements_65",
		"65 statements: 64 copies of a statement before the chain, "+
			"then a valid chain from the pinned identity. Only the count is wrong.",
		pinB, fetchedJSON(c, rc, append(many, bc)...), ReasonListLength,
	)
	return f
}

type mailSpec struct {
	sender, recipient string
	signer            string
	rKey, sKey        string
	created           uint64
	c                 Content
	edit              func(*Envelope)
}

func (g *gen) mailEnvelope(name string, sp mailSpec) []byte {
	key := testSeed("content key "+name, 32)
	mR := testSeed("recipient m "+name, 32)
	mS := testSeed("sender m "+name, 32)
	h := Header{Sender: addr(sp.sender), Recipient: addr(sp.recipient), CreatedAt: sp.created}
	if sp.c.MessageID == (MessageID{}) {
		panic("mailEnvelope: no message_id")
	}
	e := must(sealEnvelope(
		g.det(sp.signer), h, g.kemPub(sp.rKey), g.kemPub(sp.sKey), &sp.c, key,
		encapsulateWith(mR), encapsulateWith(mS),
	))
	if sp.edit != nil {
		sp.edit(e)
		header := must(e.Header.Marshal())
		if e.SealedContent == nil {
			e.SealedContent = sealContent(
				key, header,
				padmeWithOnes(rawUnpadded(
					1, []byte(ContentTypeText), []byte("Coffee?"),
					0, nil, []byte("x"),
				)),
			)
		}
		e.Signature = must(g.det(sp.signer).sign(labelEnvelope, must(e.signed())))
	}
	return must(e.Marshal())
}

func (g *gen) genMailVerification() mailVerificationFile {
	f := mailVerificationFile{fileHeader: header(
		"mail_verification", "SPEC.md §8.2, §8.4, §17.1, §19.2",
		"Client Conformance. A client with address own_address and the "+
			"encryption keys own_kem_keys verifies envelope by the steps of "+
			"SPEC.md §8.2. asked_mail_id is the Mail ID it asked for, or "+
			"null. sender_contact is the pinned contact of the sender, or "+
			"the client's own identity for sent mail. fetched, when not null, "+
			"is the sender's identity fetched in step 4, which the client "+
			"follows by §8.4. Keys are names from keys.json. valid: the mail "+
			"verifies, sent says whether it opens the sender slot, content "+
			"is the decrypted content, and contact_after is the contact to "+
			"store. signed_by_replaced_key: the signature verifies only with "+
			"a key in replaced_keys. The client reports that code and MAY "+
			"show content with that mark. invalid: the client reports code "+
			"and shows no content.",
		clientGenerated,
	)}
	const own = addrSalmon
	fw, fwOld, fwRec := "flat_white_identity", "flat_white_identity_old", "flat_white_recovery"
	flat := contactJSON(addrFlat, fw, fwRec, []string{fwOld}, "tofu")
	flatOld := contactJSON(addrFlat, fwOld, fwRec, nil, "tofu")
	self := contactJSON(addrSalmon, "salmon_identity", "salmon_recovery", nil, "verified")
	reply := Content{
		ContentType: ContentTypeText, MessageID: testMessageID("received"),
		Subject: "Re: Coffee?", Body: "Yes, at 3.",
	}
	received := mailSpec{
		addrFlat, own, fw, "salmon_kem_1", "flat_white_kem_1", t0 + 600, reply, nil,
	}
	sent := mailSpec{
		own, addrFlat, "salmon_identity", "flat_white_kem_1", "salmon_kem_1", t0,
		Content{
			ContentType: ContentTypeText,
			MessageID:   testMessageID("sent"),
			Subject:     "Coffee?",
			Body:        "Want to get a flat white at 3?\n",
		},
		nil,
	}
	toSelf := mailSpec{
		own, own, "salmon_identity", "salmon_kem_1", "salmon_kem_1", t0 + 1200,
		Content{
			ContentType: ContentTypeText, MessageID: testMessageID("to_self"),
			Subject: "Note", Body: "Buy beans.",
		},
		nil,
	}
	byOld := received
	byOld.signer = fwOld
	chain := g.statement(fwRec, addrFlat, fwOld, fwRec, fw, fwRec, t0+30*day)
	tru, fal := true, false

	type mc struct {
		name, desc string
		sp         mailSpec
		envelope   []byte
		asked      bool
		askedOther bool
		ownAddr    string
		kems       []string
		contact    clientContact
		fetched    *fetchedIdentity
		code       FailureCode
	}
	build := func(v mc) mailCase {
		b := v.envelope
		if b == nil {
			b = g.mailEnvelope(v.name, v.sp)
		}
		out := mailCase{
			Name: v.name, Description: v.desc, Envelope: b, OwnAddress: own,
			OwnKEMKeys: v.kems, Fetched: v.fetched, Code: string(v.code),
		}
		if v.ownAddr != "" {
			out.OwnAddress = v.ownAddr
		}
		if out.OwnKEMKeys == nil {
			out.OwnKEMKeys = []string{"salmon_kem_2", "salmon_kem_1"}
		}
		ct := v.contact
		out.Sender = &ct
		if v.asked {
			id := MailIDOf(b).String()
			out.AskedMailID = &id
		}
		if v.askedOther {
			id := MailIDOf(g.mail1).String()
			out.AskedMailID = &id
		}
		return out
	}
	withContent := func(m mailCase, sp mailSpec, isSent bool, after clientContact) mailCase {
		c := contentJSON(&sp.c)
		m.Content = &c
		m.Sent = &fal
		if isSent {
			m.Sent = &tru
		}
		m.ContactAfter = &after
		return m
	}
	fetchFlat := fetchedJSON(fw, fwRec, chain)

	f.Valid = []mailCase{
		withContent(build(mc{
			name: "received",
			desc: "flat_white writes to salmon. The client asked for this Mail ID, " +
				"and holds a current and a retired key.",
			sp: received, asked: true, contact: flat,
		}), received, false, flat),
		withContent(build(mc{
			name: "sent",
			desc: "salmon reads a mail it sent, with the sender slot.",
			sp:   sent, contact: self,
		}), sent, true, self),
		withContent(build(mc{
			name: "to_self",
			desc: "A mail to oneself opens with the recipient slot.",
			sp:   toSelf, contact: self,
		}), toSelf, false, self),
		withContent(build(mc{
			name: "after_replacement",
			desc: "The client pinned flat_white's earlier identity. The fetched " +
				"identity follows from it by one statement, so the mail signed " +
				"by the new identity key verifies and the contact is updated.",
			sp: received, contact: flatOld, fetched: &fetchFlat,
		}), received, false, contactJSON(addrFlat, fw, fwRec, []string{fwOld}, "tofu")),
	}
	f.SignedByReplacedKey = []mailCase{
		withContent(build(mc{
			name: "replaced_key",
			desc: "The mail is signed by flat_white's earlier identity key, " +
				"which the contact keeps in replaced_keys.",
			sp: byOld, contact: flat, code: FailSignedByReplaced,
		}), byOld, false, flat),
	}
	recv := g.mailEnvelope("received", received)
	inv := func(v mc) { f.Invalid = append(f.Invalid, build(v)) }
	inv(mc{
		name: "truncated", desc: "The last byte of the signature is missing (step 1).",
		envelope: cut(recv, 1), contact: flat, code: FailEnvelopeMalformed,
	})
	inv(mc{
		name: "trailing_byte", desc: "One byte after the signature (step 1).",
		envelope: plus(recv, 0), contact: flat, code: FailEnvelopeMalformed,
	})
	inv(mc{
		name:     "mail_id_other",
		desc:     "The client asked for the Mail ID of another mail (step 2).",
		envelope: recv, askedOther: true, contact: flat, code: FailMailIDMismatch,
	})
	inv(mc{
		name: "not_addressed",
		desc: "The client is espresso@eee.coffee, " +
			"neither the sender nor the recipient (step 3).",
		envelope: recv, ownAddr: "espresso@eee.coffee", contact: flat,
		code: FailNotAddressedToMe,
	})
	inv(mc{
		name: "identity_changed",
		desc: "The client pinned flat_white's earlier identity, " +
			"and the fetched identity has no statement (step 4).",
		envelope: recv, contact: flatOld,
		fetched: &fetchedIdentity{fw, fwRec, []hexb{}}, code: FailIdentityChanged,
	})
	inv(mc{
		name: "signature_flipped", desc: "One bit of the signature flipped (step 5).",
		envelope: flip(recv, -1), contact: flat, code: FailSignatureInvalid,
	})
	inv(mc{
		name: "signed_by_unknown_key",
		desc: "The mail is signed by an earlier identity key that the client " +
			"never pinned (step 5, SPEC.md §8.2).",
		sp: byOld, contact: contactJSON(addrFlat, fw, fwRec, nil, "tofu"),
		code: FailSignatureInvalid,
	})
	inv(mc{
		name: "no_matching_key",
		desc: "The client holds only salmon_kem_2, " +
			"and the recipient slot is for salmon_kem_1 (step 6).",
		envelope: recv, kems: []string{"salmon_kem_2"},
		contact: flat, code: FailSlotUnopenable,
	})
	wrapped := received
	wrapped.edit = func(e *Envelope) { e.RecipientSlot.WrappedKey[0] ^= 1 }
	inv(mc{
		name: "wrapped_key_changed",
		desc: "One bit of the recipient slot's wrapped_key flipped, " +
			"and the envelope signed again (step 6).",
		sp: wrapped, contact: flat, code: FailSlotUnopenable,
	})
	sealed := received
	sealed.edit = func(e *Envelope) { e.SealedContent[0] ^= 1 }
	inv(mc{
		name: "content_changed",
		desc: "One bit of sealed_content flipped, " +
			"and the envelope signed again (step 7).",
		sp: sealed, contact: flat, code: FailContentMalformed,
	})
	padding := received
	padding.edit = func(e *Envelope) { e.SealedContent = nil }
	inv(mc{
		name: "content_padding",
		desc: "The content decrypts, and its padding is not all zero (step 7).",
		sp:   padding, contact: flat, code: FailContentMalformed,
	})
	return f
}

func (k *vkeys) contact(t *testing.T, c clientContact) Contact {
	t.Helper()
	out := Contact{
		Address:      must(ParseAddress(c.Address)),
		IdentityKey:  k.pub(t, c.IdentityKey),
		RecoveryKey:  k.pub(t, c.RecoveryKey),
		ReplacedKeys: []DSAPublicKey{},
		State:        ContactTOFU,
	}
	if c.State == "verified" {
		out.State = ContactVerified
	}
	for _, r := range c.ReplacedKeys {
		out.ReplacedKeys = append(out.ReplacedKeys, k.pub(t, r))
	}
	return out
}

func sameContact(a, b Contact) bool {
	return a.Address == b.Address && a.IdentityKey == b.IdentityKey &&
		a.RecoveryKey == b.RecoveryKey && a.State == b.State &&
		a.FirstSeen == b.FirstSeen && equalKeys(a.ReplacedKeys, b.ReplacedKeys)
}

func equalKeys(a, b []DSAPublicKey) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (k *vkeys) identity(t *testing.T, a string, f fetchedIdentity) *Identity {
	t.Helper()
	id := &Identity{
		Address:     must(ParseAddress(a)),
		IdentityKey: k.pub(t, f.IdentityKey),
		RecoveryKey: k.pub(t, f.RecoveryKey),
	}
	for _, b := range f.Replacements {
		st, err := ParseReplacementStatement(b)
		if err != nil {
			t.Fatal(err)
		}
		id.Replacements = append(id.Replacements, st)
	}
	return id
}

func chainReason(err error) string {
	if r := ReasonOf(err); r != "" {
		return r
	}
	return codeOf(err)
}

func checkIdentityChange(t *testing.T, keys *vkeys) {
	var f identityChangeFile
	load(t, "identity_change.json", &f)
	keys = keys.with(t, f.ExtraKeys)
	for _, v := range f.Valid {
		pinned := keys.contact(t, v.Contact)
		got, err := FollowIdentity(pinned, keys.identity(t, v.Contact.Address, v.Fetched))
		if err != nil || !sameContact(got, keys.contact(t, v.ContactAfter)) {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
	for _, v := range f.Invalid {
		pinned := keys.contact(t, v.Contact)
		got, err := FollowIdentity(pinned, keys.identity(t, v.Contact.Address, v.Fetched))
		if string(CodeOf(err)) != v.Code || chainReason(err) != v.Reason ||
			!sameContact(got, pinned) {
			t.Errorf("%s: %v, want %s (%s)", v.Name, err, v.Code, v.Reason)
		}
	}
}

func checkMail(t *testing.T, keys *vkeys, v mailCase) (*Mail, error) {
	t.Helper()
	var asked *MailID
	if v.AskedMailID != nil {
		id := must(ParseMailID(*v.AskedMailID))
		asked = &id
	}
	m, err := ReceiveMail(v.Envelope, asked, must(ParseAddress(v.OwnAddress)))
	if err != nil {
		return nil, err
	}
	var fetched *Identity
	if v.Fetched != nil {
		fetched = keys.identity(t, v.Sender.Address, *v.Fetched)
	}
	var kems []*KEMKey
	for _, n := range v.OwnKEMKeys {
		kems = append(kems, keys.kemKey(t, n))
	}
	mail, err := m.Verify(keys.contact(t, *v.Sender), fetched, kems)
	if mail != nil && v.Sent != nil && m.Sent() != *v.Sent {
		t.Errorf("%s: sent = %v", v.Name, m.Sent())
	}
	return mail, err
}

func checkMailVerification(t *testing.T, keys *vkeys) {
	var f mailVerificationFile
	load(t, "mail_verification.json", &f)
	for _, v := range f.Valid {
		mail, err := checkMail(t, keys, v)
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		c := mail.Content()
		if !sameContent(&c, contentFrom(t, *v.Content)) ||
			!sameContact(mail.Contact(), keys.contact(t, *v.ContactAfter)) ||
			mail.SignedByReplacedKey() {
			t.Errorf("%s: result differs", v.Name)
		}
	}
	for _, v := range f.SignedByReplacedKey {
		mail, err := checkMail(t, keys, v)
		if string(CodeOf(err)) != v.Code || mail == nil || !mail.SignedByReplacedKey() {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		c := mail.Content()
		if !sameContent(&c, contentFrom(t, *v.Content)) {
			t.Errorf("%s: content differs", v.Name)
		}
	}
	for _, v := range f.Invalid {
		mail, err := checkMail(t, keys, v)
		if string(CodeOf(err)) != v.Code || mail != nil {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Code)
		}
	}
}

func (k *vkeys) with(t *testing.T, extra []extraKey) *vkeys {
	t.Helper()
	out := &vkeys{dsa: maps.Clone(k.dsa), kem: k.kem}
	for _, e := range extra {
		s := SigningKeyFromSeed([DSASeedSize]byte(e.Seed))
		if pub := s.PublicKey(); string(pub[:]) != string(e.PublicKey) {
			t.Fatalf("%s: key generation from seed differs", e.Name)
		}
		out.dsa[e.Name] = s
	}
	return out
}

func padmeWithOnes(b []byte) []byte {
	return padTo(b, int(PaddedLen(uint64(len(b)))), 1)
}
