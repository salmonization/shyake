package shyake

import (
	"errors"
	"os"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const descriptorJSON = `{"protocol": 1, "host": "eee.coffee", "registration": "invite", ` +
	"\"federation\": \"open\",\n" +
	` "max_envelope_size": 262144, "pow_bits": 22, "implementation": "shyake-server-go v1.0.0"}`

type identityParts struct {
	id, rec        *SigningKey
	endorsement    []byte
	statement      []byte
	identityJSON   string
	identityKeyB64 string
	recoveryKeyB64 string
	endorsementB64 string
	statementB64   string
}

func newIdentityParts(t *testing.T) identityParts {
	t.Helper()
	p := identityParts{id: must(NewSigningKey()), rec: must(NewSigningKey())}
	p.endorsement = must(SignEndorsement(
		p.id, must(NewKEMKey()).PublicKey(), 100, 200,
	)).Marshal()
	old := FingerprintOf(must(NewSigningKey()).PublicKey(), p.rec.PublicKey())
	p.statement = must(must(SignReplacement(
		p.rec, addr(addrSalmon), old, p.id.PublicKey(), p.rec.PublicKey(), 50,
	)).Marshal())
	ik, rk := p.id.PublicKey(), p.rec.PublicKey()
	p.identityKeyB64, p.recoveryKeyB64 = EncodeBase64(ik[:]), EncodeBase64(rk[:])
	p.endorsementB64, p.statementB64 = EncodeBase64(p.endorsement), EncodeBase64(p.statement)
	p.identityJSON = `{"address": "salmon@eee.coffee", "identity_key": "` +
		p.identityKeyB64 + `", "recovery_key": "` + p.recoveryKeyB64 +
		`", "endorsement": "` + p.endorsementB64 +
		`", "replacements": ["` + p.statementB64 +
		`"], "links": [], "instance": ` + descriptorJSON + `}`
	return p
}

func TestParseInstanceDescriptor(t *testing.T) {
	d, err := ParseInstanceDescriptor([]byte(descriptorJSON))
	if err != nil || d.Host != "eee.coffee" || d.PowBits != 22 ||
		d.MaxEnvelopeSize != 262144 || d.Implementation != "shyake-server-go v1.0.0" {
		t.Fatalf("%+v %v", d, err)
	}
	for _, v := range []struct{ name, body, reason string }{
		{"not_json", `{"protocol": 1,`, ReasonJSONSyntax},
		{"array", `[]`, ReasonJSONType},
		{"trailing", descriptorJSON + ` {}`, ReasonJSONSyntax},
		{
			"duplicate",
			strings.Replace(
				descriptorJSON,
				`"pow_bits": 22`,
				`"pow_bits": 22, "pow_bits": 16`,
				1,
			),
			ReasonJSONDuplicate,
		},
		{
			"duplicate_escaped",
			strings.Replace(
				descriptorJSON,
				`"pow_bits": 22`,
				`"pow_bits": 22, "pow_bits": 16`,
				1,
			),
			ReasonJSONDuplicate,
		},
		{
			"case",
			strings.Replace(descriptorJSON, `"pow_bits"`, `"Pow_Bits"`, 1),
			ReasonJSONMissing,
		},
		{
			"string_number",
			strings.Replace(descriptorJSON, `"pow_bits": 22`, `"pow_bits": "22"`, 1),
			ReasonJSONType,
		},
		{
			"fraction",
			strings.Replace(descriptorJSON, `"pow_bits": 22`, `"pow_bits": 22.0`, 1),
			ReasonJSONType,
		},
		{
			"exponent",
			strings.Replace(descriptorJSON, `"pow_bits": 22`, `"pow_bits": 2.2e1`, 1),
			ReasonJSONType,
		},
		{
			"negative",
			strings.Replace(descriptorJSON, `"protocol": 1`, `"protocol": -1`, 1),
			ReasonJSONType,
		},
		{
			"leading_zero",
			strings.Replace(descriptorJSON, `"pow_bits": 22`, `"pow_bits": 022`, 1),
			ReasonJSONSyntax,
		},
		{
			"too_big",
			strings.Replace(
				descriptorJSON,
				`"max_envelope_size": 262144`,
				`"max_envelope_size": 9007199254740992`,
				1,
			),
			ReasonJSONType,
		},
		{
			"null_implementation",
			strings.Replace(descriptorJSON, `"shyake-server-go v1.0.0"`, `null`, 1),
			ReasonJSONType,
		},
		{
			"protocol_2",
			strings.Replace(descriptorJSON, `"protocol": 1`, `"protocol": 2`, 1),
			ReasonDescriptorValue,
		},
		{
			"host_uppercase",
			strings.Replace(descriptorJSON, `"eee.coffee"`, `"EEE.coffee"`, 1),
			ReasonAddress,
		},
		{
			"registration",
			strings.Replace(descriptorJSON, `"invite"`, `"Invite"`, 1),
			ReasonDescriptorValue,
		},
		{
			"federation",
			strings.Replace(descriptorJSON, `"open"`, `"allow"`, 1),
			ReasonDescriptorValue,
		},
		{
			"envelope_small",
			strings.Replace(descriptorJSON, `262144`, `65535`, 1),
			ReasonDescriptorValue,
		},
		{
			"envelope_big",
			strings.Replace(descriptorJSON, `262144`, `786433`, 1),
			ReasonDescriptorValue,
		},
		{
			"pow_low",
			strings.Replace(descriptorJSON, `"pow_bits": 22`, `"pow_bits": 15`, 1),
			ReasonDescriptorValue,
		},
		{
			"pow_high",
			strings.Replace(descriptorJSON, `"pow_bits": 22`, `"pow_bits": 29`, 1),
			ReasonDescriptorValue,
		},
		{
			"missing",
			strings.Replace(descriptorJSON, `"federation": "open",`, ``, 1),
			ReasonJSONMissing,
		},
		{
			"invalid_utf8",
			strings.Replace(descriptorJSON, `v1.0.0`, "v1\xff", 1),
			ReasonJSONSyntax,
		},
		{
			"lone_surrogate",
			strings.Replace(descriptorJSON, `v1.0.0`, `\ud800`, 1),
			ReasonJSONSyntax,
		},
		{
			"control_character",
			strings.Replace(descriptorJSON, `v1.0.0`, "v1\n", 1),
			ReasonJSONSyntax,
		},
		{
			"deep",
			`{"x":` + strings.Repeat("[", 100) + strings.Repeat("]", 100) + `}`,
			ReasonJSONSyntax,
		},
	} {
		if _, err := ParseInstanceDescriptor([]byte(v.body)); ReasonOf(err) != v.reason {
			t.Errorf("%s: %v, want %s", v.name, err, v.reason)
		}
	}
	for _, body := range []string{
		strings.Replace(
			descriptorJSON,
			`"protocol": 1`,
			`"protocol": 1, "extra": {"a": [1, 2.5e-3, true, null, "😀"]}`,
			1,
		),
		strings.Replace(
			descriptorJSON, `, "implementation": "shyake-server-go v1.0.0"`, ``, 1,
		),
		" \t\r\n" + descriptorJSON + "\n",
	} {
		if _, err := ParseInstanceDescriptor([]byte(body)); err != nil {
			t.Errorf("%q: %v", body, err)
		}
	}
}

func TestParseIdentity(t *testing.T) {
	p := newIdentityParts(t)
	id, err := ParseIdentity([]byte(p.identityJSON), addr(addrSalmon))
	if err != nil || id.IdentityKey != p.id.PublicKey() ||
		len(id.Replacements) != 1 || id.Instance.PowBits != 22 {
		t.Fatalf("%v", err)
	}
	many := strings.Repeat(`"`+p.statementB64+`", `, MaxStatements) + `"` + p.statementB64 + `"`
	for _, v := range []struct{ name, body, reason string }{
		{
			"other_address",
			strings.Replace(p.identityJSON, addrSalmon, "flat_white@eee.coffee", 1),
			ReasonAddressMismatch,
		},
		{
			"address_uppercase",
			strings.Replace(p.identityJSON, addrSalmon, "Salmon@eee.coffee", 1),
			ReasonAddress,
		},
		{
			"instance_other_host",
			strings.Replace(
				p.identityJSON,
				`"host": "eee.coffee"`,
				`"host": "shyake-latte.workers.dev"`,
				1,
			),
			ReasonAddressMismatch,
		},
		{
			"key_short",
			strings.Replace(p.identityJSON, p.identityKeyB64, p.identityKeyB64[:40], 1),
			ReasonLength,
		},
		{
			"key_padding",
			strings.Replace(p.identityJSON, p.identityKeyB64, p.identityKeyB64+"=", 1),
			ReasonTextForm,
		},
		{
			"endorsement_truncated",
			strings.Replace(
				p.identityJSON,
				p.endorsementB64,
				p.endorsementB64[:len(p.endorsementB64)-4],
				1,
			),
			ReasonTruncated,
		},
		{
			"statement_not_string",
			strings.Replace(p.identityJSON, `["`+p.statementB64+`"]`, `[1]`, 1),
			ReasonJSONType,
		},
		{
			"replacements_null",
			strings.Replace(p.identityJSON, `["`+p.statementB64+`"]`, `null`, 1),
			ReasonJSONType,
		},
		{
			"replacements_65",
			strings.Replace(p.identityJSON, `["`+p.statementB64+`"]`, `[`+many+`]`, 1),
			ReasonListLength,
		},
		{
			"instance_missing",
			strings.Replace(p.identityJSON, `, "instance": `+descriptorJSON, ``, 1),
			ReasonJSONMissing,
		},
		{
			"duplicate_key",
			strings.Replace(
				p.identityJSON,
				`"recovery_key"`,
				`"identity_key": "x", "recovery_key"`,
				1,
			),
			ReasonJSONDuplicate,
		},
	} {
		_, err := ParseIdentity([]byte(v.body), addr(addrSalmon))
		if ReasonOf(err) != v.reason {
			t.Errorf("%s: %v, want %s", v.name, err, v.reason)
		}
	}
}

func TestCheckRecipientKey(t *testing.T) {
	now := uint64(time.Now().Unix())
	flat := newParty(t, now)
	e := flat.endorse.Marshal()
	v, err := CheckRecipientKey(flat.id.PublicKey(), e, now)
	if err != nil || v.IdentityKey() != flat.id.PublicKey() {
		t.Fatal(err)
	}
	other := must(NewSigningKey()).PublicKey()
	for name, c := range map[string]struct {
		key DSAPublicKey
		b   []byte
		now uint64
	}{
		"other_identity": {other, e, now},
		"truncated":      {flat.id.PublicKey(), e[:len(e)-1], now},
		"expired":        {flat.id.PublicKey(), e, now + 44*day + ClockSkew},
		"not_yet":        {flat.id.PublicKey(), e, now - day - ClockSkew - 1},
	} {
		_, err := CheckRecipientKey(c.key, c.b, c.now)
		if CodeOf(err) != FailEndorsementInvalid {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestCheckOwnIdentity(t *testing.T) {
	p := newIdentityParts(t)
	id := must(ParseIdentity([]byte(p.identityJSON), addr(addrSalmon)))
	own := &OwnRecord{
		IdentityKey:  p.id.PublicKey(),
		RecoveryKey:  p.rec.PublicKey(),
		Endorsements: [][]byte{[]byte("older"), p.endorsement},
		Statements:   [][]byte{p.statement},
	}
	if err := CheckOwnIdentity(own, id); err != nil {
		t.Fatal(err)
	}
	foreignEndorsement := must(SignEndorsement(
		p.id, must(NewKEMKey()).PublicKey(), 100, 200,
	)).Endorsement()
	foreignStatement := *id.Replacements[0]
	foreignStatement.IssuedAt++
	for _, v := range []struct {
		name  string
		edit  func(*Identity)
		item  ForeignItem
		index int
	}{
		{
			"identity_key",
			func(id *Identity) { id.IdentityKey[0] ^= 1 },
			ForeignIdentityKey,
			0,
		},
		{
			"recovery_key",
			func(id *Identity) { id.RecoveryKey[0] ^= 1 },
			ForeignRecoveryKey,
			0,
		},
		{
			"endorsement",
			func(id *Identity) { id.Endorsement = &foreignEndorsement },
			ForeignEndorsement,
			0,
		},
		{"statement", func(id *Identity) {
			id.Replacements = []*ReplacementStatement{
				id.Replacements[0], &foreignStatement,
			}
		}, ForeignStatement, 1},
	} {
		c := *id
		v.edit(&c)
		var fe *ForeignError
		err := CheckOwnIdentity(own, &c)
		if !errors.As(err, &fe) || fe.Item != v.item || fe.Index != v.index {
			t.Errorf("%s: %v", v.name, err)
		}
	}
}

func TestVerifyMailRefusesOtherContact(t *testing.T) {
	now := uint64(time.Now().Unix())
	salmon, flat := newParty(t, now), newParty(t, now)
	h := Header{Sender: addr(addrSalmon), Recipient: addr(addrFlat), CreatedAt: now}
	b := must(must(SealEnvelope(
		salmon.id, h, flat.endorse, salmon.endorse, &Content{ContentType: ContentTypeText},
	)).Marshal())
	m := must(ReceiveMail(b, nil, addr(addrFlat)))
	wrong := Contact{Address: addr(addrFlat), IdentityKey: flat.id.PublicKey()}
	if _, err := m.Verify(wrong, nil, []*KEMKey{flat.kem}); !errors.Is(err, ErrInvalid) {
		t.Fatalf("contact for another address: %v", err)
	}
	right := Contact{Address: addr(addrSalmon), IdentityKey: salmon.id.PublicKey()}
	mail, err := m.Verify(right, nil, []*KEMKey{flat.kem})
	if err != nil || mail.Header().CreatedAt != now {
		t.Fatal(err)
	}
}

func TestParseJSONObject(t *testing.T) {
	o, err := ParseJSONObject([]byte(
		`{"invite": "ab-1", "count": 3, "key": "AAEC", "plus": "a+b/", "extra": [1.5, -2]}`,
	))
	if err != nil {
		t.Fatal(err)
	}
	if s, err := o.String("invite"); err != nil || s != "ab-1" {
		t.Errorf("String: %q %v", s, err)
	}
	if n, err := o.Integer("count"); err != nil || n != 3 {
		t.Errorf("Integer: %d %v", n, err)
	}
	if b, err := o.Binary("key"); err != nil || string(b) != "\x00\x01\x02" {
		t.Errorf("Binary: %x %v", b, err)
	}
	if _, ok, err := o.OptionalString("absent"); ok || err != nil {
		t.Errorf("absent optional: %v %v", ok, err)
	}
	if n, ok, err := o.OptionalInteger("count"); !ok || err != nil || n != 3 {
		t.Errorf("present optional: %v %v", ok, err)
	}
	for name, read := range map[string]func() error{
		"missing":           func() error { _, err := o.String("Invite"); return err },
		"string_as_integer": func() error { _, err := o.Integer("invite"); return err },
		"optional_wrong": func() error {
			_, _, err := o.OptionalBinary("count")
			return err
		},
		"bad_base64": func() error { _, err := o.Binary("plus"); return err },
	} {
		if err := read(); !errors.Is(err, ErrJSON) || errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v", name, err)
		}
	}
	for body, reason := range map[string]string{
		`{"a": 1,}`:          ReasonJSONSyntax,
		`{"a": 1, "a": 1}`:   ReasonJSONDuplicate,
		`"a"`:                ReasonJSONType,
		`{"a": "\ud800"} x`:  ReasonJSONSyntax,
		`{"a": 1} ` + "\x00": ReasonJSONSyntax,
	} {
		_, err := ParseJSONObject([]byte(body))
		var je *JSONError
		if !errors.As(err, &je) || je.Reason != reason || errors.Is(err, ErrMalformed) {
			t.Errorf("%q: %v, want %s", body, err, reason)
		}
	}
}

func TestErrorCodesMatchSpec(t *testing.T) {
	spec, err := os.ReadFile("../../../SPEC.md")
	if err != nil {
		t.Fatal(err)
	}
	text := string(spec)
	start := strings.Index(text, "### 9.2 Errors")
	end := strings.Index(text, "Which code a failed check gives")
	if start < 0 || end < start {
		t.Fatal("SPEC.md §9.2 table not found")
	}
	row := regexp.MustCompile("(?m)^\\| `([a-z_]+)` \\| ([0-9]{3}) \\|")
	var want []string
	for _, m := range row.FindAllStringSubmatch(text[start:end], -1) {
		want = append(want, m[1])
		status, ok := ErrorStatus(m[1])
		if !ok || strconv.Itoa(status) != m[2] {
			t.Errorf("%s: status %d %v, SPEC.md says %s", m[1], status, ok, m[2])
		}
	}
	if len(want) == 0 || !slices.Equal(ErrorCodes(), want) {
		t.Errorf("ErrorCodes() = %v, SPEC.md §9.2 has %v", ErrorCodes(), want)
	}
	for _, c := range []string{
		"", "Bad_Request", "bad_request ", "signature_invalid", "identity_changed",
	} {
		if IsErrorCode(c) {
			t.Errorf("%q is an error code", c)
		}
	}
	if !IsErrorCode("mailbox_full") {
		t.Error("mailbox_full is not an error code")
	}
	codes := ErrorCodes()
	codes[0] = "changed"
	if ErrorCodes()[0] != "bad_request" {
		t.Error("ErrorCodes returns the table itself")
	}
}

func TestJSONObjectDSAPublicKey(t *testing.T) {
	k := must(NewSigningKey()).PublicKey()
	good := EncodeBase64(k[:])
	body := `{"identity_key": "` + good + `", "short": "` + good[:len(good)-4] +
		`", "long": "` + good + `AAAA", "pad": "` + good + `=", "n": 1}`
	o := must(ParseJSONObject([]byte(body)))
	if got, err := o.DSAPublicKey("identity_key"); err != nil || got != k {
		t.Fatalf("DSAPublicKey: %v", err)
	}
	for name, reason := range map[string]string{
		"short":   ReasonLength,
		"long":    ReasonLength,
		"pad":     ReasonTextForm,
		"n":       ReasonJSONType,
		"missing": ReasonJSONMissing,
	} {
		_, err := o.DSAPublicKey(name)
		var je *JSONError
		if !errors.As(err, &je) || je.Reason != reason || je.Member != name ||
			errors.Is(err, ErrMalformed) {
			t.Errorf("%s: %v, want %s", name, err, reason)
		}
	}
}
