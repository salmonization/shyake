package shyake

import (
	"bytes"
	"errors"
	"strconv"
	"strings"
	"testing"
	"unicode/utf8"
)

type descriptorFields struct {
	Protocol        uint64  `json:"protocol"`
	Host            string  `json:"host"`
	Registration    string  `json:"registration"`
	Federation      string  `json:"federation"`
	MaxEnvelopeSize uint64  `json:"max_envelope_size"`
	PowBits         int     `json:"pow_bits"`
	Notify          bool    `json:"notify"`
	Implementation  *string `json:"implementation"`
}

type identityFields struct {
	Address      string           `json:"address"`
	IdentityKey  string           `json:"identity_key"`
	RecoveryKey  string           `json:"recovery_key"`
	Endorsement  hexb             `json:"endorsement"`
	Replacements []hexb           `json:"replacements"`
	Links        []linkFields     `json:"links"`
	Instance     descriptorFields `json:"instance"`
}

type jsonBody struct {
	Body    *string `json:"body,omitempty"`
	BodyHex hexb    `json:"body_hex,omitempty"`
}

func (b jsonBody) bytes() []byte {
	if b.Body != nil {
		return []byte(*b.Body)
	}
	return b.BodyHex
}

func bodyOf(s string) jsonBody {
	if utf8.ValidString(s) {
		return jsonBody{Body: &s}
	}
	return jsonBody{BodyHex: []byte(s)}
}

type descriptorValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	jsonBody
	Descriptor descriptorFields `json:"descriptor"`
}

type jsonInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	AskedFor    string `json:"asked_address,omitempty"`
	jsonBody
	Reason string `json:"reason"`
}

type identityValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	AskedFor    string `json:"asked_address"`
	jsonBody
	Identity identityFields `json:"identity"`
}

type jsonBodiesFile struct {
	fileHeader
	DescriptorValid   []descriptorValid `json:"descriptor_valid"`
	DescriptorInvalid []jsonInvalid     `json:"descriptor_invalid"`
	IdentityValid     []identityValid   `json:"identity_valid"`
	IdentityInvalid   []jsonInvalid     `json:"identity_invalid"`
	LinksValid        []linksValid      `json:"links_request_valid"`
	LinksInvalid      []linksInvalid    `json:"links_request_invalid"`
}

type linksValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	jsonBody
	Links []linkFields `json:"links"`
}

type linksInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	jsonBody
	Answer string `json:"answer"`
	Reason string `json:"reason"`
}

func strp(s string) *string { return &s }

func (g *gen) genJSONBodies() jsonBodiesFile {
	f := jsonBodiesFile{fileHeader: header(
		"json_bodies", "SPEC.md §4.1.10, §9.1, §9.5.1, §9.5.2, §9.5.12",
		"JSON bodies. The body is body, a string, or body_hex when it is not "+
			"valid UTF-8. descriptor_valid: the body of GET instance parses to "+
			"descriptor (implementation null when absent). descriptor_invalid "+
			"and identity_invalid: parsing fails for reason. identity_valid: the "+
			"body of GET accounts/<asked_address> parses to identity. Keys are "+
			"names from keys.json, and endorsement and replacements are the "+
			"decoded bytes. Reasons: json_syntax (not JSON, not valid UTF-8, or "+
			"a string anywhere with an escaped unpaired surrogate), json_type (a "+
			"member of the wrong type, which includes an integer with a sign, "+
			"fraction, or exponent or above 2^53 - 1), json_duplicate_name, "+
			"json_missing_member, descriptor_value (a value outside §4.1.10), "+
			"address_mismatch, and the decoding reasons of the other files. "+
			"links_request_valid: the body of PUT accounts/<address>/links parses "+
			"to links. links_request_invalid: an instance answers 400 with the "+
			"error code answer, before it checks the links themselves, for reason.",
		"Written by hand from SPEC.md §4.1.10, §9.1, and §9.5.2. The expected "+
			"values are literal in the generator, not parsed by it.",
	)}

	const base = `{"protocol": 1, "host": "eee.coffee", "registration": "invite", ` +
		`"federation": "open", "max_envelope_size": 262144, "pow_bits": 22, ` +
		`"implementation": "shyake-server-go v1.0.0"}`
	impl := strp("shyake-server-go v1.0.0")
	baseFields := descriptorFields{1, "eee.coffee", "invite", "open", 262144, 22, false, impl}
	r := func(old, new string) string {
		if !strings.Contains(base, old) {
			panic("json vector: " + old)
		}
		return strings.Replace(base, old, new, 1)
	}
	dv := func(name, desc, body string, d descriptorFields) {
		f.DescriptorValid = append(
			f.DescriptorValid, descriptorValid{name, desc, bodyOf(body), d},
		)
	}
	dv("basic", "The example of §9.5.1.", base, baseFields)
	noImpl := baseFields
	noImpl.Implementation = nil
	dv(
		"no_implementation", "implementation is OPTIONAL.",
		r(`, "implementation": "shyake-server-go v1.0.0"`, ``), noImpl,
	)
	dv(
		"unknown_members",
		"Unknown members are ignored, whatever they hold: a fraction, a negative number, "+
			"an exponent, nesting, true, false, null, and a name that differs from "+
			"protocol only in case.",
		r(
			`"protocol": 1,`,
			`"protocol": 1, "Protocol": "two", `+
				`"extra": {"f": 2.5e-3, "n": -7, "e": 1E+3, `+
				`"deep": [[{"a": null}], true, false, "x"]},`,
		),
		baseFields,
	)
	dv(
		"unknown_large_numbers",
		"Unknown members hold 1E+400, -1E-400, and an integer of 400 digits. "+
			"Their size is not looked at (§9.1).",
		r(
			`"protocol": 1,`,
			`"protocol": 1, "big": 1E+400, "tiny": -1E-400, "long": `+
				strings.Repeat("9", 400)+`,`,
		),
		baseFields,
	)
	pair := baseFields
	pair.Implementation = strp("café ☕ 😀 \ufffd")
	dv(
		"escapes",
		"The implementation string is written with \\u escapes: \\u00e9 (é), "+
			"\\u2615 (☕), the surrogate pair \\ud83d\\ude00 (U+1F600), and \\ufffd.",
		r(`"shyake-server-go v1.0.0"`, `"caf\u00e9 \u2615 \ud83d\ude00 \ufffd"`), pair,
	)
	dv(
		"utf8_literal",
		"The same implementation string as in escapes, written as UTF-8 without escapes.",
		r(`"shyake-server-go v1.0.0"`, "\"café ☕ 😀 \ufffd\""), pair,
	)
	dv(
		"escaped_name",
		"A member name written with an escape is the same name: "+
			"pow\\u005fbits is pow_bits.",
		r(`"pow_bits"`, `"pow\u005fbits"`), baseFields,
	)
	dv(
		"whitespace", "Tabs, line feeds, and carriage returns between tokens.",
		"\r\n\t"+strings.ReplaceAll(base, ", ", ",\n\t")+"\n", baseFields,
	)
	dv(
		"lowest",
		"The lowest values: max_envelope_size 65536, pow_bits 16, "+
			"registration closed, federation off.",
		`{"protocol":1,"host":"127.0.0.1:8787","registration":"closed",`+
			`"federation":"off","max_envelope_size":65536,"pow_bits":16}`,
		descriptorFields{1, "127.0.0.1:8787", "closed", "off", 65536, 16, false, nil},
	)
	dv(
		"highest",
		"The highest values: max_envelope_size 786432, pow_bits 28, "+
			"registration open, federation allowlist.",
		`{"protocol":1,"host":"shyake-latte.workers.dev","registration":"open",`+
			`"federation":"allowlist","max_envelope_size":786432,"pow_bits":28}`,
		descriptorFields{
			1, "shyake-latte.workers.dev", "open", "allowlist", 786432, 28, false, nil,
		},
	)
	notifyOn := baseFields
	notifyOn.Notify = true
	dv(
		"notify_true", "notify true: the instance serves the notification channel.",
		r(`"pow_bits": 22,`, `"pow_bits": 22, "notify": true,`), notifyOn,
	)
	dv(
		"notify_false", "notify false. Absent, as in basic, also means false.",
		r(`"pow_bits": 22,`, `"pow_bits": 22, "notify": false,`), baseFields,
	)
	implAs := func(v string) (string, descriptorFields) {
		d := baseFields
		d.Implementation = strp(v)
		return r(`"shyake-server-go v1.0.0"`, `"`+v+`"`), d
	}
	ascii128 := "shyake-server-go v1.0.0 " + strings.Repeat("x", 128-24)
	euro128 := strings.Repeat("€", 42) + "v1"
	b, d := implAs(ascii128)
	dv(
		"implementation_128_bytes",
		"implementation of 128 ASCII bytes, the most §4.1.10 allows.",
		b, d,
	)
	b, d = implAs(euro128)
	dv(
		"implementation_multibyte_128",
		"implementation of 42 € (3 bytes each in UTF-8) and v1: 44 characters, 128 bytes. "+
			"The limit counts UTF-8 bytes.",
		b, d,
	)
	escaped := func(raw, v string) (string, descriptorFields) {
		d := baseFields
		d.Implementation = strp(v)
		return r(`"shyake-server-go v1.0.0"`, `"`+raw+`"`), d
	}
	b, d = escaped(strings.Repeat(`\u20ac`, 42)+"v1", euro128)
	dv(
		"implementation_escaped_128",
		"implementation of 42 € written as \\u20ac, and v1: 254 bytes in the body, "+
			"128 bytes once the escapes are decoded. "+
			"The limit counts the decoded value.",
		b, d,
	)
	b, d = escaped(strings.Repeat(`\ud83d\ude00`, 32), strings.Repeat("😀", 32))
	dv(
		"implementation_escaped_surrogates_128",
		"implementation of 32 U+1F600 written as the surrogate pair \\ud83d\\ude00: "+
			"384 bytes in the body, 4 bytes each once decoded, 128 bytes.",
		b, d,
	)
	nest := func(depth int, inner string) string {
		x := strings.Repeat("[", depth-1) + inner + strings.Repeat("]", depth-1)
		return r(`"protocol": 1,`, `"protocol": 1, "x": `+x+`,`)
	}
	mixed := func(depth int) string {
		open, closing := "", ""
		for i := 2; i <= depth; i++ {
			if i%2 == 0 {
				open, closing = open+`[`, `]`+closing
			} else {
				open, closing = open+`{"a": `, `}`+closing
			}
		}
		return r(`"protocol": 1,`, `"protocol": 1, "x": `+open+`null`+closing+`,`)
	}
	const depthRule = "The body's object is depth 1, and each array or object inside " +
		"another adds 1 (§9.1). "
	dv(
		"depth_64_value",
		depthRule+"The unknown member x holds 63 nested arrays, so the innermost is "+
			"at depth 64. It holds the number 1.",
		nest(64, `1`), baseFields,
	)
	dv(
		"depth_64_empty",
		depthRule+"The unknown member x holds 63 nested arrays, so the innermost is "+
			"at depth 64. It is empty.",
		nest(64, ``), baseFields,
	)
	dv(
		"depth_64_mixed",
		depthRule+"The unknown member x holds arrays and objects in turn, an array at "+
			"depth 2 and an array at depth 64, which holds null.",
		mixed(64), baseFields,
	)

	di := func(name, desc, body, reason string) {
		f.DescriptorInvalid = append(
			f.DescriptorInvalid, jsonInvalid{name, desc, "", bodyOf(body), reason},
		)
	}
	di("not_object", "The body is an array.", `[`+base+`]`, ReasonJSONType)
	di(
		"truncated", "The closing brace is missing.",
		strings.TrimSuffix(base, "}"), ReasonJSONSyntax,
	)
	di("trailing_value", "A second value after the object.", base+` {}`, ReasonJSONSyntax)
	di(
		"leading_zero", "pow_bits 022: not a JSON number (RFC 8259 §6).",
		r(`22`, `022`), ReasonJSONSyntax,
	)
	di("integer_fraction", "pow_bits 22.0.", r(`22`, `22.0`), ReasonJSONType)
	di("integer_exponent", "pow_bits 2.2e1.", r(`22`, `2.2e1`), ReasonJSONType)
	di("integer_negative", "protocol -1.", r(`"protocol": 1`, `"protocol": -1`), ReasonJSONType)
	di("integer_negative_zero", "pow_bits -0.", r(`22`, `-0`), ReasonJSONType)
	di(
		"integer_2_53", "max_envelope_size 2^53.",
		r(`262144`, `9007199254740992`), ReasonJSONType,
	)
	di(
		"integer_2_53_minus_1",
		"max_envelope_size 2^53 - 1 is an integer, and outside 65536 to 786432.",
		r(`262144`, `9007199254740991`), ReasonDescriptorValue,
	)
	di("string_for_integer", `pow_bits "22".`, r(`22`, `"22"`), ReasonJSONType)
	di(
		"null_implementation",
		"implementation null. A member that is present has its type.",
		r(`"shyake-server-go v1.0.0"`, `null`), ReasonJSONType,
	)
	di("bool_registration", "registration true.", r(`"invite"`, `true`), ReasonJSONType)
	di(
		"duplicate_name", "pow_bits twice.",
		r(`"pow_bits": 22`, `"pow_bits": 22, "pow_bits": 16`), ReasonJSONDuplicate,
	)
	di(
		"duplicate_after_escape", "pow_bits, and pow\\u005fbits, which is the same name.",
		r(`"pow_bits": 22`, `"pow_bits": 22, "pow\u005fbits": 22`), ReasonJSONDuplicate,
	)
	di(
		"duplicate_unknown", "An unknown member twice is a repeated name too.",
		r(`"protocol": 1,`, `"protocol": 1, "x": 1, "x": 1,`), ReasonJSONDuplicate,
	)
	di(
		"name_case", "Pow_Bits is not pow_bits, so pow_bits is missing.",
		r(`"pow_bits"`, `"Pow_Bits"`), ReasonJSONMissing,
	)
	di(
		"missing_federation", "federation is REQUIRED.",
		r(`"federation": "open", `, ``), ReasonJSONMissing,
	)
	di(
		"invalid_utf8", "implementation holds the byte 0xff.",
		r(`v1.0.0`, "v1\xff"), ReasonJSONSyntax,
	)
	di(
		"overlong_utf8", "implementation holds C0 AF, an overlong encoding of /.",
		r(`v1.0.0`, "v1\xc0\xaf"), ReasonJSONSyntax,
	)
	di(
		"lone_high_surrogate", `implementation holds \ud800 alone.`,
		r(`v1.0.0`, `\ud800`), ReasonJSONSyntax,
	)
	di(
		"lone_low_surrogate", `implementation holds \udc00 alone.`,
		r(`v1.0.0`, `\udc00`), ReasonJSONSyntax,
	)
	di(
		"high_surrogate_then_letter", `implementation holds \ud83d followed by x.`,
		r(`v1.0.0`, `\ud83dx`), ReasonJSONSyntax,
	)
	di(
		"surrogates_reversed", `implementation holds \ude00\ud83d: low before high.`,
		r(`v1.0.0`, `\ude00\ud83d`), ReasonJSONSyntax,
	)
	di(
		"unknown_invalid_utf8",
		"An unknown member holds the byte 0xff. The UTF-8 rule holds for the whole body.",
		r(`"protocol": 1,`, "\"protocol\": 1, \"x\": \"\xff\","), ReasonJSONSyntax,
	)
	di(
		"unknown_lone_surrogate", `An unknown member holds \ud800 alone.`,
		r(`"protocol": 1,`, `"protocol": 1, "x": "\ud800",`), ReasonJSONSyntax,
	)
	di(
		"name_lone_surrogate", `A member name holds \udc00 alone.`,
		r(`"protocol": 1,`, `"protocol": 1, "\udc00": 1,`), ReasonJSONSyntax,
	)
	di(
		"nested_lone_surrogate",
		`An object nested in an unknown member holds \ud83d alone.`,
		r(`"protocol": 1,`, `"protocol": 1, "x": {"y": [{"z": "\ud83d"}]},`),
		ReasonJSONSyntax,
	)
	di(
		"depth_65_empty",
		depthRule+"The unknown member x holds 64 nested arrays, so the innermost is "+
			"at depth 65. It is empty, and an empty array is still a level. "+
			"The reason is json_syntax.",
		nest(65, ``), ReasonJSONSyntax,
	)
	di(
		"depth_65_value",
		depthRule+"The unknown member x holds 64 nested arrays, so the innermost is "+
			"at depth 65. It holds the number 1. The reason is json_syntax.",
		nest(65, `1`), ReasonJSONSyntax,
	)
	di(
		"depth_65_mixed",
		depthRule+"The unknown member x holds arrays and objects in turn, an array at "+
			"depth 2 and an object at depth 65, which holds null. The reason is "+
			"json_syntax.",
		mixed(65), ReasonJSONSyntax,
	)
	for _, v := range [][3]string{
		{"notify_string", `notify "true": a string, not a boolean.`, `"true"`},
		{"notify_number", "notify 1.", `1`},
		{"notify_null", "notify null. A member that is present has its type.", `null`},
	} {
		di(
			v[0], v[1], r(`"pow_bits": 22,`, `"pow_bits": 22, "notify": `+v[2]+`,`),
			ReasonJSONType,
		)
	}
	di("protocol_2", "protocol 2.", r(`"protocol": 1`, `"protocol": 2`), ReasonDescriptorValue)
	di(
		"registration_unknown", "registration Invite: values are case-sensitive.",
		r(`"invite"`, `"Invite"`), ReasonDescriptorValue,
	)
	di(
		"federation_unknown", "federation allow.",
		r(`"federation": "open"`, `"federation": "allow"`), ReasonDescriptorValue,
	)
	di(
		"envelope_65535", "max_envelope_size 65535.",
		r(`262144`, `65535`), ReasonDescriptorValue,
	)
	di(
		"envelope_786433", "max_envelope_size 786433.",
		r(`262144`, `786433`), ReasonDescriptorValue,
	)
	di("pow_15", "pow_bits 15.", r(`22`, `15`), ReasonDescriptorValue)
	di("pow_29", "pow_bits 29.", r(`22`, `29`), ReasonDescriptorValue)
	b, _ = implAs(ascii128 + "x")
	di(
		"implementation_129_bytes", "implementation of 129 ASCII bytes: at most 128.",
		b, ReasonDescriptorValue,
	)
	b, _ = implAs(strings.Repeat("€", 43))
	di(
		"implementation_multibyte_129",
		"implementation of 43 €: 43 characters, 129 bytes in UTF-8. "+
			"The limit counts bytes.",
		b, ReasonDescriptorValue,
	)
	b, _ = escaped(strings.Repeat(`\u20ac`, 43), strings.Repeat("€", 43))
	di(
		"implementation_escaped_129",
		"implementation of 43 € written as \\u20ac: 258 bytes in the body, 129 bytes "+
			"once the escapes are decoded.",
		b, ReasonDescriptorValue,
	)
	di(
		"host_uppercase", "host EEE.coffee is not canonical.",
		r(`"eee.coffee"`, `"EEE.coffee"`), ReasonAddress,
	)
	di(
		"host_port_443", "host eee.coffee:443 is not canonical.",
		r(`"eee.coffee"`, `"eee.coffee:443"`), ReasonAddress,
	)

	id, rec := g.dsaPub("salmon_identity_2"), g.dsaPub("salmon_recovery_2")
	end := g.endorse("salmon_identity_2", "salmon_kem_3", t0+40*day)
	st := must(g.replacement1.Marshal())
	ik, rk := EncodeBase64(id[:]), EncodeBase64(rec[:])
	eb, sb := EncodeBase64(end), EncodeBase64(st)
	salmonLink, _ := g.salmonLink()
	lj := g.linkJSON(salmonLink)
	ibase := `{"address": "salmon@eee.coffee", "identity_key": "` + ik +
		`", "recovery_key": "` + rk + `", "endorsement": "` + eb +
		`", "replacements": ["` + sb + `"], "links": [], "instance": ` + base + `}`
	ir := func(old, new string) string {
		if !strings.Contains(ibase, old) {
			panic("json vector: " + old)
		}
		return strings.Replace(ibase, old, new, 1)
	}
	fields := identityFields{
		addrSalmon, "salmon_identity_2", "salmon_recovery_2", end, []hexb{st},
		[]linkFields{}, baseFields,
	}
	iv := func(name, desc, body string, v identityFields) {
		f.IdentityValid = append(
			f.IdentityValid, identityValid{name, desc, addrSalmon, bodyOf(body), v},
		)
	}
	iv(
		"basic",
		"salmon after one replacement: the statement of replacement.json new_recovery.",
		ibase, fields,
	)
	none := fields
	none.Replacements = []hexb{}
	iv("no_replacements", "An empty replacements list.", ir(`["`+sb+`"]`, `[]`), none)
	one := fields
	one.Links = []linkFields{salmonLink}
	iv(
		"links_1",
		"One link, to salmon's identity before the replacement, with its GnuPG "+
			"signature: link.json check_valid one_replacement.",
		ir(`"links": []`, `"links": [`+lj+`]`), one,
	)
	four := fields
	broken := salmonLink
	broken.Text = linkTitle + "\n"
	four.Links = []linkFields{salmonLink, broken, salmonLink, broken}
	bj := g.linkJSON(broken)
	iv(
		"links_4",
		"Four links. The second and fourth fail check 1 of §8.7: the answer parses, "+
			"and a client ignores them.",
		ir(`"links": []`, `"links": [`+lj+`, `+bj+`, `+lj+`, `+bj+`]`), four,
	)
	unknown := strings.Replace(
		ir(`"address":`, `"Address": 1, "extra": [-1.5, {"x": null}], "address":`),
		`"protocol": 1,`, `"protocol": 1, "x": {"y": []},`, 1,
	)
	iv(
		"unknown_members",
		"Unknown members at the top and inside instance are ignored. "+
			"Address differs from address in case.",
		unknown, fields,
	)

	ii := func(name, desc, body, reason string) {
		f.IdentityInvalid = append(
			f.IdentityInvalid,
			jsonInvalid{name, desc, addrSalmon, bodyOf(body), reason},
		)
	}
	ii(
		"address_other", "address is flat_white@eee.coffee, not the address asked for.",
		ir(addrSalmon, "flat_white@eee.coffee"), ReasonAddressMismatch,
	)
	ii(
		"address_noncanonical", "address Salmon@eee.coffee.",
		ir(addrSalmon, "Salmon@eee.coffee"), ReasonAddress,
	)
	ii(
		"instance_other_host",
		"instance.host is shyake-latte.workers.dev, not the host of the address.",
		ir(`"host": "eee.coffee"`, `"host": "shyake-latte.workers.dev"`),
		ReasonAddressMismatch,
	)
	ii(
		"instance_value", "instance has pow_bits 29.",
		ir(`"pow_bits": 22`, `"pow_bits": 29`), ReasonDescriptorValue,
	)
	long := strings.Repeat("x", MaxImplementationLen+1)
	ii(
		"instance_implementation_129_bytes", "instance has an implementation of 129 bytes.",
		ir(`"shyake-server-go v1.0.0"`, `"`+long+`"`), ReasonDescriptorValue,
	)
	ii(
		"missing_replacements", "Every member is REQUIRED.",
		ir(`"replacements": ["`+sb+`"], `, ``), ReasonJSONMissing,
	)
	ii(
		"missing_instance", "Every member is REQUIRED.",
		ir(`, "instance": `+base, ``), ReasonJSONMissing,
	)
	ii(
		"missing_links", "Every member is REQUIRED.", ir(`"links": [], `, ``),
		ReasonJSONMissing,
	)
	ii(
		"links_5", "Five links: at most 4.",
		ir(`"links": []`, `"links": [`+strings.Repeat(lj+`, `, 4)+lj+`]`), ReasonListLength,
	)
	ii("links_null", "links null.", ir(`"links": []`, `"links": null`), ReasonJSONType)
	ii(
		"link_string", "An entry of links is a string.",
		ir(`"links": []`, `"links": ["x"]`), ReasonJSONType,
	)
	lr := func(old, new string) string {
		if !strings.Contains(lj, old) {
			panic("json vector: " + old)
		}
		return ir(`"links": []`, `"links": [`+strings.Replace(lj, old, new, 1)+`]`)
	}
	lkey := g.dsaPub("salmon_identity")
	lk := EncodeBase64(lkey[:])
	ii(
		"link_text_number", "The text of a link is a number.",
		lr(`"text": "`+strings.ReplaceAll(salmonLink.Text, "\n", `\n`)+`"`, `"text": 1`),
		ReasonJSONType,
	)
	ii(
		"link_identity_key_short", "The identity_key of a link has 30 bytes.",
		lr(lk, lk[:40]), ReasonLength,
	)
	ii(
		"link_missing_openpgp_signature", "A link without openpgp_signature.",
		lr(`, "openpgp_signature": "`+EncodeBase64(salmonLink.OpenPGPSignature)+`"`, ``),
		ReasonJSONMissing,
	)
	ii(
		"link_signature_padding", "The signature of a link with base64 padding.",
		lr(EncodeBase64(salmonLink.Signature), EncodeBase64(salmonLink.Signature)+"="),
		ReasonTextForm,
	)
	text := `"text": "` + strings.ReplaceAll(salmonLink.Text, "\n", `\n`) + `"`
	num := strings.Replace(lj, text, `"text": 1`, 1)
	five := strings.Join([]string{lj, lj, num, lj, lj}, ", ")
	ii(
		"links_5_bad_entry",
		"Five links, the third with a number for its text. The count is checked before "+
			"the members of each link (§9.5.12).",
		ir(`"links": []`, `"links": [`+five+`]`), ReasonListLength,
	)
	ii("replacements_null", "replacements null.", ir(`["`+sb+`"]`, `null`), ReasonJSONType)
	ii(
		"replacement_number", "An entry of replacements is a number.",
		ir(`["`+sb+`"]`, `[1]`), ReasonJSONType,
	)
	ii("endorsement_number", "endorsement is a number.", ir(`"`+eb+`"`, `1`), ReasonJSONType)
	ii("instance_string", "instance is a string.", ir(base, `"eee.coffee"`), ReasonJSONType)
	ii(
		"identity_key_lone_surrogate", "identity_key holds an unpaired surrogate.",
		ir(ik, `\ud800`+ik[1:]), ReasonJSONSyntax,
	)
	ii(
		"duplicate_identity_key", "identity_key twice.",
		ir(`"address":`, `"identity_key": "`+ik+`", "address":`), ReasonJSONDuplicate,
	)
	ii(
		"identity_key_padding", "identity_key with base64 padding.",
		ir(ik, ik+"="), ReasonTextForm,
	)
	ii("identity_key_short", "identity_key of 30 bytes.", ir(ik, ik[:40]), ReasonLength)
	ii(
		"endorsement_truncated", "The endorsement misses its last 3 bytes.",
		ir(eb, eb[:len(eb)-4]), ReasonTruncated,
	)
	ii(
		"replacement_bad_magic", "The statement has magic SHYE.",
		ir(sb, EncodeBase64(set(st, 3, 'E'))), ReasonMagic,
	)
	g.linksRequests(&f, salmonLink)
	return f
}

// maxLinksBody is the request body limit of PUT accounts/<address>/links
// (SPEC.md §9.1).
const maxLinksBody = 131072

// linksRequests adds the bodies of PUT accounts/<address>/links (SPEC.md
// §9.5.12) to f.
func (g *gen) linksRequests(f *jsonBodiesFile, l linkFields) {
	body := func(links ...string) string {
		return `{"links": [` + strings.Join(links, ", ") + `]}`
	}
	lv := func(name, desc, b string, links []linkFields) {
		f.LinksValid = append(f.LinksValid, linksValid{name, desc, bodyOf(b), links})
	}
	lv("empty", "No links: the account's links are removed.", body(), []linkFields{})
	lj := g.linkJSON(l)
	lv(
		"one", "One link: link.json check_valid current, with its GnuPG signature.",
		body(lj), []linkFields{l},
	)
	big := l
	big.OpenPGPSignature = bytes.Repeat(l.OpenPGPSignature, MaxOpenPGPSignatureLen)
	big.OpenPGPSignature = big.OpenPGPSignature[:MaxOpenPGPSignatureLen]
	bj := g.linkJSON(big)
	most := body(bj, bj, bj, bj)
	if len(most) > maxLinksBody {
		panic("links request: the largest body is over the limit")
	}
	lv(
		"largest",
		"Four links, each with an openpgp_signature of 8192 bytes, the GnuPG "+
			"signature repeated: the largest valid body, "+strconv.Itoa(len(most))+
			" bytes, within the 131072 bytes of §9.1. The instance does not verify "+
			"OpenPGP signatures.",
		most, []linkFields{big, big, big, big},
	)

	li := func(name, desc, b, answer, reason string) {
		f.LinksInvalid = append(
			f.LinksInvalid, linksInvalid{name, desc, bodyOf(b), answer, reason},
		)
	}
	const bad, mal = "bad_request", "malformed_object"
	lr := func(old, new string) string {
		if !strings.Contains(lj, old) {
			panic("links request: " + old)
		}
		return body(strings.Replace(lj, old, new, 1))
	}
	key := g.dsaPub(l.IdentityKey)
	k := EncodeBase64(key[:])
	li("not_json", "The body ends inside the list.", `{"links": [`, bad, ReasonJSONSyntax)
	li("missing_links", "links is REQUIRED.", `{}`, bad, ReasonJSONMissing)
	li("links_null", "links null.", `{"links": null}`, bad, ReasonJSONType)
	li("link_string", "An entry of links is a string.", `{"links": ["x"]}`, bad, ReasonJSONType)
	text := `"text": "` + strings.ReplaceAll(l.Text, "\n", `\n`) + `"`
	num := strings.Replace(lj, text, `"text": 1`, 1)
	li("link_text_number", "The text of a link is a number.", body(num), bad, ReasonJSONType)
	li(
		"link_identity_key_short", "The identity_key of a link has 30 bytes.",
		lr(k, k[:40]), bad, ReasonLength,
	)
	li(
		"link_missing_openpgp_signature", "A link without openpgp_signature.",
		lr(`, "openpgp_signature": "`+EncodeBase64(l.OpenPGPSignature)+`"`, ``),
		bad, ReasonJSONMissing,
	)
	li(
		"link_signature_padding", "The signature of a link with base64 padding.",
		lr(EncodeBase64(l.Signature), EncodeBase64(l.Signature)+"="), bad, ReasonTextForm,
	)
	li(
		"links_5",
		"Five links: at most 4. The instance checks the count with the body, before "+
			"§9.3, and answers malformed_object.",
		body(lj, lj, lj, lj, lj), mal, ReasonListLength,
	)
	li(
		"links_5_bad_entry",
		"Five links, the third with a number for its text. The instance checks the "+
			"count before the members of each link, and answers malformed_object.",
		body(lj, lj, num, lj, lj), mal, ReasonListLength,
	)
}

func descriptorFrom(d *InstanceDescriptor) descriptorFields {
	out := descriptorFields{
		d.Protocol, d.Host, d.Registration, d.Federation, d.MaxEnvelopeSize, d.PowBits,
		d.Notify, nil,
	}
	if d.Implementation != "" {
		out.Implementation = strp(d.Implementation)
	}
	return out
}

func sameDescriptor(a, b descriptorFields) bool {
	if (a.Implementation == nil) != (b.Implementation == nil) ||
		(a.Implementation != nil && *a.Implementation != *b.Implementation) {
		return false
	}
	a.Implementation, b.Implementation = nil, nil
	return a == b
}

func checkJSONBodies(t *testing.T, keys *vkeys) {
	var f jsonBodiesFile
	load(t, "json_bodies.json", &f)
	for _, v := range f.DescriptorValid {
		d, err := ParseInstanceDescriptor(v.bytes())
		if err != nil || !sameDescriptor(descriptorFrom(d), v.Descriptor) {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
	for _, v := range f.DescriptorInvalid {
		if _, err := ParseInstanceDescriptor(v.bytes()); ReasonOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
	for _, v := range f.IdentityValid {
		id, err := ParseIdentity(v.bytes(), must(ParseAddress(v.AskedFor)))
		if err != nil {
			t.Errorf("%s: %v", v.Name, err)
			continue
		}
		w := v.Identity
		ok := id.Address.String() == w.Address &&
			id.IdentityKey == keys.pub(t, w.IdentityKey) &&
			id.RecoveryKey == keys.pub(t, w.RecoveryKey) &&
			string(id.Endorsement.Marshal()) == string(w.Endorsement) &&
			len(id.Replacements) == len(w.Replacements) &&
			sameLinks(t, keys, id.Links, w.Links) &&
			sameDescriptor(descriptorFrom(id.Instance), w.Instance)
		for i := 0; ok && i < len(w.Replacements); i++ {
			ok = string(must(id.Replacements[i].Marshal())) == string(w.Replacements[i])
		}
		if !ok {
			t.Errorf("%s: result differs", v.Name)
		}
	}
	for _, v := range f.IdentityInvalid {
		_, err := ParseIdentity(v.bytes(), must(ParseAddress(v.AskedFor)))
		if ReasonOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
	for _, v := range f.LinksValid {
		links, err := ParseLinksRequest(v.bytes())
		if err != nil || !sameLinks(t, keys, links, v.Links) ||
			!bytes.Equal(must(LinksRequest(links)), v.bytes()) {
			t.Errorf("%s: %v", v.Name, err)
		}
	}
	for _, v := range f.LinksInvalid {
		_, err := ParseLinksRequest(v.bytes())
		if ReasonOf(err) != v.Reason || answerOf(err) != v.Answer {
			t.Errorf("%s: %v, want %s %s", v.Name, err, v.Answer, v.Reason)
		}
	}
}

// answerOf is the error code of SPEC.md §9.2 for a body that err refuses.
func answerOf(err error) string {
	switch {
	case errors.Is(err, ErrJSON):
		return "bad_request"
	case errors.Is(err, ErrMalformed):
		return "malformed_object"
	}
	return ""
}

func sameLinks(t *testing.T, keys *vkeys, got []Link, want []linkFields) bool {
	if len(got) != len(want) {
		return false
	}
	for i := range got {
		w := keys.linkFrom(t, want[i])
		g := &got[i]
		if !bytes.Equal(g.Text, w.Text) || g.IdentityKey != w.IdentityKey ||
			g.RecoveryKey != w.RecoveryKey || !bytes.Equal(g.Signature, w.Signature) ||
			!bytes.Equal(g.OpenPGPSignature, w.OpenPGPSignature) {
			return false
		}
	}
	return true
}

// linkJSON is a link as GET accounts carries it (SPEC.md §8.7).
func (g *gen) linkJSON(l linkFields) string {
	ik, rk := g.dsaPub(l.IdentityKey), g.dsaPub(l.RecoveryKey)
	return `{"text": "` + strings.ReplaceAll(l.Text, "\n", `\n`) +
		`", "identity_key": "` + EncodeBase64(ik[:]) +
		`", "recovery_key": "` + EncodeBase64(rk[:]) +
		`", "signature": "` + EncodeBase64(l.Signature) +
		`", "openpgp_signature": "` + EncodeBase64(l.OpenPGPSignature) + `"}`
}
