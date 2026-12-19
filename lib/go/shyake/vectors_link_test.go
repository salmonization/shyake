package shyake

import (
	"bytes"
	"errors"
	"os"
	"strings"
	"testing"
)

// The OpenPGP side of the link vectors: a fixed Ed25519 version 4 key made by
// GnuPG, and its detached signature over salmonLinkText (conformance/README.md).
const (
	openpgpDir       = "testdata/openpgp/"
	openpgpCreatedAt = t0 - 1200
)

type linkFields struct {
	Text             string `json:"text"`
	IdentityKey      string `json:"identity_key"`
	RecoveryKey      string `json:"recovery_key"`
	Signature        hexb   `json:"signature"`
	OpenPGPSignature hexb   `json:"openpgp_signature"`
}

type linkTextValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Address     string `json:"address"`
	Fingerprint hexb   `json:"fingerprint"`
	OpenPGP     hexb   `json:"openpgp"`
	Text        string `json:"text"`
}

type linkTextInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Text        string `json:"text"`
	Reason      string `json:"reason"`
}

type linkCheck struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Account     string          `json:"account"`
	Link        linkFields      `json:"link"`
	Fetched     fetchedIdentity `json:"fetched"`
	Reason      string          `json:"reason,omitempty"`
}

type linkStore struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	Account     string          `json:"account"`
	Link        linkFields      `json:"link"`
	Current     fetchedIdentity `json:"account_identity"`
	Reason      string          `json:"reason,omitempty"`
}

type openpgpVector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	PublicKey   hexb   `json:"public_key"`
	SecretKey   hexb   `json:"secret_key"`
	Fingerprint hexb   `json:"fingerprint"`
	CreatedAt   uint64 `json:"created_at"`
	Text        string `json:"text"`
	Signature   hexb   `json:"signature"`
	SignedAt    uint64 `json:"signed_at"`
}

type linkFile struct {
	fileHeader
	TextValid    []linkTextValid   `json:"text_valid"`
	TextInvalid  []linkTextInvalid `json:"text_invalid"`
	CheckValid   []linkCheck       `json:"check_valid"`
	CheckInvalid []linkCheck       `json:"check_invalid"`
	StoreValid   []linkStore       `json:"store_valid"`
	StoreInvalid []linkStore       `json:"store_invalid"`
	OpenPGP      []openpgpVector   `json:"openpgp"`
}

// openpgpFP is the fingerprint of the GnuPG test key.
var openpgpFP = must(DecodeHex(strings.ToLower("FF29A175064D5761402623D22F4C81BE457D8A04"), 20))

func linkTextOf(a string, fp Fingerprint, pgp []byte) []byte {
	return must((&LinkText{Address: addr(a), Fingerprint: fp, OpenPGP: pgp}).Marshal())
}

// link returns a link of the identity id and rec, signed by signer with the
// context label, over text.
func (g *gen) link(text []byte, id, rec, signer, label string, pgpSig []byte) linkFields {
	sig := must(g.det(signer).sign(label, text))
	if label == labelLink {
		sig = must(signLink(g.det(signer), text))
	}
	return linkFields{string(text), id, rec, sig[:], pgpSig}
}

func (g *gen) salmonLink() (linkFields, []byte) {
	text := linkTextOf(
		addrSalmon, FingerprintOf(g.dsaPub("salmon_identity"), g.dsaPub("salmon_recovery")),
		openpgpFP,
	)
	if !bytes.Equal(text, must(os.ReadFile(openpgpDir+"salmon_link.txt"))) {
		panic("link: the text GnuPG signed differs")
	}
	sig := must(os.ReadFile(openpgpDir + "salmon_link.sig"))
	const id, rec = "salmon_identity", "salmon_recovery"
	return g.link(text, id, rec, id, labelLink, sig), sig
}

func (g *gen) genLink() linkFile {
	f := linkFile{fileHeader: header(
		"link", "SPEC.md §8.7, §9.5.2, §9.5.12",
		"Links to OpenPGP keys. text_valid: address, fingerprint, and openpgp "+
			"encode to text, and text decodes to them. text_invalid: a strict "+
			"decoder rejects text. check_valid and check_invalid: checks 1 to 4 "+
			"of §8.7 on link, a link of account's identity fetched; the client "+
			"keeps the link, or ignores it for reason. store_valid and "+
			"store_invalid: the checks of §9.5.12 that an instance makes before "+
			"it stores link for account, whose identity and statements are "+
			"account_identity; it answers malformed_object for reason. Keys are "+
			"names from keys.json, signatures and fingerprints are hex. openpgp: a "+
			"GnuPG test key, version 4 Ed25519, and its detached signature over "+
			"text, as OpenPGP packets, for check 5 in clients.",
		generated+" openpgp was made once with GnuPG, as conformance/README.md says.",
	)}
	const (
		a, b, c    = "salmon_identity", "salmon_identity_2", "salmon_identity_3"
		ra, rb, rc = "salmon_recovery", "salmon_recovery_2", "salmon_recovery_3"
		atB, atC   = t0 + 40*day, t0 + 50*day
	)
	fpOf := func(id, rec string) Fingerprint {
		return FingerprintOf(g.dsaPub(id), g.dsaPub(rec))
	}
	fpA, fpB := fpOf(a, ra), fpOf(b, rb)
	v6 := testSeed("openpgp v6 fingerprint", 32)
	long := strings.Repeat("s", 32) + "@" + strings.Repeat("x", 63) + "." +
		strings.Repeat("y", 63) + "." + strings.Repeat("z", 63) + "." +
		strings.Repeat("e", 23) + ".coffee"
	for _, v := range []struct {
		name, desc, address string
		fp                  Fingerprint
		pgp                 []byte
	}{
		{"v4", "A version 4 OpenPGP key: 40 hex digits.", addrSalmon, fpA, openpgpFP},
		{"v6", "A version 6 OpenPGP key: 64 hex digits.", addrFlat, fpB, v6},
		{"long_address", "An address of 255 bytes.", long, fpA, openpgpFP},
	} {
		f.TextValid = append(f.TextValid, linkTextValid{
			v.name, v.desc, v.address, v.fp[:], v.pgp,
			string(linkTextOf(v.address, v.fp, v.pgp)),
		})
	}
	good := string(linkTextOf(addrSalmon, fpA, openpgpFP))
	lines := strings.SplitAfter(good, "\n")
	edit := func(old, new string) string {
		if !strings.Contains(good, old) {
			panic("link text: " + old)
		}
		return strings.Replace(good, old, new, 1)
	}
	fpHex, pgpHex := EncodeHex(fpA[:]), strings.ToUpper(EncodeHex(openpgpFP))
	for _, v := range []struct{ name, desc, text string }{
		{"title_other", "The first line ends with LINKS.", edit("Y LINK\n", "Y LINKS\n")},
		{
			"title_lowercase", "An earlier draft's first line: Shyake identity link.",
			edit(linkTitle, "Shyake identity link"),
		},
		{"title_missing", "The first line is left out.", strings.Join(lines[1:], "")},
		{
			"line_missing", "The openpgp line is left out: three lines.",
			strings.Join(lines[:3], ""),
		},
		{"line_extra", "A fifth line, comment: x.", good + "comment: x\n"},
		{"line_extra_no_lf", "A fifth line, comment: x, without LF.", good + "comment: x"},
		{"blank_line", "An empty fifth line.", good + "\n"},
		{"no_final_lf", "The last line has no LF.", strings.TrimSuffix(good, "\n")},
		{"crlf", "Every line ends with CR LF.", strings.ReplaceAll(good, "\n", "\r\n")},
		{
			"trailing_space", "The address line ends with a space.",
			edit(addrSalmon+"\n", addrSalmon+" \n"),
		},
		{"no_space", "No space after address:.", edit("address: ", "address:")},
		{
			"lines_swapped", "The fingerprint line comes before the address line.",
			lines[0] + lines[2] + lines[1] + lines[3],
		},
		{"name_uppercase", "Address: instead of address:.", edit("address: ", "Address: ")},
		{
			"fingerprint_uppercase", "The fingerprint in uppercase hex.",
			edit(fpHex, strings.ToUpper(fpHex)),
		},
		{"fingerprint_63", "A fingerprint of 63 hex digits.", edit(fpHex, fpHex[:63])},
		{"fingerprint_65", "A fingerprint of 65 hex digits.", edit(fpHex, fpHex+"0")},
		{
			"openpgp_lowercase", "The OpenPGP fingerprint in lowercase hex.",
			edit(pgpHex, strings.ToLower(pgpHex)),
		},
		{"openpgp_39", "An OpenPGP fingerprint of 39 digits.", edit(pgpHex, pgpHex[:39])},
		{
			"openpgp_48", "An OpenPGP fingerprint of 48 hex digits, neither v4 nor v6.",
			edit(pgpHex, pgpHex+"00000000"),
		},
		{"openpgp_not_hex", "An OpenPGP fingerprint with G.", edit(pgpHex, "G"+pgpHex[1:])},
		{
			"address_noncanonical", "The address Salmon@eee.coffee.",
			edit(addrSalmon, "Salmon@eee.coffee"),
		},
		{
			"address_port_443", "The address salmon@eee.coffee:443.",
			edit(addrSalmon, "salmon@eee.coffee:443"),
		},
	} {
		f.TextInvalid = append(
			f.TextInvalid, linkTextInvalid{v.name, v.desc, v.text, ReasonLinkText},
		)
	}

	salmon, pgpSig := g.salmonLink()
	sign := func(id, rec, signer, label string) linkFields {
		text := linkTextOf(addrSalmon, fpOf(id, rec), openpgpFP)
		return g.link(text, id, rec, signer, label, pgpSig)
	}
	ab := g.statement(ra, addrSalmon, a, ra, b, rb, atB)
	bc := g.statement(rb, addrSalmon, b, rb, c, rc, atC)
	cv := func(name, desc string, l linkFields, fetched fetchedIdentity) {
		f.CheckValid = append(
			f.CheckValid, linkCheck{name, desc, addrSalmon, l, fetched, ""},
		)
	}
	cv(
		"current", "A link to the fetched identity, with the GnuPG signature of openpgp.",
		salmon, fetchedJSON(a, ra),
	)
	cv(
		"one_replacement", "A link to the identity before one replacement.",
		salmon, fetchedJSON(b, rb, ab),
	)
	cv(
		"two_replacements", "A link to the identity before two replacements.",
		salmon, fetchedJSON(c, rc, ab, bc),
	)
	cv(
		"middle_of_chain", "A link to the identity between two replacements.",
		sign(b, rb, b, labelLink), fetchedJSON(c, rc, ab, bc),
	)
	ci := func(name, desc string, l linkFields, fetched fetchedIdentity, reason string) {
		f.CheckInvalid = append(
			f.CheckInvalid, linkCheck{name, desc, addrSalmon, l, fetched, reason},
		)
	}
	bad := salmon
	bad.Text = edit(linkTitle, "Shyake identity link")
	ci(
		"text", "The first line of an earlier draft (check 1).", bad, fetchedJSON(a, ra),
		LinkBadText,
	)
	other := g.link(
		linkTextOf(addrFlat, fpA, openpgpFP), a, ra, a, labelLink, pgpSig,
	)
	ci(
		"address_other", "The text names "+addrFlat+", not the account (check 1).",
		other, fetchedJSON(a, ra), LinkAddress,
	)
	mixed := sign(a, ra, a, labelLink)
	mixed.RecoveryKey = rb
	ci(
		"fingerprint_other",
		"recovery_key is salmon_recovery_2: the keys do not give the text's fingerprint "+
			"(check 2).",
		mixed, fetchedJSON(a, ra), LinkFingerprint,
	)
	ci(
		"request_context", "Signed with the context shyake/v1/request (check 3).",
		sign(a, ra, a, labelRequest), fetchedJSON(a, ra), LinkSignature,
	)
	ci(
		"recovery_key", "Signed by the recovery key, not the identity key (check 3).",
		sign(a, ra, ra, labelLink), fetchedJSON(a, ra), LinkSignature,
	)
	changed := salmon
	changed.Signature = flip(salmon.Signature, 0)
	ci(
		"signature_flipped", "One bit of the signature flipped (check 3).",
		changed, fetchedJSON(a, ra), LinkSignature,
	)
	const fwID = "flat_white_identity"
	ci(
		"not_in_chain",
		"A link to flat_white_identity and flat_white_recovery, which no statement "+
			"of salmon leads from (check 4).",
		sign(fwID, "flat_white_recovery", fwID, labelLink),
		fetchedJSON(c, rc, ab, bc), LinkChain,
	)
	ci(
		"chain_start_missing",
		"A link to the first identity, and only the second statement: nothing "+
			"leads from it (check 4).",
		salmon, fetchedJSON(c, rc, bc), LinkChain,
	)
	ci(
		"chain_reversed",
		"A link to the third identity, and the statements lead to it, not from it "+
			"(check 4).",
		sign(c, rc, c, labelLink), fetchedJSON(a, ra, ab, bc), LinkChain,
	)

	sv := func(name, desc string, l linkFields, acct fetchedIdentity) {
		f.StoreValid = append(f.StoreValid, linkStore{name, desc, addrSalmon, l, acct, ""})
	}
	si := func(name, desc string, l linkFields, acct fetchedIdentity, reason string) {
		f.StoreInvalid = append(
			f.StoreInvalid, linkStore{name, desc, addrSalmon, l, acct, reason},
		)
	}
	sv("current", "A link to the account's current identity.", salmon, fetchedJSON(a, ra))
	sv(
		"old_fingerprint", "A link to the old_fingerprint of the first statement.",
		salmon, fetchedJSON(c, rc, ab, bc),
	)
	sv(
		"openpgp_8192",
		"An OpenPGP signature of 8192 zero bytes: the instance does not verify it.",
		withPGP(salmon, make([]byte, MaxOpenPGPSignatureLen)), fetchedJSON(a, ra),
	)
	si(
		"unknown_identity",
		"A link to salmon_identity_2, which is neither current nor an old_fingerprint.",
		sign(b, rb, b, labelLink), fetchedJSON(a, ra), LinkNotAccount,
	)
	si(
		"openpgp_empty", "An empty OpenPGP signature.",
		withPGP(salmon, []byte{}), fetchedJSON(a, ra), LinkOpenPGPSigLength,
	)
	si(
		"openpgp_8193", "An OpenPGP signature of 8193 bytes.",
		withPGP(salmon, make([]byte, MaxOpenPGPSignatureLen+1)), fetchedJSON(a, ra),
		LinkOpenPGPSigLength,
	)
	si("text", "The first line of an earlier draft.", bad, fetchedJSON(a, ra), LinkBadText)
	si("address_other", "Another account's address.", other, fetchedJSON(a, ra), LinkAddress)
	si(
		"fingerprint_other", "The keys do not give the text's fingerprint.",
		mixed, fetchedJSON(a, ra), LinkFingerprint,
	)
	si(
		"request_context", "Signed with the context shyake/v1/request.",
		sign(a, ra, a, labelRequest), fetchedJSON(a, ra), LinkSignature,
	)

	f.OpenPGP = []openpgpVector{{
		"salmon", "The GnuPG key of the link in check_valid current, and its signature.",
		must(os.ReadFile(openpgpDir + "salmon.pub.gpg")),
		must(os.ReadFile(openpgpDir + "salmon.sec.gpg")),
		openpgpFP, openpgpCreatedAt, salmon.Text, pgpSig, t0,
	}}
	return f
}

func withPGP(l linkFields, sig []byte) linkFields {
	l.OpenPGPSignature = sig
	return l
}

func (k *vkeys) linkFrom(t *testing.T, l linkFields) *Link {
	return &Link{
		[]byte(l.Text), k.pub(t, l.IdentityKey), k.pub(t, l.RecoveryKey),
		l.Signature, l.OpenPGPSignature,
	}
}

func (k *vkeys) identityFrom(t *testing.T, account string, v fetchedIdentity) *Identity {
	id := &Identity{
		Address:     must(ParseAddress(account)),
		IdentityKey: k.pub(t, v.IdentityKey), RecoveryKey: k.pub(t, v.RecoveryKey),
	}
	for _, b := range v.Replacements {
		id.Replacements = append(id.Replacements, must(ParseReplacementStatement(b)))
	}
	return id
}

func linkReason(err error) string {
	var le *LinkError
	if errors.As(err, &le) && errors.Is(err, ErrLink) {
		return le.Reason
	}
	if err != nil {
		return err.Error()
	}
	return ""
}

func checkLink(t *testing.T, keys *vkeys) {
	var f linkFile
	load(t, "link.json", &f)
	for _, v := range f.TextValid {
		lt := LinkText{must(ParseAddress(v.Address)), Fingerprint(v.Fingerprint), v.OpenPGP}
		enc, err := lt.Marshal()
		got, err2 := ParseLinkText([]byte(v.Text))
		if err != nil || err2 != nil || string(enc) != v.Text ||
			got.Address != lt.Address ||
			got.Fingerprint != lt.Fingerprint || !bytes.Equal(got.OpenPGP, lt.OpenPGP) {
			t.Errorf("%s: %v %v", v.Name, err, err2)
		}
	}
	for _, v := range f.TextInvalid {
		if _, err := ParseLinkText([]byte(v.Text)); ReasonOf(err) != v.Reason {
			t.Errorf("%s: %v, want %s", v.Name, err, v.Reason)
		}
	}
	for _, list := range [][]linkCheck{f.CheckValid, f.CheckInvalid} {
		for _, v := range list {
			acct := must(ParseAddress(v.Account))
			l := keys.linkFrom(t, v.Link)
			_, err := CheckLink(acct, l, keys.identityFrom(t, v.Account, v.Fetched))
			if got := linkReason(err); got != v.Reason {
				t.Errorf("check %s: %q, want %q", v.Name, got, v.Reason)
			}
		}
	}
	for _, list := range [][]linkStore{f.StoreValid, f.StoreInvalid} {
		for _, v := range list {
			acct := must(ParseAddress(v.Account))
			id := keys.identityFrom(t, v.Account, v.Current)
			l := keys.linkFrom(t, v.Link)
			err := CheckLinkToStore(acct, l, id.Fingerprint(), id.Replacements)
			if got := linkReason(err); got != v.Reason {
				t.Errorf("store %s: %q, want %q", v.Name, got, v.Reason)
			}
		}
	}
	if len(f.OpenPGP) != 1 || f.OpenPGP[0].Text != f.CheckValid[0].Link.Text {
		t.Error("openpgp: the signed text is not the link of check_valid current")
	}
}
