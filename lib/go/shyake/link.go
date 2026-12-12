package shyake

import (
	"bytes"
	"errors"
	"strings"
)

// Limits of SPEC.md §8.7 and §9.5.2.
const (
	MaxLinks               = 4
	MaxOpenPGPSignatureLen = 8192
)

const linkTitle = "Shyake identity link"

// LinkText is what a link to an OpenPGP key names (SPEC.md §8.7). OpenPGP is
// the fingerprint of the OpenPGP primary key: 20 bytes for a version 4 key,
// 32 for a version 6 key.
type LinkText struct {
	Address     Address
	Fingerprint Fingerprint
	OpenPGP     []byte
}

// Marshal returns the link text (SPEC.md §8.7).
func (t *LinkText) Marshal() ([]byte, error) {
	if t.Address.IsZero() || (len(t.OpenPGP) != 20 && len(t.OpenPGP) != 32) {
		return nil, ErrInvalid
	}
	return []byte(linkTitle + "\naddress: " + t.Address.String() +
		"\nfingerprint: " + EncodeHex(t.Fingerprint[:]) +
		"\nopenpgp: " + strings.ToUpper(EncodeHex(t.OpenPGP)) + "\n"), nil
}

// ParseLinkText decodes a link text strictly (SPEC.md §8.7): exactly four
// lines, each ending with LF, a canonical address, the fingerprint in
// lowercase hex, and the OpenPGP fingerprint in 40 or 64 uppercase hex digits.
// Every failure is a MalformedError with ReasonLinkText.
func ParseLinkText(b []byte) (*LinkText, error) {
	bad := malformed(ReasonLinkText, "text")
	lines := strings.Split(string(b), "\n")
	if len(lines) != 5 || lines[0] != linkTitle || lines[4] != "" {
		return nil, bad
	}
	a, ok1 := strings.CutPrefix(lines[1], "address: ")
	fp, ok2 := strings.CutPrefix(lines[2], "fingerprint: ")
	pgp, ok3 := strings.CutPrefix(lines[3], "openpgp: ")
	if !ok1 || !ok2 || !ok3 || (len(pgp) != 40 && len(pgp) != 64) ||
		strings.ToUpper(pgp) != pgp {
		return nil, bad
	}
	t := &LinkText{}
	var err error
	if t.Address, err = ParseAddress(a); err != nil {
		return nil, bad
	}
	fpb, err := DecodeHex(fp, len(Fingerprint{}))
	if err != nil {
		return nil, bad
	}
	t.Fingerprint = Fingerprint(fpb)
	if t.OpenPGP, err = DecodeHex(strings.ToLower(pgp), len(pgp)/2); err != nil {
		return nil, bad
	}
	return t, nil
}

// SignLink signs a link text with the identity key k (SPEC.md §8.7).
func SignLink(k *SigningKey, text []byte) (Signature, error) { return signLink(k, text) }

func signLink(s signer, text []byte) (Signature, error) {
	if _, err := ParseLinkText(text); err != nil {
		return Signature{}, err
	}
	return s.sign(labelLink, text)
}

// VerifyLinkSignature checks the identity key signature of a link (SPEC.md
// §8.7 check 3).
func VerifyLinkSignature(pub DSAPublicKey, text, sig []byte) error {
	if len(sig) != DSASignatureSize {
		return ErrSignature
	}
	if !verifySignature(&pub, labelLink, text, (*Signature)(sig)) {
		return ErrSignature
	}
	return nil
}

// Link is a link to an OpenPGP key, as GET accounts carries it (SPEC.md
// §8.7). It is not trusted until CheckLink passes.
type Link struct {
	Text             []byte
	IdentityKey      DSAPublicKey
	RecoveryKey      DSAPublicKey
	Signature        []byte
	OpenPGPSignature []byte
}

// ErrLink matches every LinkError.
var ErrLink = errors.New("shyake: link fails its checks")

// Reasons of a LinkError. conformance/README.md uses the same names.
const (
	LinkBadText          = "link_text"
	LinkAddress          = "address_mismatch"
	LinkFingerprint      = "fingerprint_mismatch"
	LinkSignature        = "signature_invalid"
	LinkChain            = "chain_invalid"
	LinkNotAccount       = "not_account_identity"
	LinkOpenPGPSigLength = "openpgp_signature_length"
)

// LinkError is a link that fails a check of SPEC.md §8.7 or §9.5.12. Reason
// is one of the Link constants.
type LinkError struct{ Reason string }

func (e *LinkError) Error() string { return "shyake: link fails its checks: " + e.Reason }

// Is makes every LinkError match ErrLink.
func (e *LinkError) Is(target error) bool { return target == ErrLink }

// checkLinkText runs checks 1 to 3 of SPEC.md §8.7.
func checkLinkText(account Address, l *Link) (*LinkText, error) {
	t, err := ParseLinkText(l.Text)
	if err != nil {
		return nil, &LinkError{LinkBadText}
	}
	if t.Address != account {
		return nil, &LinkError{LinkAddress}
	}
	if FingerprintOf(l.IdentityKey, l.RecoveryKey) != t.Fingerprint {
		return nil, &LinkError{LinkFingerprint}
	}
	if VerifyLinkSignature(l.IdentityKey, l.Text, l.Signature) != nil {
		return nil, &LinkError{LinkSignature}
	}
	return t, nil
}

// CheckLink runs checks 1 to 4 of SPEC.md §8.7 on a link of the account's
// fetched identity, and returns its text when they pass. A client ignores a
// link that fails, and runs check 5, the OpenPGP signature, itself. fetched
// must be the identity of account.
func CheckLink(account Address, l *Link, fetched *Identity) (*LinkText, error) {
	if fetched.Address != account {
		return nil, ErrInvalid
	}
	t, err := checkLinkText(account, l)
	if err != nil {
		return nil, err
	}
	if t.Fingerprint == fetched.Fingerprint() {
		return t, nil
	}
	pinned := Contact{Address: account, IdentityKey: l.IdentityKey, RecoveryKey: l.RecoveryKey}
	if _, err := replacementChain(&pinned, fetched); err != nil {
		return nil, &LinkError{LinkChain}
	}
	return t, nil
}

// CheckLinkToStore runs the checks of SPEC.md §9.5.12 that an instance makes
// on a link before it stores it for account: checks 1 to 3 of §8.7, a
// fingerprint that is current or the old_fingerprint of one of statements,
// and an OpenPGP signature of 1 to 8192 bytes. An instance answers
// malformed_object when it fails.
func CheckLinkToStore(
	account Address, l *Link, current Fingerprint, statements []*ReplacementStatement,
) error {
	t, err := checkLinkText(account, l)
	if err != nil {
		return err
	}
	known := t.Fingerprint == current
	for _, st := range statements {
		known = known || st.OldFingerprint == t.Fingerprint
	}
	if !known {
		return &LinkError{LinkNotAccount}
	}
	if len(l.OpenPGPSignature) < 1 || len(l.OpenPGPSignature) > MaxOpenPGPSignatureLen {
		return &LinkError{LinkOpenPGPSigLength}
	}
	return nil
}

func linksFromJSON(v jsonValue, name string) ([]Link, error) {
	list, err := v.requireKind(name, jsonArray)
	if err != nil {
		return nil, err
	}
	if len(list.array) > MaxLinks {
		return nil, malformed(ReasonListLength, name)
	}
	links := make([]Link, 0, len(list.array))
	for _, item := range list.array {
		if item.kind != jsonObject {
			return nil, jsonError(ReasonJSONType, name)
		}
		var l Link
		text, err := item.str("text")
		if err != nil {
			return nil, err
		}
		l.Text = []byte(text)
		if l.IdentityKey, err = item.dsaKey("identity_key"); err != nil {
			return nil, err
		}
		if l.RecoveryKey, err = item.dsaKey("recovery_key"); err != nil {
			return nil, err
		}
		if l.Signature, err = item.binary("signature"); err != nil {
			return nil, err
		}
		if l.OpenPGPSignature, err = item.binary("openpgp_signature"); err != nil {
			return nil, err
		}
		links = append(links, l)
	}
	return links, nil
}

// ParseLinksRequest parses the body of PUT accounts/<address>/links by the
// JSON rules of SPEC.md §9.1 and §9.5.12. The instance then checks each link
// with CheckLinkToStore.
func ParseLinksRequest(body []byte) ([]Link, error) {
	v, err := parseJSONObject(body)
	if err != nil {
		return nil, err
	}
	return linksFromJSON(v, "links")
}

// LinksRequest returns the body of PUT accounts/<address>/links (SPEC.md
// §9.5.12). It refuses more than MaxLinks links, a text that ParseLinkText
// rejects, a signature of the wrong size, and an OpenPGP signature outside 1
// to 8192 bytes.
func LinksRequest(links []Link) ([]byte, error) {
	if len(links) > MaxLinks {
		return nil, ErrInvalid
	}
	var b bytes.Buffer
	b.WriteString(`{"links": [`)
	for i := range links {
		l := &links[i]
		_, err := ParseLinkText(l.Text)
		n := len(l.OpenPGPSignature)
		if err != nil || len(l.Signature) != DSASignatureSize || n < 1 ||
			n > MaxOpenPGPSignatureLen {
			return nil, ErrInvalid
		}
		if i > 0 {
			b.WriteString(", ")
		}
		b.WriteString(`{"text": "` + strings.ReplaceAll(string(l.Text), "\n", `\n`) +
			`", "identity_key": "` + EncodeBase64(l.IdentityKey[:]) +
			`", "recovery_key": "` + EncodeBase64(l.RecoveryKey[:]) +
			`", "signature": "` + EncodeBase64(l.Signature) +
			`", "openpgp_signature": "` + EncodeBase64(l.OpenPGPSignature) + `"}`)
	}
	b.WriteString("]}")
	return b.Bytes(), nil
}
