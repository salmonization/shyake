package shyake

import (
	"bytes"
	"errors"
	"strings"
	"testing"
)

func TestLinkSignAndRequest(t *testing.T) {
	id := SigningKeyFromSeed([DSASeedSize]byte(testSeed("link identity", DSASeedSize)))
	rec := SigningKeyFromSeed([DSASeedSize]byte(testSeed("link recovery", DSASeedSize)))
	acct := addr(addrSalmon)
	fp := FingerprintOf(id.PublicKey(), rec.PublicKey())
	text := must((&LinkText{Address: acct, Fingerprint: fp, OpenPGP: openpgpFP}).Marshal())
	sig := must(SignLink(id, text))
	l := Link{text, id.PublicKey(), rec.PublicKey(), sig[:], []byte{0xc2, 0x01}}
	fetched := &Identity{Address: acct, IdentityKey: l.IdentityKey, RecoveryKey: l.RecoveryKey}
	if got, err := CheckLink(acct, &l, fetched); err != nil || got.Address != acct {
		t.Fatalf("check: %v", err)
	}
	if err := CheckLinkToStore(acct, &l, fp, nil); err != nil {
		t.Fatalf("store: %v", err)
	}
	if _, err := CheckLink(addr(addrFlat), &l, fetched); !errors.Is(err, ErrInvalid) {
		t.Fatalf("identity of another account: %v", err)
	}
	body := must(LinksRequest([]Link{l, l}))
	back, err := ParseLinksRequest(body)
	got := back[len(back)-1]
	if err != nil || len(back) != 2 || !bytes.Equal(got.Text, text) ||
		got.IdentityKey != l.IdentityKey || !bytes.Equal(got.Signature, l.Signature) ||
		!bytes.Equal(got.OpenPGPSignature, l.OpenPGPSignature) {
		t.Fatalf("round trip: %v", err)
	}
	if empty := must(LinksRequest(nil)); string(empty) != `{"links": []}` {
		t.Fatalf("no links: %s", empty)
	}
	one := string(must(LinksRequest([]Link{l})))
	one = strings.TrimSuffix(strings.TrimPrefix(one, `{"links": [`), "]}")
	body5 := `{"links": [` + strings.Repeat(one+", ", 4) + one + "]}"
	if _, err := ParseLinksRequest([]byte(body5)); ReasonOf(err) != ReasonListLength {
		t.Fatalf("five links: %v", err)
	}
	if _, err := SignLink(id, append(bytes.Clone(text), 'x')); ReasonOf(err) != ReasonLinkText {
		t.Fatalf("signed a bad text: %v", err)
	}
	for name, bad := range map[string]func(*Link){
		"text":      func(x *Link) { x.Text = []byte("x") },
		"signature": func(x *Link) { x.Signature = x.Signature[1:] },
		"openpgp":   func(x *Link) { x.OpenPGPSignature = nil },
		"openpgp 8193": func(x *Link) {
			x.OpenPGPSignature = make([]byte, MaxOpenPGPSignatureLen+1)
		},
	} {
		x := l
		bad(&x)
		if _, err := LinksRequest([]Link{x}); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
	if _, err := LinksRequest([]Link{l, l, l, l, l}); !errors.Is(err, ErrInvalid) {
		t.Errorf("five links: %v", err)
	}
}

func TestLinkTextMarshalRefuses(t *testing.T) {
	for name, lt := range map[string]LinkText{
		"no address": {OpenPGP: openpgpFP},
		"openpgp 21": {Address: addr(addrSalmon), OpenPGP: make([]byte, 21)},
	} {
		if _, err := lt.Marshal(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}
