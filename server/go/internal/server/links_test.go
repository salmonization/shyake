package server

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"sync"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/store"
)

// linkFor is a link from addr to an OpenPGP key, made with the identity id
// and rec, with an OpenPGP signature of pgp bytes. The instance does not
// verify OpenPGP signatures (SPEC.md §9.5.12).
func linkFor(
	t testing.TB, addr shyake.Address, id, rec *shyake.SigningKey, pgp int,
) shyake.Link {
	t.Helper()
	idPub, recPub := id.PublicKey(), rec.PublicKey()
	lt := shyake.LinkText{
		Address: addr, Fingerprint: shyake.FingerprintOf(idPub, recPub),
		OpenPGP: bytes.Repeat([]byte{0xab}, 20),
	}
	text, err := lt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := shyake.SignLink(id, text)
	if err != nil {
		t.Fatal(err)
	}
	return shyake.Link{
		Text: text, IdentityKey: idPub, RecoveryKey: recPub, Signature: sig[:],
		OpenPGPSignature: bytes.Repeat([]byte{byte(pgp)}, pgp),
	}
}

func (a *account) link(t testing.TB, pgp int) shyake.Link {
	t.Helper()
	return linkFor(t, a.addr, a.identity, a.recovery, pgp)
}

func toJSON(l *shyake.Link) linkJSON {
	return linkJSON{
		Text:             string(l.Text),
		IdentityKey:      shyake.EncodeBase64(l.IdentityKey[:]),
		RecoveryKey:      shyake.EncodeBase64(l.RecoveryKey[:]),
		Signature:        shyake.EncodeBase64(l.Signature),
		OpenPGPSignature: shyake.EncodeBase64(l.OpenPGPSignature),
	}
}

// linksBody is the body of PUT accounts/<address>/links. Unlike
// shyake.LinksRequest, it encodes links that the instance must refuse.
func linksBody(t testing.TB, links ...shyake.Link) []byte {
	t.Helper()
	list := make([]linkJSON, len(links))
	for i := range links {
		list[i] = toJSON(&links[i])
	}
	b, err := json.Marshal(map[string][]linkJSON{"links": list})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func linksTarget(a *account) string { return "accounts/" + a.addr.String() + "/links" }

func (in *testInstance) putLinks(t *testing.T, a *account, body []byte) *answer {
	t.Helper()
	return in.signed(t, http.MethodPut, linksTarget(a), a, shyake.KeyIdentity, "", body)
}

func (in *testInstance) links(t *testing.T, a *account) []linkJSON {
	t.Helper()
	ans := in.do(t, http.MethodGet, "accounts/"+a.addr.String(), nil, nil)
	if ans.status != http.StatusOK {
		t.Fatalf("GET accounts: %d %s", ans.status, ans.body)
	}
	if _, err := shyake.ParseIdentity(ans.body, a.addr); err != nil {
		t.Fatalf("identity answer: %v", err)
	}
	var got identityAnswer
	if err := json.Unmarshal(ans.body, &got); err != nil {
		t.Fatal(err)
	}
	if got.Links == nil {
		t.Fatalf("links missing: %s", ans.body)
	}
	return got.Links
}

func sameLinks(t *testing.T, got []linkJSON, want ...shyake.Link) {
	t.Helper()
	if len(got) != len(want) {
		t.Fatalf("%d links, want %d", len(got), len(want))
	}
	for i := range want {
		if got[i] != toJSON(&want[i]) {
			t.Fatalf("link %d differs", i)
		}
	}
}

type linksVector struct {
	Name   string `json:"name"`
	Body   string `json:"body"`
	Answer string `json:"answer"`
}

func linksVectors(t *testing.T) (valid, invalid []linksVector) {
	t.Helper()
	raw, err := os.ReadFile("../../../../conformance/vectors/json_bodies.json")
	if err != nil {
		t.Fatal(err)
	}
	var f struct {
		Valid   []linksVector `json:"links_request_valid"`
		Invalid []linksVector `json:"links_request_invalid"`
	}
	if err := json.Unmarshal(raw, &f); err != nil {
		t.Fatal(err)
	}
	if len(f.Valid) == 0 || len(f.Invalid) == 0 {
		t.Fatal("no links vectors")
	}
	return f.Valid, f.Invalid
}

// SPEC.md §9.1, §9.5.12: the body is checked before the request
// authentication, and the links themselves after it. The vectors' links are
// for another account, so every valid one but the empty list fails the link
// checks.
func TestLinksRequestVectors(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	valid, invalid := linksVectors(t)
	for _, v := range valid {
		t.Run(v.Name, func(t *testing.T) {
			body := []byte(v.Body)
			ans := in.do(t, http.MethodPut, linksTarget(a), nil, body)
			if ans.status != http.StatusUnauthorized || ans.code() != "auth_failed" {
				t.Fatalf("unsigned: %d %s", ans.status, ans.body)
			}
			want, code := http.StatusBadRequest, "malformed_object"
			if v.Name == "empty" {
				want, code = http.StatusOK, ""
			}
			ans = in.putLinks(t, a, body)
			if ans.status != want || ans.code() != code {
				t.Fatalf("signed: %d %s", ans.status, ans.body)
			}
		})
	}
	for _, v := range invalid {
		t.Run(v.Name, func(t *testing.T) {
			body := []byte(v.Body)
			ans := in.do(t, http.MethodPut, linksTarget(a), nil, body)
			if ans.status != http.StatusBadRequest || ans.code() != v.Answer {
				t.Fatalf("unsigned: %d %s, want %s", ans.status, ans.body, v.Answer)
			}
			ans = in.putLinks(t, a, body)
			if ans.status != http.StatusBadRequest || ans.code() != v.Answer {
				t.Fatalf("signed: %d %s, want %s", ans.status, ans.body, v.Answer)
			}
		})
	}
}

// SPEC.md §9.5.12: the count comes before the members of each link, so 5
// links answer malformed_object even when one breaks §9.1.
func TestLinksFiveWithBadEntry(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	l := a.link(t, 1)
	body := linksBody(t, l, l, l, l, l)
	body = bytes.Replace(body, []byte(`"text":"`), []byte(`"text":1,"x":"`), 1)
	ans := in.do(t, http.MethodPut, linksTarget(a), nil, body)
	if ans.code() != "malformed_object" {
		t.Fatalf("unsigned: %d %s", ans.status, ans.body)
	}
	if ans := in.putLinks(t, a, body); ans.code() != "malformed_object" {
		t.Fatalf("signed: %d %s", ans.status, ans.body)
	}
	if ans := in.putLinks(t, a, body[:len(body)-2]); ans.code() != "bad_request" {
		t.Fatalf("not JSON: %d %s", ans.status, ans.body)
	}
}

// SPEC.md §9.5.12, §9.5.2: PUT replaces the whole list, GET answers it in
// the stored order, and an empty list removes every link.
func TestLinksStoredAndAnswered(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	sameLinks(t, in.links(t, a))
	four := []shyake.Link{a.link(t, 4), a.link(t, 1), a.link(t, 8192), a.link(t, 2)}
	if ans := in.putLinks(t, a, linksBody(t, four...)); ans.status != http.StatusOK {
		t.Fatalf("four links: %d %s", ans.status, ans.body)
	}
	if ans := in.putLinks(t, a, linksBody(t, four...)); string(ans.body) != "{}" {
		t.Fatalf("answer: %d %s", ans.status, ans.body)
	}
	sameLinks(t, in.links(t, a), four...)
	if ans := in.putLinks(t, a, linksBody(t, four[2])); ans.status != http.StatusOK {
		t.Fatalf("one link: %d %s", ans.status, ans.body)
	}
	sameLinks(t, in.links(t, a), four[2])
	if ans := in.putLinks(t, a, []byte(`{"links": []}`)); ans.status != http.StatusOK {
		t.Fatalf("no links: %d %s", ans.status, ans.body)
	}
	sameLinks(t, in.links(t, a))
}

// SPEC.md §9.5.12 checks 1 to 3, and §9.3. A refused request leaves the
// stored links as they were.
func TestLinkChecks(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	b := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	in.mustRegister(t, b)
	kept := a.link(t, 1)
	if ans := in.putLinks(t, a, linksBody(t, kept)); ans.status != http.StatusOK {
		t.Fatalf("first link: %d %s", ans.status, ans.body)
	}
	stranger := newAccount(t, in.host, "")
	badSig := a.link(t, 1)
	badSig.Signature[10] ^= 1
	otherKeys := a.link(t, 1)
	otherKeys.IdentityKey = b.identity.PublicKey()
	longText := a.link(t, 1)
	longText.Text = append(longText.Text, '\n')
	cases := []struct {
		name string
		link shyake.Link
	}{
		{"address of another account", linkFor(t, b.addr, a.identity, a.recovery, 1)},
		{"keys that are not the text's fingerprint", otherKeys},
		{"signature invalid", badSig},
		{"identity the account never had", linkFor(
			t, a.addr, stranger.identity, stranger.recovery, 1,
		)},
		{"openpgp_signature empty", a.link(t, 0)},
		{"openpgp_signature of 8193 bytes", a.link(t, 8193)},
		{"text malformed", longText},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			body := linksBody(t, a.link(t, 3), tc.link)
			ans := in.putLinks(t, a, body)
			if ans.status != http.StatusBadRequest || ans.code() != "malformed_object" {
				t.Fatalf("%d %s", ans.status, ans.body)
			}
			sameLinks(t, in.links(t, a), kept)
		})
	}
	t.Run("signed by another account", func(t *testing.T) {
		body := linksBody(t, a.link(t, 1))
		ans := in.signed(t, http.MethodPut, linksTarget(a), b, shyake.KeyIdentity, "", body)
		if ans.status != http.StatusUnauthorized || ans.code() != "auth_failed" {
			t.Fatalf("%d %s", ans.status, ans.body)
		}
		sameLinks(t, in.links(t, a), kept)
	})
	t.Run("recovery key", func(t *testing.T) {
		body := linksBody(t, a.link(t, 1))
		ans := in.signed(t, http.MethodPut, linksTarget(a), a, shyake.KeyRecovery, "", body)
		if ans.status != http.StatusUnauthorized || ans.code() != "auth_failed" {
			t.Fatalf("%d %s", ans.status, ans.body)
		}
	})
}

// SPEC.md §9.1: the body limit of this endpoint is 131072 bytes, and 65536
// for the others.
func TestLinksBodyLimit(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	padded := func(n int) []byte {
		head := `{"links": []`
		return []byte(head + strings.Repeat(" ", n-len(head)-1) + "}")
	}
	if ans := in.putLinks(t, a, padded(131072)); ans.status != http.StatusOK {
		t.Fatalf("131072 bytes: %d %s", ans.status, ans.body)
	}
	if ans := in.putLinks(t, a, padded(131073)); ans.code() != "bad_request" {
		t.Fatalf("131073 bytes: %d %s", ans.status, ans.body)
	}
	target := "accounts/" + a.addr.String() + "/endorsement"
	ans := in.signed(t, http.MethodPut, target, a, shyake.KeyIdentity, "", padded(65537))
	if ans.code() != "bad_request" {
		t.Fatalf("endorsement of 65537 bytes: %d %s", ans.status, ans.body)
	}
}

// SPEC.md §9.5.12: links stay through a replacement, a link may name an
// identity that a statement replaced, and destruction deletes them.
func TestLinksThroughReplacementAndDestruction(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	old := a.link(t, 1)
	if ans := in.putLinks(t, a, linksBody(t, old)); ans.status != http.StatusOK {
		t.Fatalf("link: %d %s", ans.status, ans.body)
	}
	oldKey := a.identity
	a.identity = newIdentity(t, in, a)
	sameLinks(t, in.links(t, a), old)
	both := []shyake.Link{linkFor(t, a.addr, oldKey, a.recovery, 2), a.link(t, 3)}
	if ans := in.putLinks(t, a, linksBody(t, both...)); ans.status != http.StatusOK {
		t.Fatalf("old and new identity: %d %s", ans.status, ans.body)
	}
	sameLinks(t, in.links(t, a), both...)
	destroyAccount(t, in, a)
	acc, err := in.st.Account(a.addr.String())
	if err != nil || !acc.Destroyed || acc.Links != nil {
		t.Fatalf("after destruction: %+v %v", acc, err)
	}
}

// SPEC.md §9.5.12, §7.5, §7.6: PUT links racing a replacement or a
// destruction never leaves links on a destroyed account, nor a link that
// fails the checks against the account as it is.
func TestConcurrentLinksAndIdentityChange(t *testing.T) {
	in := newInstance(t, nil)
	for i := range 12 {
		a := newAccount(t, in.host, "")
		in.mustRegister(t, a)
		body := linksBody(t, a.link(t, 1), a.link(t, 2))
		var wg sync.WaitGroup
		wg.Go(func() {
			ans := in.putLinks(t, a, body)
			if ans.status != http.StatusOK && ans.code() != "auth_failed" &&
				ans.code() != "account_destroyed" {
				t.Errorf("links: %d %s", ans.status, ans.body)
			}
		})
		wg.Go(func() {
			if i%2 == 0 {
				destroyAccount(t, in, a)
			} else {
				replaceIdentity(t, in, a)
			}
		})
		wg.Wait()
		acc, err := in.st.Account(a.addr.String())
		if err != nil {
			t.Fatal(err)
		}
		if acc.Destroyed {
			if acc.Links != nil {
				t.Fatal("a destroyed account has links")
			}
			continue
		}
		checkStored(t, a.addr, acc)
	}
}

// checkStored runs the checks of SPEC.md §9.5.12 on every stored link of an
// account, against the account as it is.
func checkStored(t *testing.T, addr shyake.Address, acc *store.Account) {
	t.Helper()
	var id, rec shyake.DSAPublicKey
	copy(id[:], acc.IdentityKey)
	copy(rec[:], acc.RecoveryKey)
	var statements []*shyake.ReplacementStatement
	for _, raw := range acc.Replacements {
		st, err := shyake.ParseReplacementStatement(raw)
		if err != nil {
			t.Fatal(err)
		}
		statements = append(statements, st)
	}
	for i, sl := range acc.Links {
		l := shyake.Link{Text: sl.Text, Signature: sl.Signature}
		l.OpenPGPSignature = sl.OpenPGPSignature
		copy(l.IdentityKey[:], sl.IdentityKey)
		copy(l.RecoveryKey[:], sl.RecoveryKey)
		err := shyake.CheckLinkToStore(addr, &l, shyake.FingerprintOf(id, rec), statements)
		if err != nil {
			t.Fatalf("stored link %d: %v", i, err)
		}
	}
}

// BenchmarkPutLinksLargest is the largest request: 4 links, each with an
// OpenPGP signature of 8192 bytes.
func BenchmarkPutLinksLargest(b *testing.B) {
	in := newInstance(b, nil)
	a := newAccount(b, in.host, "")
	in.mustRegister(b, a)
	links := make([]shyake.Link, 4)
	for i := range links {
		links[i] = a.link(b, shyake.MaxOpenPGPSignatureLen)
	}
	body := linksBody(b, links...)
	b.ReportAllocs()
	for b.Loop() {
		target := linksTarget(a)
		r := httptest.NewRequest(
			http.MethodPut, "/_shyake/v1/"+target, bytes.NewReader(body),
		)
		r.Host = in.host
		h := in.signHeaders(b, http.MethodPut, target, a, shyake.KeyIdentity, body)
		for k, v := range h {
			r.Header.Set(k, v)
		}
		w := httptest.NewRecorder()
		in.srv.ServeHTTP(w, r)
		if w.Code != http.StatusOK {
			b.Fatalf("%d %s", w.Code, w.Body)
		}
	}
	b.ReportMetric(float64(len(body)), "body_bytes")
}
