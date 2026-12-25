package store

import (
	"bytes"
	"errors"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func checkedLinks(t testing.TB, k KeysAtAuth, links ...shyake.Link) CheckedLinks {
	t.Helper()
	l, err := k.CheckLinks(links)
	must(t, err)
	return l
}

// SPEC.md §9.5.12.
func TestPutLinksFollowsTheAccount(t *testing.T) {
	s := openStore(t)
	p := newParty(t, "salmon@"+dumpHost)
	keys := registered(t, s, p)
	link := makeLink(t, p.addr, p, 1)
	links := checkedLinks(t, keys, link, link)
	must(t, s.PutLinks(links))

	statement, _ := p.replace(t)
	st, err := keys.VerifyStatement(statement)
	must(t, err)
	r, err := NewReplacement(st, p.end)
	must(t, err)
	must(t, s.Replace(r))
	a, err := s.Account(p.addr.String())
	if err != nil || len(a.Links) != 2 {
		t.Fatalf("links after replacement: %d %v", len(a.Links), err)
	}
	err = s.PutLinks(links)
	if !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("links checked against replaced keys: %v", err)
	}

	current := p.keysAtAuth(t, s, shyake.KeyRecovery)
	links = checkedLinks(t, current, link)
	must(t, s.PutLinks(links))
	must(t, s.Destroy(current))
	a, err = s.Account(p.addr.String())
	if err != nil || !a.Destroyed || a.Links != nil {
		t.Fatalf("account after destruction: %+v %v", a, err)
	}
	err = s.PutLinks(links)
	if !errors.Is(err, ErrAccountDestroyed) {
		t.Fatalf("links for a destroyed account: %v", err)
	}
	if a, _ := s.Account(p.addr.String()); a.Links != nil {
		t.Fatal("a destroyed account has links")
	}
}

// SPEC.md §9.5.12.
func TestCheckLinksNeedsTheAccountsLinks(t *testing.T) {
	s := openStore(t)
	salmon, flat := newParty(t, "salmon@"+dumpHost), newParty(t, "flat_white@"+dumpHost)
	keys := registered(t, s, salmon)
	good := makeLink(t, salmon.addr, salmon, 1)
	forged := good
	forged.Signature = bytes.Clone(good.Signature)
	forged.Signature[0] ^= 1
	for _, tc := range []struct {
		name string
		bad  shyake.Link
	}{
		{"another account", makeLink(t, flat.addr, flat, 1)},
		{"another identity", makeLink(t, salmon.addr, flat, 1)},
		{"forged", forged},
		{"no OpenPGP signature", makeLink(t, salmon.addr, salmon, 0)},
	} {
		l, err := keys.CheckLinks([]shyake.Link{good, tc.bad})
		if !errors.Is(err, shyake.ErrLink) || l.links != nil {
			t.Errorf("%s: %d links, %v", tc.name, len(l.links), err)
		}
	}
}

func largestLinksStore(b *testing.B) *Store {
	b.Helper()
	s, err := Open(b.TempDir(), dumpHost)
	if err != nil {
		b.Fatal(err)
	}
	b.Cleanup(func() { _ = s.Close() })
	p := newParty(b, "salmon@"+dumpHost)
	keys := registered(b, s, p)
	links := make([]shyake.Link, shyake.MaxLinks)
	for i := range links {
		links[i] = makeLink(b, p.addr, p, shyake.MaxOpenPGPSignatureLen)
	}
	must(b, s.PutLinks(checkedLinks(b, keys, links...)))
	return s
}

func BenchmarkExportLargestLinks(b *testing.B) {
	s := largestLinksStore(b)
	var buf bytes.Buffer
	b.ReportAllocs()
	for b.Loop() {
		buf.Reset()
		if err := s.Export(&buf, dumpNow); err != nil {
			b.Fatal(err)
		}
	}
	b.ReportMetric(float64(buf.Len()), "export_bytes")
}

// SPEC.md §16.3 check 3.
func BenchmarkImportLargestLinks(b *testing.B) {
	var buf bytes.Buffer
	if err := largestLinksStore(b).Export(&buf, dumpNow); err != nil {
		b.Fatal(err)
	}
	b.ReportAllocs()
	for b.Loop() {
		b.StopTimer()
		s, err := Open(b.TempDir(), dumpHost)
		if err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
		if err := s.Import(bytes.NewReader(buf.Bytes())); err != nil {
			b.Fatal(err)
		}
		b.StopTimer()
		_ = s.Close()
		b.StartTimer()
	}
}
