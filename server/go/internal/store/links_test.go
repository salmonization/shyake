package store

import (
	"bytes"
	"errors"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func registered(t testing.TB, s *Store, p *party) Keys {
	t.Helper()
	id, rec := p.identity.PublicKey(), p.recovery.PublicKey()
	_, err := s.Register(Registration{
		Address:     p.addr.String(),
		IdentityKey: id[:],
		RecoveryKey: rec[:],
		Endorsement: p.end.Marshal(),
		NotBefore:   p.end.NotBefore(),
	}, Policy{Mode: shyake.RegistrationOpen}, dumpNow)
	must(t, err)
	return Keys{id[:], rec[:]}
}

func stored(l shyake.Link) Link {
	return Link{
		Text: l.Text, IdentityKey: l.IdentityKey[:], RecoveryKey: l.RecoveryKey[:],
		Signature: l.Signature, OpenPGPSignature: l.OpenPGPSignature,
	}
}

// SPEC.md §9.5.12: links are written only against the keys they were checked
// with, kept through a replacement, and deleted with the account.
func TestPutLinksFollowsTheAccount(t *testing.T) {
	s := openStore(t)
	p := newParty(t, "salmon@"+dumpHost)
	keys := registered(t, s, p)
	link := stored(makeLink(t, p.addr, p, 1))
	must(t, s.PutLinks(p.addr.String(), keys, []Link{link, link}))

	statement, _ := p.replace(t)
	id, rec := p.identity.PublicKey(), p.recovery.PublicKey()
	must(t, s.Replace(p.addr.String(), keys, Replacement{
		Statement: statement, NewIdentityKey: id[:], NewRecoveryKey: rec[:],
		Endorsement: p.end.Marshal(), NotBefore: p.end.NotBefore(),
	}))
	a, err := s.Account(p.addr.String())
	if err != nil || len(a.Links) != 2 {
		t.Fatalf("links after replacement: %d %v", len(a.Links), err)
	}
	err = s.PutLinks(p.addr.String(), keys, []Link{link})
	if !errors.Is(err, ErrKeyChanged) {
		t.Fatalf("links checked against replaced keys: %v", err)
	}

	current := Keys{id[:], rec[:]}
	must(t, s.Destroy(p.addr.String(), current))
	a, err = s.Account(p.addr.String())
	if err != nil || !a.Destroyed || a.Links != nil {
		t.Fatalf("account after destruction: %+v %v", a, err)
	}
	err = s.PutLinks(p.addr.String(), current, []Link{link})
	if !errors.Is(err, ErrAccountDestroyed) {
		t.Fatalf("links for a destroyed account: %v", err)
	}
	if a, _ := s.Account(p.addr.String()); a.Links != nil {
		t.Fatal("a destroyed account has links")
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
	links := make([]Link, shyake.MaxLinks)
	for i := range links {
		links[i] = stored(makeLink(b, p.addr, p, shyake.MaxOpenPGPSignatureLen))
	}
	must(b, s.PutLinks(p.addr.String(), keys, links))
	return s
}

// BenchmarkExportLargestLinks exports an account with 4 links, each with an
// OpenPGP signature of 8192 bytes.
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

// BenchmarkImportLargestLinks imports the export of
// BenchmarkExportLargestLinks, which checks every link (SPEC.md §16.3
// check 3).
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
