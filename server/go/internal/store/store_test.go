package store

import (
	"bytes"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func TestStateSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, dumpHost)
	must(t, err)
	p := newParty(t, "salmon@"+dumpHost)
	keys := registered(t, s, p)
	e := verifiedMail(t, p, p, dumpNow)
	id := shyake.MailIDOf(e.Raw())
	_, err = s.DeliverLocal(e, keys, Quota{}, dumpNow)
	must(t, err)
	must(t, s.Close())

	s, err = Open(dir, dumpHost)
	must(t, err)
	defer func() { _ = s.Close() }()
	raw, folders, _, err := s.Get(p.addr.String(), id[:])
	if err != nil || !bytes.Equal(raw, e.Raw()) || len(folders) != 2 {
		t.Fatalf("Get after reopen = %d bytes %v %v", len(raw), folders, err)
	}
	created, err := s.Register(
		p.registration(t), Policy{Mode: shyake.RegistrationClosed}, dumpNow+100,
	)
	if created || err != nil {
		t.Fatalf("repeated registration = %v %v", created, err)
	}
}

func TestBurnRecordsArePruned(t *testing.T) {
	s := openStore(t)
	salmon := newParty(t, "salmon@"+dumpHost)
	keys := registered(t, s, salmon)
	local := verifiedMail(t, salmon, salmon, dumpNow)
	remote := verifiedMail(t, salmon, newParty(t, "flat_white@"+remoteHost), dumpNow)
	_, err := s.DeliverLocal(local, keys, Quota{}, dumpNow)
	must(t, err)
	_, err = s.StoreSent(remote, keys, dumpNow)
	must(t, err)
	burn := func(e Envelope, statement []byte) error {
		_, err := s.Burn(e.e.id[:], keys, statement, dumpNow)
		return err
	}
	must(t, burn(local, []byte("statement")))
	must(t, burn(remote, []byte("statement")))
	must(t, s.Prune(dumpNow+burnWindow+1))
	if err := burn(local, nil); !errors.Is(err, ErrMailNotFound) {
		t.Fatalf("local record kept past the window: %v", err)
	}
	if err := burn(remote, nil); err != nil {
		t.Fatalf("unrelayed record dropped early: %v", err)
	}
	must(t, s.Prune(dumpNow+burnRelayKeepFor+1))
	if err := burn(remote, nil); !errors.Is(err, ErrMailNotFound) {
		t.Fatalf("unrelayed record kept past 7 days: %v", err)
	}
}

// SPEC.md §9.6, §10.1, §10.4.
func TestAddedNamesTheNewEntries(t *testing.T) {
	s := openStore(t)
	salmon, flat := newParty(t, "salmon@"+dumpHost), newParty(t, "flat_white@"+dumpHost)
	remote := newParty(t, "cortado@"+remoteHost)
	keys := registered(t, s, salmon)
	registered(t, s, flat)
	sent := Added{salmon.addr.String(), FolderSent}
	inbox := Added{flat.addr.String(), FolderInbox}
	local := verifiedMail(t, salmon, flat, dumpNow)
	out := verifiedMail(t, salmon, remote, dumpNow)
	in := verifiedMail(t, remote, flat, dumpNow)
	for _, tc := range []struct {
		name  string
		write func() ([]Added, error)
		want  []Added
	}{
		{"local", func() ([]Added, error) {
			return s.DeliverLocal(local, keys, Quota{}, dumpNow)
		}, []Added{sent, inbox}},
		{"outbound", func() ([]Added, error) {
			return s.StoreSent(out, keys, dumpNow)
		}, []Added{sent}},
		{"inbound", func() ([]Added, error) {
			return s.DeliverInbound(in, Quota{}, dumpNow)
		}, []Added{inbox}},
	} {
		if got, err := tc.write(); err != nil || !slices.Equal(got, tc.want) {
			t.Errorf("%s: %v %v, want %v", tc.name, got, err, tc.want)
		}
		if got, err := tc.write(); err != nil || len(got) != 0 {
			t.Errorf("%s again: %v %v", tc.name, got, err)
		}
	}
}

func TestFailedCommitAddsNothing(t *testing.T) {
	dir := t.TempDir()
	s, err := Open(dir, dumpHost)
	must(t, err)
	p := newParty(t, "salmon@"+dumpHost)
	keys := registered(t, s, p)
	before := exportOf(t, s)
	must(t, s.Close())

	var file *os.File
	db, err := bolt.Open(filepath.Join(dir, "shyake.db"), 0o600, &bolt.Options{
		OpenFile: func(name string, flag int, mode os.FileMode) (*os.File, error) {
			var err error
			file, err = os.OpenFile(name, flag, mode)
			return file, err
		},
	})
	must(t, err)
	failing := &Store{db: db, host: dumpHost}
	must(t, file.Close())
	ran := false
	added, err := failing.addEntries(func(tx *bolt.Tx) ([]Added, error) {
		ran = true
		e := verifiedMail(t, p, p, dumpNow)
		return deliver(tx, &e.e, dumpNow, e.e.sent(), e.e.inbox())
	})
	if !ran || err == nil || added != nil {
		t.Fatalf("failed commit: ran %v, added %v, error %v", ran, added, err)
	}
	if _, err := failing.DeliverLocal(
		verifiedMail(t, p, p, dumpNow), keys, Quota{}, dumpNow,
	); err == nil {
		t.Fatal("a delivery succeeded on a closed file")
	}
	_ = db.Close()

	s, err = Open(dir, dumpHost)
	must(t, err)
	defer func() { _ = s.Close() }()
	if !bytes.Equal(exportOf(t, s), before) {
		t.Fatal("a failed commit changed the state")
	}
}
