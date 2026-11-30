package store

import (
	"bytes"
	"errors"
	"testing"
)

func TestStateSurvivesReopen(t *testing.T) {
	dir := t.TempDir()
	const host = "eee.coffee"
	s, err := Open(dir, host)
	if err != nil {
		t.Fatal(err)
	}
	keys := Keys{bytes.Repeat([]byte{1}, 8), bytes.Repeat([]byte{2}, 8)}
	reg := Registration{
		Address:     "salmon@" + host,
		IdentityKey: keys.Identity,
		RecoveryKey: keys.Recovery,
		NotBefore:   10,
	}
	if _, err := s.Register(reg, Policy{Mode: "open"}, 100); err != nil {
		t.Fatal(err)
	}
	e := &Envelope{
		ID: bytes.Repeat([]byte{7}, 32), Raw: []byte("envelope"),
		Sender: reg.Address, SenderHost: host, Recipient: reg.Address, CreatedAt: 100,
	}
	if _, err := s.DeliverLocal(e, keys, 0, 100); err != nil {
		t.Fatal(err)
	}
	if err := s.Close(); err != nil {
		t.Fatal(err)
	}

	s, err = Open(dir, host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	raw, folders, _, err := s.Get(reg.Address, e.ID)
	if err != nil || !bytes.Equal(raw, e.Raw) || len(folders) != 2 {
		t.Fatalf("Get after reopen = %q %v %v", raw, folders, err)
	}
	if created, err := s.Register(reg, Policy{Mode: "closed"}, 200); created || err != nil {
		t.Fatalf("repeated registration = %v %v", created, err)
	}
}

func TestBurnRecordsArePruned(t *testing.T) {
	const host = "eee.coffee"
	s, err := Open(t.TempDir(), host)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = s.Close() }()
	keys := Keys{[]byte{1}, []byte{2}}
	salmon := "salmon@" + host
	if _, err := s.Register(
		Registration{
			Address:     salmon,
			IdentityKey: keys.Identity,
			RecoveryKey: keys.Recovery,
		},
		Policy{Mode: "open"}, 0,
	); err != nil {
		t.Fatal(err)
	}
	local := &Envelope{
		ID: bytes.Repeat([]byte{1}, 32), Raw: []byte("a"),
		Sender: salmon, SenderHost: host, Recipient: salmon, CreatedAt: 1000,
	}
	remote := &Envelope{
		ID: bytes.Repeat([]byte{2}, 32), Raw: []byte("b"),
		Sender: salmon, SenderHost: host,
		Recipient: "flat_white@shyake-latte.workers.dev", CreatedAt: 1000,
	}
	if _, err := s.DeliverLocal(local, keys, 0, 1000); err != nil {
		t.Fatal(err)
	}
	if err := s.StoreSent(remote, keys, 1000); err != nil {
		t.Fatal(err)
	}
	for _, e := range []*Envelope{local, remote} {
		if _, err := s.Burn(e.ID, salmon, keys, []byte("statement"), 1000); err != nil {
			t.Fatal(err)
		}
	}
	if err := s.Prune(1000 + burnWindow + 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Burn(local.ID, salmon, keys, nil, 2000); !errors.Is(err, ErrMailNotFound) {
		t.Fatalf("local record kept past the window: %v", err)
	}
	if _, err := s.Burn(remote.ID, salmon, keys, nil, 2000); err != nil {
		t.Fatalf("unrelayed record dropped early: %v", err)
	}
	if err := s.Prune(1000 + burnRelayKeepFor + 1); err != nil {
		t.Fatal(err)
	}
	if _, err := s.Burn(remote.ID, salmon, keys, nil, 2000); !errors.Is(err, ErrMailNotFound) {
		t.Fatalf("unrelayed record kept past 7 days: %v", err)
	}
}
