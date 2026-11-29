package store

import (
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
)

func testConfig(t *testing.T, invites []config.InviteConfig, maxMailbox int64) *config.Config {
	t.Helper()
	reg := shyake.RegistrationOpen
	if len(invites) > 0 {
		reg = shyake.RegistrationInvite
	}
	cfg := &config.Config{
		Host:            "eee.coffee",
		DataDir:         t.TempDir(),
		Registration:    reg,
		Invites:         invites,
		Federation:      shyake.FederationOpen,
		PowBits:         16,
		MaxEnvelopeSize: 65536,
		MaxMailboxBytes: maxMailbox,
	}
	if err := cfg.Validate(); err != nil {
		t.Fatalf("validate config: %v", err)
	}
	return cfg
}

func makeIdentity(t *testing.T, notBefore uint64) (*shyake.SigningKey, *shyake.SigningKey, []byte) {
	t.Helper()
	idKey, err := shyake.NewSigningKey()
	if err != nil {
		t.Fatalf("new id key: %v", err)
	}
	recKey, err := shyake.NewSigningKey()
	if err != nil {
		t.Fatalf("new rec key: %v", err)
	}
	kemKey, err := shyake.NewKEMKey()
	if err != nil {
		t.Fatalf("new kem key: %v", err)
	}
	end, err := shyake.SignEndorsement(idKey, kemKey.PublicKey(), notBefore, notBefore+3600)
	if err != nil {
		t.Fatalf("sign endorsement: %v", err)
	}
	return idKey, recKey, end.Marshal()
}

func TestConcurrentSameAddressRegistration(t *testing.T) {
	cfg := testConfig(t, nil, 0)
	st, err := Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	addr, err := shyake.ParseAddress("salmon@eee.coffee")
	if err != nil {
		t.Fatalf("parse addr: %v", err)
	}
	now := uint64(time.Now().Unix())

	const workers = 16
	var succeeded atomic.Int32
	var taken atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for range workers {
		idKey, recKey, endBytes := makeIdentity(t, now)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := st.RegisterAccount(addr, idKey.PublicKey(), recKey.PublicKey(), endBytes, now, "", false, now)
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, ErrAddressTaken):
				taken.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}

	close(start)
	wg.Wait()

	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 registration to succeed, got %d", succeeded.Load())
	}
	if taken.Load() != workers-1 {
		t.Fatalf("expected %d address_taken errors, got %d", workers-1, taken.Load())
	}
}

func TestConcurrentOneTimeInvite(t *testing.T) {
	cfg := testConfig(t, []config.InviteConfig{{Code: "once-invite", MaxUses: 1}}, 0)
	st, err := Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	now := uint64(time.Now().Unix())
	const workers = 16
	var succeeded atomic.Int32
	var invalid atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := range workers {
		addr, err := shyake.ParseAddress(fmt.Sprintf("user_%02d@eee.coffee", i))
		if err != nil {
			t.Fatalf("parse addr: %v", err)
		}
		idKey, recKey, endBytes := makeIdentity(t, now)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := st.RegisterAccount(addr, idKey.PublicKey(), recKey.PublicKey(), endBytes, now, "once-invite", true, now)
			switch {
			case err == nil:
				succeeded.Add(1)
			case errors.Is(err, ErrInviteInvalid):
				invalid.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}

	close(start)
	wg.Wait()

	if succeeded.Load() != 1 {
		t.Fatalf("expected exactly 1 invite registration to succeed, got %d", succeeded.Load())
	}
	if invalid.Load() != workers-1 {
		t.Fatalf("expected %d invite_invalid errors, got %d", workers-1, invalid.Load())
	}
}

func TestConcurrentEndorsementMonotonicNotBefore(t *testing.T) {
	cfg := testConfig(t, nil, 0)
	st, err := Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	addr, err := shyake.ParseAddress("salmon@eee.coffee")
	if err != nil {
		t.Fatalf("parse addr: %v", err)
	}
	base := uint64(time.Now().Unix())
	idKey, recKey, initEnd := makeIdentity(t, base)
	if err := st.RegisterAccount(addr, idKey.PublicKey(), recKey.PublicKey(), initEnd, base, "", false, base); err != nil {
		t.Fatalf("register: %v", err)
	}

	const count = 20
	maxNB := base + count
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := uint64(1); i <= count; i++ {
		nb := base + i
		kem, err := shyake.NewKEMKey()
		if err != nil {
			t.Fatalf("new kem: %v", err)
		}
		ve, err := shyake.SignEndorsement(idKey, kem.PublicKey(), nb, nb+3600)
		if err != nil {
			t.Fatalf("sign endorsement: %v", err)
		}
		raw := ve.Marshal()
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			if err := st.UpdateEndorsement(addr, raw, nb); err != nil {
				t.Errorf("update endorsement: %v", err)
			}
		}()
	}

	close(start)
	wg.Wait()

	snap, err := st.GetAccount(addr)
	if err != nil {
		t.Fatalf("get account: %v", err)
	}
	got, err := shyake.ParseEndorsement(snap.Endorsement)
	if err != nil {
		t.Fatalf("parse endorsement: %v", err)
	}
	if got.NotBefore != maxNB {
		t.Fatalf("expected final endorsement not_before=%d, got %d", maxNB, got.NotBefore)
	}
}

func TestConcurrentDeliveryAndBurn(t *testing.T) {
	cfg := testConfig(t, nil, 0)
	st, err := Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	sender, _ := shyake.ParseAddress("salmon@eee.coffee")
	rcpt, _ := shyake.ParseAddress("flat_white@eee.coffee")
	now := uint64(time.Now().Unix())

	sID, sRec, sEnd := makeIdentity(t, now)
	rID, rRec, rEnd := makeIdentity(t, now)
	_ = st.RegisterAccount(sender, sID.PublicKey(), sRec.PublicKey(), sEnd, now, "", false, now)
	_ = st.RegisterAccount(rcpt, rID.PublicKey(), rRec.PublicKey(), rEnd, now, "", false, now)

	for i := range 20 {
		raw := []byte(fmt.Sprintf("envelope-payload-%04d", i))
		mailID := shyake.MailIDOf(raw)
		stmt, err := shyake.SignBurn(sID, mailID, sender, now)
		if err != nil {
			t.Fatalf("sign burn: %v", err)
		}
		stmtBytes, _ := stmt.Marshal()

		var wg sync.WaitGroup
		start := make(chan struct{})
		var burnErr error

		wg.Add(2)
		go func() {
			defer wg.Done()
			<-start
			_ = st.DeliverLocal(mailID, sender, rcpt, now, now, raw)
		}()
		go func() {
			defer wg.Done()
			<-start
			_, burnErr = st.BurnLocal(mailID, sender, stmtBytes, now)
		}()
		close(start)
		wg.Wait()

		if burnErr == nil {
			if st.FindMailMeta(mailID) != nil {
				t.Fatalf("iteration %d: mail still held after burn succeeded", i)
			}
			if !st.IsBurned(mailID) {
				t.Fatalf("iteration %d: burn record missing after burn succeeded", i)
			}
		}
	}
}

func TestConcurrentQuotaNoGap(t *testing.T) {
	const envSize = 10000
	cfg := testConfig(t, nil, 15000)
	st, err := Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	sender, _ := shyake.ParseAddress("salmon@eee.coffee")
	rcpt, _ := shyake.ParseAddress("flat_white@eee.coffee")
	now := uint64(time.Now().Unix())

	sID, sRec, sEnd := makeIdentity(t, now)
	rID, rRec, rEnd := makeIdentity(t, now)
	_ = st.RegisterAccount(sender, sID.PublicKey(), sRec.PublicKey(), sEnd, now, "", false, now)
	_ = st.RegisterAccount(rcpt, rID.PublicKey(), rRec.PublicKey(), rEnd, now, "", false, now)

	const workers = 12
	var delivered atomic.Int32
	var full atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})

	for i := range workers {
		raw := make([]byte, envSize)
		raw[0] = byte(i + 1)
		mailID := shyake.MailIDOf(raw)
		wg.Add(1)
		go func() {
			defer wg.Done()
			<-start
			err := st.DeliverLocal(mailID, sender, rcpt, now, now, raw)
			switch {
			case err == nil:
				delivered.Add(1)
			case errors.Is(err, ErrMailboxFull):
				full.Add(1)
			default:
				t.Errorf("unexpected error: %v", err)
			}
		}()
	}

	close(start)
	wg.Wait()

	if delivered.Load() != 1 {
		t.Fatalf("expected exactly 1 delivery within quota, got %d", delivered.Load())
	}
	if full.Load() != workers-1 {
		t.Fatalf("expected %d mailbox_full errors, got %d", workers-1, full.Load())
	}
}

func TestLongPollWakesOnDelivery(t *testing.T) {
	cfg := testConfig(t, nil, 0)
	st, err := Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	sender, _ := shyake.ParseAddress("salmon@eee.coffee")
	rcpt, _ := shyake.ParseAddress("flat_white@eee.coffee")
	now := uint64(time.Now().Unix())

	sID, sRec, sEnd := makeIdentity(t, now)
	rID, rRec, rEnd := makeIdentity(t, now)
	_ = st.RegisterAccount(sender, sID.PublicKey(), sRec.PublicKey(), sEnd, now, "", false, now)
	_ = st.RegisterAccount(rcpt, rID.PublicKey(), rRec.PublicKey(), rEnd, now, "", false, now)

	entries, _, ch, unsub, err := st.ListMailOrSubscribe(rcpt, "inbox", 0, false, 10, true)
	if err != nil || len(entries) != 0 || ch == nil {
		t.Fatalf("expected empty inbox with subscription, err=%v len=%d ch=%v", err, len(entries), ch)
	}
	defer unsub()

	raw := []byte("waking-envelope")
	mailID := shyake.MailIDOf(raw)
	go func() {
		_ = st.DeliverLocal(mailID, sender, rcpt, now, now, raw)
	}()

	select {
	case <-ch:
	case <-time.After(2 * time.Second):
		t.Fatal("long-poll waiter did not wake up on delivery")
	}

	entries, _, _, _, err = st.ListMailOrSubscribe(rcpt, "inbox", 0, false, 10, false)
	if err != nil || len(entries) != 1 || entries[0].MailID != mailID.String() {
		t.Fatalf("expected delivered mail after wake, err=%v entries=%+v", err, entries)
	}
}

func TestPersistenceAcrossRestart(t *testing.T) {
	cfg := testConfig(t, []config.InviteConfig{{Code: "persist-code", MaxUses: 1}}, 0)
	st, err := Open(cfg)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}

	addr, _ := shyake.ParseAddress("salmon@eee.coffee")
	now := uint64(time.Now().Unix())
	idKey, recKey, endBytes := makeIdentity(t, now)
	if err := st.RegisterAccount(addr, idKey.PublicKey(), recKey.PublicKey(), endBytes, now, "persist-code", true, now); err != nil {
		t.Fatalf("register: %v", err)
	}
	if err := st.PutBlock(addr, "spam.example"); err != nil {
		t.Fatalf("put block: %v", err)
	}
	raw := []byte("persisted-envelope")
	mailID := shyake.MailIDOf(raw)
	if err := st.DeliverLocal(mailID, addr, addr, now, now, raw); err != nil {
		t.Fatalf("deliver: %v", err)
	}

	// Reopen from the same data_dir.
	st2, err := Open(cfg)
	if err != nil {
		t.Fatalf("reopen store: %v", err)
	}
	snap, err := st2.GetAccount(addr)
	if err != nil || snap.IdentityKey != idKey.PublicKey() {
		t.Fatalf("account not persisted: err=%v", err)
	}
	blocks, err := st2.ListBlocks(addr)
	if err != nil || len(blocks) != 1 || blocks[0] != "spam.example" {
		t.Fatalf("blocks not persisted: %v %v", blocks, err)
	}
	m, err := st2.GetMail(addr, mailID)
	if err != nil || string(m.Envelope) != string(raw) {
		t.Fatalf("mail not persisted: err=%v", err)
	}

	// Invite code must remain exhausted across restart.
	other, _ := shyake.ParseAddress("flat_white@eee.coffee")
	oID, oRec, oEnd := makeIdentity(t, now)
	err = st2.RegisterAccount(other, oID.PublicKey(), oRec.PublicKey(), oEnd, now, "persist-code", true, now)
	if !errors.Is(err, ErrInviteInvalid) {
		t.Fatalf("expected exhausted invite after restart, got %v", err)
	}
}
