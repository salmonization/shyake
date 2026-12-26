package store

import (
	"bytes"
	"crypto/rand"
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"testing"

	bolt "go.etcd.io/bbolt"

	"github.com/salmonization/shyake/lib/go/shyake"
)

func sized(t testing.TB, from, to string, size int) Envelope {
	t.Helper()
	sender, err := shyake.ParseAddress(from)
	must(t, err)
	recipient, err := shyake.ParseAddress(to)
	must(t, err)
	raw := make([]byte, size)
	_, err = rand.Read(raw)
	must(t, err)
	h := shyake.Header{Sender: sender, Recipient: recipient, CreatedAt: dumpNow}
	return Envelope{envelope{shyake.MailIDOf(raw), raw, h}}
}

// SPEC.md §12.4.
func TestShares(t *testing.T) {
	const (
		salmon = "salmon@" + dumpHost
		flat   = "flat_white@" + dumpHost
		mocha  = "mocha@" + dumpHost
		latte  = "latte@" + remoteHost
		ristr  = "ristretto@" + remoteHost
		lungo  = "lungo@" + remoteHost
		port1  = "latte@" + remoteHost + ":8443"
	)
	type send struct {
		from string
		size int
		ok   bool
	}
	uneven := Quota{1999, 25, 50}
	for _, tc := range []struct {
		name  string
		quota Quota
		sends []send
	}{
		{"address share is exact", uneven, []send{{latte, 499, true}, {latte, 1, false}}},
		{"address share rounds down", uneven, []send{{latte, 500, false}}},
		{"address share adds up", uneven, []send{
			{latte, 300, true}, {latte, 200, false}, {latte, 199, true},
		}},
		{"host share is exact", uneven, []send{
			{latte, 499, true}, {ristr, 499, true}, {lungo, 1, true}, {lungo, 1, false},
		}},
		{"host share rounds down", uneven, []send{
			{latte, 499, true}, {ristr, 499, true}, {lungo, 2, false},
		}},
		{"a port is another host", uneven, []send{
			{latte, 499, true}, {ristr, 499, true}, {port1, 499, true},
			{lungo, 2, false},
		}},
		{"own host has an address share", uneven, []send{
			{salmon, 499, true}, {salmon, 1, false},
		}},
		{"own host has no host share", Quota{1999, 25, 10}, []send{
			{salmon, 499, true}, {mocha, 499, true},
		}},
		{"mail to oneself has no share", Quota{1999, 1, 1}, []send{
			{flat, 1000, true}, {flat, 999, true}, {flat, 1, false},
		}},
		{"100 percent leaves the quota", Quota{1999, 100, 100}, []send{
			{latte, 1999, true}, {latte, 1, false},
		}},
		{"quota comes first", uneven, []send{
			{flat, 1900, true}, {latte, 100, false}, {latte, 99, true},
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			s := openStore(t)
			keys := map[string]KeysAtAuth{}
			for _, a := range []string{salmon, flat, mocha} {
				keys[a] = registered(t, s, newParty(t, a))
			}
			for i, m := range tc.sends {
				e := sized(t, m.from, flat, m.size)
				var err error
				if k, local := keys[m.from]; local {
					_, err = s.DeliverLocal(e, k, tc.quota, dumpNow)
				} else {
					_, err = s.DeliverInbound(e, tc.quota, dumpNow)
				}
				want := ErrMailboxFull
				if m.ok {
					want = nil
				}
				if !errors.Is(err, want) {
					t.Fatalf("send %d (%s, %d): %v", i, m.from, m.size, err)
				}
			}
			checkSenderBytes(t, s)
		})
	}
}

func TestShareOfALargeQuota(t *testing.T) {
	const most = 1<<63 - 1
	for percent, want := range map[int]int64{
		1: most / 100, 50: most / 2, 99: most - most/100 - 1, 100: most,
	} {
		if got := (Quota{Bytes: most}).share(percent); got != want {
			t.Errorf("%d%% = %d, want %d", percent, got, want)
		}
	}
}

func TestHeldMailNeedsNoShare(t *testing.T) {
	s := openStore(t)
	flat := newParty(t, "flat_white@"+dumpHost)
	salmon := newParty(t, "salmon@"+dumpHost)
	registered(t, s, flat)
	keys := registered(t, s, salmon)
	in := sized(t, "latte@"+remoteHost, flat.addr.String(), 400)
	local := sized(t, salmon.addr.String(), flat.addr.String(), 400)
	q := Quota{1999, 25, 50}
	for range 2 {
		_, err := s.DeliverInbound(in, q, dumpNow)
		must(t, err)
		_, err = s.DeliverLocal(local, keys, q, dumpNow)
		must(t, err)
	}
	checkSenderBytes(t, s)
}

func countedSenderBytes(t *testing.T, s *Store) map[string]int64 {
	t.Helper()
	got := map[string]int64{}
	must(t, s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketSenderBytes).ForEach(func(k, v []byte) error {
			var n int64
			err := json.Unmarshal(v, &n)
			got[string(k)] = n
			return err
		})
	}))
	return got
}

func checkSenderBytes(t *testing.T, s *Store) {
	t.Helper()
	want := map[string]int64{}
	var accounts []string
	must(t, s.db.View(func(tx *bolt.Tx) error {
		return tx.Bucket(bucketAccounts).ForEach(func(k, _ []byte) error {
			accounts = append(accounts, string(k))
			return nil
		})
	}))
	for _, addr := range accounts {
		a, err := s.Account(addr)
		must(t, err)
		if a.Destroyed {
			continue
		}
		inbox, _, err := s.List(addr, FolderInbox, 0, true, 1<<30)
		must(t, err)
		var total int64
		for _, e := range inbox {
			raw, _, _, err := s.Get(addr, e.MailID)
			must(t, err)
			sender, err := shyake.ParseAddress(e.Sender)
			must(t, err)
			size := int64(len(raw))
			want[addr+"\x00"+e.Sender] += size
			want[addr+"\x00"+sender.Host()] += size
			total += size
		}
		if a.InboxBytes != total {
			t.Errorf("%s: inbox bytes %d, entries hold %d", addr, a.InboxBytes, total)
		}
	}
	if got := countedSenderBytes(t, s); !maps.Equal(got, want) {
		t.Errorf("sender bytes %v, entries hold %v", got, want)
	}
}

// SPEC.md §7.6, §11, §16.3.
func TestSenderBytesFollowTheEntries(t *testing.T) {
	d, w := validDump(t)
	s := openStore(t)
	must(t, s.Import(bytes.NewReader(d.bytes(t))))
	checkSenderBytes(t, s)
	if n := len(countedSenderBytes(t, s)); n != 5 {
		t.Fatalf("%d counts after import", n)
	}
	salmon, flat := w.salmon.addr.String(), w.flat.addr.String()
	latte, ristr := "latte@"+remoteHost, "ristretto@"+remoteHost+":8443"
	salmonKeys := w.salmon.keysAtAuth(t, s, shyake.KeyRecovery)
	flatKeys := w.flat.keysAtAuth(t, s, shyake.KeyIdentity)

	burned := sized(t, latte, flat, 700)
	relayed := sized(t, latte, flat, 800)
	local := sized(t, salmon, flat, 900)
	deliver := func(e Envelope) error {
		_, err := s.DeliverInbound(e, Quota{}, dumpNow)
		return err
	}
	for _, step := range []struct {
		name string
		do   func() error
	}{
		{"inbound", func() error { return deliver(burned) }},
		{"inbound again", func() error { return deliver(burned) }},
		{"second inbound", func() error { return deliver(relayed) }},
		{"another host", func() error { return deliver(sized(t, ristr, flat, 600)) }},
		{"local", func() error {
			_, err := s.DeliverLocal(local, salmonKeys, Quota{}, dumpNow)
			return err
		}},
		{"outbound", func() error {
			_, err := s.StoreSent(sized(t, salmon, latte, 500), salmonKeys, dumpNow)
			return err
		}},
		{"burn by the recipient", func() error {
			_, err := s.Burn(burned.e.id[:], flatKeys, nil, dumpNow)
			return err
		}},
		{"burn by the recipient again", func() error {
			_, err := s.Burn(burned.e.id[:], flatKeys, nil, dumpNow)
			return err
		}},
		{"burn by the sender", func() error {
			_, err := s.Burn(local.e.id[:], salmonKeys, nil, dumpNow)
			return err
		}},
		{"relayed burn", func() error { return s.BurnRelayed(relayed.e.id[:], dumpNow) }},
		{"burn of a mail to oneself", func() error {
			_, err := s.Burn(w.toSelf[:], flatKeys, nil, dumpNow)
			return err
		}},
		{"sender destroyed", func() error { return s.Destroy(salmonKeys) }},
	} {
		must(t, step.do())
		checkSenderBytes(t, s)
		if t.Failed() {
			t.Fatal("after: " + step.name)
		}
	}
	if got := countedSenderBytes(t, s)[key2(flat, salmon)]; got == 0 {
		t.Fatal("mail of a destroyed sender left the count")
	}
	must(t, s.Destroy(flatKeys))
	if got := countedSenderBytes(t, s); len(got) != 0 {
		t.Fatalf("counts after every account is destroyed: %v", got)
	}
}

func key2(recipient, from string) string { return string(key(recipient, []byte(from))) }

func TestOpenCountsAnOlderFile(t *testing.T) {
	d, _ := validDump(t)
	dir := t.TempDir()
	s, err := Open(dir, dumpHost)
	must(t, err)
	must(t, s.Import(bytes.NewReader(d.bytes(t))))
	want := countedSenderBytes(t, s)
	must(t, s.db.Update(func(tx *bolt.Tx) error { return tx.DeleteBucket(bucketSenderBytes) }))
	must(t, s.Close())
	for range 2 {
		s, err = Open(dir, dumpHost)
		must(t, err)
		if got := countedSenderBytes(t, s); !maps.Equal(got, want) {
			t.Errorf("counts after open %v, want %v", got, want)
		}
		checkSenderBytes(t, s)
		must(t, s.Close())
	}
}

const benchSize = 9300

func inboxOf(b *testing.B, addr string, held int) *Store {
	b.Helper()
	s, err := Open(b.TempDir(), dumpHost)
	must(b, err)
	b.Cleanup(func() { _ = s.Close() })
	registered(b, s, newParty(b, addr))
	must(b, s.db.Update(func(tx *bolt.Tx) error {
		for i := range held {
			from := fmt.Sprintf("user%d@%s", i%500, remoteHost)
			e := sized(b, from, addr, benchSize)
			_, err := deliver(tx, &e.e, dumpNow, e.e.inbox())
			must(b, err)
		}
		return nil
	}))
	return s
}

func BenchmarkDeliverInbound(b *testing.B) {
	const flat = "flat_white@" + dumpHost
	q := Quota{1 << 40, 25, 50}
	for _, held := range []int{0, 1000, 28000} {
		b.Run(fmt.Sprintf("held=%d", held), func(b *testing.B) {
			s := inboxOf(b, flat, held)
			for b.Loop() {
				b.StopTimer()
				e := sized(b, "user1@"+remoteHost, flat, benchSize)
				b.StartTimer()
				_, err := s.DeliverInbound(e, q, dumpNow)
				must(b, err)
			}
		})
	}
}

func BenchmarkCheckSpace(b *testing.B) {
	const flat = "flat_white@" + dumpHost
	s := inboxOf(b, flat, 28000)
	e := sized(b, "user1@"+remoteHost, flat, benchSize)
	must(b, s.db.View(func(tx *bolt.Tx) error {
		r, err := activeAccount(tx, flat)
		must(b, err)
		b.Run("counts", func(b *testing.B) {
			for b.Loop() {
				must(b, s.checkSpace(tx, r, &e.e, Quota{1 << 40, 25, 50}))
			}
		})
		b.Run("sum of the entries", func(b *testing.B) {
			for b.Loop() {
				p := key(flat, folderByte(FolderInbox))
				c := tx.Bucket(bucketEntries).Cursor()
				for k, v := c.Seek(p); bytes.HasPrefix(k, p); k, v = c.Next() {
					var en entry
					must(b, json.Unmarshal(v, &en))
					_, err := getMail(tx, en.MailID)
					must(b, err)
				}
			}
		})
		return nil
	}))
}
