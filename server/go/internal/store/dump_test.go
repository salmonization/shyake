package store

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/export"
)

const (
	dumpHost   = "eee.coffee"
	remoteHost = "shyake-latte.workers.dev"
	dumpNow    = 1764300000
)

type party struct {
	addr     shyake.Address
	identity *shyake.SigningKey
	recovery *shyake.SigningKey
	end      *shyake.VerifiedEndorsement
}

func newParty(t testing.TB, addr string) *party {
	t.Helper()
	p := &party{}
	var err error
	if p.addr, err = shyake.ParseAddress(addr); err != nil {
		t.Fatal(err)
	}
	p.identity, p.recovery = signingKey(t), signingKey(t)
	p.endorse(t)
	return p
}

// makeLink is a link from addr to an OpenPGP key, made with the identity of
// p, and an OpenPGP signature of pgp bytes. The instance does not verify
// OpenPGP signatures (SPEC.md §9.5.12).
func makeLink(t testing.TB, addr shyake.Address, p *party, pgp int) shyake.Link {
	t.Helper()
	id, rec := p.identity.PublicKey(), p.recovery.PublicKey()
	lt := shyake.LinkText{
		Address: addr, Fingerprint: shyake.FingerprintOf(id, rec),
		OpenPGP: bytes.Repeat([]byte{0xab}, 20),
	}
	text, err := lt.Marshal()
	must(t, err)
	sig, err := shyake.SignLink(p.identity, text)
	must(t, err)
	return shyake.Link{
		Text: text, IdentityKey: id, RecoveryKey: rec, Signature: sig[:],
		OpenPGPSignature: bytes.Repeat([]byte{0xc3}, pgp),
	}
}

func signingKey(t testing.TB) *shyake.SigningKey {
	t.Helper()
	k, err := shyake.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func (p *party) endorse(t testing.TB) {
	t.Helper()
	kem, err := shyake.NewKEMKey()
	if err != nil {
		t.Fatal(err)
	}
	p.end, err = shyake.SignEndorsement(p.identity, kem.PublicKey(), dumpNow-60, dumpNow+86400)
	if err != nil {
		t.Fatal(err)
	}
}

// replace gives p a new identity, signed with its recovery key, and returns
// the statement and the identity key it replaced.
func (p *party) replace(t *testing.T) ([]byte, shyake.DSAPublicKey) {
	t.Helper()
	oldID := p.identity.PublicKey()
	old := shyake.FingerprintOf(oldID, p.recovery.PublicKey())
	id, rec := signingKey(t), signingKey(t)
	st, err := shyake.SignReplacement(
		p.recovery, p.addr, old, id.PublicKey(), rec.PublicKey(), dumpNow,
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	p.identity, p.recovery = id, rec
	p.endorse(t)
	return raw, oldID
}

func (p *party) record() *export.Account {
	return &export.Account{
		Address:     p.addr,
		IdentityKey: p.identity.PublicKey(),
		RecoveryKey: p.recovery.PublicKey(),
		Endorsement: p.end.Marshal(),
	}
}

func seal(t *testing.T, from, to *party, at uint64) []byte {
	t.Helper()
	h := shyake.Header{Sender: from.addr, Recipient: to.addr, CreatedAt: at}
	c := &shyake.Content{ContentType: shyake.ContentTypeText, Subject: "hi"}
	env, err := shyake.SealEnvelope(from.identity, h, to.end, from.end, c)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func burnStatement(t *testing.T, actor *party, id shyake.MailID) []byte {
	t.Helper()
	st, err := shyake.SignBurn(actor.identity, id, actor.addr, dumpNow)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

type entryRec struct {
	addr       string
	folder     uint8
	id         shyake.MailID
	receivedAt uint64
}

type block struct{ addr, target string }

// dump holds the records of an export, in the order they are written.
type dump struct {
	host      string
	accounts  []*export.Account
	destroyed []string
	envelopes [][]byte
	entries   []entryRec
	blocks    []block
	burns     []*export.Burn
}

func (d *dump) bytes(t *testing.T) []byte {
	t.Helper()
	var buf bytes.Buffer
	x := export.NewWriter(&buf, d.host, dumpNow)
	for _, a := range d.accounts {
		must(t, x.Account(a))
	}
	for _, a := range d.destroyed {
		must(t, x.Destroyed(a))
	}
	for _, e := range d.envelopes {
		must(t, x.Envelope(e))
	}
	for _, e := range d.entries {
		must(t, x.Entry(e.addr, e.folder, e.id[:], dumpNow+e.receivedAt))
	}
	for _, b := range d.blocks {
		must(t, x.Block(b.addr, b.target))
	}
	for _, b := range d.burns {
		must(t, x.Burn(b))
	}
	must(t, x.End())
	return buf.Bytes()
}

func must(t testing.TB, err error) {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
}

type world struct {
	salmon, flat, remote *party
	salmon0              *party
	toFlat, fromRemote   shyake.MailID
	toSelf               shyake.MailID
	burnedOut, burnedIn  shyake.MailID
}

// validDump is an export that passes every check: an account with two
// replacements, a destroyed address, local and relayed mail, a block, and
// burn records in each relay state.
func validDump(t *testing.T) (*dump, *world) {
	t.Helper()
	w := &world{
		salmon: newParty(t, "salmon@"+dumpHost),
		flat:   newParty(t, "flat_white@"+dumpHost),
		remote: newParty(t, "cortado@"+remoteHost),
	}
	first := *w.salmon
	w.salmon0 = &first
	st1, old1 := w.salmon.replace(t)
	st2, old2 := w.salmon.replace(t)
	salmon := w.salmon.record()
	salmon.Statements = [][]byte{st1, st2}
	salmon.ReplacedKeys = []shyake.DSAPublicKey{old1, old2}
	salmon.Links = []shyake.Link{
		makeLink(t, w.salmon.addr, w.salmon, 1),
		makeLink(t, w.salmon.addr, w.salmon0, shyake.MaxOpenPGPSignatureLen),
	}

	toFlat := seal(t, w.salmon, w.flat, dumpNow)
	fromRemote := seal(t, w.remote, w.salmon, dumpNow)
	toSelf := seal(t, w.flat, w.flat, dumpNow)
	w.toFlat, w.fromRemote = shyake.MailIDOf(toFlat), shyake.MailIDOf(fromRemote)
	w.toSelf = shyake.MailIDOf(toSelf)
	w.burnedOut = shyake.MailID{1}
	w.burnedIn = shyake.MailID{2}
	salmonAddr, flatAddr, remoteAddr := w.salmon.addr, w.flat.addr, w.remote.addr
	d := &dump{
		host:      dumpHost,
		accounts:  []*export.Account{salmon, w.flat.record()},
		destroyed: []string{"espresso@" + dumpHost},
		envelopes: [][]byte{toFlat, fromRemote, toSelf},
		entries: []entryRec{
			{w.salmon.addr.String(), export.FolderSent, w.toFlat, 0},
			{w.flat.addr.String(), export.FolderInbox, w.toFlat, 0},
			{w.salmon.addr.String(), export.FolderInbox, w.fromRemote, 0},
			{w.flat.addr.String(), export.FolderInbox, w.toSelf, 0},
			{w.flat.addr.String(), export.FolderSent, w.toSelf, 0},
		},
		blocks: []block{
			{w.salmon.addr.String(), remoteHost},
			{w.flat.addr.String(), w.remote.addr.String()},
		},
		burns: []*export.Burn{
			{
				MailID: w.burnedOut, Sender: salmonAddr, Recipient: remoteAddr,
				CreatedAt: dumpNow, BurnedAt: dumpNow, Relay: export.RelayFailed,
				Statement: burnStatement(t, w.salmon, w.burnedOut),
			},
			{
				MailID: w.burnedIn, Sender: remoteAddr, Recipient: flatAddr,
				CreatedAt: dumpNow, BurnedAt: dumpNow, Relay: export.RelayDone,
				Statement: burnStatement(t, w.flat, w.burnedIn),
			},
			{
				MailID: shyake.MailID{3}, Sender: salmonAddr, Recipient: flatAddr,
				CreatedAt: dumpNow, BurnedAt: dumpNow, Relay: export.RelayNone,
			},
		},
	}
	return d, w
}

func openStore(t *testing.T) *Store {
	t.Helper()
	s, err := Open(t.TempDir(), dumpHost)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return s
}

func exportOf(t *testing.T, s *Store) []byte {
	t.Helper()
	var buf bytes.Buffer
	must(t, s.Export(&buf, dumpNow))
	return buf.Bytes()
}

// SPEC.md §16.3: an import holds the same state, and its export is the same
// bytes.
func TestExportRoundTrip(t *testing.T) {
	d, w := validDump(t)
	a := openStore(t)
	key := bytes.Clone(a.CursorKey())
	must(t, a.Import(bytes.NewReader(d.bytes(t))))
	if bytes.Equal(key, a.CursorKey()) {
		t.Fatal("import kept the cursor key")
	}
	first := exportOf(t, a)
	b := openStore(t)
	must(t, b.Import(bytes.NewReader(first)))
	if second := exportOf(t, b); !bytes.Equal(first, second) {
		t.Fatal("the export of an imported export differs")
	}

	salmon := w.salmon.addr.String()
	acc, err := b.Account(salmon)
	if err != nil || len(acc.Replacements) != 2 || len(acc.ReplacedKeys) != 2 {
		t.Fatalf("account after import: %+v %v", acc, err)
	}
	want := d.accounts[0].Links
	if len(acc.Links) != len(want) {
		t.Fatalf("links after import: %d, want %d", len(acc.Links), len(want))
	}
	for i, l := range acc.Links {
		if !bytes.Equal(l.Text, want[i].Text) ||
			!bytes.Equal(l.OpenPGPSignature, want[i].OpenPGPSignature) {
			t.Fatalf("link %d after import differs", i)
		}
	}
	if acc, err := b.Account("espresso@" + dumpHost); err != nil || !acc.Destroyed {
		t.Fatalf("destroyed address after import: %+v %v", acc, err)
	}
	inbox, _, err := b.List(salmon, FolderInbox, 0, false, 10)
	if err != nil || len(inbox) != 1 || !bytes.Equal(inbox[0].MailID, w.fromRemote[:]) {
		t.Fatalf("inbox after import: %+v %v", inbox, err)
	}
	raw, folders, _, err := b.Get(w.flat.addr.String(), w.toFlat[:])
	if err != nil || shyake.MailIDOf(raw) != w.toFlat || len(folders) != 1 {
		t.Fatalf("mail after import: %v %v", folders, err)
	}
	blocks, err := b.Blocks(salmon)
	if err != nil || len(blocks) != 1 || blocks[0] != remoteHost {
		t.Fatalf("blocks after import: %v %v", blocks, err)
	}
	if _, err := b.CheckOutbound(w.burnedOut[:]); !errors.Is(err, ErrBurned) {
		t.Fatalf("burn record after import: %v", err)
	}
}

// SPEC.md §16.3: a burn record is kept as §11.3 says, counted from
// burned_at.
func TestImportedBurnRecordsCountFromBurnedAt(t *testing.T) {
	d, w := validDump(t)
	s := openStore(t)
	must(t, s.Import(bytes.NewReader(d.bytes(t))))
	must(t, s.Prune(dumpNow+burnRelayKeepFor))
	if _, err := s.CheckOutbound(w.burnedOut[:]); !errors.Is(err, ErrBurned) {
		t.Fatal("a failed relay's record was dropped before 7 days")
	}
	if _, err := s.CheckOutbound(w.burnedIn[:]); err != nil {
		t.Fatalf("a relayed record outlived its window: %v", err)
	}
	must(t, s.Prune(dumpNow+burnRelayKeepFor+1))
	if _, err := s.CheckOutbound(w.burnedOut[:]); err != nil {
		t.Fatalf("a failed relay's record outlived 7 days: %v", err)
	}
}

func TestImportNeedsEmptyStorage(t *testing.T) {
	d, _ := validDump(t)
	raw := d.bytes(t)
	s := openStore(t)
	must(t, s.Import(bytes.NewReader(raw)))
	if err := s.Import(bytes.NewReader(raw)); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("second import: %v", err)
	}
	other := openStore(t)
	reg := Registration{Address: "x@" + dumpHost}
	if _, err := other.Register(reg, Policy{Mode: "open"}, 1); err != nil {
		t.Fatal(err)
	}
	if err := other.Import(bytes.NewReader(raw)); !errors.Is(err, ErrNotEmpty) {
		t.Fatalf("import over an account: %v", err)
	}
}

// SPEC.md §16.3: each import check rejects the whole export, and a failed
// import leaves the storage empty.
func TestImportChecks(t *testing.T) {
	for _, tc := range importCases {
		t.Run(tc.name, func(t *testing.T) {
			d, w := validDump(t)
			raw := tc.edit(t, d, w)
			if raw == nil {
				raw = d.bytes(t)
			}
			s := openStore(t)
			err := s.Import(bytes.NewReader(raw))
			if got := export.CheckOf(err); got != tc.check {
				t.Fatalf("check %d failed, want %d: %v", got, tc.check, err)
			}
			valid, _ := validDump(t)
			if err := s.Import(bytes.NewReader(valid.bytes(t))); err != nil {
				t.Fatalf("storage is not empty after a failed import: %v", err)
			}
		})
	}
}

type importCase struct {
	name  string
	check int
	edit  func(*testing.T, *dump, *world) []byte
}

func addr(t *testing.T, s string) shyake.Address {
	t.Helper()
	a, err := shyake.ParseAddress(s)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

var importCases = []importCase{
	{"five links", 3, func(t *testing.T, d *dump, w *world) []byte {
		l := makeLink(t, w.salmon.addr, w.salmon, 1)
		d.accounts[0].Links = append(d.accounts[0].Links, l, l, l)
		return nil
	}},
	{"link signature invalid", 3, func(_ *testing.T, d *dump, _ *world) []byte {
		d.accounts[0].Links[1].Signature[0] ^= 1
		return nil
	}},
	{"link to another identity", 3, func(t *testing.T, d *dump, w *world) []byte {
		other := newParty(t, w.salmon.addr.String())
		d.accounts[0].Links[0] = makeLink(t, w.salmon.addr, other, 1)
		return nil
	}},
	{"link of another account", 3, func(t *testing.T, d *dump, w *world) []byte {
		d.accounts[0].Links[0] = makeLink(t, w.flat.addr, w.salmon, 1)
		return nil
	}},
	{"link without an OpenPGP signature", 3, func(t *testing.T, d *dump, w *world) []byte {
		d.accounts[0].Links[0] = makeLink(t, w.salmon.addr, w.salmon, 0)
		return nil
	}},
	{"link with 8193 OpenPGP bytes", 3, func(t *testing.T, d *dump, w *world) []byte {
		l := makeLink(t, w.salmon.addr, w.salmon, shyake.MaxOpenPGPSignatureLen+1)
		d.accounts[0].Links[0] = l
		return nil
	}},
	{"link text malformed", 3, func(_ *testing.T, d *dump, _ *world) []byte {
		d.accounts[0].Links[0].Text = append(d.accounts[0].Links[0].Text, '\n')
		return nil
	}},
	{"another host", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.host = remoteHost
		return nil
	}},
	{"account of another host", 1, func(t *testing.T, d *dump, w *world) []byte {
		d.accounts = append(d.accounts, w.remote.record())
		return nil
	}},
	{"destroyed address of another host", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.destroyed = append(d.destroyed, "espresso@"+remoteHost)
		return nil
	}},
	{"non-canonical address", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.destroyed = append(d.destroyed, "Espresso@"+dumpHost)
		return nil
	}},
	{"block of another host", 1, func(_ *testing.T, d *dump, w *world) []byte {
		d.blocks = append(d.blocks, block{w.remote.addr.String(), "x.example"})
		return nil
	}},
	{"bad block target", 1, func(_ *testing.T, d *dump, w *world) []byte {
		d.blocks = append(d.blocks, block{w.salmon.addr.String(), "X.example"})
		return nil
	}},
	{"envelope does not decode", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.envelopes[0] = append(d.envelopes[0], 0)
		return nil
	}},
	{"kinds out of order", 1, func(t *testing.T, d *dump, _ *world) []byte {
		var buf bytes.Buffer
		x := export.NewWriter(&buf, d.host, dumpNow)
		must(t, x.Destroyed(d.destroyed[0]))
		must(t, x.Account(d.accounts[1]))
		must(t, x.End())
		return buf.Bytes()
	}},
	{"bytes after the end", 1, func(t *testing.T, d *dump, _ *world) []byte {
		return append(d.bytes(t), 0)
	}},
	{"bad magic", 1, func(t *testing.T, d *dump, _ *world) []byte {
		raw := d.bytes(t)
		raw[3] = 'X'
		return raw
	}},
	{"statement with relay 0", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.burns[0].Relay = export.RelayNone
		return nil
	}},
	{"relay 1 without statement", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.burns[0].Statement = nil
		return nil
	}},
	{"entry of another host", 1, func(_ *testing.T, d *dump, w *world) []byte {
		d.entries[2].addr = w.remote.addr.String()
		return nil
	}},
	{"exported_at above 2^53 - 1", 1, func(t *testing.T, d *dump, _ *world) []byte {
		raw := d.bytes(t)
		at := len("SHYI") + 2 + len(d.host)
		binary.BigEndian.PutUint64(raw[at:], export.MaxTime+1)
		return raw
	}},
	{"envelope created_at above 2^53 - 1", 1, func(_ *testing.T, d *dump, w *world) []byte {
		at := len("SHYE") + 3 + len(w.salmon.addr.String()) + len(w.flat.addr.String())
		binary.BigEndian.PutUint64(d.envelopes[0][at:], export.MaxTime+1)
		return nil
	}},
	{"received_at above 2^53 - 1", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.entries[2].receivedAt = export.MaxTime + 1 - dumpNow
		return nil
	}},
	{"burn created_at above 2^53 - 1", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.burns[2].CreatedAt = export.MaxTime + 1
		return nil
	}},
	{"burned_at above 2^53 - 1", 1, func(_ *testing.T, d *dump, _ *world) []byte {
		d.burns[2].BurnedAt = export.MaxTime + 1
		return nil
	}},
	{"account twice", 2, func(_ *testing.T, d *dump, _ *world) []byte {
		d.accounts = append(d.accounts, d.accounts[1])
		return nil
	}},
	{"account and destroyed address", 2, func(_ *testing.T, d *dump, w *world) []byte {
		d.destroyed = append(d.destroyed, w.flat.addr.String())
		return nil
	}},
	{"destroyed address twice", 2, func(_ *testing.T, d *dump, _ *world) []byte {
		d.destroyed = append(d.destroyed, d.destroyed[0])
		return nil
	}},
	{"endorsement of another key", 3, func(_ *testing.T, d *dump, w *world) []byte {
		d.accounts[1].Endorsement = w.remote.end.Marshal()
		return nil
	}},
	{"statements out of order", 3, func(_ *testing.T, d *dump, _ *world) []byte {
		s := d.accounts[0].Statements
		s[0], s[1] = s[1], s[0]
		return nil
	}},
	{"chain ends at another key", 3, func(_ *testing.T, d *dump, w *world) []byte {
		d.accounts[0].RecoveryKey = w.flat.recovery.PublicKey()
		return nil
	}},
	{"statement of another address", 3, func(t *testing.T, d *dump, w *world) []byte {
		flat := d.accounts[1]
		st, err := shyake.SignReplacement(
			w.flat.recovery, w.salmon.addr, shyake.Fingerprint{},
			flat.IdentityKey, flat.RecoveryKey, dumpNow,
		)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := st.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		flat.Statements = [][]byte{raw}
		flat.ReplacedKeys = []shyake.DSAPublicKey{{9}}
		return nil
	}},
	{"too many statements", 3, func(_ *testing.T, d *dump, _ *world) []byte {
		a := d.accounts[0]
		for len(a.Statements) <= shyake.MaxStatements {
			a.Statements = append(a.Statements, a.Statements[1])
			a.ReplacedKeys = append(a.ReplacedKeys, a.ReplacedKeys[1])
		}
		return nil
	}},
	{"replaced keys without statements", 3, func(_ *testing.T, d *dump, _ *world) []byte {
		d.accounts[1].ReplacedKeys = []shyake.DSAPublicKey{{9}}
		return nil
	}},
	{"one replaced key too few", 3, func(_ *testing.T, d *dump, _ *world) []byte {
		d.accounts[0].ReplacedKeys = d.accounts[0].ReplacedKeys[:1]
		return nil
	}},
	{"replaced key not the statement's", 3, func(_ *testing.T, d *dump, _ *world) []byte {
		d.accounts[0].ReplacedKeys[1] = shyake.DSAPublicKey{9}
		return nil
	}},
	{"identity key twice", 3, func(_ *testing.T, d *dump, _ *world) []byte {
		a := d.accounts[0]
		a.ReplacedKeys[0] = a.IdentityKey
		return nil
	}},
	{"envelope twice", 4, func(_ *testing.T, d *dump, _ *world) []byte {
		d.envelopes = append(d.envelopes, d.envelopes[0])
		return nil
	}},
	{"envelope without entry", 4, func(_ *testing.T, d *dump, _ *world) []byte {
		d.entries = d.entries[:2]
		return nil
	}},
	{"entry of no account", 5, func(_ *testing.T, d *dump, w *world) []byte {
		d.entries[0].addr = "macchiato@" + dumpHost
		return nil
	}},
	{"entry of a destroyed address", 5, func(_ *testing.T, d *dump, w *world) []byte {
		d.entries[0].addr = d.destroyed[0]
		return nil
	}},
	{"entry of no envelope", 5, func(_ *testing.T, d *dump, _ *world) []byte {
		d.entries[0].id = shyake.MailID{7}
		return nil
	}},
	{"inbox entry of the sender", 5, func(_ *testing.T, d *dump, _ *world) []byte {
		d.entries[0].folder = export.FolderInbox
		return nil
	}},
	{"sent entry of the recipient", 5, func(_ *testing.T, d *dump, _ *world) []byte {
		d.entries[1].folder = export.FolderSent
		return nil
	}},
	{"entry twice", 5, func(_ *testing.T, d *dump, _ *world) []byte {
		d.entries = append(d.entries, d.entries[2])
		return nil
	}},
	{"mail to oneself with two received_at", 5, func(t *testing.T, d *dump, w *world) []byte {
		self := seal(t, w.flat, w.flat, dumpNow)
		id := shyake.MailIDOf(self)
		flat := w.flat.addr.String()
		d.envelopes = append(d.envelopes, self)
		d.entries = append(
			d.entries,
			entryRec{flat, export.FolderInbox, id, 0},
			entryRec{flat, export.FolderSent, id, 1},
		)
		return nil
	}},
	{"block of no account", 6, func(_ *testing.T, d *dump, _ *world) []byte {
		d.blocks = append(d.blocks, block{d.destroyed[0], remoteHost})
		return nil
	}},
	{"block twice", 6, func(_ *testing.T, d *dump, _ *world) []byte {
		d.blocks = append(d.blocks, d.blocks[0])
		return nil
	}},
	{"burn record twice", 7, func(_ *testing.T, d *dump, _ *world) []byte {
		d.burns = append(d.burns, d.burns[2])
		return nil
	}},
	{"burn record of an envelope", 7, func(_ *testing.T, d *dump, w *world) []byte {
		d.burns[2].MailID = w.toFlat
		return nil
	}},
	{"burn record of two remote parties", 7, func(t *testing.T, d *dump, w *world) []byte {
		d.burns[2].Sender = w.remote.addr
		d.burns[2].Recipient = addr(t, "ristretto@"+remoteHost)
		return nil
	}},
	{"statement of another mail", 7, func(_ *testing.T, d *dump, _ *world) []byte {
		b := d.burns
		b[0].Statement, b[1].Statement = b[1].Statement, b[0].Statement
		return nil
	}},
	{"statement of no party", 7, func(t *testing.T, d *dump, w *world) []byte {
		d.burns[0].Statement = burnStatement(t, w.flat, w.burnedOut)
		return nil
	}},
	{"statement does not decode", 7, func(_ *testing.T, d *dump, _ *world) []byte {
		d.burns[0].Statement = append(d.burns[0].Statement, 0)
		return nil
	}},
	{"wrong record count", 8, func(t *testing.T, d *dump, _ *world) []byte {
		raw := d.bytes(t)
		raw[len(raw)-33]++
		return raw
	}},
	{"wrong hash", 8, func(t *testing.T, d *dump, _ *world) []byte {
		raw := d.bytes(t)
		raw[len(raw)-1]++
		return raw
	}},
	{"no end record", 8, func(t *testing.T, d *dump, _ *world) []byte {
		raw := d.bytes(t)
		return raw[:len(raw)-45]
	}},
}
