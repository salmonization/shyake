package export

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"hash"
	"io"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// Decoder reads an export as a stream and decodes it strictly (SPEC.md §6.1,
// §16.3).
type Decoder struct {
	r          *bufio.Reader
	h          hash.Hash
	host       string
	ExportedAt uint64
	records    uint64
	last       uint8
	done       bool
}

// NewDecoder reads the header of an export from r and checks that it is an
// export of host (import check 1).
func NewDecoder(r io.Reader, host string) (*Decoder, error) {
	d := &Decoder{r: bufio.NewReader(r), h: sha256.New(), host: host}
	head, err := d.read(5)
	if err != nil {
		return nil, err
	}
	if string(head[:4]) != magic || head[4] != version {
		return nil, Reject(1, "not an instance data export of version 1")
	}
	n, err := d.read(1)
	if err != nil {
		return nil, err
	}
	h, err := d.read(int(n[0]))
	if err != nil {
		return nil, err
	}
	if !printable(h) {
		return nil, Reject(1, "host is not printable ASCII")
	}
	if string(h) != host {
		return nil, Reject(1, "the export is of another host")
	}
	t, err := d.read(8)
	if err != nil {
		return nil, err
	}
	d.ExportedAt = binary.BigEndian.Uint64(t)
	if d.ExportedAt > MaxTime {
		return nil, Reject(1, "a time is above 2^53 - 1")
	}
	return d, nil
}

// read reads n bytes and adds them to the hash.
func (d *Decoder) read(n int) ([]byte, error) {
	b := make([]byte, n)
	if _, err := io.ReadFull(d.r, b); err != nil {
		if errors.Is(err, io.EOF) || errors.Is(err, io.ErrUnexpectedEOF) {
			return nil, Reject(1, "the export ends inside a field")
		}
		return nil, err
	}
	d.h.Write(b)
	return b, nil
}

// Next returns the next record: an *Account, an address string of a
// destroyed account, an *Envelope, an *Entry, a *Block, or a *Burn. After the
// end record, which it checks (import check 8), it returns io.EOF.
func (d *Decoder) Next() (any, error) {
	if d.done {
		return nil, io.EOF
	}
	kind, err := d.r.ReadByte()
	if errors.Is(err, io.EOF) {
		return nil, Reject(8, "the export has no end record")
	}
	if err != nil {
		return nil, err
	}
	if kind < KindAccount || kind > KindEnd || kind < d.last {
		return nil, Reject(1, "unknown record kind, or kinds out of order")
	}
	d.last = kind
	var sum []byte
	if kind == KindEnd {
		sum = d.h.Sum(nil)
	}
	d.h.Write([]byte{kind})
	n, err := d.read(4)
	if err != nil {
		return nil, err
	}
	size := binary.BigEndian.Uint32(n)
	if size > MaxBody {
		return nil, Reject(1, "record body too large")
	}
	body, err := d.read(int(size))
	if err != nil {
		return nil, err
	}
	p := &parser{b: body}
	var rec any
	switch kind {
	case KindAccount:
		rec, err = d.account(p)
	case KindDestroyed:
		rec, err = d.destroyed(p)
	case KindEnvelope:
		rec, err = envelope(p)
	case KindEntry:
		rec, err = d.entry(p)
	case KindBlock:
		rec, err = d.block(p)
	case KindBurn:
		rec, err = d.burn(p)
	default:
		return nil, d.end(p, sum)
	}
	if err != nil {
		return nil, err
	}
	d.records++
	return rec, nil
}

func (d *Decoder) end(p *parser, sum []byte) error {
	records := p.u64()
	got := p.next(sha256.Size)
	if err := p.finish(); err != nil {
		return err
	}
	if records != d.records || !bytes.Equal(got, sum) {
		return Reject(8, "the end record does not match the export")
	}
	if _, err := d.r.ReadByte(); !errors.Is(err, io.EOF) {
		if err != nil {
			return err
		}
		return Reject(1, "bytes follow the end record")
	}
	d.done = true
	return io.EOF
}

// local reads an address of the instance's host (import check 1).
func (d *Decoder) local(p *parser) shyake.Address {
	a := p.address()
	if p.ok() && a.Host() != d.host {
		p.fail("an address of another host")
	}
	return a
}

func (d *Decoder) account(p *parser) (*Account, error) {
	a := &Account{Address: d.local(p)}
	copy(a.IdentityKey[:], p.next(len(a.IdentityKey)))
	copy(a.RecoveryKey[:], p.next(len(a.RecoveryKey)))
	a.Endorsement = p.next(shyake.EndorsementSize)
	n := p.u16()
	for i := 0; i < int(n) && p.ok(); i++ {
		a.Statements = append(a.Statements, p.var32())
	}
	n = p.u16()
	for i := 0; i < int(n) && p.ok(); i++ {
		var k shyake.DSAPublicKey
		copy(k[:], p.next(len(k)))
		a.ReplacedKeys = append(a.ReplacedKeys, k)
	}
	n = p.u16()
	for i := 0; i < int(n) && p.ok(); i++ {
		a.Links = append(a.Links, p.link())
	}
	if err := p.finish(); err != nil {
		return nil, err
	}
	end, err := shyake.ParseEndorsement(a.Endorsement)
	if err != nil {
		return nil, Reject(1, "an endorsement does not decode")
	}
	a.NotBefore = end.NotBefore
	statements := make([]*shyake.ReplacementStatement, len(a.Statements))
	for i, raw := range a.Statements {
		if statements[i], err = shyake.ParseReplacementStatement(raw); err != nil {
			return nil, Reject(1, "a statement does not decode")
		}
	}
	if _, err := end.Verify(a.IdentityKey); err != nil {
		return nil, Reject(3, "an endorsement does not verify with its identity key")
	}
	err = shyake.CheckStatements(a.Address, statements, a.IdentityKey, a.RecoveryKey)
	if err != nil {
		return nil, Reject(3, "the statements do not form a chain")
	}
	if len(a.ReplacedKeys) != len(statements) {
		return nil, Reject(3, "replaced_keys does not have one key per statement")
	}
	seen := map[shyake.DSAPublicKey]bool{a.IdentityKey: true}
	for i, k := range a.ReplacedKeys {
		if i > 0 && k != statements[i-1].NewIdentityKey {
			return nil, Reject(3, "a replaced key is not its statement's new key")
		}
		if seen[k] {
			return nil, Reject(3, "an identity key appears twice")
		}
		seen[k] = true
	}
	if err := checkLinks(a, statements); err != nil {
		return nil, err
	}
	return a, nil
}

// checkLinks is the last part of import check 3: at most 4 links, each
// passing the checks of SPEC.md §9.5.12.
func checkLinks(a *Account, statements []*shyake.ReplacementStatement) error {
	if len(a.Links) > shyake.MaxLinks {
		return Reject(3, "an account has more than 4 links")
	}
	current := shyake.FingerprintOf(a.IdentityKey, a.RecoveryKey)
	for i := range a.Links {
		if shyake.CheckLinkToStore(a.Address, &a.Links[i], current, statements) != nil {
			return Reject(3, "a link fails the checks of SPEC.md §9.5.12")
		}
	}
	return nil
}

func (d *Decoder) destroyed(p *parser) (string, error) {
	a := d.local(p)
	return a.String(), p.finish()
}

func envelope(p *parser) (*Envelope, error) {
	raw := p.var32()
	if err := p.finish(); err != nil {
		return nil, err
	}
	env, err := shyake.ParseEnvelope(raw)
	if err != nil {
		return nil, Reject(1, "an envelope does not decode")
	}
	if env.Header.CreatedAt > MaxTime {
		return nil, Reject(1, "a time is above 2^53 - 1")
	}
	return &Envelope{Raw: raw, ID: shyake.MailIDOf(raw), Header: env.Header}, nil
}

func (d *Decoder) entry(p *parser) (*Entry, error) {
	e := &Entry{Address: d.local(p), Folder: p.u8()}
	if p.ok() && e.Folder != FolderInbox && e.Folder != FolderSent {
		p.fail("unknown folder")
	}
	copy(e.MailID[:], p.next(len(e.MailID)))
	e.ReceivedAt = p.time()
	return e, p.finish()
}

func (d *Decoder) block(p *parser) (*Block, error) {
	b := &Block{Address: d.local(p), Target: p.ascii8()}
	if err := p.finish(); err != nil {
		return nil, err
	}
	if _, err := shyake.ParseAddress(b.Target); err != nil {
		if _, err := shyake.ParseHost(b.Target); err != nil {
			return nil, Reject(1, "a block target is no canonical address or host")
		}
	}
	return b, nil
}

func (d *Decoder) burn(p *parser) (*Burn, error) {
	r := &Burn{}
	copy(r.MailID[:], p.next(len(r.MailID)))
	r.Sender = p.address()
	r.Recipient = p.address()
	r.CreatedAt = p.time()
	r.BurnedAt = p.time()
	r.Relay = p.u8()
	if p.ok() && r.Relay > RelayDone {
		p.fail("unknown relay state")
	}
	present := p.optional()
	if present {
		r.Statement = p.var32()
	}
	if err := p.finish(); err != nil {
		return nil, err
	}
	if present != (r.Relay != RelayNone) {
		return nil, Reject(1, "a burn statement is present exactly when relay is not 0")
	}
	if r.Sender.Host() != d.host && r.Recipient.Host() != d.host {
		return nil, Reject(7, "neither party of a burn record has the instance's host")
	}
	if !present {
		return r, nil
	}
	st, err := shyake.ParseBurnStatement(r.Statement)
	if err != nil {
		return nil, Reject(7, "a burn statement does not decode")
	}
	if st.MailID != r.MailID || (st.Actor != r.Sender && st.Actor != r.Recipient) {
		return nil, Reject(7, "a burn statement does not belong to its record")
	}
	return r, nil
}

// parser decodes a record body by the rules of SPEC.md §6.1. The first
// failure sticks.
type parser struct {
	b   []byte
	why string
}

func (p *parser) fail(why string) {
	if p.why == "" {
		p.why = why
	}
	p.b = nil
}

func (p *parser) next(n int) []byte {
	if p.why != "" {
		return nil
	}
	if n > len(p.b) {
		p.fail("a length runs past the end of a record")
		return nil
	}
	out := p.b[:n:n]
	p.b = p.b[n:]
	return out
}

func (p *parser) u8() uint8 {
	if b := p.next(1); b != nil {
		return b[0]
	}
	return 0
}

func (p *parser) u16() uint16 {
	if b := p.next(2); b != nil {
		return binary.BigEndian.Uint16(b)
	}
	return 0
}

func (p *parser) u64() uint64 {
	if b := p.next(8); b != nil {
		return binary.BigEndian.Uint64(b)
	}
	return 0
}

func (p *parser) time() uint64 {
	t := p.u64()
	if t > MaxTime {
		p.fail("a time is above 2^53 - 1")
	}
	return t
}

func (p *parser) var32() []byte {
	b := p.next(4)
	if b == nil {
		return nil
	}
	n := binary.BigEndian.Uint32(b)
	if uint64(n) > uint64(len(p.b)) {
		p.fail("a length runs past the end of a record")
		return nil
	}
	return p.next(int(n))
}

func (p *parser) var16() []byte {
	n := p.u16()
	if p.why == "" && int(n) > len(p.b) {
		p.fail("a length runs past the end of a record")
		return nil
	}
	return p.next(int(n))
}

func (p *parser) link() shyake.Link {
	var l shyake.Link
	l.Text = p.var16()
	copy(l.IdentityKey[:], p.next(len(l.IdentityKey)))
	copy(l.RecoveryKey[:], p.next(len(l.RecoveryKey)))
	l.Signature = p.next(shyake.DSASignatureSize)
	l.OpenPGPSignature = p.var16()
	return l
}

func (p *parser) ascii8() string {
	b := p.next(int(p.u8()))
	if p.why == "" && !printable(b) {
		p.fail("text is not printable ASCII")
	}
	return string(b)
}

func (p *parser) address() shyake.Address {
	s := p.ascii8()
	if p.why != "" {
		return shyake.Address{}
	}
	a, err := shyake.ParseAddress(s)
	if err != nil {
		p.fail("an address is not canonical")
	}
	return a
}

func (p *parser) optional() bool {
	switch p.u8() {
	case 0:
		return false
	case 1:
		return p.why == ""
	default:
		p.fail("an optional tag is not 0 or 1")
		return false
	}
}

func (p *parser) finish() error {
	if p.why == "" && len(p.b) != 0 {
		p.fail("bytes are left over after a record's last field")
	}
	if p.why != "" {
		return Reject(1, p.why)
	}
	return nil
}

func printable(b []byte) bool {
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return false
		}
	}
	return true
}

func (p *parser) ok() bool { return p.why == "" }
