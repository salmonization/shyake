// SPEC.md §16.3.
package export

import (
	"bufio"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"hash"
	"io"
	"math"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// SPEC.md §16.3.
const (
	KindAccount   = 1
	KindDestroyed = 2
	KindEnvelope  = 3
	KindEntry     = 4
	KindBlock     = 5
	KindBurn      = 6
	KindEnd       = 7
)

const (
	FolderInbox = 1
	FolderSent  = 2
)

const (
	RelayNone   = 0
	RelayFailed = 1
	RelayDone   = 2
)

const (
	magic   = "SHYI"
	version = 1

	MaxBody = 8 << 20

	// SPEC.md §16.3 check 1.
	MaxTime = 1<<53 - 1
)

// SPEC.md §16.3.
type Error struct {
	Check  int
	Reason string
}

func (e *Error) Error() string {
	return fmt.Sprintf("export: import check %d: %s", e.Check, e.Reason)
}

func Reject(check int, reason string) error { return &Error{check, reason} }

func CheckOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Check
	}
	return 0
}

// Record is one record of kind 1 to 6 (SPEC.md §16.3).
type Record interface{ record() }

func (*Account) record()   {}
func (*Destroyed) record() {}
func (*Envelope) record()  {}
func (*Entry) record()     {}
func (*Block) record()     {}
func (*Burn) record()      {}

type Account struct {
	Address      shyake.Address
	IdentityKey  shyake.DSAPublicKey
	RecoveryKey  shyake.DSAPublicKey
	Endorsement  []byte
	NotBefore    uint64
	Statements   [][]byte
	ReplacedKeys []shyake.DSAPublicKey
	Links        []shyake.Link
}

type Destroyed struct{ Address shyake.Address }

type Envelope struct {
	Raw    []byte
	ID     shyake.MailID
	Header shyake.Header
}

type Entry struct {
	Address    shyake.Address
	Folder     uint8
	MailID     shyake.MailID
	ReceivedAt uint64
}

type Block struct {
	Address shyake.Address
	Target  string
}

type Burn struct {
	MailID    shyake.MailID
	Sender    shyake.Address
	Recipient shyake.Address
	CreatedAt uint64
	BurnedAt  uint64
	Relay     uint8
	Statement []byte
}

type Writer struct {
	w       *bufio.Writer
	h       hash.Hash
	records uint64
	err     error
}

func NewWriter(w io.Writer, host string, exportedAt uint64) *Writer {
	x := &Writer{w: bufio.NewWriter(w), h: sha256.New()}
	b := &enc{b: append([]byte(magic), version)}
	b.ascii8(host)
	b.u64(exportedAt)
	x.err = b.err
	x.write(b.b)
	return x
}

func (x *Writer) write(b []byte) {
	if x.err != nil {
		return
	}
	x.h.Write(b)
	_, x.err = x.w.Write(b)
}

func (x *Writer) record(kind uint8, body *enc) error {
	if x.err == nil {
		x.err = body.err
	}
	head := &enc{b: []byte{kind}}
	head.len32(len(body.b))
	x.write(head.b)
	x.write(body.b)
	x.records++
	return x.err
}

func (x *Writer) Account(a *Account) error {
	b := &enc{}
	b.ascii8(a.Address.String())
	b.raw(a.IdentityKey[:])
	b.raw(a.RecoveryKey[:])
	b.raw(a.Endorsement)
	b.len16(len(a.Statements))
	for _, st := range a.Statements {
		b.var32(st)
	}
	b.len16(len(a.ReplacedKeys))
	for _, k := range a.ReplacedKeys {
		b.raw(k[:])
	}
	b.len16(len(a.Links))
	for i := range a.Links {
		l := &a.Links[i]
		b.var16(l.Text)
		b.raw(l.IdentityKey[:])
		b.raw(l.RecoveryKey[:])
		b.fixed(l.Signature, shyake.DSASignatureSize)
		b.var16(l.OpenPGPSignature)
	}
	return x.record(KindAccount, b)
}

func (x *Writer) Destroyed(addr string) error {
	b := &enc{}
	b.ascii8(addr)
	return x.record(KindDestroyed, b)
}

func (x *Writer) Envelope(raw []byte) error {
	b := &enc{}
	b.var32(raw)
	return x.record(KindEnvelope, b)
}

func (x *Writer) Entry(addr string, folder uint8, id []byte, receivedAt uint64) error {
	b := &enc{}
	b.ascii8(addr)
	b.raw([]byte{folder})
	b.raw(id)
	b.u64(receivedAt)
	return x.record(KindEntry, b)
}

func (x *Writer) Block(addr, target string) error {
	b := &enc{}
	b.ascii8(addr)
	b.ascii8(target)
	return x.record(KindBlock, b)
}

func (x *Writer) Burn(r *Burn) error {
	b := &enc{}
	b.raw(r.MailID[:])
	b.ascii8(r.Sender.String())
	b.ascii8(r.Recipient.String())
	b.u64(r.CreatedAt)
	b.u64(r.BurnedAt)
	b.raw([]byte{r.Relay})
	if r.Statement == nil {
		b.raw([]byte{0})
	} else {
		b.raw([]byte{1})
		b.var32(r.Statement)
	}
	return x.record(KindBurn, b)
}

func (x *Writer) End() error {
	b := &enc{}
	b.u64(x.records)
	b.raw(x.h.Sum(nil))
	if err := x.record(KindEnd, b); err != nil {
		return err
	}
	return x.w.Flush()
}

// SPEC.md §6.1.
type enc struct {
	b   []byte
	err error
}

func (e *enc) fail()          { e.err = errors.New("export: a field is out of range") }
func (e *enc) raw(b []byte)   { e.b = append(e.b, b...) }
func (e *enc) u64(v uint64)   { e.b = binary.BigEndian.AppendUint64(e.b, v) }
func (e *enc) var16(b []byte) { e.len16(len(b)); e.raw(b) }
func (e *enc) var32(b []byte) { e.len32(len(b)); e.raw(b) }

func (e *enc) fixed(b []byte, n int) {
	if len(b) != n {
		e.fail()
	}
	e.raw(b)
}

func (e *enc) ascii8(s string) {
	if n := len(s); n < 0 || n > math.MaxUint8 {
		e.fail()
	} else {
		e.b = append(e.b, uint8(n))
		e.raw([]byte(s))
	}
}

func (e *enc) len16(n int) {
	if n < 0 || n > math.MaxUint16 {
		e.fail()
		return
	}
	e.b = binary.BigEndian.AppendUint16(e.b, uint16(n))
}

func (e *enc) len32(n int) {
	if n < 0 || uint64(n) > math.MaxUint32 {
		e.fail()
		return
	}
	e.b = binary.BigEndian.AppendUint32(e.b, uint32(n))
}
