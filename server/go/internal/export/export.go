// Package export encodes and decodes the instance data export of SPEC.md
// §16.3. The Decoder runs every import check that a record can show on its
// own. The checks that relate records to each other belong to the importer.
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

// Record kinds (SPEC.md §16.3).
const (
	KindAccount   = 1
	KindDestroyed = 2
	KindEnvelope  = 3
	KindEntry     = 4
	KindBlock     = 5
	KindBurn      = 6
	KindEnd       = 7
)

// Folders of an entry record.
const (
	FolderInbox = 1
	FolderSent  = 2
)

// Relay states of a burn record.
const (
	RelayNone   = 0
	RelayFailed = 1
	RelayDone   = 2
)

const (
	magic   = "SHYI"
	version = 1

	// MaxBody bounds the body of one record. The largest record a
	// conforming instance can write, an account with 64 statements, is
	// below 1 MiB (SPEC.md §6.4, §6.8, §8.4).
	MaxBody = 8 << 20

	// MaxTime is the largest time an export holds, the largest integer of
	// SPEC.md §9.1 (§16.3 check 1).
	MaxTime = 1<<53 - 1
)

// Error is an import check of SPEC.md §16.3 that failed. Check is its
// number, from 1 to 8.
type Error struct {
	Check  int
	Reason string
}

func (e *Error) Error() string {
	return fmt.Sprintf("export: import check %d: %s", e.Check, e.Reason)
}

// Reject returns the Error of a failed import check.
func Reject(check int, reason string) error { return &Error{check, reason} }

// CheckOf returns the number of the failed import check in err's chain, or 0.
func CheckOf(err error) int {
	var e *Error
	if errors.As(err, &e) {
		return e.Check
	}
	return 0
}

// Account is a record of kind 1.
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

// Envelope is a record of kind 3.
type Envelope struct {
	Raw    []byte
	ID     shyake.MailID
	Header shyake.Header
}

// Entry is a record of kind 4.
type Entry struct {
	Address    shyake.Address
	Folder     uint8
	MailID     shyake.MailID
	ReceivedAt uint64
}

// Block is a record of kind 5. Target is a canonical address or host.
type Block struct {
	Address shyake.Address
	Target  string
}

// Burn is a record of kind 6. In a valid record, Statement is nil exactly
// when Relay is RelayNone.
type Burn struct {
	MailID    shyake.MailID
	Sender    shyake.Address
	Recipient shyake.Address
	CreatedAt uint64
	BurnedAt  uint64
	Relay     uint8
	Statement []byte
}

// Writer writes an export as a stream. It counts the records and hashes
// every byte for the end record.
type Writer struct {
	w       *bufio.Writer
	h       hash.Hash
	records uint64
	err     error
}

// NewWriter writes the header of an export of host to w.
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

// Account writes a record of kind 1.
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

// Destroyed writes a record of kind 2.
func (x *Writer) Destroyed(addr string) error {
	b := &enc{}
	b.ascii8(addr)
	return x.record(KindDestroyed, b)
}

// Envelope writes a record of kind 3.
func (x *Writer) Envelope(raw []byte) error {
	b := &enc{}
	b.var32(raw)
	return x.record(KindEnvelope, b)
}

// Entry writes a record of kind 4.
func (x *Writer) Entry(addr string, folder uint8, id []byte, receivedAt uint64) error {
	b := &enc{}
	b.ascii8(addr)
	b.raw([]byte{folder})
	b.raw(id)
	b.u64(receivedAt)
	return x.record(KindEntry, b)
}

// Block writes a record of kind 5.
func (x *Writer) Block(addr, target string) error {
	b := &enc{}
	b.ascii8(addr)
	b.ascii8(target)
	return x.record(KindBlock, b)
}

// Burn writes a record of kind 6.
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

// End writes the end record and flushes the stream.
func (x *Writer) End() error {
	b := &enc{}
	b.u64(x.records)
	b.raw(x.h.Sum(nil))
	if err := x.record(KindEnd, b); err != nil {
		return err
	}
	return x.w.Flush()
}

// enc builds a record body by the rules of SPEC.md §6.1. A length out of
// range fails the body.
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
