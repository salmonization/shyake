package suite

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"math"
	"slices"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// Record kinds and folder codes of SPEC.md §16.3.
const (
	ExportMagic   = "SHYI"
	ExportVersion = 1

	ExportKindAccount   uint8 = 1
	ExportKindDestroyed uint8 = 2
	ExportKindEnvelope  uint8 = 3
	ExportKindEntry     uint8 = 4
	ExportKindBlock     uint8 = 5
	ExportKindBurn      uint8 = 6
	ExportKindEnd       uint8 = 7

	ExportFolderInbox uint8 = 1
	ExportFolderSent  uint8 = 2

	ExportBurnRelayNone   uint8 = 0
	ExportBurnRelayFailed uint8 = 1
	ExportBurnRelayDone   uint8 = 2
)

// InstanceExport is a decoded SHYI instance data export (SPEC.md §16.3).
type InstanceExport struct {
	Host       string
	ExportedAt uint64
	Accounts   []ExportAccount
	Destroyed  []shyake.Address
	Envelopes  []ExportEnvelope
	Entries    []ExportEntry
	Blocks     []ExportBlock
	Burns      []ExportBurn
	EndRecords uint64
	EndHash    [32]byte
}

// ExportAccount is one kind-1 account record (SPEC.md §16.3).
type ExportAccount struct {
	Address      shyake.Address
	IdentityKey  shyake.DSAPublicKey
	RecoveryKey  shyake.DSAPublicKey
	Endorsement  []byte
	Statements   [][]byte
	ReplacedKeys []shyake.DSAPublicKey
	Links        []shyake.Link
}

// ExportEnvelope is one kind-3 envelope record (SPEC.md §16.3).
type ExportEnvelope struct {
	MailID shyake.MailID
	Raw    []byte
}

// ExportEntry is one kind-4 mailbox entry record (SPEC.md §16.3).
type ExportEntry struct {
	Address    shyake.Address
	Folder     uint8
	MailID     shyake.MailID
	ReceivedAt uint64
}

// ExportBlock is one kind-5 block record (SPEC.md §16.3).
type ExportBlock struct {
	Address shyake.Address
	Target  string
}

// ExportBurn is one kind-6 burn record (SPEC.md §16.3).
type ExportBurn struct {
	MailID       shyake.MailID
	Sender       shyake.Address
	Recipient    shyake.Address
	CreatedAt    uint64
	BurnedAt     uint64
	Relay        uint8
	HasStatement bool
	Statement    []byte
}

// RawExportRecord is an untyped (kind, body) record used to craft mutated
// exports for rejection tests (SPEC.md §16.3).
type RawExportRecord struct {
	Kind uint8
	Body []byte
}

// EndRecordOverride lets rejection tests override the end record's count or
// hash without recomputing valid values.
type EndRecordOverride struct {
	Records *uint64
	Hash    *[32]byte
}

type exportReader struct {
	b   []byte
	off int
}

func (r *exportReader) remaining() int { return len(r.b) - r.off }

func (r *exportReader) next(n int) ([]byte, error) {
	if n < 0 || n > r.remaining() {
		return nil, fmt.Errorf("truncated: need %d bytes, have %d", n, r.remaining())
	}
	out := r.b[r.off : r.off+n]
	r.off += n
	return out, nil
}

func (r *exportReader) u8() (uint8, error) {
	b, err := r.next(1)
	if err != nil {
		return 0, err
	}
	return b[0], nil
}

func (r *exportReader) u16() (uint16, error) {
	b, err := r.next(2)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint16(b), nil
}

func (r *exportReader) u32() (uint32, error) {
	b, err := r.next(4)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint32(b), nil
}

func (r *exportReader) u64() (uint64, error) {
	b, err := r.next(8)
	if err != nil {
		return 0, err
	}
	return binary.BigEndian.Uint64(b), nil
}

func (r *exportReader) ascii8() (string, error) {
	n, err := r.u8()
	if err != nil {
		return "", err
	}
	b, err := r.next(int(n))
	if err != nil {
		return "", err
	}
	for _, c := range b {
		if c < 0x21 || c > 0x7e {
			return "", fmt.Errorf("non-printable ASCII byte 0x%02x in ascii8", c)
		}
	}
	return string(b), nil
}

func (r *exportReader) address() (shyake.Address, error) {
	s, err := r.ascii8()
	if err != nil {
		return shyake.Address{}, err
	}
	return shyake.ParseAddress(s)
}

func (r *exportReader) var16() ([]byte, error) {
	n, err := r.u16()
	if err != nil {
		return nil, err
	}
	rem := r.remaining()
	if rem < 0 || int(n) > rem {
		return nil, fmt.Errorf("var16 length %d exceeds remaining %d", n, rem)
	}
	b, err := r.next(int(n))
	if err != nil {
		return nil, err
	}
	return bytes.Clone(b), nil
}

func (r *exportReader) var32() ([]byte, error) {
	n, err := r.u32()
	if err != nil {
		return nil, err
	}
	rem := r.remaining()
	if rem < 0 || uint64(n) > uint64(rem) {
		return nil, fmt.Errorf("var32 length %d exceeds remaining %d", n, rem)
	}
	b, err := r.next(int(n))
	if err != nil {
		return nil, err
	}
	return bytes.Clone(b), nil
}

// ParseInstanceExport strictly decodes a SHYI export stream and checks its
// header, kind order, body framing, mailbox entry order, record count, and
// trailing SHA-256 hash (SPEC.md §16.3).
func ParseInstanceExport(raw []byte, expectedHost string) (*InstanceExport, error) {
	r := &exportReader{b: raw}

	magic, err := r.next(4)
	if err != nil {
		return nil, fmt.Errorf("read magic: %w", err)
	}
	if string(magic) != ExportMagic {
		return nil, fmt.Errorf("bad magic %q, want %q", magic, ExportMagic)
	}
	ver, err := r.u8()
	if err != nil {
		return nil, fmt.Errorf("read version: %w", err)
	}
	if ver != ExportVersion {
		return nil, fmt.Errorf("bad version %d, want %d", ver, ExportVersion)
	}
	hostStr, err := r.ascii8()
	if err != nil {
		return nil, fmt.Errorf("read host: %w", err)
	}
	host, err := shyake.ParseHost(hostStr)
	if err != nil {
		return nil, fmt.Errorf("non-canonical host %q: %w", hostStr, err)
	}
	if expectedHost != "" && host != expectedHost {
		return nil, fmt.Errorf("host = %q, want %q", host, expectedHost)
	}
	exportedAt, err := r.u64()
	if err != nil {
		return nil, fmt.Errorf("read exported_at: %w", err)
	}

	out := &InstanceExport{
		Host:       host,
		ExportedAt: exportedAt,
	}

	type folderKey struct {
		addr   string
		folder uint8
	}
	lastReceived := make(map[folderKey]uint64)

	var prevKind uint8
	var count uint64
	sawEnd := false

	for r.remaining() > 0 {
		recStart := r.off
		kind, err := r.u8()
		if err != nil {
			return nil, fmt.Errorf("read record kind: %w", err)
		}
		if kind < ExportKindAccount || kind > ExportKindEnd {
			return nil, fmt.Errorf("unknown record kind %d", kind)
		}
		if sawEnd {
			return nil, errors.New("trailing record after end record")
		}
		if kind < prevKind {
			return nil, fmt.Errorf("record kind %d follows kind %d", kind, prevKind)
		}
		prevKind = kind

		bodyBytes, err := r.var32()
		if err != nil {
			return nil, fmt.Errorf("read kind %d body: %w", kind, err)
		}
		br := &exportReader{b: bodyBytes}

		switch kind {
		case ExportKindAccount:
			acct, err := decodeExportAccount(br)
			if err != nil {
				return nil, fmt.Errorf("kind 1 (account): %w", err)
			}
			out.Accounts = append(out.Accounts, acct)
			count++
		case ExportKindDestroyed:
			addr, err := br.address()
			if err != nil {
				return nil, fmt.Errorf("kind 2 (destroyed): %w", err)
			}
			out.Destroyed = append(out.Destroyed, addr)
			count++
		case ExportKindEnvelope:
			envRaw, err := br.var32()
			if err != nil {
				return nil, fmt.Errorf("kind 3 (envelope): %w", err)
			}
			if _, err := shyake.ParseEnvelope(envRaw); err != nil {
				return nil, fmt.Errorf("kind 3 (envelope) invalid: %w", err)
			}
			out.Envelopes = append(out.Envelopes, ExportEnvelope{
				MailID: shyake.MailIDOf(envRaw),
				Raw:    envRaw,
			})
			count++
		case ExportKindEntry:
			entry, err := decodeExportEntry(br)
			if err != nil {
				return nil, fmt.Errorf("kind 4 (entry): %w", err)
			}
			fk := folderKey{addr: entry.Address.String(), folder: entry.Folder}
			if prev, ok := lastReceived[fk]; ok && entry.ReceivedAt < prev {
				return nil, fmt.Errorf(
					"kind 4 (entry) for %s folder %d out of order: %d < %d",
					fk.addr, fk.folder, entry.ReceivedAt, prev,
				)
			}
			lastReceived[fk] = entry.ReceivedAt
			out.Entries = append(out.Entries, entry)
			count++
		case ExportKindBlock:
			blk, err := decodeExportBlock(br)
			if err != nil {
				return nil, fmt.Errorf("kind 5 (block): %w", err)
			}
			out.Blocks = append(out.Blocks, blk)
			count++
		case ExportKindBurn:
			burn, err := decodeExportBurn(br)
			if err != nil {
				return nil, fmt.Errorf("kind 6 (burn): %w", err)
			}
			out.Burns = append(out.Burns, burn)
			count++
		case ExportKindEnd:
			recCount, err := br.u64()
			if err != nil {
				return nil, fmt.Errorf("kind 7 (end) records: %w", err)
			}
			hashSlice, err := br.next(32)
			if err != nil {
				return nil, fmt.Errorf("kind 7 (end) hash: %w", err)
			}
			var gotHash [32]byte
			copy(gotHash[:], hashSlice)
			if recCount != count {
				return nil, fmt.Errorf(
					"kind 7 records = %d, want %d", recCount, count,
				)
			}
			wantHash := sha256.Sum256(raw[:recStart])
			if gotHash != wantHash {
				return nil, fmt.Errorf(
					"kind 7 hash mismatch: got %x, want %x", gotHash, wantHash,
				)
			}
			out.EndRecords = recCount
			out.EndHash = gotHash
			sawEnd = true
		}

		if br.remaining() != 0 {
			return nil, fmt.Errorf(
				"kind %d body has %d trailing bytes", kind, br.remaining(),
			)
		}
	}

	if !sawEnd {
		return nil, errors.New("missing kind 7 end record")
	}
	return out, nil
}

func decodeExportAccount(r *exportReader) (ExportAccount, error) {
	addr, err := r.address()
	if err != nil {
		return ExportAccount{}, fmt.Errorf("address: %w", err)
	}
	idBytes, err := r.next(shyake.DSAPublicKeySize)
	if err != nil {
		return ExportAccount{}, fmt.Errorf("identity_key: %w", err)
	}
	recBytes, err := r.next(shyake.DSAPublicKeySize)
	if err != nil {
		return ExportAccount{}, fmt.Errorf("recovery_key: %w", err)
	}
	endBytes, err := r.next(shyake.EndorsementSize)
	if err != nil {
		return ExportAccount{}, fmt.Errorf("endorsement: %w", err)
	}
	if _, err := shyake.ParseEndorsement(endBytes); err != nil {
		return ExportAccount{}, fmt.Errorf("parse endorsement: %w", err)
	}

	stmtCount, err := r.u16()
	if err != nil {
		return ExportAccount{}, fmt.Errorf("statements count: %w", err)
	}
	stmts := make([][]byte, 0, stmtCount)
	for i := range stmtCount {
		sRaw, err := r.var32()
		if err != nil {
			return ExportAccount{}, fmt.Errorf("statement[%d]: %w", i, err)
		}
		if _, err := shyake.ParseReplacementStatement(sRaw); err != nil {
			return ExportAccount{}, fmt.Errorf("parse statement[%d]: %w", i, err)
		}
		stmts = append(stmts, sRaw)
	}

	repCount, err := r.u16()
	if err != nil {
		return ExportAccount{}, fmt.Errorf("replaced_keys count: %w", err)
	}
	repKeys := make([]shyake.DSAPublicKey, 0, repCount)
	for i := range repCount {
		kb, err := r.next(shyake.DSAPublicKeySize)
		if err != nil {
			return ExportAccount{}, fmt.Errorf("replaced_keys[%d]: %w", i, err)
		}
		var pk shyake.DSAPublicKey
		copy(pk[:], kb)
		repKeys = append(repKeys, pk)
	}

	linkCount, err := r.u16()
	if err != nil {
		return ExportAccount{}, fmt.Errorf("links count: %w", err)
	}
	links := make([]shyake.Link, 0, linkCount)
	for i := range linkCount {
		text, err := r.var16()
		if err != nil {
			return ExportAccount{}, fmt.Errorf("links[%d].text: %w", i, err)
		}
		lIDBytes, err := r.next(shyake.DSAPublicKeySize)
		if err != nil {
			return ExportAccount{}, fmt.Errorf("links[%d].identity_key: %w", i, err)
		}
		lRecBytes, err := r.next(shyake.DSAPublicKeySize)
		if err != nil {
			return ExportAccount{}, fmt.Errorf("links[%d].recovery_key: %w", i, err)
		}
		lSigBytes, err := r.next(shyake.DSASignatureSize)
		if err != nil {
			return ExportAccount{}, fmt.Errorf("links[%d].signature: %w", i, err)
		}
		pgpSig, err := r.var16()
		if err != nil {
			return ExportAccount{}, fmt.Errorf("links[%d] openpgp sig: %w", i, err)
		}
		var lID, lRec shyake.DSAPublicKey
		copy(lID[:], lIDBytes)
		copy(lRec[:], lRecBytes)
		links = append(links, shyake.Link{
			Text:             text,
			IdentityKey:      lID,
			RecoveryKey:      lRec,
			Signature:        bytes.Clone(lSigBytes),
			OpenPGPSignature: pgpSig,
		})
	}

	var idPub, recPub shyake.DSAPublicKey
	copy(idPub[:], idBytes)
	copy(recPub[:], recBytes)
	return ExportAccount{
		Address:      addr,
		IdentityKey:  idPub,
		RecoveryKey:  recPub,
		Endorsement:  bytes.Clone(endBytes),
		Statements:   stmts,
		ReplacedKeys: repKeys,
		Links:        links,
	}, nil
}

func decodeExportEntry(r *exportReader) (ExportEntry, error) {
	addr, err := r.address()
	if err != nil {
		return ExportEntry{}, fmt.Errorf("address: %w", err)
	}
	folder, err := r.u8()
	if err != nil {
		return ExportEntry{}, fmt.Errorf("folder: %w", err)
	}
	if folder != ExportFolderInbox && folder != ExportFolderSent {
		return ExportEntry{}, fmt.Errorf("invalid folder %d", folder)
	}
	idBytes, err := r.next(32)
	if err != nil {
		return ExportEntry{}, fmt.Errorf("mail_id: %w", err)
	}
	var id shyake.MailID
	copy(id[:], idBytes)
	recAt, err := r.u64()
	if err != nil {
		return ExportEntry{}, fmt.Errorf("received_at: %w", err)
	}
	return ExportEntry{
		Address:    addr,
		Folder:     folder,
		MailID:     id,
		ReceivedAt: recAt,
	}, nil
}

func decodeExportBlock(r *exportReader) (ExportBlock, error) {
	addr, err := r.address()
	if err != nil {
		return ExportBlock{}, fmt.Errorf("address: %w", err)
	}
	target, err := r.ascii8()
	if err != nil {
		return ExportBlock{}, fmt.Errorf("target: %w", err)
	}
	_, addrErr := shyake.ParseAddress(target)
	_, hostErr := shyake.ParseHost(target)
	if addrErr != nil && hostErr != nil {
		return ExportBlock{}, fmt.Errorf("invalid block target %q", target)
	}
	return ExportBlock{Address: addr, Target: target}, nil
}

func decodeExportBurn(r *exportReader) (ExportBurn, error) {
	idBytes, err := r.next(32)
	if err != nil {
		return ExportBurn{}, fmt.Errorf("mail_id: %w", err)
	}
	var id shyake.MailID
	copy(id[:], idBytes)

	sender, err := r.address()
	if err != nil {
		return ExportBurn{}, fmt.Errorf("sender: %w", err)
	}
	recip, err := r.address()
	if err != nil {
		return ExportBurn{}, fmt.Errorf("recipient: %w", err)
	}
	createdAt, err := r.u64()
	if err != nil {
		return ExportBurn{}, fmt.Errorf("created_at: %w", err)
	}
	burnedAt, err := r.u64()
	if err != nil {
		return ExportBurn{}, fmt.Errorf("burned_at: %w", err)
	}
	relay, err := r.u8()
	if err != nil {
		return ExportBurn{}, fmt.Errorf("relay: %w", err)
	}
	if relay > ExportBurnRelayDone {
		return ExportBurn{}, fmt.Errorf("invalid relay %d", relay)
	}
	tag, err := r.u8()
	if err != nil {
		return ExportBurn{}, fmt.Errorf("statement tag: %w", err)
	}
	if tag != 0 && tag != 1 {
		return ExportBurn{}, fmt.Errorf("invalid optional tag %d", tag)
	}
	wantPresent := relay != ExportBurnRelayNone
	if (tag == 1) != wantPresent {
		return ExportBurn{}, fmt.Errorf(
			"statement present=%v mismatches relay=%d", tag == 1, relay,
		)
	}
	var stmt []byte
	if tag == 1 {
		stmt, err = r.var32()
		if err != nil {
			return ExportBurn{}, fmt.Errorf("statement: %w", err)
		}
		if _, err := shyake.ParseBurnStatement(stmt); err != nil {
			return ExportBurn{}, fmt.Errorf("parse statement: %w", err)
		}
	}
	return ExportBurn{
		MailID:       id,
		Sender:       sender,
		Recipient:    recip,
		CreatedAt:    createdAt,
		BurnedAt:     burnedAt,
		Relay:        relay,
		HasStatement: tag == 1,
		Statement:    stmt,
	}, nil
}

// Marshal encodes e into a valid SHYI export stream with a freshly computed
// kind-7 end record (SPEC.md §16.3).
func (e *InstanceExport) Marshal() ([]byte, error) {
	recs, err := e.RawRecords()
	if err != nil {
		return nil, err
	}
	return MarshalRawExport(e.Host, e.ExportedAt, recs, nil)
}

// RawRecords encodes all kind 1–6 records of e into RawExportRecords.
func (e *InstanceExport) RawRecords() ([]RawExportRecord, error) {
	var recs []RawExportRecord
	for _, a := range e.Accounts {
		b, err := encodeExportAccount(a)
		if err != nil {
			return nil, err
		}
		recs = append(recs, RawExportRecord{Kind: ExportKindAccount, Body: b})
	}
	for _, d := range e.Destroyed {
		b, err := appendVar8(nil, d.String())
		if err != nil {
			return nil, err
		}
		recs = append(recs, RawExportRecord{Kind: ExportKindDestroyed, Body: b})
	}
	for _, env := range e.Envelopes {
		b, err := appendVar32Bytes(nil, env.Raw)
		if err != nil {
			return nil, err
		}
		recs = append(recs, RawExportRecord{Kind: ExportKindEnvelope, Body: b})
	}
	for _, ent := range e.Entries {
		b, err := encodeExportEntry(ent)
		if err != nil {
			return nil, err
		}
		recs = append(recs, RawExportRecord{Kind: ExportKindEntry, Body: b})
	}
	for _, blk := range e.Blocks {
		b, err := encodeExportBlock(blk)
		if err != nil {
			return nil, err
		}
		recs = append(recs, RawExportRecord{Kind: ExportKindBlock, Body: b})
	}
	for _, brn := range e.Burns {
		b, err := encodeExportBurn(brn)
		if err != nil {
			return nil, err
		}
		recs = append(recs, RawExportRecord{Kind: ExportKindBurn, Body: b})
	}
	return recs, nil
}

// MarshalRawExport encodes a SHYI header, raw records, and a kind-7 end record.
// When override is nil, records and hash are computed from the preceding bytes.
func MarshalRawExport(
	host string,
	exportedAt uint64,
	recs []RawExportRecord,
	override *EndRecordOverride,
) ([]byte, error) {
	var buf []byte
	buf = append(buf, ExportMagic...)
	buf = append(buf, ExportVersion)
	var err error
	if buf, err = appendVar8(buf, host); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, exportedAt)

	for _, rec := range recs {
		buf = append(buf, rec.Kind)
		if buf, err = appendVar32Bytes(buf, rec.Body); err != nil {
			return nil, err
		}
	}

	recCount := uint64(len(recs))
	sum := sha256.Sum256(buf)
	if override != nil {
		if override.Records != nil {
			recCount = *override.Records
		}
		if override.Hash != nil {
			sum = *override.Hash
		}
	}
	endBody := make([]byte, 0, 8+32)
	endBody = binary.BigEndian.AppendUint64(endBody, recCount)
	endBody = append(endBody, sum[:]...)
	buf = append(buf, ExportKindEnd)
	if buf, err = appendVar32Bytes(buf, endBody); err != nil {
		return nil, err
	}
	return buf, nil
}

func appendU16Len(dst []byte, n int) ([]byte, error) {
	if n < 0 || n > math.MaxUint16 {
		return nil, fmt.Errorf("list16 count %d out of range", n)
	}
	return binary.BigEndian.AppendUint16(dst, uint16(n)), nil
}

func encodeExportAccount(a ExportAccount) ([]byte, error) {
	var buf []byte
	var err error
	if buf, err = appendVar8(buf, a.Address.String()); err != nil {
		return nil, err
	}
	buf = append(buf, a.IdentityKey[:]...)
	buf = append(buf, a.RecoveryKey[:]...)
	buf = append(buf, a.Endorsement...)
	if buf, err = appendU16Len(buf, len(a.Statements)); err != nil {
		return nil, err
	}
	for _, st := range a.Statements {
		if buf, err = appendVar32Bytes(buf, st); err != nil {
			return nil, err
		}
	}
	if buf, err = appendU16Len(buf, len(a.ReplacedKeys)); err != nil {
		return nil, err
	}
	for _, rk := range a.ReplacedKeys {
		buf = append(buf, rk[:]...)
	}
	if buf, err = appendU16Len(buf, len(a.Links)); err != nil {
		return nil, err
	}
	for i := range a.Links {
		l := &a.Links[i]
		if len(l.Signature) != shyake.DSASignatureSize {
			return nil, fmt.Errorf(
				"links[%d] signature length %d != %d",
				i, len(l.Signature), shyake.DSASignatureSize,
			)
		}
		if buf, err = appendVar16Bytes(buf, l.Text); err != nil {
			return nil, err
		}
		buf = append(buf, l.IdentityKey[:]...)
		buf = append(buf, l.RecoveryKey[:]...)
		buf = append(buf, l.Signature...)
		if buf, err = appendVar16Bytes(buf, l.OpenPGPSignature); err != nil {
			return nil, err
		}
	}
	return buf, nil
}

func encodeExportEntry(e ExportEntry) ([]byte, error) {
	var buf []byte
	var err error
	if buf, err = appendVar8(buf, e.Address.String()); err != nil {
		return nil, err
	}
	buf = append(buf, e.Folder)
	buf = append(buf, e.MailID[:]...)
	buf = binary.BigEndian.AppendUint64(buf, e.ReceivedAt)
	return buf, nil
}

func encodeExportBlock(b ExportBlock) ([]byte, error) {
	var buf []byte
	var err error
	if buf, err = appendVar8(buf, b.Address.String()); err != nil {
		return nil, err
	}
	if buf, err = appendVar8(buf, b.Target); err != nil {
		return nil, err
	}
	return buf, nil
}

func encodeExportBurn(b ExportBurn) ([]byte, error) {
	var buf []byte
	buf = append(buf, b.MailID[:]...)
	var err error
	if buf, err = appendVar8(buf, b.Sender.String()); err != nil {
		return nil, err
	}
	if buf, err = appendVar8(buf, b.Recipient.String()); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, b.CreatedAt)
	buf = binary.BigEndian.AppendUint64(buf, b.BurnedAt)
	buf = append(buf, b.Relay)
	if b.HasStatement {
		buf = append(buf, 1)
		if buf, err = appendVar32Bytes(buf, b.Statement); err != nil {
			return nil, err
		}
	} else {
		buf = append(buf, 0)
	}
	return buf, nil
}

// CompareInstanceExports returns an error if a and b differ in any field other
// than ExportedAt (SPEC.md §16.3). Within kinds 1, 2, 3, 5, and 6 record order
// is ignored; within kind 4 per-(address, folder) mailbox order is enforced.
func CompareInstanceExports(a, b *InstanceExport) error {
	if a.Host != b.Host {
		return fmt.Errorf("host mismatch: %q vs %q", a.Host, b.Host)
	}
	if err := compareExportAccounts(a.Accounts, b.Accounts); err != nil {
		return err
	}
	if err := compareExportDestroyed(a.Destroyed, b.Destroyed); err != nil {
		return err
	}
	if err := compareExportEnvelopes(a.Envelopes, b.Envelopes); err != nil {
		return err
	}
	if err := compareExportEntries(a.Entries, b.Entries); err != nil {
		return err
	}
	if err := compareExportBlocks(a.Blocks, b.Blocks); err != nil {
		return err
	}
	return compareExportBurns(a.Burns, b.Burns)
}

func compareExportAccounts(a, b []ExportAccount) error {
	if len(a) != len(b) {
		return fmt.Errorf("account count mismatch: %d vs %d", len(a), len(b))
	}
	byAddr := make(map[string]ExportAccount, len(a))
	for _, x := range a {
		byAddr[x.Address.String()] = x
	}
	for _, y := range b {
		x, ok := byAddr[y.Address.String()]
		if !ok {
			return fmt.Errorf("missing account %s", y.Address)
		}
		if x.IdentityKey != y.IdentityKey || x.RecoveryKey != y.RecoveryKey {
			return fmt.Errorf("account %s keys mismatch", y.Address)
		}
		if !bytes.Equal(x.Endorsement, y.Endorsement) {
			return fmt.Errorf("account %s endorsement mismatch", y.Address)
		}
		if len(x.Statements) != len(y.Statements) {
			return fmt.Errorf("account %s statement count mismatch", y.Address)
		}
		for i := range x.Statements {
			if !bytes.Equal(x.Statements[i], y.Statements[i]) {
				return fmt.Errorf("account %s statement[%d] mismatch", y.Address, i)
			}
		}
		if !slices.Equal(x.ReplacedKeys, y.ReplacedKeys) {
			return fmt.Errorf("account %s replaced_keys mismatch", y.Address)
		}
		if err := compareLinks(y.Address.String(), x.Links, y.Links); err != nil {
			return err
		}
	}
	return nil
}

func compareLinks(label string, a, b []shyake.Link) error {
	if len(a) != len(b) {
		return fmt.Errorf("%s: link count mismatch: %d vs %d", label, len(a), len(b))
	}
	for i := range a {
		if !bytes.Equal(a[i].Text, b[i].Text) ||
			a[i].IdentityKey != b[i].IdentityKey ||
			a[i].RecoveryKey != b[i].RecoveryKey ||
			!bytes.Equal(a[i].Signature, b[i].Signature) ||
			!bytes.Equal(a[i].OpenPGPSignature, b[i].OpenPGPSignature) {
			return fmt.Errorf("%s: link[%d] mismatch", label, i)
		}
	}
	return nil
}

func compareExportDestroyed(a, b []shyake.Address) error {
	if len(a) != len(b) {
		return fmt.Errorf("destroyed count mismatch: %d vs %d", len(a), len(b))
	}
	set := make(map[string]bool, len(a))
	for _, x := range a {
		set[x.String()] = true
	}
	for _, y := range b {
		if !set[y.String()] {
			return fmt.Errorf("missing destroyed address %s", y)
		}
	}
	return nil
}

func compareExportEnvelopes(a, b []ExportEnvelope) error {
	if len(a) != len(b) {
		return fmt.Errorf("envelope count mismatch: %d vs %d", len(a), len(b))
	}
	byID := make(map[shyake.MailID][]byte, len(a))
	for _, x := range a {
		byID[x.MailID] = x.Raw
	}
	for _, y := range b {
		raw, ok := byID[y.MailID]
		if !ok {
			return fmt.Errorf("missing envelope %s", y.MailID)
		}
		if !bytes.Equal(raw, y.Raw) {
			return fmt.Errorf("envelope %s bytes mismatch", y.MailID)
		}
	}
	return nil
}

func compareExportEntries(a, b []ExportEntry) error {
	if len(a) != len(b) {
		return fmt.Errorf("entry count mismatch: %d vs %d", len(a), len(b))
	}
	type fk struct {
		addr   string
		folder uint8
	}
	group := func(entries []ExportEntry) map[fk][]ExportEntry {
		m := make(map[fk][]ExportEntry)
		for _, e := range entries {
			k := fk{addr: e.Address.String(), folder: e.Folder}
			m[k] = append(m[k], e)
		}
		return m
	}
	ga, gb := group(a), group(b)
	if len(ga) != len(gb) {
		return fmt.Errorf("entry mailbox count mismatch: %d vs %d", len(ga), len(gb))
	}
	for k, la := range ga {
		lb := gb[k]
		if !slices.Equal(la, lb) {
			return fmt.Errorf(
				"entries for %s folder %d differ: %+v vs %+v",
				k.addr, k.folder, la, lb,
			)
		}
	}
	return nil
}

func compareExportBlocks(a, b []ExportBlock) error {
	if len(a) != len(b) {
		return fmt.Errorf("block count mismatch: %d vs %d", len(a), len(b))
	}
	type bk struct {
		addr, target string
	}
	set := make(map[bk]bool, len(a))
	for _, x := range a {
		set[bk{addr: x.Address.String(), target: x.Target}] = true
	}
	for _, y := range b {
		if !set[bk{addr: y.Address.String(), target: y.Target}] {
			return fmt.Errorf("missing block (%s, %s)", y.Address, y.Target)
		}
	}
	return nil
}

func compareExportBurns(a, b []ExportBurn) error {
	if len(a) != len(b) {
		return fmt.Errorf("burn record count mismatch: %d vs %d", len(a), len(b))
	}
	byID := make(map[shyake.MailID]ExportBurn, len(a))
	for _, x := range a {
		byID[x.MailID] = x
	}
	for _, y := range b {
		x, ok := byID[y.MailID]
		if !ok {
			return fmt.Errorf("missing burn record %s", y.MailID)
		}
		if x.Sender != y.Sender || x.Recipient != y.Recipient ||
			x.CreatedAt != y.CreatedAt || x.BurnedAt != y.BurnedAt ||
			x.Relay != y.Relay || x.HasStatement != y.HasStatement ||
			!bytes.Equal(x.Statement, y.Statement) {
			return fmt.Errorf("burn record %s mismatch: %+v vs %+v", y.MailID, x, y)
		}
	}
	return nil
}
