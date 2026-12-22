package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/export"
	bolt "go.etcd.io/bbolt"
)

// ErrNotEmpty reports an import into storage that holds state.
var ErrNotEmpty = errors.New("store: import needs empty storage")

// dataBuckets hold the state of an instance. Storage is empty when they all
// are.
var dataBuckets = [][]byte{
	bucketAccounts, bucketBlocks, bucketBurns, bucketEntries,
	bucketEnvelopes, bucketHeld, bucketInvites, bucketMail,
}

// Export writes the instance data export of SPEC.md §16.3 to w, from one read
// transaction.
func (s *Store) Export(w io.Writer, now uint64) error {
	return s.db.View(func(tx *bolt.Tx) error {
		x := export.NewWriter(w, s.host, now)
		if err := exportAccounts(tx, x); err != nil {
			return err
		}
		err := tx.Bucket(bucketEnvelopes).ForEach(func(_, v []byte) error {
			return x.Envelope(v)
		})
		if err != nil {
			return err
		}
		if err := exportEntries(tx, x); err != nil {
			return err
		}
		err = tx.Bucket(bucketBlocks).ForEach(func(k, _ []byte) error {
			addr, target, _ := bytes.Cut(k, []byte{0})
			return x.Block(string(addr), string(target))
		})
		if err != nil {
			return err
		}
		if err := exportBurns(tx, x); err != nil {
			return err
		}
		return x.End()
	})
}

func exportAccounts(tx *bolt.Tx, x *export.Writer) error {
	b := tx.Bucket(bucketAccounts)
	err := b.ForEach(func(k, v []byte) error {
		var a Account
		if err := json.Unmarshal(v, &a); err != nil || a.Destroyed {
			return err
		}
		addr, err := shyake.ParseAddress(string(k))
		if err != nil {
			return err
		}
		rec := &export.Account{
			Address:     addr,
			Endorsement: a.Endorsement,
			Statements:  a.Replacements,
		}
		copy(rec.IdentityKey[:], a.IdentityKey)
		copy(rec.RecoveryKey[:], a.RecoveryKey)
		for _, old := range a.ReplacedKeys {
			var key shyake.DSAPublicKey
			copy(key[:], old)
			rec.ReplacedKeys = append(rec.ReplacedKeys, key)
		}
		for _, l := range a.Links {
			el := shyake.Link{Text: l.Text, Signature: l.Signature}
			el.OpenPGPSignature = l.OpenPGPSignature
			copy(el.IdentityKey[:], l.IdentityKey)
			copy(el.RecoveryKey[:], l.RecoveryKey)
			rec.Links = append(rec.Links, el)
		}
		return x.Account(rec)
	})
	if err != nil {
		return err
	}
	return b.ForEach(func(k, v []byte) error {
		var a Account
		if err := json.Unmarshal(v, &a); err != nil || !a.Destroyed {
			return err
		}
		return x.Destroyed(string(k))
	})
}

func exportEntries(tx *bolt.Tx, x *export.Writer) error {
	return tx.Bucket(bucketEntries).ForEach(func(k, v []byte) error {
		addr, rest, _ := bytes.Cut(k, []byte{0})
		folder := uint8(export.FolderSent)
		if rest[0] == folderByte(FolderInbox)[0] {
			folder = export.FolderInbox
		}
		var en entry
		if err := json.Unmarshal(v, &en); err != nil {
			return err
		}
		return x.Entry(string(addr), folder, en.MailID, en.ReceivedAt)
	})
}

func exportBurns(tx *bolt.Tx, x *export.Writer) error {
	return tx.Bucket(bucketBurns).ForEach(func(k, v []byte) error {
		var rec BurnRecord
		if err := json.Unmarshal(v, &rec); err != nil {
			return err
		}
		r := &export.Burn{
			CreatedAt: rec.CreatedAt,
			BurnedAt:  rec.BurnedAt,
			Statement: rec.Statement,
		}
		copy(r.MailID[:], k)
		var err error
		if r.Sender, err = shyake.ParseAddress(rec.Sender); err != nil {
			return err
		}
		if r.Recipient, err = shyake.ParseAddress(rec.Recipient); err != nil {
			return err
		}
		switch {
		case rec.Statement == nil:
			r.Relay = export.RelayNone
		case rec.Relayed:
			r.Relay = export.RelayDone
		default:
			r.Relay = export.RelayFailed
		}
		return x.Burn(r)
	})
}

// Import reads an export from r into empty storage, in one write
// transaction (SPEC.md §16.3). If any check fails, nothing is stored. It
// chooses a new random value for cursors, so that no cursor from before the
// import is valid (SPEC.md §9.5.8).
func (s *Store) Import(r io.Reader) error {
	var cursorKey []byte
	err := s.db.Update(func(tx *bolt.Tx) error {
		for _, name := range dataBuckets {
			if k, _ := tx.Bucket(name).Cursor().First(); k != nil {
				return ErrNotEmpty
			}
		}
		d, err := export.NewDecoder(r, s.host)
		if err != nil {
			return err
		}
		for {
			rec, err := d.Next()
			if errors.Is(err, io.EOF) {
				break
			}
			if err != nil {
				return err
			}
			if err := importRecord(tx, rec); err != nil {
				return err
			}
		}
		if err := checkEnvelopesHeld(tx); err != nil {
			return err
		}
		cursorKey, err = putCursorKey(tx)
		return err
	})
	if err != nil {
		return err
	}
	s.cursorKey = cursorKey
	return nil
}

func importRecord(tx *bolt.Tx, rec any) error {
	switch r := rec.(type) {
	case *export.Account:
		return importAccount(tx, r.Address.String(), &Account{
			IdentityKey:  r.IdentityKey[:],
			RecoveryKey:  r.RecoveryKey[:],
			Endorsement:  r.Endorsement,
			NotBefore:    r.NotBefore,
			Replacements: r.Statements,
			ReplacedKeys: keyBytes(r.ReplacedKeys),
			Links:        storedLinks(r.Links),
		})
	case string:
		return importAccount(tx, r, &Account{Destroyed: true})
	case *export.Envelope:
		if tx.Bucket(bucketMail).Get(r.ID[:]) != nil {
			return export.Reject(4, "two envelopes have the same Mail ID")
		}
		return putMail(tx, &Envelope{
			ID:        r.ID[:],
			Raw:       r.Raw,
			Sender:    r.Header.Sender.String(),
			Recipient: r.Header.Recipient.String(),
			CreatedAt: r.Header.CreatedAt,
		})
	case *export.Entry:
		return importEntry(tx, r)
	case *export.Block:
		addr := r.Address.String()
		if err := exportedAccount(tx, addr, 6); err != nil {
			return err
		}
		b := tx.Bucket(bucketBlocks)
		if b.Get(key(addr, []byte(r.Target))) != nil {
			return export.Reject(6, "a block appears twice")
		}
		return b.Put(key(addr, []byte(r.Target)), []byte{})
	case *export.Burn:
		return importBurn(tx, r)
	}
	return errors.New("store: unknown export record")
}

func keyBytes(keys []shyake.DSAPublicKey) [][]byte {
	out := make([][]byte, len(keys))
	for i := range keys {
		out[i] = keys[i][:]
	}
	return out
}

func storedLinks(links []shyake.Link) []Link {
	var out []Link
	for i := range links {
		l := &links[i]
		out = append(out, Link{
			Text:             l.Text,
			IdentityKey:      l.IdentityKey[:],
			RecoveryKey:      l.RecoveryKey[:],
			Signature:        l.Signature,
			OpenPGPSignature: l.OpenPGPSignature,
		})
	}
	return out
}

func importAccount(tx *bolt.Tx, addr string, a *Account) error {
	if tx.Bucket(bucketAccounts).Get([]byte(addr)) != nil {
		return export.Reject(2, "an address appears in two records of kind 1 or 2")
	}
	return putAccount(tx, addr, a)
}

// exportedAccount checks that addr is an account of the export, not a
// destroyed address.
func exportedAccount(tx *bolt.Tx, addr string, check int) error {
	if _, err := activeAccount(tx, addr); err != nil {
		return export.Reject(check, "a record names no account of the export")
	}
	return nil
}

func importEntry(tx *bolt.Tx, r *export.Entry) error {
	addr := r.Address.String()
	if err := exportedAccount(tx, addr, 5); err != nil {
		return err
	}
	m, err := getMail(tx, r.MailID[:])
	if err != nil {
		return err
	}
	if m == nil {
		return export.Reject(5, "an entry names no envelope before it")
	}
	folder, party := FolderSent, m.Sender
	if r.Folder == export.FolderInbox {
		folder, party = FolderInbox, m.Recipient
	}
	if addr != party {
		return export.Reject(5, "an entry's account is not its envelope's party")
	}
	h := &held{}
	if _, err := getJSON(tx.Bucket(bucketHeld), key(addr, r.MailID[:]), h); err != nil {
		return err
	}
	if (folder == FolderInbox && h.Inbox != 0) || (folder == FolderSent && h.Sent != 0) {
		return export.Reject(5, "an entry appears twice")
	}
	if (h.Inbox != 0 || h.Sent != 0) && h.ReceivedAt != r.ReceivedAt {
		return export.Reject(5, "two entries of one mail differ in received_at")
	}
	raw := tx.Bucket(bucketEnvelopes).Get(r.MailID[:])
	return addEntry(
		tx, addr, folder, &Envelope{ID: r.MailID[:], Raw: raw}, r.ReceivedAt,
	)
}

func importBurn(tx *bolt.Tx, r *export.Burn) error {
	b := tx.Bucket(bucketBurns)
	if b.Get(r.MailID[:]) != nil {
		return export.Reject(7, "two burn records have the same Mail ID")
	}
	if tx.Bucket(bucketMail).Get(r.MailID[:]) != nil {
		return export.Reject(7, "an envelope has a burn record's Mail ID")
	}
	return putJSON(b, r.MailID[:], &BurnRecord{
		Sender:    r.Sender.String(),
		Recipient: r.Recipient.String(),
		CreatedAt: r.CreatedAt,
		BurnedAt:  r.BurnedAt,
		Statement: r.Statement,
		Relayed:   r.Relay == export.RelayDone,
	})
}

// checkEnvelopesHeld is the second half of import check 4: an entry names
// each envelope.
func checkEnvelopesHeld(tx *bolt.Tx) error {
	hb := tx.Bucket(bucketHeld)
	return tx.Bucket(bucketMail).ForEach(func(id, v []byte) error {
		var m mail
		if err := json.Unmarshal(v, &m); err != nil {
			return err
		}
		if hb.Get(key(m.Sender, id)) == nil && hb.Get(key(m.Recipient, id)) == nil {
			return export.Reject(4, "no entry names an envelope")
		}
		return nil
	})
}
