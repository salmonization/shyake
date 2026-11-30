package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"

	bolt "go.etcd.io/bbolt"
)

// Folders of a mailbox entry (SPEC.md §4.1.8).
const (
	FolderInbox = "inbox"
	FolderSent  = "sent"
)

func folderByte(folder string) []byte {
	if folder == FolderInbox {
		return []byte{'i'}
	}
	return []byte{'s'}
}

// Envelope is an envelope that the instance checked and may store. Raw is
// stored byte for byte.
type Envelope struct {
	ID         []byte
	Raw        []byte
	Sender     string
	SenderHost string
	Recipient  string
	CreatedAt  uint64
}

// mail is the stored record of an envelope that at least one local account
// holds.
type mail struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	CreatedAt uint64 `json:"created_at"`
	Size      int64  `json:"size"`
}

// held records which entries one account has for one mail.
type held struct {
	Inbox      uint64 `json:"inbox,omitempty"`
	Sent       uint64 `json:"sent,omitempty"`
	ReceivedAt uint64 `json:"received_at"`
}

type entry struct {
	MailID     []byte `json:"mail_id"`
	ReceivedAt uint64 `json:"received_at"`
}

// Entry is one mailbox entry as GET mail lists it (SPEC.md §9.5.8).
type Entry struct {
	MailID     []byte
	Sender     string
	Recipient  string
	CreatedAt  uint64
	ReceivedAt uint64
	Size       int64
}

func getMail(tx *bolt.Tx, id []byte) (*mail, error) {
	m := &mail{}
	ok, err := getJSON(tx.Bucket(bucketMail), id, m)
	if !ok || err != nil {
		return nil, err
	}
	return m, nil
}

func burned(tx *bolt.Tx, id []byte) bool { return tx.Bucket(bucketBurns).Get(id) != nil }

func isBlocked(tx *bolt.Tx, recipient, sender, senderHost string) bool {
	b := tx.Bucket(bucketBlocks)
	return b.Get(key(recipient, []byte(sender))) != nil ||
		b.Get(key(recipient, []byte(senderHost))) != nil
}

func putMail(tx *bolt.Tx, e *Envelope) error {
	if err := tx.Bucket(bucketEnvelopes).Put(e.ID, e.Raw); err != nil {
		return err
	}
	return putJSON(
		tx.Bucket(bucketMail), e.ID,
		&mail{e.Sender, e.Recipient, e.CreatedAt, int64(len(e.Raw))},
	)
}

func addEntry(tx *bolt.Tx, addr, folder string, e *Envelope, now uint64) error {
	a, err := activeAccount(tx, addr)
	if err != nil {
		return err
	}
	a.Seq++
	h := &held{ReceivedAt: now}
	hb := tx.Bucket(bucketHeld)
	if _, err := getJSON(hb, key(addr, e.ID), h); err != nil {
		return err
	}
	if folder == FolderInbox {
		h.Inbox = a.Seq
		a.InboxBytes += int64(len(e.Raw))
	} else {
		h.Sent = a.Seq
	}
	if err := putJSON(
		tx.Bucket(bucketEntries), key(addr, folderByte(folder), u64(a.Seq)),
		&entry{e.ID, h.ReceivedAt},
	); err != nil {
		return err
	}
	if err := putJSON(hb, key(addr, e.ID), h); err != nil {
		return err
	}
	return putAccount(tx, addr, a)
}

// dropEntries deletes the entries that addr has for mail id.
func dropEntries(tx *bolt.Tx, addr string, id []byte) error {
	hb := tx.Bucket(bucketHeld)
	h := &held{}
	ok, err := getJSON(hb, key(addr, id), h)
	if !ok || err != nil {
		return err
	}
	eb := tx.Bucket(bucketEntries)
	if h.Sent != 0 {
		if err := eb.Delete(key(addr, folderByte(FolderSent), u64(h.Sent))); err != nil {
			return err
		}
	}
	if h.Inbox != 0 {
		if err := eb.Delete(key(addr, folderByte(FolderInbox), u64(h.Inbox))); err != nil {
			return err
		}
		m, err := getMail(tx, id)
		if err != nil {
			return err
		}
		a, err := getAccount(tx, addr)
		if err != nil {
			return err
		}
		if m != nil {
			a.InboxBytes -= m.Size
		}
		if err := putAccount(tx, addr, a); err != nil {
			return err
		}
	}
	return hb.Delete(key(addr, id))
}

func dropMailIfUnheld(tx *bolt.Tx, id []byte) error {
	m, err := getMail(tx, id)
	if m == nil || err != nil {
		return err
	}
	hb := tx.Bucket(bucketHeld)
	if hb.Get(key(m.Sender, id)) != nil || hb.Get(key(m.Recipient, id)) != nil {
		return nil
	}
	return dropMail(tx, id)
}

func dropMail(tx *bolt.Tx, id []byte) error {
	if err := tx.Bucket(bucketEnvelopes).Delete(id); err != nil {
		return err
	}
	return tx.Bucket(bucketMail).Delete(id)
}

func full(a *Account, size int, quota int64) bool {
	return quota > 0 && a.InboxBytes+int64(size) > quota
}

// DeliverLocal stores a submitted mail whose recipient is local: one sent
// entry and one inbox entry (SPEC.md §10.1 step 8, §10.2). k are the sender's
// keys that verified the envelope. held is true when the instance already
// held the mail, which then changes nothing.
func (s *Store) DeliverLocal(e *Envelope, k Keys, quota int64, now uint64) (held bool, err error) {
	err = s.db.Update(func(tx *bolt.Tx) error {
		if _, err := authorized(tx, e.Sender, k); err != nil {
			return err
		}
		if burned(tx, e.ID) {
			return ErrBurned
		}
		if m, err := getMail(tx, e.ID); m != nil || err != nil {
			held = m != nil
			return err
		}
		r, err := activeAccount(tx, e.Recipient)
		if err != nil {
			return err
		}
		if isBlocked(tx, e.Recipient, e.Sender, e.SenderHost) {
			return ErrBlocked
		}
		if full(r, len(e.Raw), quota) {
			return ErrMailboxFull
		}
		if err := putMail(tx, e); err != nil {
			return err
		}
		if err := addEntry(tx, e.Sender, FolderSent, e, now); err != nil {
			return err
		}
		return addEntry(tx, e.Recipient, FolderInbox, e, now)
	})
	return held, err
}

// CheckOutbound reports whether a submitted mail for another host is burned
// (ErrBurned) or already held, before the instance relays it (SPEC.md §10.1
// step 8).
func (s *Store) CheckOutbound(id []byte) (held bool, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		if burned(tx, id) {
			return ErrBurned
		}
		m, err := getMail(tx, id)
		held = m != nil
		return err
	})
	return held, err
}

// StoreSent stores the sent entry of a mail that another instance accepted
// (SPEC.md §10.3 step 3).
func (s *Store) StoreSent(e *Envelope, k Keys, now uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if _, err := authorized(tx, e.Sender, k); err != nil {
			return err
		}
		if burned(tx, e.ID) {
			return ErrBurned
		}
		if m, err := getMail(tx, e.ID); m != nil || err != nil {
			return err
		}
		if err := putMail(tx, e); err != nil {
			return err
		}
		return addEntry(tx, e.Sender, FolderSent, e, now)
	})
}

func checkInbound(tx *bolt.Tx, e *Envelope) error {
	if _, err := activeAccount(tx, e.Recipient); err != nil {
		return err
	}
	if burned(tx, e.ID) {
		return ErrBurned
	}
	if isBlocked(tx, e.Recipient, e.Sender, e.SenderHost) {
		return ErrBlocked
	}
	return nil
}

// CheckInbound runs the storage checks of SPEC.md §10.4 steps 6 and 7 for a
// relayed mail: it is not burned, and the recipient has not blocked the
// sender.
func (s *Store) CheckInbound(e *Envelope) error {
	return s.db.View(func(tx *bolt.Tx) error { return checkInbound(tx, e) })
}

// DeliverInbound stores the inbox entry of a relayed mail, unless the
// instance already holds it (SPEC.md §10.4). It checks again what
// CheckInbound checked, in the same transaction as the write.
func (s *Store) DeliverInbound(e *Envelope, quota int64, now uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if err := checkInbound(tx, e); err != nil {
			return err
		}
		if m, err := getMail(tx, e.ID); m != nil || err != nil {
			return err
		}
		r, err := activeAccount(tx, e.Recipient)
		if err != nil {
			return err
		}
		if full(r, len(e.Raw), quota) {
			return ErrMailboxFull
		}
		if err := putMail(tx, e); err != nil {
			return err
		}
		return addEntry(tx, e.Recipient, FolderInbox, e, now)
	})
}

// List returns up to limit entries of a folder after the cursor, oldest first
// (SPEC.md §9.5.8). The returned cursor is the last entry's, or, with no
// entries, after when hasAfter is set and the end of the list otherwise.
func (s *Store) List(
	addr, folder string, after uint64, hasAfter bool, limit int,
) ([]Entry, uint64, error) {
	var out []Entry
	cursor := after
	err := s.db.View(func(tx *bolt.Tx) error {
		a, err := activeAccount(tx, addr)
		if err != nil {
			return err
		}
		if !hasAfter {
			cursor = a.Seq
		}
		if after == ^uint64(0) {
			return nil
		}
		p := key(addr, folderByte(folder))
		c := tx.Bucket(bucketEntries).Cursor()
		k, v := c.Seek(append(bytes.Clone(p), u64(after+1)...))
		for ; k != nil && bytes.HasPrefix(k, p) && len(out) < limit; k, v = c.Next() {
			var en entry
			if err := json.Unmarshal(v, &en); err != nil {
				return err
			}
			m, err := getMail(tx, en.MailID)
			if err != nil {
				return err
			}
			if m != nil {
				out = append(out, Entry{
					en.MailID, m.Sender, m.Recipient,
					m.CreatedAt, en.ReceivedAt, m.Size,
				})
			}
			cursor = binary.BigEndian.Uint64(k[len(p):])
		}
		return nil
	})
	return out, cursor, err
}

// Get returns one envelope that addr holds, its folders, and when it was
// received (SPEC.md §9.5.9).
func (s *Store) Get(
	addr string, id []byte,
) (raw []byte, folders []string, receivedAt uint64, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		if _, err := activeAccount(tx, addr); err != nil {
			return err
		}
		h := &held{}
		ok, err := getJSON(tx.Bucket(bucketHeld), key(addr, id), h)
		if err != nil {
			return err
		}
		env := tx.Bucket(bucketEnvelopes).Get(id)
		if !ok || env == nil {
			return ErrMailNotFound
		}
		raw = bytes.Clone(env)
		if h.Inbox != 0 {
			folders = append(folders, FolderInbox)
		}
		if h.Sent != 0 {
			folders = append(folders, FolderSent)
		}
		receivedAt = h.ReceivedAt
		return nil
	})
	return raw, folders, receivedAt, err
}
