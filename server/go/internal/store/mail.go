package store

import (
	"bytes"
	"encoding/binary"
	"encoding/json"

	"github.com/salmonization/shyake/lib/go/shyake"
	bolt "go.etcd.io/bbolt"
)

// SPEC.md §4.1.8.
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

// Added is a mailbox entry that a committed write added (SPEC.md §9.6).
type Added struct{ addr, folder string }

func (a Added) Address() string { return a.addr }

func (a Added) Folder() string { return a.folder }

func (s *Store) addEntries(write func(tx *bolt.Tx) ([]Added, error)) ([]Added, error) {
	var added []Added
	err := s.db.Update(func(tx *bolt.Tx) error {
		var err error
		added, err = write(tx)
		return err
	})
	if err != nil {
		return nil, err
	}
	return added, nil
}

type mail struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	CreatedAt uint64 `json:"created_at"`
	Size      int64  `json:"size"`
}

type accountEntries struct {
	Inbox      uint64 `json:"inbox,omitempty"`
	Sent       uint64 `json:"sent,omitempty"`
	ReceivedAt uint64 `json:"received_at"`
}

type entry struct {
	MailID     []byte `json:"mail_id"`
	ReceivedAt uint64 `json:"received_at"`
}

// SPEC.md §9.5.8.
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

func isBlocked(tx *bolt.Tx, h *shyake.Header) bool {
	b := tx.Bucket(bucketBlocks)
	recipient := h.Recipient.String()
	return b.Get(key(recipient, []byte(h.Sender.String()))) != nil ||
		b.Get(key(recipient, []byte(h.Sender.Host()))) != nil
}

func putMail(tx *bolt.Tx, e *envelope) error {
	if err := tx.Bucket(bucketEnvelopes).Put(e.id[:], e.raw); err != nil {
		return err
	}
	return putJSON(tx.Bucket(bucketMail), e.id[:], e.mail())
}

func (e *envelope) mail() *mail {
	h := &e.header
	return &mail{h.Sender.String(), h.Recipient.String(), h.CreatedAt, int64(len(e.raw))}
}

func addEntry(tx *bolt.Tx, to Added, id []byte, m *mail, now uint64) error {
	addr, folder := to.addr, to.folder
	a, err := activeAccount(tx, addr)
	if err != nil {
		return err
	}
	a.Seq++
	h := &accountEntries{ReceivedAt: now}
	hb := tx.Bucket(bucketHeld)
	if _, err := getJSON(hb, key(addr, id), h); err != nil {
		return err
	}
	if folder == FolderInbox {
		h.Inbox = a.Seq
		a.InboxBytes += m.Size
		if err := addSenderBytes(tx, addr, m.Sender, m.Size); err != nil {
			return err
		}
	} else {
		h.Sent = a.Seq
	}
	if err := putJSON(
		tx.Bucket(bucketEntries), key(addr, folderByte(folder), u64(a.Seq)),
		&entry{id, now},
	); err != nil {
		return err
	}
	if err := putJSON(hb, key(addr, id), h); err != nil {
		return err
	}
	return putAccount(tx, addr, a)
}

func dropEntries(tx *bolt.Tx, addr string, id []byte) error {
	hb := tx.Bucket(bucketHeld)
	h := &accountEntries{}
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
			if err := addSenderBytes(tx, addr, m.Sender, -m.Size); err != nil {
				return err
			}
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

func deliver(tx *bolt.Tx, e *envelope, now uint64, entries ...Added) ([]Added, error) {
	if err := putMail(tx, e); err != nil {
		return nil, err
	}
	for _, to := range entries {
		if err := addEntry(tx, to, e.id[:], e.mail(), now); err != nil {
			return nil, err
		}
	}
	return entries, nil
}

func (e *envelope) sent() Added { return Added{e.header.Sender.String(), FolderSent} }

func (e *envelope) inbox() Added { return Added{e.header.Recipient.String(), FolderInbox} }

func authorizedSender(tx *bolt.Tx, e *envelope, k KeysAtAuth) error {
	if e.header.Sender.String() != k.addr {
		return errOtherKey
	}
	_, err := authorized(tx, k)
	return err
}

// DeliverLocal stores a mail between two accounts of the instance (SPEC.md
// §10.1 step 8, §10.2). It adds no entry when the instance holds the mail.
func (s *Store) DeliverLocal(
	v Envelope, k KeysAtAuth, q Quota, now uint64,
) ([]Added, error) {
	e := &v.e
	return s.addEntries(func(tx *bolt.Tx) ([]Added, error) {
		if err := authorizedSender(tx, e, k); err != nil {
			return nil, err
		}
		if burned(tx, e.id[:]) {
			return nil, ErrBurned
		}
		if m, err := getMail(tx, e.id[:]); m != nil || err != nil {
			return nil, err
		}
		r, err := activeAccount(tx, e.header.Recipient.String())
		if err != nil {
			return nil, err
		}
		if isBlocked(tx, &e.header) {
			return nil, ErrBlocked
		}
		if err := s.checkSpace(tx, r, e, q); err != nil {
			return nil, err
		}
		return deliver(tx, e, now, e.sent(), e.inbox())
	})
}

// SPEC.md §10.1 step 8.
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

// SPEC.md §10.3 step 3.
func (s *Store) StoreSent(v Envelope, k KeysAtAuth, now uint64) ([]Added, error) {
	e := &v.e
	return s.addEntries(func(tx *bolt.Tx) ([]Added, error) {
		if err := authorizedSender(tx, e, k); err != nil {
			return nil, err
		}
		if burned(tx, e.id[:]) {
			return nil, ErrBurned
		}
		if m, err := getMail(tx, e.id[:]); m != nil || err != nil {
			return nil, err
		}
		return deliver(tx, e, now, e.sent())
	})
}

func checkInbound(tx *bolt.Tx, id shyake.MailID, h *shyake.Header) error {
	if _, err := activeAccount(tx, h.Recipient.String()); err != nil {
		return err
	}
	if burned(tx, id[:]) {
		return ErrBurned
	}
	if isBlocked(tx, h) {
		return ErrBlocked
	}
	return nil
}

// SPEC.md §10.4 steps 6 and 7.
func (s *Store) CheckInbound(id shyake.MailID, h shyake.Header) error {
	return s.db.View(func(tx *bolt.Tx) error { return checkInbound(tx, id, &h) })
}

// SPEC.md §10.4.
func (s *Store) DeliverInbound(v Envelope, q Quota, now uint64) ([]Added, error) {
	e := &v.e
	return s.addEntries(func(tx *bolt.Tx) ([]Added, error) {
		if err := checkInbound(tx, e.id, &e.header); err != nil {
			return nil, err
		}
		if m, err := getMail(tx, e.id[:]); m != nil || err != nil {
			return nil, err
		}
		r, err := activeAccount(tx, e.header.Recipient.String())
		if err != nil {
			return nil, err
		}
		if err := s.checkSpace(tx, r, e, q); err != nil {
			return nil, err
		}
		return deliver(tx, e, now, e.inbox())
	})
}

// SPEC.md §9.5.8.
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

// SPEC.md §9.5.9.
func (s *Store) Get(
	addr string, id []byte,
) (raw []byte, folders []string, receivedAt uint64, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		if _, err := activeAccount(tx, addr); err != nil {
			return err
		}
		h := &accountEntries{}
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
