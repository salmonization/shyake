package store

import (
	"bytes"
	"encoding/json"
	"strings"

	bolt "go.etcd.io/bbolt"
)

// Retention of burn records (SPEC.md §11.3).
const (
	burnWindow       = 300 + 60
	burnRelayKeepFor = 7 * 24 * 60 * 60
)

// BurnRecord is the record of a burned mail (SPEC.md §11.3). Statement is
// set when the other party of the local actor is on another host.
type BurnRecord struct {
	Sender    string `json:"sender"`
	Recipient string `json:"recipient"`
	CreatedAt uint64 `json:"created_at"`
	BurnedAt  uint64 `json:"burned_at"`
	Statement []byte `json:"statement,omitempty"`
	Relayed   bool   `json:"relayed,omitempty"`
}

// Other returns the party of the mail that is not actor.
func (r *BurnRecord) Other(actor string) string {
	if actor == r.Sender {
		return r.Recipient
	}
	return r.Sender
}

func (r *BurnRecord) party(actor string) bool { return actor == r.Sender || actor == r.Recipient }

func hostOf(addr string) string {
	_, host, _ := strings.Cut(addr, "@")
	return host
}

// MailParties returns the sender and recipient of a mail the instance holds.
// ok is false when it does not hold the mail.
func (s *Store) MailParties(id []byte) (sender, recipient string, ok bool, err error) {
	err = s.db.View(func(tx *bolt.Tx) error {
		m, err := getMail(tx, id)
		if m != nil {
			sender, recipient, ok = m.Sender, m.Recipient, true
		}
		return err
	})
	return sender, recipient, ok, err
}

func burnHeld(tx *bolt.Tx, id []byte, m *mail, now uint64) (*BurnRecord, error) {
	for _, addr := range []string{m.Sender, m.Recipient} {
		if err := dropEntries(tx, addr, id); err != nil {
			return nil, err
		}
	}
	if err := dropMail(tx, id); err != nil {
		return nil, err
	}
	return &BurnRecord{
		Sender:    m.Sender,
		Recipient: m.Recipient,
		CreatedAt: m.CreatedAt,
		BurnedAt:  now,
	}, nil
}

// Burn burns a mail for a local actor whose keys k verified the statement
// (SPEC.md §11.1 steps 4 and 5). It deletes every entry of the mail and keeps
// a burn record, with the statement when the other party is on another host.
// Burn returns the record.
func (s *Store) Burn(
	id []byte, actor string, k Keys, statement []byte, now uint64,
) (*BurnRecord, error) {
	var rec *BurnRecord
	err := s.db.Update(func(tx *bolt.Tx) error {
		if _, err := authorized(tx, actor, k); err != nil {
			return err
		}
		bb := tx.Bucket(bucketBurns)
		m, err := getMail(tx, id)
		if err != nil {
			return err
		}
		if m != nil {
			if m.Sender != actor && m.Recipient != actor {
				return ErrNotAParty
			}
			if rec, err = burnHeld(tx, id, m, now); err != nil {
				return err
			}
		} else {
			rec = &BurnRecord{}
			ok, err := getJSON(bb, id, rec)
			if err != nil {
				return err
			}
			if !ok {
				return ErrMailNotFound
			}
			if !rec.party(actor) {
				return ErrNotAParty
			}
		}
		if rec.Statement == nil && hostOf(rec.Other(actor)) != s.host {
			rec.Statement = statement
		}
		return putJSON(bb, id, rec)
	})
	return rec, err
}

// MarkRelayed records that the Burn Statement of a record reached the other
// party's host (SPEC.md §11.1 step 6).
func (s *Store) MarkRelayed(id []byte) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		bb := tx.Bucket(bucketBurns)
		rec := &BurnRecord{}
		ok, err := getJSON(bb, id, rec)
		if !ok || err != nil {
			return err
		}
		rec.Relayed = true
		return putJSON(bb, id, rec)
	})
}

// BurnRelayed burns a mail for a remote actor whose statement the instance
// verified (SPEC.md §11.2 step 5). A mail that is gone already changes
// nothing.
func (s *Store) BurnRelayed(id []byte, now uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		m, err := getMail(tx, id)
		if m == nil || err != nil {
			return err
		}
		rec, err := burnHeld(tx, id, m, now)
		if err != nil {
			return err
		}
		return putJSON(tx.Bucket(bucketBurns), id, rec)
	})
}

// Prune drops the burn records that SPEC.md §11.3 no longer needs: a record
// is kept until its mail's created_at is out of the time window, and a record
// whose relay has not succeeded is kept for 7 days.
func (s *Store) Prune(now uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		b := tx.Bucket(bucketBurns)
		var drop [][]byte
		err := b.ForEach(func(k, v []byte) error {
			var rec BurnRecord
			if err := json.Unmarshal(v, &rec); err != nil {
				return err
			}
			pending := rec.Statement != nil && !rec.Relayed
			if now > rec.CreatedAt+burnWindow &&
				(!pending || now > rec.BurnedAt+burnRelayKeepFor) {
				drop = append(drop, bytes.Clone(k))
			}
			return nil
		})
		if err != nil {
			return err
		}
		for _, k := range drop {
			if err := b.Delete(k); err != nil {
				return err
			}
		}
		return nil
	})
}

// Block adds a block of an address or a host (SPEC.md §9.5.10, §13.3).
func (s *Store) Block(addr, target string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if _, err := activeAccount(tx, addr); err != nil {
			return err
		}
		return tx.Bucket(bucketBlocks).Put(key(addr, []byte(target)), []byte{})
	})
}

// Unblock removes a block.
func (s *Store) Unblock(addr, target string) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if _, err := activeAccount(tx, addr); err != nil {
			return err
		}
		return tx.Bucket(bucketBlocks).Delete(key(addr, []byte(target)))
	})
}

// Blocks lists an account's blocks in byte order.
func (s *Store) Blocks(addr string) ([]string, error) {
	out := []string{}
	err := s.db.View(func(tx *bolt.Tx) error {
		p := prefix(addr)
		c := tx.Bucket(bucketBlocks).Cursor()
		for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
			out = append(out, string(k[len(p):]))
		}
		return nil
	})
	return out, err
}
