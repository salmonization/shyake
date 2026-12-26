// Package store keeps the persistent state of an instance in one bbolt file:
// accounts, mailbox entries, envelopes, blocks, burn records, and invite
// uses. Every method that changes state runs in one write transaction, so
// each request changes the state atomically, and bbolt runs write
// transactions one at a time.
package store

import (
	"bytes"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"path/filepath"
	"time"

	bolt "go.etcd.io/bbolt"
)

// SPEC.md §9.2.
var (
	ErrAccountNotFound    = errors.New("store: account not found")
	ErrAccountDestroyed   = errors.New("store: account destroyed")
	ErrAddressTaken       = errors.New("store: address taken")
	ErrRegistrationClosed = errors.New("store: registration closed")
	ErrInviteRequired     = errors.New("store: invite required")
	ErrInviteInvalid      = errors.New("store: invite invalid")
	ErrKeyChanged         = errors.New("store: account keys changed")
	ErrTooManyStatements  = errors.New("store: too many replacement statements")
	ErrKeyReused          = errors.New("store: identity key used before")
	ErrBlocked            = errors.New("store: sender blocked")
	ErrMailboxFull        = errors.New("store: mailbox full")
	ErrBurned             = errors.New("store: mail burned")
	ErrNotAParty          = errors.New("store: actor is not a party")
	ErrMailNotFound       = errors.New("store: mail not found")
)

var (
	bucketAccounts  = []byte("accounts")
	bucketBlocks    = []byte("blocks")
	bucketBurns     = []byte("burns")
	bucketEntries   = []byte("entries")
	bucketEnvelopes = []byte("envelopes")
	bucketHeld      = []byte("held")
	bucketInvites   = []byte("invites")
	bucketMail      = []byte("mail")
	bucketMeta      = []byte("meta")

	bucketSenderBytes = []byte("sender_bytes")
)

// SPEC.md §9.5.8.
var cursorKeyName = []byte("cursor_key")

const cursorKeySize = 16

type Store struct {
	db        *bolt.DB
	host      string
	cursorKey []byte
}

func Open(dir, host string) (*Store, error) {
	db, err := bolt.Open(
		filepath.Join(dir, "shyake.db"), 0o600, &bolt.Options{Timeout: 5 * time.Second},
	)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, host: host}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range append(dataBuckets, bucketMeta) {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		if err := createSenderBytes(tx); err != nil {
			return err
		}
		s.cursorKey = bytes.Clone(tx.Bucket(bucketMeta).Get(cursorKeyName))
		if s.cursorKey != nil {
			return nil
		}
		var err error
		s.cursorKey, err = putCursorKey(tx)
		return err
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func putCursorKey(tx *bolt.Tx) ([]byte, error) {
	k := make([]byte, cursorKeySize)
	if _, err := rand.Read(k); err != nil {
		return nil, err
	}
	return k, tx.Bucket(bucketMeta).Put(cursorKeyName, k)
}

// SPEC.md §9.5.8.
func (s *Store) CursorKey() []byte { return s.cursorKey }

func (s *Store) Close() error { return s.db.Close() }

func getJSON(b *bolt.Bucket, key []byte, v any) (bool, error) {
	raw := b.Get(key)
	if raw == nil {
		return false, nil
	}
	return true, json.Unmarshal(raw, v)
}

func putJSON(b *bolt.Bucket, key []byte, v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return b.Put(key, raw)
}

// SPEC.md §4.1.1.
func key(addr string, rest ...[]byte) []byte {
	k := append([]byte(addr), 0)
	for _, r := range rest {
		k = append(k, r...)
	}
	return k
}

func prefix(addr string) []byte { return key(addr) }

func u64(n uint64) []byte { return binary.BigEndian.AppendUint64(nil, n) }

func deletePrefix(b *bolt.Bucket, p []byte) error {
	c := b.Cursor()
	for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Seek(p) {
		if err := c.Delete(); err != nil {
			return err
		}
	}
	return nil
}
