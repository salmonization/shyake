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

// Errors that the instance answers with a SPEC.md §9.2 code.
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
)

// cursorKeyName names the random value that every cursor holds (SPEC.md
// §9.5.8). A new value makes every earlier cursor invalid.
var cursorKeyName = []byte("cursor_key")

const cursorKeySize = 16

// Store is an open state file.
type Store struct {
	db        *bolt.DB
	host      string
	cursorKey []byte
}

// Open opens or creates the state file in dir. host is the instance's
// canonical host, which tells local addresses from remote ones.
func Open(dir, host string) (*Store, error) {
	db, err := bolt.Open(
		filepath.Join(dir, "shyake.db"), 0o600, &bolt.Options{Timeout: 5 * time.Second},
	)
	if err != nil {
		return nil, err
	}
	s := &Store{db: db, host: host}
	err = db.Update(func(tx *bolt.Tx) error {
		for _, b := range [][]byte{
			bucketAccounts, bucketBlocks, bucketBurns, bucketEntries,
			bucketEnvelopes, bucketHeld, bucketInvites, bucketMail, bucketMeta,
		} {
			if _, err := tx.CreateBucketIfNotExists(b); err != nil {
				return err
			}
		}
		s.cursorKey = bytes.Clone(tx.Bucket(bucketMeta).Get(cursorKeyName))
		if s.cursorKey == nil {
			return s.newCursorKey(tx)
		}
		return nil
	})
	if err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) newCursorKey(tx *bolt.Tx) error {
	k := make([]byte, cursorKeySize)
	if _, err := rand.Read(k); err != nil {
		return err
	}
	if err := tx.Bucket(bucketMeta).Put(cursorKeyName, k); err != nil {
		return err
	}
	s.cursorKey = k
	return nil
}

// CursorKey returns the random value that the instance's cursors hold
// (SPEC.md §9.5.8). Import replaces it.
func (s *Store) CursorKey() []byte { return s.cursorKey }

// Close closes the state file.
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

// key joins an address and the rest of a key with a NUL byte, which no
// address contains (SPEC.md §4.1.1).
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
