package store

import (
	"bytes"
	"encoding/json"

	"github.com/salmonization/shyake/lib/go/shyake"
	bolt "go.etcd.io/bbolt"
)

// Quota limits an inbox and the shares of it that one sender address and one
// sender host can fill (SPEC.md §12.4). Zero Bytes is no limit.
type Quota struct {
	Bytes         int64
	SenderPercent int
	HostPercent   int
}

func (q Quota) share(percent int) int64 {
	p := int64(percent)
	return q.Bytes/100*p + q.Bytes%100*p/100
}

// SPEC.md §10.2 step 3, §10.4, §12.4.
func (s *Store) checkSpace(tx *bolt.Tx, r *Account, e *envelope, q Quota) error {
	if q.Bytes <= 0 {
		return nil
	}
	size := int64(len(e.raw))
	if r.InboxBytes+size > q.Bytes {
		return ErrMailboxFull
	}
	from, to := e.header.Sender, e.header.Recipient
	if from == to {
		return nil
	}
	used, err := senderBytes(tx, to.String(), from.String())
	if err != nil {
		return err
	}
	if used+size > q.share(q.SenderPercent) {
		return ErrMailboxFull
	}
	if from.Host() == s.host {
		return nil
	}
	used, err = senderBytes(tx, to.String(), from.Host())
	if err != nil {
		return err
	}
	if used+size > q.share(q.HostPercent) {
		return ErrMailboxFull
	}
	return nil
}

func senderBytes(tx *bolt.Tx, recipient, from string) (n int64, err error) {
	_, err = getJSON(tx.Bucket(bucketSenderBytes), key(recipient, []byte(from)), &n)
	return n, err
}

func addSenderBytes(tx *bolt.Tx, recipient, sender string, delta int64) error {
	a, err := shyake.ParseAddress(sender)
	if err != nil {
		return err
	}
	b := tx.Bucket(bucketSenderBytes)
	for _, from := range []string{sender, a.Host()} {
		n, err := senderBytes(tx, recipient, from)
		if err != nil {
			return err
		}
		k := key(recipient, []byte(from))
		if n += delta; n == 0 {
			err = b.Delete(k)
		} else {
			err = putJSON(b, k, n)
		}
		if err != nil {
			return err
		}
	}
	return nil
}

func createSenderBytes(tx *bolt.Tx) error {
	if tx.Bucket(bucketSenderBytes) != nil {
		return nil
	}
	if _, err := tx.CreateBucket(bucketSenderBytes); err != nil {
		return err
	}
	return tx.Bucket(bucketEntries).ForEach(func(k, v []byte) error {
		addr, rest, _ := bytes.Cut(k, []byte{0})
		if !bytes.HasPrefix(rest, folderByte(FolderInbox)) {
			return nil
		}
		var en entry
		if err := json.Unmarshal(v, &en); err != nil {
			return err
		}
		m, err := getMail(tx, en.MailID)
		if m == nil || err != nil {
			return err
		}
		return addSenderBytes(tx, string(addr), m.Sender, m.Size)
	})
}
