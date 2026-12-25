package store

import (
	"bytes"
	"slices"

	"github.com/salmonization/shyake/lib/go/shyake"
	bolt "go.etcd.io/bbolt"
)

// SPEC.md §7.6.
type Account struct {
	addr string

	IdentityKey  []byte   `json:"identity_key,omitempty"`
	RecoveryKey  []byte   `json:"recovery_key,omitempty"`
	Endorsement  []byte   `json:"endorsement,omitempty"`
	NotBefore    uint64   `json:"not_before,omitempty"`
	Replacements [][]byte `json:"replacements,omitempty"`
	ReplacedKeys [][]byte `json:"replaced_keys,omitempty"`
	Links        []Link   `json:"links,omitempty"`
	InboxBytes   int64    `json:"inbox_bytes,omitempty"`
	Seq          uint64   `json:"seq,omitempty"`
	Destroyed    bool     `json:"destroyed,omitempty"`
}

// SPEC.md §9.5.12.
type Link struct {
	Text             []byte `json:"text"`
	IdentityKey      []byte `json:"identity_key"`
	RecoveryKey      []byte `json:"recovery_key"`
	Signature        []byte `json:"signature"`
	OpenPGPSignature []byte `json:"openpgp_signature"`
}

// SPEC.md §12.2.
type Policy struct {
	Mode     string
	Reserved bool
	Invite   *Invite
}

type Invite struct {
	Code      string
	MaxUses   int
	ExpiresAt uint64
}

func getAccount(tx *bolt.Tx, addr string) (*Account, error) {
	a := &Account{addr: addr}
	ok, err := getJSON(tx.Bucket(bucketAccounts), []byte(addr), a)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, ErrAccountNotFound
	}
	return a, nil
}

func activeAccount(tx *bolt.Tx, addr string) (*Account, error) {
	a, err := getAccount(tx, addr)
	if err != nil {
		return nil, err
	}
	if a.Destroyed {
		return nil, ErrAccountDestroyed
	}
	return a, nil
}

func authorized(tx *bolt.Tx, k KeysAtAuth) (*Account, error) {
	a, err := activeAccount(tx, k.addr)
	if err != nil {
		return nil, err
	}
	if !k.current(a) {
		return nil, ErrKeyChanged
	}
	return a, nil
}

func putAccount(tx *bolt.Tx, addr string, a *Account) error {
	return putJSON(tx.Bucket(bucketAccounts), []byte(addr), a)
}

func (s *Store) Account(addr string) (*Account, error) {
	var a *Account
	err := s.db.View(func(tx *bolt.Tx) error {
		var err error
		a, err = getAccount(tx, addr)
		return err
	})
	return a, err
}

// Register creates an account. It runs steps 6 to 9 of SPEC.md §9.5.3 in
// their order. It returns created false when the address already has an
// account with the same keys: the request then changes nothing and the
// invite code is not checked again.
func (s *Store) Register(r Registration, p Policy, now uint64) (created bool, err error) {
	identity := r.endorsement.IdentityKey()
	err = s.db.Update(func(tx *bolt.Tx) error {
		a, err := getAccount(tx, r.addr)
		if err != nil && err != ErrAccountNotFound {
			return err
		}
		exists := err == nil
		if exists && !a.Destroyed && sameKeys(a, &identity, &r.recovery) {
			return nil
		}
		if p.Mode == shyake.RegistrationClosed {
			return ErrRegistrationClosed
		}
		if exists || p.Reserved {
			return ErrAddressTaken
		}
		if p.Mode == shyake.RegistrationInvite {
			if err := useInvite(tx, r.invite, p.Invite, now); err != nil {
				return err
			}
		}
		created = true
		return putAccount(tx, r.addr, &Account{
			IdentityKey: identity[:],
			RecoveryKey: r.recovery[:],
			Endorsement: r.endorsement.Marshal(),
			NotBefore:   r.endorsement.NotBefore(),
		})
	})
	return created, err
}

func useInvite(tx *bolt.Tx, code string, inv *Invite, now uint64) error {
	if code == "" {
		return ErrInviteRequired
	}
	if inv == nil || inv.Code != code || (inv.ExpiresAt != 0 && now > inv.ExpiresAt) {
		return ErrInviteInvalid
	}
	b := tx.Bucket(bucketInvites)
	var used int
	if _, err := getJSON(b, []byte(code), &used); err != nil {
		return err
	}
	if used >= inv.MaxUses {
		return ErrInviteInvalid
	}
	return putJSON(b, []byte(code), used+1)
}

// SPEC.md §7.2.
func (s *Store) PutEndorsement(k KeysAtAuth, e *shyake.VerifiedEndorsement) error {
	if e.IdentityKey() != k.identity {
		return errOtherKey
	}
	return s.db.Update(func(tx *bolt.Tx) error {
		a, err := authorized(tx, k)
		if err != nil {
			return err
		}
		if e.NotBefore() <= a.NotBefore {
			return nil
		}
		a.Endorsement, a.NotBefore = e.Marshal(), e.NotBefore()
		return putAccount(tx, k.addr, a)
	})
}

// PutLinks replaces the account's links (SPEC.md §9.5.12). k are the keys
// against whose fingerprint and statements the links were checked. Keys
// change with every replacement, so links checked against keys that are no
// longer current are refused, as is an account destroyed meanwhile.
func (s *Store) PutLinks(k KeysAtAuth, links []Link) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		a, err := authorized(tx, k)
		if err != nil {
			return err
		}
		a.Links = links
		return putAccount(tx, k.addr, a)
	})
}

// SPEC.md §8.4, §9.5.5, §9.5.12.
func (s *Store) Replace(r Replacement) error {
	k, st := r.statement.keys, r.statement.st
	return s.db.Update(func(tx *bolt.Tx) error {
		a, err := authorized(tx, k)
		if err != nil {
			return err
		}
		if len(a.Replacements) >= shyake.MaxStatements {
			return ErrTooManyStatements
		}
		if bytes.Equal(st.NewIdentityKey[:], a.IdentityKey) ||
			slices.ContainsFunc(a.ReplacedKeys, func(old []byte) bool {
				return bytes.Equal(old, st.NewIdentityKey[:])
			}) {
			return ErrKeyReused
		}
		a.ReplacedKeys = append(a.ReplacedKeys, a.IdentityKey)
		a.Replacements = append(a.Replacements, r.statement.raw)
		a.IdentityKey, a.RecoveryKey = st.NewIdentityKey[:], st.NewRecoveryKey[:]
		a.Endorsement, a.NotBefore = r.endorsement.Marshal(), r.endorsement.NotBefore()
		return putAccount(tx, k.addr, a)
	})
}

// SPEC.md §7.6.
func (s *Store) Destroy(k KeysAtAuth) error {
	addr := k.addr
	return s.db.Update(func(tx *bolt.Tx) error {
		if _, err := authorized(tx, k); err != nil {
			return err
		}
		p := prefix(addr)
		var ids [][]byte
		c := tx.Bucket(bucketHeld).Cursor()
		for k, _ := c.Seek(p); k != nil && bytes.HasPrefix(k, p); k, _ = c.Next() {
			ids = append(ids, bytes.Clone(k[len(p):]))
		}
		for _, id := range ids {
			if err := dropEntries(tx, addr, id); err != nil {
				return err
			}
			if err := dropMailIfUnheld(tx, id); err != nil {
				return err
			}
		}
		if err := deletePrefix(tx.Bucket(bucketBlocks), p); err != nil {
			return err
		}
		return putAccount(tx, addr, &Account{Destroyed: true})
	})
}
