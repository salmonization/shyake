package store

import (
	"bytes"
	"slices"

	"github.com/salmonization/shyake/lib/go/shyake"
	bolt "go.etcd.io/bbolt"
)

// Account is the stored record of one address. A destroyed account keeps
// only Destroyed, so that its address stays reserved (SPEC.md §7.6).
type Account struct {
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

// Link is a stored link to an OpenPGP key that passed the checks of SPEC.md
// §9.5.12.
type Link struct {
	Text             []byte `json:"text"`
	IdentityKey      []byte `json:"identity_key"`
	RecoveryKey      []byte `json:"recovery_key"`
	Signature        []byte `json:"signature"`
	OpenPGPSignature []byte `json:"openpgp_signature"`
}

// Keys are the two public keys of an account at the time a request was
// authenticated. A write that depends on them checks that they did not change.
type Keys struct {
	Identity []byte
	Recovery []byte
}

// Keys returns the account's current keys.
func (a *Account) Keys() Keys { return Keys{a.IdentityKey, a.RecoveryKey} }

func (k Keys) same(a *Account) bool {
	return bytes.Equal(k.Identity, a.IdentityKey) && bytes.Equal(k.Recovery, a.RecoveryKey)
}

// Registration is a verified registration request (SPEC.md §9.5.3).
type Registration struct {
	Address     string
	IdentityKey []byte
	RecoveryKey []byte
	Endorsement []byte
	NotBefore   uint64
	Invite      string
}

// Policy is the registration policy that Register applies (SPEC.md §12.2).
// Invite is the configured entry for the request's code, or nil.
type Policy struct {
	Mode     string
	Reserved bool
	Invite   *Invite
}

// Invite is a configured invite code.
type Invite struct {
	Code      string
	MaxUses   int
	ExpiresAt uint64
}

func getAccount(tx *bolt.Tx, addr string) (*Account, error) {
	a := &Account{}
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

// authorized returns the account if it is active and still has keys k.
func authorized(tx *bolt.Tx, addr string, k Keys) (*Account, error) {
	a, err := activeAccount(tx, addr)
	if err != nil {
		return nil, err
	}
	if !k.same(a) {
		return nil, ErrKeyChanged
	}
	return a, nil
}

func putAccount(tx *bolt.Tx, addr string, a *Account) error {
	return putJSON(tx.Bucket(bucketAccounts), []byte(addr), a)
}

// Account returns an account, destroyed or not.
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
	err = s.db.Update(func(tx *bolt.Tx) error {
		a, err := getAccount(tx, r.Address)
		if err != nil && err != ErrAccountNotFound {
			return err
		}
		exists := err == nil
		if exists && !a.Destroyed && (Keys{r.IdentityKey, r.RecoveryKey}).same(a) {
			return nil
		}
		if p.Mode == shyake.RegistrationClosed {
			return ErrRegistrationClosed
		}
		if exists || p.Reserved {
			return ErrAddressTaken
		}
		if p.Mode == shyake.RegistrationInvite {
			if err := useInvite(tx, r.Invite, p.Invite, now); err != nil {
				return err
			}
		}
		created = true
		return putAccount(tx, r.Address, &Account{
			IdentityKey: r.IdentityKey,
			RecoveryKey: r.RecoveryKey,
			Endorsement: r.Endorsement,
			NotBefore:   r.NotBefore,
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

// PutEndorsement stores an endorsement if its not_before is greater than the
// stored one's, and otherwise changes nothing (SPEC.md §7.2). k are the keys
// that verified it.
func (s *Store) PutEndorsement(addr string, k Keys, endorsement []byte, notBefore uint64) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		a, err := authorized(tx, addr, k)
		if err != nil {
			return err
		}
		if notBefore <= a.NotBefore {
			return nil
		}
		a.Endorsement, a.NotBefore = endorsement, notBefore
		return putAccount(tx, addr, a)
	})
}

// PutLinks replaces the account's links (SPEC.md §9.5.12). k are the keys
// against whose fingerprint and statements the links were checked. Keys
// change with every replacement, so links checked against keys that are no
// longer current are refused, as is an account destroyed meanwhile.
func (s *Store) PutLinks(addr string, k Keys, links []Link) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		a, err := authorized(tx, addr, k)
		if err != nil {
			return err
		}
		a.Links = links
		return putAccount(tx, addr, a)
	})
}

// Replacement is a verified identity replacement (SPEC.md §7.5, §9.5.5).
type Replacement struct {
	Statement      []byte
	NewIdentityKey []byte
	NewRecoveryKey []byte
	Endorsement    []byte
	NotBefore      uint64
}

// Replace applies an identity replacement made against keys k. It refuses a
// 65th statement and a new identity key that the account used before
// (SPEC.md §8.4, §9.5.5). It keeps the account's links (SPEC.md §9.5.12).
func (s *Store) Replace(addr string, k Keys, r Replacement) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		a, err := authorized(tx, addr, k)
		if err != nil {
			return err
		}
		if len(a.Replacements) >= shyake.MaxStatements {
			return ErrTooManyStatements
		}
		if bytes.Equal(r.NewIdentityKey, a.IdentityKey) ||
			slices.ContainsFunc(a.ReplacedKeys, func(old []byte) bool {
				return bytes.Equal(old, r.NewIdentityKey)
			}) {
			return ErrKeyReused
		}
		a.ReplacedKeys = append(a.ReplacedKeys, a.IdentityKey)
		a.Replacements = append(a.Replacements, r.Statement)
		a.IdentityKey, a.RecoveryKey = r.NewIdentityKey, r.NewRecoveryKey
		a.Endorsement, a.NotBefore = r.Endorsement, r.NotBefore
		return putAccount(tx, addr, a)
	})
}

// Destroy deletes an account's keys, endorsement, statements, links, blocks,
// and mailbox entries, and keeps its address reserved (SPEC.md §7.6).
func (s *Store) Destroy(addr string, k Keys) error {
	return s.db.Update(func(tx *bolt.Tx) error {
		if _, err := authorized(tx, addr, k); err != nil {
			return err
		}
		held := tx.Bucket(bucketHeld)
		p := prefix(addr)
		var ids [][]byte
		c := held.Cursor()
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
