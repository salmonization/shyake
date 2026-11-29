package store

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"sync"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
)

const (
	// burnRetentionSeconds is how long unrelayed burn records are kept (SPEC.md §11.3).
	burnRetentionSeconds = 7 * 24 * 60 * 60
)

// Sentinel errors returned by Store methods so HTTP handlers map them cleanly to SPEC.md §9.2 codes.
var (
	ErrAccountNotFound     = errors.New("account not found")
	ErrAccountDestroyed    = errors.New("account destroyed")
	ErrAddressTaken        = errors.New("address taken")
	ErrRegistrationClosed  = errors.New("registration closed")
	ErrInviteRequired      = errors.New("invite required")
	ErrInviteInvalid       = errors.New("invite invalid")
	ErrBlocked             = errors.New("blocked")
	ErrMailboxFull         = errors.New("mailbox full")
	ErrMailNotFound        = errors.New("mail not found")
	ErrBurned              = errors.New("burned")
	ErrNotAParty           = errors.New("not a party")
	ErrReplacementLimit    = errors.New("replacement limit reached")
	ErrMalformedObject     = errors.New("malformed object")
	ErrAlreadyHeld         = errors.New("mail already held")
)

// MailboxEntry is one mailbox list item stored for an account (SPEC.md §4.1.8, §9.5.8).
type MailboxEntry struct {
	Seq        uint64 `json:"seq"`
	MailID     string `json:"mail_id"`
	Sender     string `json:"sender"`
	Recipient  string `json:"recipient"`
	CreatedAt  uint64 `json:"created_at"`
	ReceivedAt uint64 `json:"received_at"`
	Size       int    `json:"size"`
}

// AccountMail tracks one unique envelope held by an account across its folders.
type AccountMail struct {
	InInbox    bool   `json:"in_inbox,omitempty"`
	InSent     bool   `json:"in_sent,omitempty"`
	ReceivedAt uint64 `json:"received_at"`
	Size       int    `json:"size"`
	Sender     string `json:"sender"`
	Recipient  string `json:"recipient"`
	CreatedAt  uint64 `json:"created_at"`
}

// Account holds all persistent state for a local account.
type Account struct {
	Address              string                   `json:"address"`
	IdentityKey          []byte                   `json:"identity_key,omitempty"`
	RecoveryKey          []byte                   `json:"recovery_key,omitempty"`
	Endorsement          []byte                   `json:"endorsement,omitempty"`
	EndorsementNotBefore uint64                   `json:"endorsement_not_before,omitempty"`
	Replacements         [][]byte                 `json:"replacements,omitempty"`
	ReplacedKeys         [][]byte                 `json:"replaced_keys,omitempty"`
	Destroyed            bool                     `json:"destroyed,omitempty"`
	Blocks               map[string]struct{}      `json:"blocks,omitempty"`
	Inbox                []*MailboxEntry          `json:"inbox,omitempty"`
	Sent                 []*MailboxEntry          `json:"sent,omitempty"`
	MailIndex            map[string]*AccountMail  `json:"mail_index,omitempty"`
}

// Invite tracks an invite code and its remaining uses (SPEC.md §12.2).
type Invite struct {
	Code      string `json:"code"`
	MaxUses   int    `json:"max_uses"`
	ExpiresAt uint64 `json:"expires_at,omitempty"`
	Uses      int    `json:"uses"`
}

// BurnRecord tracks a burned mail (SPEC.md §11.3).
type BurnRecord struct {
	MailID     string `json:"mail_id"`
	Sender     string `json:"sender"`
	Recipient  string `json:"recipient"`
	CreatedAt  uint64 `json:"created_at"`
	Statement  []byte `json:"statement,omitempty"`
	RemoteHost string `json:"remote_host,omitempty"`
	Relayed    bool   `json:"relayed,omitempty"`
	BurnedAt   uint64 `json:"burned_at"`
}

// AccountSnapshot is a read-only copy of an account's public identity data.
type AccountSnapshot struct {
	Address      string
	IdentityKey  shyake.DSAPublicKey
	RecoveryKey  shyake.DSAPublicKey
	Endorsement  []byte
	Replacements [][]byte
}

// StoredMail is a read-only view of a mail fetched by an account (SPEC.md §9.5.9).
type StoredMail struct {
	Envelope   []byte
	Folders    []string
	ReceivedAt uint64
}

// MailMeta holds the sender and recipient of a mail currently held by the instance.
type MailMeta struct {
	Sender    string
	Recipient string
	CreatedAt uint64
}

type stateFile struct {
	NextSeq  uint64                 `json:"next_seq"`
	Accounts map[string]*Account    `json:"accounts"`
	Invites  map[string]*Invite     `json:"invites"`
	Burns    map[string]*BurnRecord `json:"burns"`
}

type waitKey struct {
	address string
	folder  string
}

// Store is a persistent, concurrency-safe state store backed by data_dir.
type Store struct {
	mu              sync.Mutex
	dataDir         string
	envelopesDir    string
	statePath       string
	host            string
	registration    string
	isReservedLocal func(string) bool
	maxMailboxBytes int64
	state           stateFile
	waiters         map[waitKey]map[chan struct{}]struct{}
}

// Open initializes or loads the persistent store under cfg.DataDir.
func Open(cfg *config.Config) (*Store, error) {
	envelopesDir := filepath.Join(cfg.DataDir, "envelopes")
	if err := os.MkdirAll(envelopesDir, 0o700); err != nil {
		return nil, fmt.Errorf("store: mkdir envelopes: %w", err)
	}

	s := &Store{
		dataDir:         cfg.DataDir,
		envelopesDir:    envelopesDir,
		statePath:       filepath.Join(cfg.DataDir, "state.json"),
		host:            cfg.Host,
		registration:    cfg.Registration,
		isReservedLocal: cfg.IsReservedLocal,
		maxMailboxBytes: cfg.MaxMailboxBytes,
		state: stateFile{
			Accounts: make(map[string]*Account),
			Invites:  make(map[string]*Invite),
			Burns:    make(map[string]*BurnRecord),
		},
		waiters: make(map[waitKey]map[chan struct{}]struct{}),
	}

	// #nosec G304 -- statePath is derived from configured data_dir.
	data, err := os.ReadFile(s.statePath)
	if err == nil {
		if err := json.Unmarshal(data, &s.state); err != nil {
			return nil, fmt.Errorf("store: decode state: %w", err)
		}
		if s.state.Accounts == nil {
			s.state.Accounts = make(map[string]*Account)
		}
		if s.state.Invites == nil {
			s.state.Invites = make(map[string]*Invite)
		}
		if s.state.Burns == nil {
			s.state.Burns = make(map[string]*BurnRecord)
		}
		for _, acc := range s.state.Accounts {
			if acc.Blocks == nil {
				acc.Blocks = make(map[string]struct{})
			}
			if acc.MailIndex == nil {
				acc.MailIndex = make(map[string]*AccountMail)
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("store: read state: %w", err)
	}

	dirty := false
	for _, inv := range cfg.Invites {
		if _, exists := s.state.Invites[inv.Code]; !exists {
			s.state.Invites[inv.Code] = &Invite{
				Code:      inv.Code,
				MaxUses:   inv.MaxUses,
				ExpiresAt: inv.ExpiresAt,
			}
			dirty = true
		}
	}
	if dirty {
		if err := s.persistLocked(); err != nil {
			return nil, err
		}
	}

	return s, nil
}

func (s *Store) persistLocked() error {
	data, err := json.Marshal(&s.state)
	if err != nil {
		return fmt.Errorf("store: marshal state: %w", err)
	}
	tmpPath := s.statePath + ".tmp"
	// #nosec G304 -- tmpPath is inside configured data_dir.
	f, err := os.OpenFile(tmpPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("store: open tmp state: %w", err)
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("store: write tmp state: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmpPath)
		return fmt.Errorf("store: sync tmp state: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("store: close tmp state: %w", err)
	}
	if err := os.Rename(tmpPath, s.statePath); err != nil {
		_ = os.Remove(tmpPath)
		return fmt.Errorf("store: rename state: %w", err)
	}
	return nil
}

func (s *Store) envelopePath(mailID string) string {
	return filepath.Join(s.envelopesDir, mailID)
}

func (s *Store) writeEnvelopeFile(mailID string, raw []byte) error {
	dst := s.envelopePath(mailID)
	if _, err := os.Stat(dst); err == nil {
		return nil
	}
	tmp := dst + ".tmp"
	// #nosec G304 -- tmp is inside configured data_dir/envelopes with validated hex mailID.
	f, err := os.OpenFile(tmp, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return fmt.Errorf("store: create envelope tmp: %w", err)
	}
	if _, err := f.Write(raw); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("store: write envelope: %w", err)
	}
	if err := f.Sync(); err != nil {
		_ = f.Close()
		_ = os.Remove(tmp)
		return fmt.Errorf("store: sync envelope: %w", err)
	}
	if err := f.Close(); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("store: close envelope: %w", err)
	}
	if err := os.Rename(tmp, dst); err != nil {
		_ = os.Remove(tmp)
		return fmt.Errorf("store: rename envelope: %w", err)
	}
	return nil
}

func (s *Store) readEnvelopeFile(mailID string) ([]byte, error) {
	// #nosec G304 -- mailID is a validated lowercase hex MailID.
	return os.ReadFile(s.envelopePath(mailID))
}

func (s *Store) isEnvelopeReferencedLocked(mailID string) bool {
	for _, acc := range s.state.Accounts {
		if acc.Destroyed {
			continue
		}
		if _, ok := acc.MailIndex[mailID]; ok {
			return true
		}
	}
	return false
}

func (s *Store) notifyLocked(address, folder string) {
	key := waitKey{address: address, folder: folder}
	subs := s.waiters[key]
	if len(subs) == 0 {
		return
	}
	for ch := range subs {
		select {
		case ch <- struct{}{}:
		default:
		}
	}
	delete(s.waiters, key)
}

func (s *Store) accountMailboxBytesLocked(acc *Account) int64 {
	var total int64
	for _, m := range acc.MailIndex {
		total += int64(m.Size)
	}
	return total
}

func (s *Store) pruneBurnRecordsLocked(now uint64) {
	for id, rec := range s.state.Burns {
		windowExpired := now > rec.CreatedAt+shyake.ClockSkew
		if !windowExpired {
			continue
		}
		if rec.RemoteHost == "" || rec.Relayed || now > rec.BurnedAt+burnRetentionSeconds {
			delete(s.state.Burns, id)
		}
	}
}

// GetAccount returns a snapshot of an active account, or ErrAccountNotFound / ErrAccountDestroyed.
func (s *Store) GetAccount(addr shyake.Address) (*AccountSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		return nil, ErrAccountNotFound
	}
	if acc.Destroyed {
		return nil, ErrAccountDestroyed
	}
	return snapshotAccount(acc), nil
}

func snapshotAccount(acc *Account) *AccountSnapshot {
	snap := &AccountSnapshot{
		Address:      acc.Address,
		Endorsement:  slices.Clone(acc.Endorsement),
		Replacements: make([][]byte, len(acc.Replacements)),
	}
	copy(snap.IdentityKey[:], acc.IdentityKey)
	copy(snap.RecoveryKey[:], acc.RecoveryKey)
	for i, st := range acc.Replacements {
		snap.Replacements[i] = slices.Clone(st)
	}
	return snap
}

// RegisterAccount atomically registers a new account or succeeds idempotently when the same
// identity fingerprint is already registered (SPEC.md §9.5.3).
func (s *Store) RegisterAccount(
	addr shyake.Address,
	identityKey, recoveryKey shyake.DSAPublicKey,
	endorsement []byte,
	notBefore uint64,
	inviteCode string,
	hasInvite bool,
	now uint64,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	addrStr := addr.String()
	newFP := shyake.FingerprintOf(identityKey, recoveryKey)

	if existing, ok := s.state.Accounts[addrStr]; ok {
		if !existing.Destroyed {
			var curID, curRec shyake.DSAPublicKey
			copy(curID[:], existing.IdentityKey)
			copy(curRec[:], existing.RecoveryKey)
			if shyake.FingerprintOf(curID, curRec) == newFP {
				return nil
			}
		}
		if s.registration == shyake.RegistrationClosed {
			return ErrRegistrationClosed
		}
		return ErrAddressTaken
	}

	if s.registration == shyake.RegistrationClosed {
		return ErrRegistrationClosed
	}

	if s.isReservedLocal(addr.Local()) {
		return ErrAddressTaken
	}

	var inv *Invite
	if s.registration == shyake.RegistrationInvite {
		if !hasInvite || inviteCode == "" {
			return ErrInviteRequired
		}
		if !validInviteSyntax(inviteCode) {
			return ErrInviteInvalid
		}
		var ok bool
		inv, ok = s.state.Invites[inviteCode]
		if !ok {
			return ErrInviteInvalid
		}
		if inv.ExpiresAt != 0 && now >= inv.ExpiresAt {
			return ErrInviteInvalid
		}
		if inv.MaxUses <= 0 || inv.Uses >= inv.MaxUses {
			return ErrInviteInvalid
		}
	}

	acc := &Account{
		Address:              addrStr,
		IdentityKey:          slices.Clone(identityKey[:]),
		RecoveryKey:          slices.Clone(recoveryKey[:]),
		Endorsement:          slices.Clone(endorsement),
		EndorsementNotBefore: notBefore,
		Blocks:               make(map[string]struct{}),
		MailIndex:            make(map[string]*AccountMail),
	}
	s.state.Accounts[addrStr] = acc
	if inv != nil {
		inv.Uses++
	}

	if err := s.persistLocked(); err != nil {
		delete(s.state.Accounts, addrStr)
		if inv != nil {
			inv.Uses--
		}
		return err
	}
	return nil
}

func validInviteSyntax(code string) bool {
	if len(code) < 1 || len(code) > 64 {
		return false
	}
	for i := 0; i < len(code); i++ {
		if code[i] < 0x21 || code[i] > 0x7E {
			return false
		}
	}
	return true
}

// UpdateEndorsement replaces the account's endorsement only when notBefore is strictly greater
// than the currently stored endorsement's not_before (SPEC.md §7.2, §9.5.4).
func (s *Store) UpdateEndorsement(addr shyake.Address, endorsement []byte, notBefore uint64) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if acc.Destroyed {
		return ErrAccountDestroyed
	}
	if notBefore <= acc.EndorsementNotBefore {
		return nil
	}
	oldEnd := acc.Endorsement
	oldNB := acc.EndorsementNotBefore
	acc.Endorsement = slices.Clone(endorsement)
	acc.EndorsementNotBefore = notBefore

	if err := s.persistLocked(); err != nil {
		acc.Endorsement = oldEnd
		acc.EndorsementNotBefore = oldNB
		return err
	}
	return nil
}

// ReplaceIdentity atomically validates and applies an Identity Replacement Statement (SPEC.md §7.5, §9.5.5).
func (s *Store) ReplaceIdentity(
	addr shyake.Address,
	st *shyake.ReplacementStatement,
	stmtBytes []byte,
	end *shyake.Endorsement,
	endBytes []byte,
) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if acc.Destroyed {
		return ErrAccountDestroyed
	}
	if len(acc.Replacements) >= shyake.MaxStatements {
		return ErrReplacementLimit
	}

	var curID, curRec shyake.DSAPublicKey
	copy(curID[:], acc.IdentityKey)
	copy(curRec[:], acc.RecoveryKey)
	curFP := shyake.FingerprintOf(curID, curRec)

	if st.Address != addr || st.OldFingerprint != curFP {
		return ErrMalformedObject
	}
	if err := st.Verify(curRec); err != nil {
		return ErrMalformedObject
	}
	if bytes.Equal(st.NewIdentityKey[:], acc.IdentityKey) {
		return ErrMalformedObject
	}
	for _, oldKey := range acc.ReplacedKeys {
		if bytes.Equal(st.NewIdentityKey[:], oldKey) {
			return ErrMalformedObject
		}
	}
	if _, err := end.Verify(st.NewIdentityKey); err != nil {
		return ErrMalformedObject
	}

	oldID := acc.IdentityKey
	oldRec := acc.RecoveryKey
	oldEnd := acc.Endorsement
	oldNB := acc.EndorsementNotBefore
	oldRepls := acc.Replacements
	oldReplacedKeys := acc.ReplacedKeys

	acc.ReplacedKeys = append(acc.ReplacedKeys, slices.Clone(oldID))
	acc.IdentityKey = slices.Clone(st.NewIdentityKey[:])
	acc.RecoveryKey = slices.Clone(st.NewRecoveryKey[:])
	acc.Endorsement = slices.Clone(endBytes)
	acc.EndorsementNotBefore = end.NotBefore
	acc.Replacements = append(acc.Replacements, slices.Clone(stmtBytes))

	if err := s.persistLocked(); err != nil {
		acc.IdentityKey = oldID
		acc.RecoveryKey = oldRec
		acc.Endorsement = oldEnd
		acc.EndorsementNotBefore = oldNB
		acc.Replacements = oldRepls
		acc.ReplacedKeys = oldReplacedKeys
		return err
	}
	return nil
}

// DestroyAccount permanently destroys an account while keeping its address reserved (SPEC.md §7.6, §9.5.6).
func (s *Store) DestroyAccount(addr shyake.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if acc.Destroyed {
		return ErrAccountDestroyed
	}

	var maybeRemove []string
	for mailID := range acc.MailIndex {
		maybeRemove = append(maybeRemove, mailID)
	}

	backup := *acc
	acc.Destroyed = true
	acc.IdentityKey = nil
	acc.RecoveryKey = nil
	acc.Endorsement = nil
	acc.EndorsementNotBefore = 0
	acc.Replacements = nil
	acc.ReplacedKeys = nil
	acc.Blocks = nil
	acc.Inbox = nil
	acc.Sent = nil
	acc.MailIndex = nil

	if err := s.persistLocked(); err != nil {
		*acc = backup
		return err
	}

	for _, mailID := range maybeRemove {
		if !s.isEnvelopeReferencedLocked(mailID) {
			_ = os.Remove(s.envelopePath(mailID))
		}
	}
	return nil
}

// IsBurned reports whether mailID currently has a burn record (SPEC.md §11.3).
func (s *Store) IsBurned(mailID shyake.MailID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	_, ok := s.state.Burns[mailID.String()]
	return ok
}

// HasSentMail reports whether sender already holds mailID in their sent folder.
func (s *Store) HasSentMail(sender shyake.Address, mailID shyake.MailID) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	acc, ok := s.state.Accounts[sender.String()]
	if !ok || acc.Destroyed {
		return false
	}
	m, ok := acc.MailIndex[mailID.String()]
	return ok && m.InSent
}

// DeliverLocal atomically performs local delivery checks and stores both sent and inbox entries
// (SPEC.md §10.2). Returns ErrAlreadyHeld when the sender already holds the mail.
func (s *Store) DeliverLocal(
	mailID shyake.MailID,
	sender, recipient shyake.Address,
	createdAt, receivedAt uint64,
	envBytes []byte,
) error {
	idHex := mailID.String()
	if err := s.writeEnvelopeFile(idHex, envBytes); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneBurnRecordsLocked(receivedAt)

	if _, burned := s.state.Burns[idHex]; burned {
		return ErrBurned
	}

	senderAcc, ok := s.state.Accounts[sender.String()]
	if !ok || senderAcc.Destroyed {
		return ErrAccountNotFound
	}
	if m, exists := senderAcc.MailIndex[idHex]; exists && m.InSent {
		return ErrAlreadyHeld
	}

	rcptAcc, ok := s.state.Accounts[recipient.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if rcptAcc.Destroyed {
		return ErrAccountDestroyed
	}

	if _, blocked := rcptAcc.Blocks[sender.String()]; blocked {
		return ErrBlocked
	}
	if _, blocked := rcptAcc.Blocks[sender.Host()]; blocked {
		return ErrBlocked
	}

	if _, already := rcptAcc.MailIndex[idHex]; !already {
		if s.accountMailboxBytesLocked(rcptAcc)+int64(len(envBytes)) > s.maxMailboxBytes {
			return ErrMailboxFull
		}
	}

	s.state.NextSeq++
	sentEntry := &MailboxEntry{
		Seq:        s.state.NextSeq,
		MailID:     idHex,
		Sender:     sender.String(),
		Recipient:  recipient.String(),
		CreatedAt:  createdAt,
		ReceivedAt: receivedAt,
		Size:       len(envBytes),
	}
	senderAcc.Sent = append(senderAcc.Sent, sentEntry)
	if m, ok := senderAcc.MailIndex[idHex]; ok {
		m.InSent = true
	} else {
		senderAcc.MailIndex[idHex] = &AccountMail{
			InSent:     true,
			ReceivedAt: receivedAt,
			Size:       len(envBytes),
			Sender:     sender.String(),
			Recipient:  recipient.String(),
			CreatedAt:  createdAt,
		}
	}

	s.state.NextSeq++
	inboxEntry := &MailboxEntry{
		Seq:        s.state.NextSeq,
		MailID:     idHex,
		Sender:     sender.String(),
		Recipient:  recipient.String(),
		CreatedAt:  createdAt,
		ReceivedAt: receivedAt,
		Size:       len(envBytes),
	}
	rcptAcc.Inbox = append(rcptAcc.Inbox, inboxEntry)
	if m, ok := rcptAcc.MailIndex[idHex]; ok {
		m.InInbox = true
	} else {
		rcptAcc.MailIndex[idHex] = &AccountMail{
			InInbox:    true,
			ReceivedAt: receivedAt,
			Size:       len(envBytes),
			Sender:     sender.String(),
			Recipient:  recipient.String(),
			CreatedAt:  createdAt,
		}
	}

	if err := s.persistLocked(); err != nil {
		return err
	}

	s.notifyLocked(sender.String(), "sent")
	s.notifyLocked(recipient.String(), "inbox")
	return nil
}

// StoreSent atomically stores a sent entry after a successful outbound relay (SPEC.md §10.3).
func (s *Store) StoreSent(
	mailID shyake.MailID,
	sender, recipient shyake.Address,
	createdAt, receivedAt uint64,
	envBytes []byte,
) error {
	idHex := mailID.String()
	if err := s.writeEnvelopeFile(idHex, envBytes); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	if _, burned := s.state.Burns[idHex]; burned {
		return ErrBurned
	}
	senderAcc, ok := s.state.Accounts[sender.String()]
	if !ok || senderAcc.Destroyed {
		return ErrAccountNotFound
	}
	if m, exists := senderAcc.MailIndex[idHex]; exists && m.InSent {
		return ErrAlreadyHeld
	}

	s.state.NextSeq++
	entry := &MailboxEntry{
		Seq:        s.state.NextSeq,
		MailID:     idHex,
		Sender:     sender.String(),
		Recipient:  recipient.String(),
		CreatedAt:  createdAt,
		ReceivedAt: receivedAt,
		Size:       len(envBytes),
	}
	senderAcc.Sent = append(senderAcc.Sent, entry)
	if m, ok := senderAcc.MailIndex[idHex]; ok {
		m.InSent = true
	} else {
		senderAcc.MailIndex[idHex] = &AccountMail{
			InSent:     true,
			ReceivedAt: receivedAt,
			Size:       len(envBytes),
			Sender:     sender.String(),
			Recipient:  recipient.String(),
			CreatedAt:  createdAt,
		}
	}

	if err := s.persistLocked(); err != nil {
		return err
	}
	s.notifyLocked(sender.String(), "sent")
	return nil
}

// CheckRelayRecipient verifies recipient existence and blocks for inbound relay (SPEC.md §10.4 steps 4, 7).
func (s *Store) CheckRelayRecipient(recipient, sender shyake.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rcptAcc, ok := s.state.Accounts[recipient.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if rcptAcc.Destroyed {
		return ErrAccountDestroyed
	}
	if _, blocked := rcptAcc.Blocks[sender.String()]; blocked {
		return ErrBlocked
	}
	if _, blocked := rcptAcc.Blocks[sender.Host()]; blocked {
		return ErrBlocked
	}
	return nil
}

// CheckRecipientExists checks only recipient existence and destruction (SPEC.md §10.4 step 4).
func (s *Store) CheckRecipientExists(recipient shyake.Address) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rcptAcc, ok := s.state.Accounts[recipient.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if rcptAcc.Destroyed {
		return ErrAccountDestroyed
	}
	return nil
}

// DeliverRelay atomically stores an inbound relayed envelope for a local recipient (SPEC.md §10.4).
func (s *Store) DeliverRelay(
	mailID shyake.MailID,
	sender, recipient shyake.Address,
	createdAt, receivedAt uint64,
	envBytes []byte,
) error {
	idHex := mailID.String()
	if err := s.writeEnvelopeFile(idHex, envBytes); err != nil {
		return err
	}

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneBurnRecordsLocked(receivedAt)

	if _, burned := s.state.Burns[idHex]; burned {
		return ErrBurned
	}
	rcptAcc, ok := s.state.Accounts[recipient.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if rcptAcc.Destroyed {
		return ErrAccountDestroyed
	}
	if _, blocked := rcptAcc.Blocks[sender.String()]; blocked {
		return ErrBlocked
	}
	if _, blocked := rcptAcc.Blocks[sender.Host()]; blocked {
		return ErrBlocked
	}
	if m, exists := rcptAcc.MailIndex[idHex]; exists && m.InInbox {
		return nil
	}
	if _, already := rcptAcc.MailIndex[idHex]; !already {
		if s.accountMailboxBytesLocked(rcptAcc)+int64(len(envBytes)) > s.maxMailboxBytes {
			return ErrMailboxFull
		}
	}

	s.state.NextSeq++
	entry := &MailboxEntry{
		Seq:        s.state.NextSeq,
		MailID:     idHex,
		Sender:     sender.String(),
		Recipient:  recipient.String(),
		CreatedAt:  createdAt,
		ReceivedAt: receivedAt,
		Size:       len(envBytes),
	}
	rcptAcc.Inbox = append(rcptAcc.Inbox, entry)
	if m, ok := rcptAcc.MailIndex[idHex]; ok {
		m.InInbox = true
	} else {
		rcptAcc.MailIndex[idHex] = &AccountMail{
			InInbox:    true,
			ReceivedAt: receivedAt,
			Size:       len(envBytes),
			Sender:     sender.String(),
			Recipient:  recipient.String(),
			CreatedAt:  createdAt,
		}
	}

	if err := s.persistLocked(); err != nil {
		return err
	}
	s.notifyLocked(recipient.String(), "inbox")
	return nil
}

// ListMailOrSubscribe returns mailbox entries after afterSeq. When empty and subscribe is true,
// it atomically registers a notification channel that fires when a new entry arrives (SPEC.md §9.5.8).
func (s *Store) ListMailOrSubscribe(
	addr shyake.Address,
	folder string,
	afterSeq uint64,
	hasAfter bool,
	limit int,
	subscribe bool,
) ([]MailboxEntry, string, chan struct{}, func(), error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		return nil, "", nil, nil, ErrAccountNotFound
	}
	if acc.Destroyed {
		return nil, "", nil, nil, ErrAccountDestroyed
	}

	var list []*MailboxEntry
	if folder == "inbox" {
		list = acc.Inbox
	} else {
		list = acc.Sent
	}

	out := make([]MailboxEntry, 0)
	for _, e := range list {
		if hasAfter && e.Seq <= afterSeq {
			continue
		}
		out = append(out, *e)
		if len(out) >= limit {
			break
		}
	}

	if len(out) > 0 {
		cursor := strconv.FormatUint(out[len(out)-1].Seq, 10)
		return out, cursor, nil, nil, nil
	}

	var cursor string
	if hasAfter {
		cursor = strconv.FormatUint(afterSeq, 10)
	} else {
		cursor = strconv.FormatUint(s.state.NextSeq, 10)
	}

	if !subscribe {
		return out, cursor, nil, nil, nil
	}

	ch := make(chan struct{}, 1)
	key := waitKey{address: addr.String(), folder: folder}
	if s.waiters[key] == nil {
		s.waiters[key] = make(map[chan struct{}]struct{})
	}
	s.waiters[key][ch] = struct{}{}

	unsub := func() {
		s.mu.Lock()
		defer s.mu.Unlock()
		if subs := s.waiters[key]; subs != nil {
			delete(subs, ch)
			if len(subs) == 0 {
				delete(s.waiters, key)
			}
		}
	}
	return out, cursor, ch, unsub, nil
}

// GetMail returns the envelope bytes and metadata for one mail in addr's mailbox (SPEC.md §9.5.9).
func (s *Store) GetMail(addr shyake.Address, mailID shyake.MailID) (*StoredMail, error) {
	idHex := mailID.String()

	s.mu.Lock()
	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		s.mu.Unlock()
		return nil, ErrAccountNotFound
	}
	if acc.Destroyed {
		s.mu.Unlock()
		return nil, ErrAccountDestroyed
	}
	m, ok := acc.MailIndex[idHex]
	if !ok {
		s.mu.Unlock()
		return nil, ErrMailNotFound
	}
	folders := make([]string, 0, 2)
	if m.InInbox {
		folders = append(folders, "inbox")
	}
	if m.InSent {
		folders = append(folders, "sent")
	}
	receivedAt := m.ReceivedAt
	s.mu.Unlock()

	raw, err := s.readEnvelopeFile(idHex)
	if err != nil {
		return nil, ErrMailNotFound
	}
	return &StoredMail{
		Envelope:   raw,
		Folders:    folders,
		ReceivedAt: receivedAt,
	}, nil
}

// ListBlocks returns the sorted list of blocked targets for addr (SPEC.md §9.5.10).
func (s *Store) ListBlocks(addr shyake.Address) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		return nil, ErrAccountNotFound
	}
	if acc.Destroyed {
		return nil, ErrAccountDestroyed
	}
	blocks := make([]string, 0, len(acc.Blocks))
	for target := range acc.Blocks {
		blocks = append(blocks, target)
	}
	slices.Sort(blocks)
	return blocks, nil
}

// PutBlock idempotently adds a block target for addr (SPEC.md §9.5.10).
func (s *Store) PutBlock(addr shyake.Address, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if acc.Destroyed {
		return ErrAccountDestroyed
	}
	if _, exists := acc.Blocks[target]; exists {
		return nil
	}
	acc.Blocks[target] = struct{}{}
	if err := s.persistLocked(); err != nil {
		delete(acc.Blocks, target)
		return err
	}
	return nil
}

// DeleteBlock idempotently removes a block target for addr (SPEC.md §9.5.10).
func (s *Store) DeleteBlock(addr shyake.Address, target string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	acc, ok := s.state.Accounts[addr.String()]
	if !ok {
		return ErrAccountNotFound
	}
	if acc.Destroyed {
		return ErrAccountDestroyed
	}
	if _, exists := acc.Blocks[target]; !exists {
		return nil
	}
	delete(acc.Blocks, target)
	if err := s.persistLocked(); err != nil {
		acc.Blocks[target] = struct{}{}
		return err
	}
	return nil
}

// FindMailMeta returns the sender and recipient of a mail currently held by any account on this
// instance, or nil when the instance does not hold the mail.
func (s *Store) FindMailMeta(mailID shyake.MailID) *MailMeta {
	idHex := mailID.String()
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.findMailMetaLocked(idHex)
}

func (s *Store) findMailMetaLocked(idHex string) *MailMeta {
	for _, acc := range s.state.Accounts {
		if acc.Destroyed {
			continue
		}
		if m, ok := acc.MailIndex[idHex]; ok {
			return &MailMeta{
				Sender:    m.Sender,
				Recipient: m.Recipient,
				CreatedAt: m.CreatedAt,
			}
		}
	}
	return nil
}

func (s *Store) deleteMailEntriesLocked(idHex string) {
	for _, acc := range s.state.Accounts {
		if acc.Destroyed {
			continue
		}
		if _, ok := acc.MailIndex[idHex]; !ok {
			continue
		}
		delete(acc.MailIndex, idHex)
		acc.Inbox = slices.DeleteFunc(acc.Inbox, func(e *MailboxEntry) bool {
			return e.MailID == idHex
		})
		acc.Sent = slices.DeleteFunc(acc.Sent, func(e *MailboxEntry) bool {
			return e.MailID == idHex
		})
	}
}

// BurnLocal atomically burns a mail on this instance and records a burn record (SPEC.md §11.1).
// Returns the remote host to relay the burn statement to, or "" when both parties are local.
func (s *Store) BurnLocal(
	mailID shyake.MailID,
	actor shyake.Address,
	stmtBytes []byte,
	now uint64,
) (remoteHost string, err error) {
	idHex := mailID.String()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneBurnRecordsLocked(now)

	meta := s.findMailMetaLocked(idHex)
	if meta != nil {
		if actor.String() != meta.Sender && actor.String() != meta.Recipient {
			return "", ErrNotAParty
		}
		other := meta.Recipient
		if actor.String() == meta.Recipient {
			other = meta.Sender
		}
		otherAddr, parseErr := shyake.ParseAddress(other)
		if parseErr == nil && otherAddr.Host() != s.host {
			remoteHost = otherAddr.Host()
		}

		s.deleteMailEntriesLocked(idHex)
		rec := &BurnRecord{
			MailID:     idHex,
			Sender:     meta.Sender,
			Recipient:  meta.Recipient,
			CreatedAt:  meta.CreatedAt,
			RemoteHost: remoteHost,
			BurnedAt:   now,
		}
		if remoteHost != "" {
			rec.Statement = slices.Clone(stmtBytes)
		}
		s.state.Burns[idHex] = rec

		if err := s.persistLocked(); err != nil {
			return "", err
		}
		_ = os.Remove(s.envelopePath(idHex))
		return remoteHost, nil
	}

	if rec, ok := s.state.Burns[idHex]; ok {
		if actor.String() != rec.Sender && actor.String() != rec.Recipient {
			return "", ErrNotAParty
		}
		return rec.RemoteHost, nil
	}

	return "", ErrMailNotFound
}

// MarkBurnRelayed marks an existing burn record as successfully relayed (SPEC.md §11.1 step 6).
func (s *Store) MarkBurnRelayed(mailID shyake.MailID) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	rec, ok := s.state.Burns[mailID.String()]
	if !ok || rec.Relayed {
		return nil
	}
	rec.Relayed = true
	return s.persistLocked()
}

// BurnRelayed atomically deletes every entry of mailID and records a burn record for an inbound
// relayed burn (SPEC.md §11.2 step 5). Returns nil if the mail is no longer held.
func (s *Store) BurnRelayed(mailID shyake.MailID, now uint64) error {
	idHex := mailID.String()

	s.mu.Lock()
	defer s.mu.Unlock()

	s.pruneBurnRecordsLocked(now)

	meta := s.findMailMetaLocked(idHex)
	if meta == nil {
		return nil
	}

	s.deleteMailEntriesLocked(idHex)
	s.state.Burns[idHex] = &BurnRecord{
		MailID:    idHex,
		Sender:    meta.Sender,
		Recipient: meta.Recipient,
		CreatedAt: meta.CreatedAt,
		Relayed:   true,
		BurnedAt:  now,
	}

	if err := s.persistLocked(); err != nil {
		return err
	}
	_ = os.Remove(s.envelopePath(idHex))
	return nil
}
