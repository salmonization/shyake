package shyake

import (
	"bytes"
	"crypto/subtle"
	"slices"
	"strings"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"
)

// Export parameters of SPEC.md §14.1 and §14.2.
const (
	MinLog2N      = 15
	MaxLog2N      = 20
	DefaultLog2N  = 17
	MaxStatements = 64
	MaxReplaced   = 64

	exportSaltSize   = 32
	exportHeaderSize = 4 + 1 + 1 + exportSaltSize + chacha20poly1305.NonceSize
	kemEntrySize     = KEMSecretKeySize + EndorsementSize
	minContactSize   = 1 + 6 + 2*DSAPublicKeySize + 2 + 1 + 8
)

// ContactState is the verification state of a contact (SPEC.md §4.1.9).
type ContactState uint8

// Contact states of SPEC.md §14.2.
const (
	ContactTOFU     ContactState = 1
	ContactVerified ContactState = 2
)

// KEMEntry is one encryption key in an export (SPEC.md §14.2).
type KEMEntry struct {
	Secret      [KEMSecretKeySize]byte
	Endorsement *Endorsement
}

// Contact is a client's record of another user's identity (SPEC.md §4.1.9),
// as an export holds it (SPEC.md §14.2).
type Contact struct {
	Address      Address
	IdentityKey  DSAPublicKey
	RecoveryKey  DSAPublicKey
	ReplacedKeys []DSAPublicKey
	State        ContactState
	FirstSeen    uint64
}

// ExportPayload is a decoded export payload (SPEC.md §14.2). It holds secret
// keys, so call Wipe when done.
type ExportPayload struct {
	Address        Address
	IdentityKey    DSAPublicKey
	IdentitySecret [DSASecretKeySize]byte
	RecoveryKey    DSAPublicKey
	KEMKeys        []KEMEntry
	Contacts       []Contact
	Statements     []*ReplacementStatement
	ExportedAt     uint64
}

// Wipe overwrites the secret keys.
func (p *ExportPayload) Wipe() {
	wipe(p.IdentitySecret[:])
	for i := range p.KEMKeys {
		wipe(p.KEMKeys[i].Secret[:])
	}
}

// Marshal returns the encoded payload (SPEC.md §14.2). It refuses a payload
// that breaks the ordering rules. The caller should wipe the result.
func (p *ExportPayload) Marshal() ([]byte, error) {
	if p.listReason() != "" {
		return nil, ErrInvalid
	}
	return p.encode()
}

func (p *ExportPayload) encode() ([]byte, error) {
	w := writer{}
	w.u8(1)
	w.address(p.Address)
	w.raw(p.IdentityKey[:])
	w.raw(p.IdentitySecret[:])
	w.raw(p.RecoveryKey[:])
	w.len16(len(p.KEMKeys))
	for _, k := range p.KEMKeys {
		if k.Endorsement == nil {
			return nil, ErrInvalid
		}
		w.raw(k.Secret[:])
		w.raw(k.Endorsement.Marshal())
	}
	w.len32(len(p.Contacts))
	for _, c := range p.Contacts {
		w.address(c.Address)
		w.raw(c.IdentityKey[:])
		w.raw(c.RecoveryKey[:])
		w.len16(len(c.ReplacedKeys))
		for _, k := range c.ReplacedKeys {
			w.raw(k[:])
		}
		w.u8(uint8(c.State))
		w.u64(c.FirstSeen)
	}
	w.len16(len(p.Statements))
	for _, st := range p.Statements {
		b, err := st.Marshal()
		if err != nil {
			return nil, err
		}
		w.var32(b)
	}
	w.u64(p.ExportedAt)
	return w.bytes()
}

// listReason returns the first ordering rule of SPEC.md §14.2 that p breaks,
// or "".
func (p *ExportPayload) listReason() string {
	if len(p.KEMKeys) == 0 {
		return ReasonKEMKeysEmpty
	}
	for i := 1; i < len(p.KEMKeys); i++ {
		if p.KEMKeys[i].Endorsement.NotBefore >= p.KEMKeys[i-1].Endorsement.NotBefore {
			return ReasonKEMKeysOrder
		}
	}
	for i, c := range p.Contacts {
		if c.State != ContactTOFU && c.State != ContactVerified {
			return ReasonContactState
		}
		if i > 0 && strings.Compare(p.Contacts[i-1].Address.s, c.Address.s) >= 0 {
			return ReasonContactsOrder
		}
		if len(c.ReplacedKeys) > MaxReplaced {
			return ReasonListLength
		}
		for j := range c.ReplacedKeys {
			for k := range j {
				if c.ReplacedKeys[k] == c.ReplacedKeys[j] {
					return ReasonReplacedKeyRepeat
				}
			}
		}
	}
	if len(p.Statements) > MaxStatements {
		return ReasonListLength
	}
	return ""
}

// ParseExportPayload decodes a payload strictly, with the ordering rules of
// SPEC.md §14.2 and every endorsement and statement inside it (§14.3 step 1
// and the decoding half of step 4). Check runs the rest.
func ParseExportPayload(b []byte) (*ExportPayload, error) {
	p, err := parseExportPayload(b)
	if err != nil {
		return nil, err
	}
	if reason := p.listReason(); reason != "" {
		p.Wipe()
		return nil, malformed(reason, "")
	}
	return p, nil
}

func parseExportPayload(b []byte) (*ExportPayload, error) {
	r := reader{b: b}
	r.version()
	p := &ExportPayload{}
	p.Address = r.address("address")
	r.fixed(p.IdentityKey[:], "identity_key")
	r.fixed(p.IdentitySecret[:], "identity_secret")
	r.fixed(p.RecoveryKey[:], "recovery_key")
	fail := func(err error) (*ExportPayload, error) {
		p.Wipe()
		return nil, err
	}

	n := int(r.u16("kem_keys"))
	if r.err == nil && n > len(r.b)/kemEntrySize {
		r.fail(ReasonTruncated, "kem_keys")
	}
	for i := 0; i < n && r.err == nil; i++ {
		var k KEMEntry
		r.fixed(k.Secret[:], "kem_secret")
		e := r.next(EndorsementSize, "endorsement")
		if r.err != nil {
			wipe(k.Secret[:])
			break
		}
		end, err := ParseEndorsement(e)
		if err != nil {
			wipe(k.Secret[:])
			return fail(err)
		}
		k.Endorsement = end
		p.KEMKeys = append(p.KEMKeys, k)
	}

	nc := uint64(r.u32("contacts"))
	if r.err == nil && nc > lenU64(r.b)/minContactSize {
		r.fail(ReasonTruncated, "contacts")
	}
	for i := uint64(0); i < nc && r.err == nil; i++ {
		var c Contact
		c.Address = r.address("contact.address")
		r.fixed(c.IdentityKey[:], "contact.identity_key")
		r.fixed(c.RecoveryKey[:], "contact.recovery_key")
		nk := int(r.u16("contact.replaced_keys"))
		if r.err == nil && nk > MaxReplaced {
			r.fail(ReasonListLength, "contact.replaced_keys")
		}
		if r.err == nil && nk > len(r.b)/DSAPublicKeySize {
			r.fail(ReasonTruncated, "contact.replaced_keys")
		}
		for j := 0; j < nk && r.err == nil; j++ {
			var k DSAPublicKey
			r.fixed(k[:], "contact.replaced_keys")
			c.ReplacedKeys = append(c.ReplacedKeys, k)
		}
		c.State = ContactState(r.u8("contact.state"))
		if r.err == nil && c.State != ContactTOFU && c.State != ContactVerified {
			r.fail(ReasonContactState, "contact.state")
		}
		c.FirstSeen = r.u64("contact.first_seen")
		p.Contacts = append(p.Contacts, c)
	}

	ns := int(r.u16("statements"))
	if r.err == nil && ns > MaxStatements {
		r.fail(ReasonListLength, "statements")
	}
	for i := 0; i < ns && r.err == nil; i++ {
		s := r.var32("statements")
		if r.err != nil {
			break
		}
		st, err := ParseReplacementStatement(s)
		if err != nil {
			return fail(err)
		}
		p.Statements = append(p.Statements, st)
	}
	p.ExportedAt = r.u64("exported_at")
	if err := r.end(); err != nil {
		return fail(err)
	}
	return p, nil
}

// Check runs import steps 2 to 4 of SPEC.md §14.3. Step 5 needs the network
// and is the caller's.
func (p *ExportPayload) Check() error {
	if len(p.KEMKeys) == 0 {
		return malformed(ReasonKEMKeysEmpty, "kem_keys")
	}
	k, err := ParseSigningKey(p.IdentitySecret[:], p.IdentityKey)
	if err != nil {
		return err
	}
	k.Wipe()
	for i := range p.KEMKeys {
		e := &p.KEMKeys[i]
		kk, err := ParseKEMKey(e.Secret[:])
		if err != nil {
			return err
		}
		err = checkKEMPair(kk, &e.Endorsement.KEMKey)
		kk.Wipe()
		if err != nil {
			return err
		}
	}
	if _, err := p.KEMKeys[0].Endorsement.Verify(p.IdentityKey); err != nil {
		return err
	}
	return CheckStatements(p.Address, p.Statements, p.IdentityKey, p.RecoveryKey)
}

// CheckStatements checks the Identity Replacement Statements of the account
// at address a, oldest first, as SPEC.md §14.3 step 4 does: the chain rules of
// §8.4 from the first statement on, without the first statement's signature,
// ending at identity and recovery. An empty list passes.
func CheckStatements(
	a Address, statements []*ReplacementStatement, identity, recovery DSAPublicKey,
) error {
	if len(statements) > MaxStatements {
		return malformed(ReasonListLength, "statements")
	}
	if len(statements) == 0 {
		return nil
	}
	if slices.Contains(statements, nil) {
		return ErrInvalid
	}
	seen := map[Fingerprint]bool{statements[0].OldFingerprint: true}
	seenKey := map[DSAPublicKey]bool{}
	for i, st := range statements {
		if st.Address != a {
			return ErrChain
		}
		if i > 0 {
			prev := statements[i-1]
			if st.OldFingerprint != prev.NewFingerprint() {
				return ErrChain
			}
			if err := st.Verify(prev.NewRecoveryKey); err != nil {
				return err
			}
		}
		fp := st.NewFingerprint()
		if seen[fp] || seenKey[st.NewIdentityKey] {
			return ErrChain
		}
		seen[fp] = true
		seenKey[st.NewIdentityKey] = true
	}
	last := statements[len(statements)-1]
	if subtle.ConstantTimeCompare(last.NewIdentityKey[:], identity[:]) != 1 ||
		subtle.ConstantTimeCompare(last.NewRecoveryKey[:], recovery[:]) != 1 {
		return ErrChain
	}
	return nil
}

// SealExport encrypts a payload under a passphrase with scrypt cost
// N = 2^log2n (SPEC.md §14.1). Salt and nonce are fresh.
func SealExport(p *ExportPayload, passphrase string, log2n uint8) ([]byte, error) {
	r, err := randomBytes(exportSaltSize + chacha20poly1305.NonceSize)
	if err != nil {
		return nil, err
	}
	return sealExport(p, passphrase, log2n, r[:exportSaltSize], r[exportSaltSize:])
}

func sealExport(
	p *ExportPayload, passphrase string, log2n uint8, salt, nonce []byte,
) ([]byte, error) {
	pt, err := p.Marshal()
	if err != nil {
		return nil, err
	}
	defer wipe(pt)
	return sealExportBytes(pt, passphrase, log2n, salt, nonce)
}

func sealExportBytes(
	pt []byte, passphrase string, log2n uint8, salt, nonce []byte,
) ([]byte, error) {
	if log2n < MinLog2N || log2n > MaxLog2N {
		return nil, ErrInvalid
	}
	key, err := exportKey(passphrase, salt, log2n)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	w := writer{}
	w.header("SHYX")
	w.u8(log2n)
	w.raw(salt)
	w.raw(nonce)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	w.var32(aead.Seal(nil, nonce, pt, w.b))
	return w.bytes()
}

// OpenExport decrypts an export and decodes its payload strictly (SPEC.md
// §14.3 step 1). A wrong passphrase or a changed container gives ErrDecrypt.
// Call Check on the result before using it.
func OpenExport(b []byte, passphrase string) (*ExportPayload, error) {
	c, err := parseExportContainer(b)
	if err != nil {
		return nil, err
	}
	key, err := exportKey(passphrase, c.salt, c.log2n)
	if err != nil {
		return nil, err
	}
	defer wipe(key)
	aead, err := chacha20poly1305.New(key)
	if err != nil {
		return nil, err
	}
	pt, err := aead.Open(nil, c.nonce, c.ciphertext, b[:exportHeaderSize])
	if err != nil {
		return nil, ErrDecrypt
	}
	defer wipe(pt)
	return ParseExportPayload(pt)
}

type exportContainer struct {
	log2n       uint8
	salt, nonce []byte
	ciphertext  []byte
}

func parseExportContainer(b []byte) (*exportContainer, error) {
	r := reader{b: b}
	r.magic("SHYX")
	r.version()
	c := &exportContainer{}
	c.log2n = r.u8("log2_n")
	if r.err == nil && (c.log2n < MinLog2N || c.log2n > MaxLog2N) {
		return nil, malformed(ReasonScryptCost, "log2_n")
	}
	c.salt = bytes.Clone(r.next(exportSaltSize, "salt"))
	c.nonce = bytes.Clone(r.next(chacha20poly1305.NonceSize, "nonce"))
	c.ciphertext = bytes.Clone(r.var32("ciphertext"))
	if err := r.end(); err != nil {
		return nil, err
	}
	return c, nil
}

// exportKey is the scrypt key of SPEC.md §14.1, over the NFC form of the
// passphrase.
func exportKey(passphrase string, salt []byte, log2n uint8) ([]byte, error) {
	if !utf8.ValidString(passphrase) {
		return nil, ErrInvalid
	}
	pass := []byte(norm.NFC.String(passphrase))
	defer wipe(pass)
	if len(pass) == 0 {
		return nil, ErrInvalid
	}
	return scrypt.Key(pass, salt, 1<<log2n, 8, 1, 32)
}
