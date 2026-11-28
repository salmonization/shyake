package shyake

import (
	"crypto/subtle"
	"unicode/utf8"

	"golang.org/x/crypto/chacha20poly1305"
	"golang.org/x/crypto/scrypt"
	"golang.org/x/text/unicode/norm"
)

// Account export container (SPEC.md §14.1):
//
//	magic       bytes[4]   "SHYX"
//	version     u8         1
//	log2_n      u8         scrypt cost, 15 to 20
//	salt        bytes[32]
//	nonce       bytes[12]
//	ciphertext  var32      ChaCha20-Poly1305 of the payload, AAD = the fields above
//
// Payload (SPEC.md §14.2):
//
//	version          u8                     1
//	address          address
//	identity_key     bytes[2592]
//	identity_secret  bytes[4896]
//	recovery_key     bytes[2592]
//	kem_keys         list16<kem_entry>      newest first
//	contacts         list32<contact_entry>
//	statements       list16<var32>          oldest first
//	exported_at      u64
//
//	kem_entry:     kem_secret bytes[3168], endorsement bytes[6216]
//	contact_entry: address, identity_key bytes[2592], recovery_key bytes[2592],
//	               replaced_keys list16<bytes[2592]>, state u8, first_seen u64

// Export parameters.
const (
	MinLog2N         = 15
	MaxLog2N         = 20
	DefaultLog2N     = 17
	exportSaltSize   = 32
	exportHeaderSize = 4 + 1 + 1 + exportSaltSize + chacha20poly1305.NonceSize
)

// ContactState is the verification state of a contact (SPEC.md §4.1.9).
type ContactState uint8

// Contact states.
const (
	ContactTOFU     ContactState = 1
	ContactVerified ContactState = 2
)

// KEMEntry is one encryption key in an export.
type KEMEntry struct {
	Secret      [KEMSecretKeySize]byte
	Endorsement *Endorsement
}

// Contact is one contact in an export.
type Contact struct {
	Address      Address
	IdentityKey  DSAPublicKey
	RecoveryKey  DSAPublicKey
	ReplacedKeys []DSAPublicKey
	State        ContactState
	FirstSeen    uint64
}

// ExportPayload is a decoded export payload. It holds secret keys. Call Wipe
// when done with it.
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

// Marshal returns the encoded payload. The caller should wipe it.
func (p *ExportPayload) Marshal() ([]byte, error) {
	w := writer{}
	w.u8(1)
	w.address(p.Address)
	w.raw(p.IdentityKey[:])
	w.raw(p.IdentitySecret[:])
	w.raw(p.RecoveryKey[:])
	if len(p.KEMKeys) > 0xffff || len(p.Statements) > 0xffff || uint64(len(p.Contacts)) > 0xffffffff {
		return nil, ErrInvalid
	}
	w.u16(uint16(len(p.KEMKeys)))
	for _, k := range p.KEMKeys {
		if k.Endorsement == nil {
			return nil, ErrInvalid
		}
		w.raw(k.Secret[:])
		w.raw(k.Endorsement.Marshal())
	}
	w.u32(uint32(len(p.Contacts)))
	for _, c := range p.Contacts {
		if c.State != ContactTOFU && c.State != ContactVerified || len(c.ReplacedKeys) > 0xffff {
			return nil, ErrInvalid
		}
		w.address(c.Address)
		w.raw(c.IdentityKey[:])
		w.raw(c.RecoveryKey[:])
		w.u16(uint16(len(c.ReplacedKeys)))
		for _, k := range c.ReplacedKeys {
			w.raw(k[:])
		}
		w.u8(uint8(c.State))
		w.u64(c.FirstSeen)
	}
	w.u16(uint16(len(p.Statements)))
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

// ParseExportPayload decodes a payload strictly, including each statement
// and each endorsement. It does not check that the keys belong together: see
// Check.
func ParseExportPayload(b []byte) (*ExportPayload, error) {
	r := reader{b: b}
	r.version()
	p := &ExportPayload{}
	p.Address = r.address("address")
	r.fixed(p.IdentityKey[:], "identity_key")
	r.fixed(p.IdentitySecret[:], "identity_secret")
	r.fixed(p.RecoveryKey[:], "recovery_key")

	// Every count is checked against the bytes left before it allocates.
	n := int(r.u16("kem_keys"))
	if r.err == nil && n > len(r.b)/(KEMSecretKeySize+EndorsementSize) {
		r.fail(ReasonTruncated, "kem_keys")
	}
	for i := 0; i < n && r.err == nil; i++ {
		var k KEMEntry
		r.fixed(k.Secret[:], "kem_secret")
		e := r.take(EndorsementSize, "endorsement")
		if r.err != nil {
			break
		}
		end, err := ParseEndorsement(e)
		if err != nil {
			p.Wipe()
			return nil, err
		}
		k.Endorsement = end
		p.KEMKeys = append(p.KEMKeys, k)
	}

	nc := uint64(r.u32("contacts"))
	const minContact = 1 + 4 + 2*DSAPublicKeySize + 2 + 1 + 8
	if r.err == nil && nc > uint64(len(r.b))/minContact {
		r.fail(ReasonTruncated, "contacts")
	}
	for i := uint64(0); i < nc && r.err == nil; i++ {
		var c Contact
		c.Address = r.address("contact.address")
		r.fixed(c.IdentityKey[:], "contact.identity_key")
		r.fixed(c.RecoveryKey[:], "contact.recovery_key")
		nk := int(r.u16("contact.replaced_keys"))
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
	if r.err == nil && ns > len(r.b)/4 {
		r.fail(ReasonTruncated, "statements")
	}
	for i := 0; i < ns && r.err == nil; i++ {
		s := r.var32("statements")
		if r.err != nil {
			break
		}
		st, err := ParseReplacementStatement(s)
		if err != nil {
			p.Wipe()
			return nil, err
		}
		p.Statements = append(p.Statements, st)
	}
	p.ExportedAt = r.u64("exported_at")
	if err := r.end(); err != nil {
		p.Wipe()
		return nil, err
	}
	return p, nil
}

// Check runs import steps 2 to 4 of SPEC.md §14.3 on a decoded payload:
//
//  2. identity_secret belongs to identity_key, and each kem_secret belongs to
//     the key in its endorsement.
//  3. Each endorsement verifies with identity_key.
//  4. Each statement names the fingerprint that the one before it introduced,
//     and the last one introduces identity_key and recovery_key.
//
// Step 5 needs the network and is the caller's.
func (p *ExportPayload) Check() error {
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
		if err := e.Endorsement.Verify(p.IdentityKey); err != nil {
			return err
		}
	}
	for i := 1; i < len(p.Statements); i++ {
		if p.Statements[i].OldFingerprint != p.Statements[i-1].NewFingerprint() {
			return ErrKeyMismatch
		}
	}
	if n := len(p.Statements); n > 0 {
		last := p.Statements[n-1]
		if subtle.ConstantTimeCompare(last.NewIdentityKey[:], p.IdentityKey[:]) != 1 ||
			subtle.ConstantTimeCompare(last.NewRecoveryKey[:], p.RecoveryKey[:]) != 1 {
			return ErrKeyMismatch
		}
	}
	return nil
}

// SealExport encrypts a payload under a passphrase with scrypt cost
// N = 2^log2n.
func SealExport(p *ExportPayload, passphrase string, log2n uint8) ([]byte, error) {
	r, err := randomBytes(exportSaltSize + chacha20poly1305.NonceSize)
	if err != nil {
		return nil, err
	}
	return sealExport(p, passphrase, log2n, r[:exportSaltSize], r[exportSaltSize:])
}

func sealExport(p *ExportPayload, passphrase string, log2n uint8, salt, nonce []byte) ([]byte, error) {
	if log2n < MinLog2N || log2n > MaxLog2N {
		return nil, ErrInvalid
	}
	pt, err := p.Marshal()
	if err != nil {
		return nil, err
	}
	defer wipe(pt)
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
	aead, _ := chacha20poly1305.New(key)
	w.var32(aead.Seal(nil, nonce, pt, w.b))
	return w.bytes()
}

// OpenExport decrypts an export and decodes its payload strictly (import step
// 1 of SPEC.md §14.3). It fails with ErrDecrypt for a wrong passphrase or a
// changed container. Call Check on the result before using it.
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
	aead, _ := chacha20poly1305.New(key)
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

// parseExportContainer decodes the container strictly, before any key
// derivation.
func parseExportContainer(b []byte) (*exportContainer, error) {
	r := reader{b: b}
	r.magic("SHYX")
	r.version()
	c := &exportContainer{}
	c.log2n = r.u8("log2_n")
	if r.err == nil && (c.log2n < MinLog2N || c.log2n > MaxLog2N) {
		return nil, malformed(ReasonScryptCost, "log2_n")
	}
	c.salt = r.take(exportSaltSize, "salt")
	c.nonce = r.take(chacha20poly1305.NonceSize, "nonce")
	c.ciphertext = r.var32("ciphertext")
	if err := r.end(); err != nil {
		return nil, err
	}
	return c, nil
}

// exportKey is scrypt(NFC(passphrase), salt, N = 2^log2n, r = 8, p = 1,
// dkLen = 32).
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
