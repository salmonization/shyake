package shyake

import (
	"bytes"
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"

	"golang.org/x/crypto/chacha20poly1305"
)

const (
	// KeySlotSize is the encoded size of a key slot (SPEC.md §6.5).
	KeySlotSize = 8 + KEMCiphertextSize + wrappedKeySize

	// ContentKeySize is the size of a content key K (SPEC.md §5.5).
	ContentKeySize = chacha20poly1305.KeySize

	wrappedKeySize = ContentKeySize + chacha20poly1305.Overhead
	tagSize        = chacha20poly1305.Overhead
)

// Role is the position of a key slot in an envelope (SPEC.md §5.4).
type Role uint8

// Key slot roles of SPEC.md §5.4.
const (
	RoleRecipient Role = 0x01
	RoleSender    Role = 0x02
)

// Header is the envelope header (SPEC.md §6.5).
type Header struct {
	Sender    Address
	Recipient Address
	CreatedAt uint64
}

// Marshal returns the encoded header, the AAD of SPEC.md §5.4 and §5.5.
func (h *Header) Marshal() ([]byte, error) {
	w := writer{}
	w.header("SHYE")
	w.address(h.Sender)
	w.address(h.Recipient)
	w.u64(h.CreatedAt)
	return w.bytes()
}

// KeySlot is one copy of the content key (SPEC.md §4.1.5).
type KeySlot struct {
	KeyID      KeyID
	Ciphertext [KEMCiphertextSize]byte
	WrappedKey [wrappedKeySize]byte
}

// Envelope is a decoded envelope (SPEC.md §6.5). It is not trusted until
// Verify returns a VerifiedEnvelope, which is the only way to open it.
type Envelope struct {
	Header        Header
	RecipientSlot KeySlot
	SenderSlot    KeySlot
	SealedContent []byte
	Signature     Signature
}

// VerifiedEnvelope is an envelope whose signature verified with the sender's
// identity key (SPEC.md §8.2 step 5). It holds its own copy of the envelope.
type VerifiedEnvelope struct {
	e      Envelope
	header []byte
}

// SealEnvelope encrypts c and signs the envelope (SPEC.md §5.4, §5.5, §6.5).
// recipient and own are the verified endorsements of the recipient's key and
// the sender's own key, the same one for a mail to oneself. Both must be
// valid at h.CreatedAt, and sender must have signed own, or SealEnvelope
// returns ErrKeyMismatch. CheckRecipientKey makes recipient from the
// contact's identity key. The content key and both encapsulations use fresh
// randomness. When c.MessageID is zero, SealEnvelope draws one at random and
// stores it in c, so that every envelope of the message sealed from c carries
// the same one (SPEC.md §6.6).
func SealEnvelope(
	sender *SigningKey, h Header, recipient, own *VerifiedEndorsement, c *Content,
) (*Envelope, error) {
	if own.IdentityKey() != sender.PublicKey() {
		return nil, ErrKeyMismatch
	}
	if !recipient.ValidAt(h.CreatedAt) || !own.ValidAt(h.CreatedAt) {
		return nil, ErrExpired
	}
	if c.MessageID == (MessageID{}) {
		id, err := randomBytes(len(MessageID{}))
		if err != nil {
			return nil, err
		}
		c.MessageID = MessageID(id)
	}
	r, err := randomBytes(ContentKeySize + 32 + 32)
	if err != nil {
		return nil, err
	}
	defer wipe(r)
	rk, sk := recipient.KEMKey(), own.KEMKey()
	return sealEnvelope(sender, h, &rk, &sk, c, r[:32], r[32:64], r[64:])
}

func sealEnvelope(
	s signer, h Header, recipientKey, senderKey *KEMPublicKey, c *Content,
	contentKey, mRecipient, mSender []byte,
) (*Envelope, error) {
	header, err := h.Marshal()
	if err != nil {
		return nil, err
	}
	pt, err := c.Marshal()
	if err != nil {
		return nil, err
	}
	defer wipe(pt)

	e := &Envelope{Header: h}
	e.RecipientSlot, err = sealSlot(
		RoleRecipient, recipientKey, header, contentKey, mRecipient,
	)
	if err != nil {
		return nil, err
	}
	e.SenderSlot, err = sealSlot(
		RoleSender, senderKey, header, contentKey, mSender,
	)
	if err != nil {
		return nil, err
	}
	e.SealedContent = sealContent(contentKey, header, pt)

	signed, err := e.signed()
	if err != nil {
		return nil, err
	}
	if e.Signature, err = s.sign(labelEnvelope, signed); err != nil {
		return nil, err
	}
	return e, nil
}

// sealSlot creates a key slot as SPEC.md §5.4 says.
func sealSlot(role Role, pub *KEMPublicKey, header, contentKey, m []byte) (KeySlot, error) {
	slot := KeySlot{KeyID: KeyIDOf(*pub)}
	ct, ss, err := encapsulate(pub, m)
	if err != nil {
		return slot, err
	}
	slot.Ciphertext = ct
	wk := slotWrappingKey(ss[:], role, slot.KeyID, ct[:])
	wipe(ss[:])
	aead, err := chacha20poly1305.New(wk[:])
	wipe(wk[:])
	if err != nil {
		return slot, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	aead.Seal(slot.WrappedKey[:0], nonce[:], contentKey, header)
	return slot, nil
}

// slotWrappingKey is wk of SPEC.md §5.4.
func slotWrappingKey(ss []byte, role Role, kid KeyID, ct []byte) [32]byte {
	info := make([]byte, 0, len(labelKeySlot)+1+len(kid)+len(ct))
	info = append(info, labelKeySlot...)
	info = append(info, byte(role))
	info = append(info, kid[:]...)
	info = append(info, ct...)
	wk, err := hkdf.Key(sha256.New, ss, nil, string(info), 32)
	if err != nil {
		// crypto/hkdf fails only for L above 255 × 32 (RFC 5869).
		panic("shyake: hkdf: " + err.Error())
	}
	return [32]byte(wk)
}

// sealContent is the content encryption of SPEC.md §5.5.
func sealContent(contentKey, header, pt []byte) []byte {
	aead, err := chacha20poly1305.New(contentKey)
	if err != nil {
		panic("shyake: content key size")
	}
	var nonce [chacha20poly1305.NonceSize]byte
	return aead.Seal(nil, nonce[:], pt, header)
}

func (e *Envelope) signed() ([]byte, error) {
	header, err := e.Header.Marshal()
	if err != nil {
		return nil, err
	}
	w := writer{b: header}
	for _, s := range []*KeySlot{&e.RecipientSlot, &e.SenderSlot} {
		w.raw(s.KeyID[:])
		w.raw(s.Ciphertext[:])
		w.raw(s.WrappedKey[:])
	}
	w.var32(e.SealedContent)
	return w.bytes()
}

// Marshal returns the encoding (SPEC.md §6.5). It fails only for an Envelope
// built by hand with a zero Address.
func (e *Envelope) Marshal() ([]byte, error) {
	b, err := e.signed()
	if err != nil {
		return nil, err
	}
	return append(b, e.Signature[:]...), nil
}

// MailID returns the Mail ID (SPEC.md §5.7).
func (e *Envelope) MailID() (MailID, error) {
	b, err := e.Marshal()
	if err != nil {
		return MailID{}, err
	}
	return MailIDOf(b), nil
}

// ParseEnvelope decodes strictly, including the length rule of SPEC.md §6.5
// (§8.2 step 1). It does not check the signature, the instance's size limit,
// or the time.
func ParseEnvelope(b []byte) (*Envelope, error) {
	r := reader{b: b}
	r.magic("SHYE")
	r.version()
	e := &Envelope{}
	e.Header.Sender = r.address("sender")
	e.Header.Recipient = r.address("recipient")
	e.Header.CreatedAt = r.u64("created_at")
	for _, s := range []*KeySlot{&e.RecipientSlot, &e.SenderSlot} {
		r.fixed(s.KeyID[:], "kem_key_id")
		r.fixed(s.Ciphertext[:], "kem_ciphertext")
		r.fixed(s.WrappedKey[:], "wrapped_key")
	}
	sealed := r.var32("sealed_content")
	if r.err == nil {
		n := lenU64(sealed)
		if n < tagSize || !ValidPaddedLen(n-tagSize) {
			return nil, malformed(ReasonSealedLength, "sealed_content")
		}
	}
	r.fixed(e.Signature[:], "signature")
	if err := r.end(); err != nil {
		return nil, err
	}
	e.SealedContent = bytes.Clone(sealed)
	return e, nil
}

// Verify checks the envelope signature with the sender's identity key
// (SPEC.md §8.2 step 5).
func (e *Envelope) Verify(sender DSAPublicKey) (*VerifiedEnvelope, error) {
	signed, err := e.signed()
	if err != nil {
		return nil, err
	}
	if !verifySignature(&sender, labelEnvelope, signed, &e.Signature) {
		return nil, ErrSignature
	}
	v := &VerifiedEnvelope{e: *e}
	v.e.SealedContent = bytes.Clone(e.SealedContent)
	v.header, err = e.Header.Marshal()
	if err != nil {
		return nil, err
	}
	return v, nil
}

// Envelope returns a copy of the verified envelope.
func (v *VerifiedEnvelope) Envelope() Envelope {
	e := v.e
	e.SealedContent = bytes.Clone(v.e.SealedContent)
	return e
}

// Header returns the header.
func (v *VerifiedEnvelope) Header() Header { return v.e.Header }

// Marshal returns the encoding (SPEC.md §6.5).
func (v *VerifiedEnvelope) Marshal() ([]byte, error) { return v.e.Marshal() }

// MailID returns the Mail ID (SPEC.md §5.7).
func (v *VerifiedEnvelope) MailID() (MailID, error) { return v.e.MailID() }

// OpenSlot opens the slot of a role with k and returns the content key
// (SPEC.md §5.4, §8.2 step 6). The caller should wipe the result.
func (v *VerifiedEnvelope) OpenSlot(role Role, k *KEMKey) ([ContentKeySize]byte, error) {
	switch role {
	case RoleRecipient:
		return openSlot(role, &v.e.RecipientSlot, k, v.header)
	case RoleSender:
		return openSlot(role, &v.e.SenderSlot, k, v.header)
	}
	return [ContentKeySize]byte{}, ErrInvalid
}

func openSlot(role Role, slot *KeySlot, k *KEMKey, header []byte) ([ContentKeySize]byte, error) {
	var key [ContentKeySize]byte
	kid := k.KeyID()
	if subtle.ConstantTimeCompare(kid[:], slot.KeyID[:]) != 1 {
		return key, ErrSlot
	}
	ss := k.decapsulate(slot.Ciphertext[:])
	wk := slotWrappingKey(ss[:], role, slot.KeyID, slot.Ciphertext[:])
	wipe(ss[:])
	aead, err := chacha20poly1305.New(wk[:])
	wipe(wk[:])
	if err != nil {
		return key, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := aead.Open(key[:0], nonce[:], slot.WrappedKey[:], header); err != nil {
		return [ContentKeySize]byte{}, ErrSlot
	}
	return key, nil
}

// OpenContent decrypts and strictly decodes the sealed content with a content
// key, for example one a client stored for saved mail (SPEC.md §7.4, §8.2
// step 7).
func (v *VerifiedEnvelope) OpenContent(contentKey [ContentKeySize]byte) (*Content, error) {
	pt, err := openContent(contentKey[:], v.header, v.e.SealedContent)
	if err != nil {
		return nil, err
	}
	defer wipe(pt)
	return ParseContent(pt)
}

func openContent(contentKey, header, sealed []byte) ([]byte, error) {
	aead, err := chacha20poly1305.New(contentKey)
	if err != nil {
		return nil, err
	}
	var nonce [chacha20poly1305.NonceSize]byte
	pt, err := aead.Open(nil, nonce[:], sealed, header)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Open is OpenSlot followed by OpenContent (SPEC.md §8.2 steps 6 and 7).
func (v *VerifiedEnvelope) Open(role Role, k *KEMKey) (*Content, error) {
	key, err := v.OpenSlot(role, k)
	if err != nil {
		return nil, err
	}
	defer wipe(key[:])
	return v.OpenContent(key)
}
