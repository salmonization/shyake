package shyake

import (
	"crypto/hkdf"
	"crypto/sha256"
	"crypto/subtle"

	"golang.org/x/crypto/chacha20poly1305"
)

// Envelope (SPEC.md §6.5):
//
//	header:
//	  magic           bytes[4]     "SHYE"
//	  version         u8           1
//	  sender          address
//	  recipient       address
//	  created_at      u64
//	recipient_slot    key_slot
//	sender_slot       key_slot
//	sealed_content    var32        ChaCha20-Poly1305 ciphertext and tag
//	signature         bytes[4627]  sender's identity key, context "shyake/v1/envelope"
//
//	key_slot:
//	  kem_key_id      bytes[8]
//	  kem_ciphertext  bytes[1568]
//	  wrapped_key     bytes[48]

const (
	// KeySlotSize is the encoded size of a key slot.
	KeySlotSize = 8 + KEMCiphertextSize + wrappedKeySize // 1624

	// ContentKeySize is the size of a content key K.
	ContentKeySize = chacha20poly1305.KeySize

	wrappedKeySize = ContentKeySize + chacha20poly1305.Overhead
	tagSize        = chacha20poly1305.Overhead
)

// Role is the position of a key slot in an envelope. It is bound into the
// slot's wrapping key (SPEC.md §5.4).
type Role uint8

// Key slot roles.
const (
	RoleRecipient Role = 0x01
	RoleSender    Role = 0x02
)

// Header is the envelope header. Its encoding is the AAD of both key slots
// and of the sealed content.
type Header struct {
	Sender    Address
	Recipient Address
	CreatedAt uint64
}

// Marshal returns the encoded header.
func (h *Header) Marshal() ([]byte, error) {
	w := writer{}
	w.header("SHYE")
	w.address(h.Sender)
	w.address(h.Recipient)
	w.u64(h.CreatedAt)
	return w.bytes()
}

// KeySlot is one copy of the content key, encapsulated to one encryption
// key.
type KeySlot struct {
	KeyID      KeyID
	Ciphertext [KEMCiphertextSize]byte
	WrappedKey [wrappedKeySize]byte
}

// Envelope is a decoded envelope. A decoded envelope always encodes back to
// the bytes it came from.
type Envelope struct {
	Header        Header
	RecipientSlot KeySlot
	SenderSlot    KeySlot
	SealedContent []byte
	Signature     Signature
}

// SealEnvelope encrypts c and signs the envelope. recipientKey and senderKey
// are endorsed encryption keys that the caller has verified (SPEC.md §8.3).
// For a mail to oneself both are the same key. Every random value is fresh:
// the content key and both encapsulations.
func SealEnvelope(sender *SigningKey, h Header, recipientKey, senderKey KEMPublicKey, c *Content) (*Envelope, error) {
	r, err := randomBytes(ContentKeySize + 32 + 32)
	if err != nil {
		return nil, err
	}
	defer wipe(r)
	return sealEnvelope(sender, h, &recipientKey, &senderKey, c, r[:32], r[32:64], r[64:])
}

// sealEnvelope takes its randomness as arguments: the content key and the
// ML-KEM encapsulation randomness of each slot.
func sealEnvelope(s signer, h Header, recipientKey, senderKey *KEMPublicKey, c *Content,
	contentKey, mRecipient, mSender []byte) (*Envelope, error) {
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
	if e.RecipientSlot, err = sealSlot(RoleRecipient, recipientKey, header, contentKey, mRecipient); err != nil {
		return nil, err
	}
	if e.SenderSlot, err = sealSlot(RoleSender, senderKey, header, contentKey, mSender); err != nil {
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

// sealSlot is the slot construction of SPEC.md §5.4.
func sealSlot(role Role, pub *KEMPublicKey, header, contentKey, m []byte) (KeySlot, error) {
	slot := KeySlot{KeyID: KeyIDOf(*pub)}
	ct, ss, err := encapsulate(pub, m)
	if err != nil {
		return slot, err
	}
	slot.Ciphertext = ct
	wk := slotWrappingKey(ss[:], role, slot.KeyID, ct[:])
	wipe(ss[:])
	aead, _ := chacha20poly1305.New(wk[:])
	wipe(wk[:])
	var nonce [chacha20poly1305.NonceSize]byte
	aead.Seal(slot.WrappedKey[:0], nonce[:], contentKey, header)
	return slot, nil
}

// slotWrappingKey is HKDF-SHA-256(ss, salt = empty,
// info = "shyake/v1/key-slot" ‖ role ‖ kid ‖ ct, L = 32).
func slotWrappingKey(ss []byte, role Role, kid KeyID, ct []byte) [32]byte {
	info := make([]byte, 0, len(labelKeySlot)+1+len(kid)+len(ct))
	info = append(info, labelKeySlot...)
	info = append(info, byte(role))
	info = append(info, kid[:]...)
	info = append(info, ct...)
	wk, err := hkdf.Key(sha256.New, ss, nil, string(info), 32)
	if err != nil {
		panic("shyake: hkdf: " + err.Error()) // unreachable: L = 32
	}
	return [32]byte(wk)
}

// sealContent is the content encryption of SPEC.md §5.5.
func sealContent(contentKey, header, pt []byte) []byte {
	aead, _ := chacha20poly1305.New(contentKey)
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

// Marshal returns the encoding. It fails only for an Envelope built by hand
// with a zero Address.
func (e *Envelope) Marshal() ([]byte, error) {
	b, err := e.signed()
	if err != nil {
		return nil, err
	}
	return append(b, e.Signature[:]...), nil
}

// MailID returns the Mail ID.
func (e *Envelope) MailID() (MailID, error) {
	b, err := e.Marshal()
	if err != nil {
		return MailID{}, err
	}
	return MailIDOf(b), nil
}

// ParseEnvelope decodes strictly, including the padded length rule of
// SPEC.md §6.5. It does not check the signature, the size limit of the
// recipient's instance, or the time.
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
	e.SealedContent = r.var32("sealed_content")
	if r.err == nil {
		n := uint64(len(e.SealedContent))
		if n < tagSize || !ValidPaddedLen(n-tagSize) {
			return nil, malformed(ReasonSealedLength, "sealed_content")
		}
	}
	r.fixed(e.Signature[:], "signature")
	if err := r.end(); err != nil {
		return nil, err
	}
	return e, nil
}

// Verify checks the envelope signature with the sender's identity key.
func (e *Envelope) Verify(sender DSAPublicKey) error {
	signed, err := e.signed()
	if err != nil {
		return err
	}
	if !verifySignature(&sender, labelEnvelope, signed, &e.Signature) {
		return ErrSignature
	}
	return nil
}

// Slot returns the key slot for a role, or nil for an unknown role.
func (e *Envelope) Slot(role Role) *KeySlot {
	switch role {
	case RoleRecipient:
		return &e.RecipientSlot
	case RoleSender:
		return &e.SenderSlot
	}
	return nil
}

// OpenSlot opens the slot of the given role with k and returns the content
// key. It fails with ErrSlot when k is not the key the slot names or the slot
// does not open. The caller should wipe the result after use.
func (e *Envelope) OpenSlot(role Role, k *KEMKey) ([ContentKeySize]byte, error) {
	slot := e.Slot(role)
	if slot == nil {
		return [ContentKeySize]byte{}, ErrInvalid
	}
	header, err := e.Header.Marshal()
	if err != nil {
		return [ContentKeySize]byte{}, err
	}
	return openSlot(role, slot, k, header)
}

// openSlot is the slot opening of SPEC.md §5.4, with the encoded header as
// AAD.
func openSlot(role Role, slot *KeySlot, k *KEMKey, header []byte) ([ContentKeySize]byte, error) {
	var key [ContentKeySize]byte
	kid := k.KeyID()
	if subtle.ConstantTimeCompare(kid[:], slot.KeyID[:]) != 1 {
		return key, ErrSlot
	}
	ss := k.decapsulate(slot.Ciphertext[:])
	wk := slotWrappingKey(ss[:], role, slot.KeyID, slot.Ciphertext[:])
	wipe(ss[:])
	aead, _ := chacha20poly1305.New(wk[:])
	wipe(wk[:])
	var nonce [chacha20poly1305.NonceSize]byte
	if _, err := aead.Open(key[:0], nonce[:], slot.WrappedKey[:], header); err != nil {
		return [ContentKeySize]byte{}, ErrSlot
	}
	return key, nil
}

// OpenContent decrypts the sealed content with the content key and decodes
// it strictly.
func (e *Envelope) OpenContent(contentKey [ContentKeySize]byte) (*Content, error) {
	header, err := e.Header.Marshal()
	if err != nil {
		return nil, err
	}
	pt, err := openContent(contentKey[:], header, e.SealedContent)
	if err != nil {
		return nil, err
	}
	defer wipe(pt)
	return ParseContent(pt)
}

// openContent decrypts sealed content (SPEC.md §5.5). The caller owns the
// plaintext and should wipe it.
func openContent(contentKey, header, sealed []byte) ([]byte, error) {
	aead, _ := chacha20poly1305.New(contentKey)
	var nonce [chacha20poly1305.NonceSize]byte
	pt, err := aead.Open(nil, nonce[:], sealed, header)
	if err != nil {
		return nil, ErrDecrypt
	}
	return pt, nil
}

// Open opens the slot of the given role with k, then decrypts and decodes the
// content. It does not verify the signature: a client checks the steps of
// SPEC.md §8.2 in order, and Verify is step 5.
func (e *Envelope) Open(role Role, k *KEMKey) (*Content, error) {
	key, err := e.OpenSlot(role, k)
	if err != nil {
		return nil, err
	}
	defer wipe(key[:])
	return e.OpenContent(key)
}
