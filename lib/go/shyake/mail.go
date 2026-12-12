package shyake

import (
	"crypto/subtle"
	"slices"
)

// AddressedMail is an envelope that passed SPEC.md §8.2 steps 1 to 3: it
// decodes strictly, has the Mail ID asked for, and is addressed to the
// client or sent by it. Its content stays sealed until Verify.
type AddressedMail struct {
	e    *Envelope
	id   MailID
	role Role
}

// ReceiveMail runs SPEC.md §8.2 steps 1 to 3 on envelope bytes. asked is the
// Mail ID the client asked for, or nil. own is the client's address. A mail
// to oneself opens as received mail.
func ReceiveMail(b []byte, asked *MailID, own Address) (*AddressedMail, error) {
	e, err := ParseEnvelope(b)
	if err != nil {
		return nil, failure(FailEnvelopeMalformed, err)
	}
	id := MailIDOf(b)
	if asked != nil && subtle.ConstantTimeCompare(id[:], asked[:]) != 1 {
		return nil, failure(FailMailIDMismatch, nil)
	}
	m := &AddressedMail{e: e, id: id}
	switch own {
	case e.Header.Recipient:
		m.role = RoleRecipient
	case e.Header.Sender:
		m.role = RoleSender
	default:
		return nil, failure(FailNotAddressedToMe, nil)
	}
	return m, nil
}

// Header returns the envelope header. It is not authenticated until Verify.
func (m *AddressedMail) Header() Header { return m.e.Header }

// MailID returns the Mail ID (SPEC.md §5.7).
func (m *AddressedMail) MailID() MailID { return m.id }

// Sent reports whether the client sent the mail, so that Verify opens the
// sender slot.
func (m *AddressedMail) Sent() bool { return m.role == RoleSender }

// Mail is a mail that passed every step of SPEC.md §8.2.
type Mail struct {
	header   Header
	id       MailID
	content  Content
	contact  Contact
	replaced bool
}

// Verify runs SPEC.md §8.2 steps 4 to 7. sender is the pinned contact of
// Header().Sender, or the client's own identity for sent mail. fetched is
// the sender's identity if the caller fetched it in step 4, or nil: Verify
// then follows §8.4, and Contact returns the updated contact to store. keys
// are the client's encryption keys, current and retired.
//
// A mail that verifies only with a key in sender.ReplacedKeys returns both
// the Mail and a signed_by_replaced_key error, so that a client can show it
// with that mark (SPEC.md §8.4).
func (m *AddressedMail) Verify(sender Contact, fetched *Identity, keys []*KEMKey) (*Mail, error) {
	if sender.Address != m.e.Header.Sender {
		return nil, ErrInvalid
	}
	contact := sender
	if fetched != nil {
		var err error
		if contact, err = FollowIdentity(sender, fetched); err != nil {
			return nil, err
		}
	}
	replaced := false
	v, err := m.e.Verify(contact.IdentityKey)
	if err != nil {
		for _, k := range contact.ReplacedKeys {
			if v, err = m.e.Verify(k); err == nil {
				replaced = true
				break
			}
		}
	}
	if err != nil {
		return nil, failure(FailSignatureInvalid, err)
	}
	slot := &v.e.RecipientSlot
	if m.role == RoleSender {
		slot = &v.e.SenderSlot
	}
	var key *KEMKey
	for _, k := range keys {
		if kid := k.KeyID(); subtle.ConstantTimeCompare(kid[:], slot.KeyID[:]) == 1 {
			key = k
			break
		}
	}
	if key == nil {
		return nil, failure(FailSlotUnopenable, ErrSlot)
	}
	ck, err := v.OpenSlot(m.role, key)
	if err != nil {
		return nil, failure(FailSlotUnopenable, err)
	}
	c, err := v.OpenContent(ck)
	wipe(ck[:])
	if err != nil {
		return nil, failure(FailContentMalformed, err)
	}
	mail := &Mail{
		header: m.e.Header, id: m.id, content: *c, contact: contact, replaced: replaced,
	}
	if replaced {
		return mail, failure(FailSignedByReplaced, nil)
	}
	return mail, nil
}

// Header returns the verified header.
func (m *Mail) Header() Header { return m.header }

// MailID returns the Mail ID (SPEC.md §5.7).
func (m *Mail) MailID() MailID { return m.id }

// Content returns a copy of the decrypted content.
func (m *Mail) Content() Content {
	c := m.content
	c.To = slices.Clone(m.content.To)
	c.Cc = slices.Clone(m.content.Cc)
	if m.content.InReplyTo != nil {
		id := *m.content.InReplyTo
		c.InReplyTo = &id
	}
	return c
}

// Contact returns the sender's contact as Verify used it: the pinned one, or
// the one updated by a valid chain (SPEC.md §8.4).
func (m *Mail) Contact() Contact {
	c := m.contact
	c.ReplacedKeys = append([]DSAPublicKey(nil), m.contact.ReplacedKeys...)
	return c
}

// SignedByReplacedKey reports whether the signature verified only with a
// replaced identity key (SPEC.md §8.4).
func (m *Mail) SignedByReplacedKey() bool { return m.replaced }
