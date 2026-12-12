package shyake

import (
	"errors"
	"testing"
	"time"
)

func TestSealEnvelopeDrawsMessageIDOnce(t *testing.T) {
	now := uint64(time.Now().Unix())
	salmon, flat := newParty(t, now), newParty(t, now)
	h := Header{Sender: addr(addrSalmon), Recipient: addr(addrFlat), CreatedAt: now}
	c := Content{ContentType: ContentTypeText, To: []Address{addr(addrFlat)}}
	open := func() MessageID {
		e := must(SealEnvelope(salmon.id, h, flat.endorse, salmon.endorse, &c))
		v := must(e.Verify(salmon.id.PublicKey()))
		got := must(v.Open(RoleRecipient, flat.kem))
		return got.MessageID
	}
	first := open()
	if first == (MessageID{}) || first != c.MessageID {
		t.Fatalf("no message_id drawn: %x", first)
	}
	if open() != first {
		t.Fatal("a second envelope of one message has another message_id")
	}
	d := Content{ContentType: ContentTypeText}
	must(SealEnvelope(salmon.id, h, flat.endorse, salmon.endorse, &d))
	if d.MessageID == first {
		t.Fatal("message_id is not random")
	}
	zero := Content{ContentType: ContentTypeText}
	b := must(zero.Marshal())
	back := must(ParseContent(b))
	if back.MessageID != (MessageID{}) || zero.MessageID != back.MessageID {
		t.Fatal("Marshal changed message_id")
	}
}

func TestContentMarshalRefusesRecipients(t *testing.T) {
	flat := addr(addrFlat)
	many := numbered("guest", MaxRecipients+1)
	for name, c := range map[string]Content{
		"65":       {To: many[:40], Cc: many[40:]},
		"to twice": {To: []Address{flat, flat}},
		"across":   {To: []Address{flat}, Cc: []Address{flat}},
		"zero":     {Cc: []Address{{}}},
	} {
		c.ContentType = ContentTypeText
		if _, err := c.Marshal(); !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
	}
}

func TestReplyAllRefusesOver64(t *testing.T) {
	many := numbered("guest", MaxRecipients)
	c := Content{To: many[:32], Cc: many[32:]}
	salmon := addr(addrSalmon)
	if _, _, err := ReplyAll(&c, salmon, addr(addrFlat)); !errors.Is(err, ErrInvalid) {
		t.Fatalf("a blind copy recipient answers 65: %v", err)
	}
	if _, _, err := ReplyAll(&c, salmon, many[0]); err != nil {
		t.Fatalf("a named recipient answers 64: %v", err)
	}
}
