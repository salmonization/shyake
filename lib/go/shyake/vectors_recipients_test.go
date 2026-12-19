package shyake

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const (
	addrLatte   = "latte@eee.coffee"
	addrCortado = "cortado@beans.coffee"
	addrMocha   = "mocha@eee.coffee"
)

// numbered returns n distinct addresses that start with prefix.
func numbered(prefix string, n int) []Address {
	out := make([]Address, n)
	for i := range out {
		out[i] = addr(fmt.Sprintf("%s%02d@eee.coffee", prefix, i))
	}
	return out
}

// rawRecipients is text/plain content with to and cc of the given counts and
// address bytes, an empty subject and body, and no attachments, padded to its
// Padmé length. When pad is false it ends after cc.
func rawRecipients(toN uint16, to []string, ccN uint16, cc []string, pad bool) []byte {
	w := writer{}
	w.raw(rawHead(1, []byte(ContentTypeText)))
	for _, list := range []struct {
		n     uint16
		addrs []string
	}{{toN, to}, {ccN, cc}} {
		w.u16(list.n)
		for _, a := range list.addrs {
			w.u8(uint8(len(a)))
			w.raw([]byte(a))
		}
	}
	if !pad {
		return w.b
	}
	w.raw(rawTail(nil, 0, nil, nil))
	w.u16(0)
	return append(w.b, make([]byte, PaddedLen(uint64(len(w.b)))-uint64(len(w.b)))...)
}

func (g *gen) genContentRecipients(f *contentFile) {
	flat, latte, cortado, salmon := addr(addrFlat), addr(addrLatte), addr(addrCortado),
		addr(addrSalmon)
	otherSalmon := addr("salmon@beans.coffee")
	many := numbered("guest", MaxRecipients+1)
	cases := []struct {
		name, desc string
		c          Content
	}{
		{
			"to_only", "One recipient in to, none in cc.",
			Content{ContentType: ContentTypeText, To: []Address{flat}, Subject: "Hi"},
		},
		{
			"to_and_cc",
			"Two in to and two in cc. salmon@eee.coffee and salmon@beans.coffee are " +
				"different addresses.",
			Content{
				ContentType: ContentTypeText,
				To:          []Address{flat, salmon},
				Cc:          []Address{otherSalmon, cortado},
				Subject:     "Coffee?",
			},
		},
		{
			"cc_only", "None in to, one in cc.",
			Content{ContentType: ContentTypeText, Cc: []Address{latte}},
		},
		{
			"recipients_64", "40 in to and 24 in cc: 64 together.",
			Content{ContentType: ContentTypeText, To: many[:40], Cc: many[40:64]},
		},
		{
			"to_64", "64 in to, none in cc.",
			Content{ContentType: ContentTypeText, To: many[:64]},
		},
	}
	for _, v := range cases {
		v.c.MessageID = testMessageID(v.name)
		f.Valid = append(
			f.Valid,
			contentValid{v.name, v.desc, contentJSON(&v.c), must(v.c.Marshal())},
		)
	}
	inv := func(name, desc, reason string, b []byte) {
		f.Invalid = append(f.Invalid, invalidBytes{name, desc, b, reason})
	}
	m := addressesJSON(many)
	inv(
		"recipients_65", "40 in to and 25 in cc: 65 together.", ReasonListLength,
		rawRecipients(40, m[:40], 25, m[40:65], true),
	)
	inv(
		"to_65", "65 in to, none in cc.", ReasonListLength,
		rawRecipients(65, m[:65], 0, nil, true),
	)
	inv(
		"cc_65", "None in to, 65 in cc.", ReasonListLength,
		rawRecipients(0, nil, 65, m[:65], true),
	)
	inv(
		"repeated_in_to", addrFlat+" twice in to.", ReasonRecipientRepeated,
		rawRecipients(3, []string{addrFlat, addrLatte, addrFlat}, 0, nil, true),
	)
	inv(
		"repeated_in_cc", addrLatte+" twice in cc.", ReasonRecipientRepeated,
		rawRecipients(1, []string{addrFlat}, 2, []string{addrLatte, addrLatte}, true),
	)
	inv(
		"repeated_across", addrFlat+" in to and in cc.", ReasonRecipientRepeated,
		rawRecipients(1, []string{addrFlat}, 2, []string{addrLatte, addrFlat}, true),
	)
	inv(
		"to_noncanonical", "An address with an uppercase letter in to.", ReasonAddress,
		rawRecipients(1, []string{"Flat_White@eee.coffee"}, 0, nil, true),
	)
	inv(
		"cc_noncanonical", "An address with an uppercase letter in cc.", ReasonAddress,
		rawRecipients(1, []string{addrFlat}, 1, []string{"latte@EEE.coffee"}, true),
	)
	inv(
		"cc_empty_address", "An empty address in cc.", ReasonAddress,
		rawRecipients(0, nil, 1, []string{""}, true),
	)
	overrun := rawRecipients(2, []string{addrFlat}, 0, nil, false)
	overrun = overrun[:len(overrun)-2]
	inv(
		"to_count_overrun",
		"to says 2 addresses, holds 1, and the plaintext ends after it.", ReasonTruncated,
		overrun,
	)
}

type replyAllCase struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Sender      string   `json:"sender"`
	Self        string   `json:"self"`
	ContentTo   []string `json:"content_to"`
	ContentCc   []string `json:"content_cc"`
	To          []string `json:"to"`
	Cc          []string `json:"cc"`
}

type replyAllFile struct {
	fileHeader
	Valid []replyAllCase `json:"valid"`
}

func (g *gen) genReplyAll() replyAllFile {
	f := replyAllFile{fileHeader: header(
		"reply_all", "SPEC.md §6.6",
		"Client Conformance. To answer every recipient of a message from sender "+
			"that self received, with content_to and content_cc, a client names to "+
			"and cc. The order within a list is not part of the rule: compare them "+
			"as sets. Lists hold no address twice. The answer can name more than 64 "+
			"addresses: the client then lets the user choose which to leave out, and "+
			"the content does not encode until they do.",
		clientGenerated,
	)}
	add := func(name, desc, sender, self string, to, cc []string) {
		c := Content{To: addrs(to), Cc: addrs(cc)}
		gotTo, gotCc := ReplyAll(&c, addr(sender), addr(self))
		f.Valid = append(f.Valid, replyAllCase{
			name, desc, sender, self, addressesJSON(c.To), addressesJSON(c.Cc),
			addressesJSON(gotTo), addressesJSON(gotCc),
		})
	}
	to := []string{addrFlat, addrLatte}
	cc := []string{addrMocha}
	add("self_in_to", "self is in to.", addrSalmon, addrFlat, to, cc)
	add("self_in_cc", "self is in cc.", addrSalmon, addrMocha, to, cc)
	add(
		"self_blind",
		"self got a blind copy: it is in neither list, and stays out of the answer.",
		addrSalmon, addrCortado, to, cc,
	)
	add(
		"self_is_sender",
		"self sent the message, and answers every recipient from sent: the sender "+
			"is left out.",
		addrSalmon, addrSalmon, to, cc,
	)
	add(
		"sender_in_to", "The sender named itself in to: it is in the answer once.",
		addrSalmon, addrFlat, []string{addrFlat, addrSalmon, addrLatte}, nil,
	)
	add(
		"sender_in_cc", "The sender named itself in cc: the answer has it in to, not cc.",
		addrSalmon, addrFlat, to, []string{addrMocha, addrSalmon},
	)
	guests := make([]string, 0, MaxRecipients)
	for _, a := range numbered("guest", MaxRecipients) {
		guests = append(guests, a.String())
	}
	add(
		"over_64",
		"self got a blind copy of a message to 64 addresses: the answer names 65, "+
			"more than sealed content holds.",
		addrSalmon, addrCortado, guests[:32], guests[32:],
	)
	add(
		"no_lists", "Empty to and cc: the answer goes to the sender alone.",
		addrSalmon, addrFlat, nil, nil,
	)
	add(
		"other_host",
		"salmon@beans.coffee is not salmon@eee.coffee: only self is left out.",
		addrSalmon, "salmon@beans.coffee", []string{"salmon@beans.coffee", addrFlat}, nil,
	)
	return f
}

func addrs(list []string) []Address {
	out := []Address{}
	for _, s := range list {
		out = append(out, addr(s))
	}
	return out
}

func checkReplyAll(t *testing.T) {
	var f replyAllFile
	load(t, "reply_all.json", &f)
	for _, v := range f.Valid {
		c := Content{To: addressesFrom(t, v.ContentTo), Cc: addressesFrom(t, v.ContentCc)}
		people := addressesFrom(t, []string{v.Sender, v.Self})
		to, cc := ReplyAll(&c, people[0], people[1])
		if !sameSet(to, addressesFrom(t, v.To)) || !sameSet(cc, addressesFrom(t, v.Cc)) {
			t.Errorf("%s: %v %v", v.Name, to, cc)
		}
	}
}

func sameSet(a, b []Address) bool {
	a, b = slices.Clone(a), slices.Clone(b)
	cmp := func(x, y Address) int { return strings.Compare(x.String(), y.String()) }
	slices.SortFunc(a, cmp)
	slices.SortFunc(b, cmp)
	return slices.Equal(a, b)
}
