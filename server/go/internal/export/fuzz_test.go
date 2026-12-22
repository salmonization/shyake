package export

import (
	"bytes"
	"errors"
	"io"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

const fuzzHost = "eee.coffee"

func seedExport(t testing.TB, write func(*Writer) error) []byte {
	t.Helper()
	var buf bytes.Buffer
	x := NewWriter(&buf, fuzzHost, 1764300000)
	if err := write(x); err != nil {
		t.Fatal(err)
	}
	if err := x.End(); err != nil {
		t.Fatal(err)
	}
	return buf.Bytes()
}

// linkedAccount is an account record of addr with one link to an OpenPGP
// key (SPEC.md §16.3, §9.5.12).
func linkedAccount(t testing.TB, addr shyake.Address) *Account {
	t.Helper()
	id, err := shyake.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	rec, err := shyake.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	kem, err := shyake.NewKEMKey()
	if err != nil {
		t.Fatal(err)
	}
	end, err := shyake.SignEndorsement(id, kem.PublicKey(), 1764300000, 1764400000)
	if err != nil {
		t.Fatal(err)
	}
	a := &Account{
		Address: addr, IdentityKey: id.PublicKey(), RecoveryKey: rec.PublicKey(),
		Endorsement: end.Marshal(),
	}
	lt := shyake.LinkText{
		Address: addr, Fingerprint: shyake.FingerprintOf(a.IdentityKey, a.RecoveryKey),
		OpenPGP: bytes.Repeat([]byte{0xab}, 20),
	}
	text, err := lt.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	sig, err := shyake.SignLink(id, text)
	if err != nil {
		t.Fatal(err)
	}
	a.Links = []shyake.Link{{
		Text: text, IdentityKey: a.IdentityKey, RecoveryKey: a.RecoveryKey,
		Signature: sig[:], OpenPGPSignature: []byte{0xc3, 0x01},
	}}
	return a
}

// decodeAll decodes a whole export and, when it is valid, writes its records
// again.
func decodeAll(b []byte) ([]byte, error) {
	d, err := NewDecoder(bytes.NewReader(b), fuzzHost)
	if err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	x := NewWriter(&buf, fuzzHost, d.ExportedAt)
	for {
		rec, err := d.Next()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			return nil, err
		}
		switch r := rec.(type) {
		case *Account:
			err = x.Account(r)
		case string:
			err = x.Destroyed(r)
		case *Envelope:
			err = x.Envelope(r.Raw)
		case *Entry:
			err = x.Entry(r.Address.String(), r.Folder, r.MailID[:], r.ReceivedAt)
		case *Block:
			err = x.Block(r.Address.String(), r.Target)
		case *Burn:
			err = x.Burn(r)
		}
		if err != nil {
			return nil, err
		}
	}
	if err := x.End(); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

// FuzzDecode feeds untrusted bytes to the Decoder. A decoder that accepts an
// export writes the same bytes again: every export has one encoding (SPEC.md
// §6.1).
func FuzzDecode(f *testing.F) {
	actor, err := shyake.ParseAddress("salmon@" + fuzzHost)
	if err != nil {
		f.Fatal(err)
	}
	other, err := shyake.ParseAddress("cortado@shyake-latte.workers.dev")
	if err != nil {
		f.Fatal(err)
	}
	f.Add(seedExport(f, func(*Writer) error { return nil }))
	f.Add(seedExport(f, func(x *Writer) error {
		if err := x.Destroyed(actor.String()); err != nil {
			return err
		}
		return x.Burn(&Burn{MailID: shyake.MailID{1}, Sender: actor, Recipient: other})
	}))
	f.Add(seedExport(f, func(x *Writer) error { return x.Envelope([]byte("SHYE\x01")) }))
	linked := linkedAccount(f, actor)
	f.Add(seedExport(f, func(x *Writer) error { return x.Account(linked) }))
	f.Add([]byte("SHYI\x01"))
	f.Fuzz(func(t *testing.T, b []byte) {
		again, err := decodeAll(b)
		if err != nil {
			return
		}
		if !bytes.Equal(again, b) {
			t.Fatal("an accepted export has a second encoding")
		}
	})
}

func TestDecodeSeeds(t *testing.T) {
	raw := seedExport(t, func(x *Writer) error {
		return x.Destroyed("salmon@" + fuzzHost)
	})
	if again, err := decodeAll(raw); err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("round trip: %v", err)
	}
	_, err := NewDecoder(bytes.NewReader(raw), "shyake-latte.workers.dev")
	if CheckOf(err) != 1 {
		t.Fatalf("another host: %v", err)
	}
	addr, err := shyake.ParseAddress("salmon@" + fuzzHost)
	if err != nil {
		t.Fatal(err)
	}
	linked := linkedAccount(t, addr)
	raw = seedExport(t, func(x *Writer) error { return x.Account(linked) })
	if again, err := decodeAll(raw); err != nil || !bytes.Equal(again, raw) {
		t.Fatalf("account with a link: %v", err)
	}
}
