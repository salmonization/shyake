package shyake

import (
	"errors"
	"testing"
)

type chainKeys struct {
	id, rec []*SigningKey
}

func newChainKeys(t *testing.T, n int) *chainKeys {
	t.Helper()
	k := &chainKeys{}
	for i := range n {
		var a, b [DSASeedSize]byte
		a[0], a[1] = 'i', byte(i)
		b[0], b[1] = 'r', byte(i)
		k.id = append(k.id, SigningKeyFromSeed(a))
		k.rec = append(k.rec, SigningKeyFromSeed(b))
	}
	return k
}

func (k *chainKeys) fp(i int) Fingerprint {
	return FingerprintOf(k.id[i].PublicKey(), k.rec[i].PublicKey())
}

func (k *chainKeys) sign(
	t *testing.T, signer *SigningKey, a Address, old Fingerprint, newID, newRec int,
) *ReplacementStatement {
	t.Helper()
	st, err := SignReplacement(
		signer, a, old, k.id[newID].PublicKey(), k.rec[newRec].PublicKey(), 1_700_000_000,
	)
	if err != nil {
		t.Fatal(err)
	}
	return st
}

func (k *chainKeys) chain(t *testing.T, a Address, n int) []*ReplacementStatement {
	t.Helper()
	var out []*ReplacementStatement
	for i := range n {
		out = append(out, k.sign(t, k.rec[i], a, k.fp(i), i+1, i+1))
	}
	return out
}

func TestCheckStatements(t *testing.T) {
	a := addr("salmon@eee.coffee")
	other := addr("flat_white@eee.coffee")
	k := newChainKeys(t, MaxStatements+2)
	idOf := func(i int) DSAPublicKey { return k.id[i].PublicKey() }
	recOf := func(i int) DSAPublicKey { return k.rec[i].PublicKey() }
	three := k.chain(t, a, 3)
	full := k.chain(t, a, MaxStatements+1)

	badFirst := append([]*ReplacementStatement{
		k.sign(t, k.rec[9], a, k.fp(0), 1, 1),
	}, three[1:]...)
	otherAddr := []*ReplacementStatement{three[0], k.sign(t, k.rec[1], other, k.fp(1), 2, 2)}
	broken := []*ReplacementStatement{three[0], k.sign(t, k.rec[1], a, k.fp(5), 2, 2)}
	badSig := []*ReplacementStatement{three[0], k.sign(t, k.rec[7], a, k.fp(1), 2, 2)}
	fpRepeat := []*ReplacementStatement{three[0], k.sign(t, k.rec[1], a, k.fp(1), 0, 0)}
	keyRepeat := []*ReplacementStatement{
		three[0],
		three[1],
		k.sign(t, k.rec[2], a, k.fp(2), 1, 3),
	}

	cases := []struct {
		name    string
		list    []*ReplacementStatement
		id, rec int
		want    error
		wantWhy string
	}{
		{name: "empty", list: nil, id: 0, rec: 0},
		{name: "one", list: three[:1], id: 1, rec: 1},
		{name: "three", list: three, id: 3, rec: 3},
		{name: "first signature unchecked", list: badFirst, id: 3, rec: 3},
		{
			name: "64 statements", list: full[:MaxStatements],
			id: MaxStatements, rec: MaxStatements,
		},
		{
			name: "65 statements", list: full,
			id: MaxStatements + 1, rec: MaxStatements + 1,
			want: ErrMalformed, wantWhy: ReasonListLength,
		},
		{name: "other address", list: otherAddr, id: 2, rec: 2, want: ErrChain},
		{name: "chain broken", list: broken, id: 2, rec: 2, want: ErrChain},
		{name: "signature invalid", list: badSig, id: 2, rec: 2, want: ErrSignature},
		{name: "fingerprint repeated", list: fpRepeat, id: 0, rec: 0, want: ErrChain},
		{name: "identity key repeated", list: keyRepeat, id: 1, rec: 3, want: ErrChain},
		{name: "last identity key", list: three, id: 2, rec: 3, want: ErrChain},
		{name: "last recovery key", list: three, id: 3, rec: 2, want: ErrChain},
		{
			name: "nil statement", list: []*ReplacementStatement{three[0], nil},
			id: 1, rec: 1, want: ErrInvalid,
		},
	}
	kinds := []error{ErrChain, ErrSignature, ErrMalformed, ErrInvalid}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			err := CheckStatements(a, c.list, idOf(c.id), recOf(c.rec))
			if c.want == nil {
				if err != nil {
					t.Fatalf("got %v, want nil", err)
				}
				return
			}
			if !errors.Is(err, c.want) {
				t.Fatalf("got %v, want %v", err, c.want)
			}
			if c.wantWhy != "" && ReasonOf(err) != c.wantWhy {
				t.Fatalf("reason %q, want %q", ReasonOf(err), c.wantWhy)
			}
			for _, e := range kinds {
				if e != c.want && errors.Is(err, e) {
					t.Fatalf("%v also matches %v", err, e)
				}
			}
		})
	}
}
