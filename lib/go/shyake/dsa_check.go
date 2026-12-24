package shyake

import (
	"crypto/subtle"
	"math/bits"

	"golang.org/x/crypto/sha3"
)

// ML-DSA-87 parameters and secret key layout of FIPS 204, Table 1 and
// Algorithm 24 (skEncode).
const (
	dsaQ        = 8380417
	dsaN        = 256
	dsaK        = 8
	dsaL        = 7
	dsaD        = 13
	dsaEta      = 2
	dsaEtaBytes = dsaN * 3 / 8
	dsaT0Bytes  = dsaN * dsaD / 8
	dsaS1At     = 128
	dsaS2At     = dsaS1At + dsaL*dsaEtaBytes
	dsaT0At     = dsaS2At + dsaK*dsaEtaBytes
)

type dsaPoly [dsaN]uint64

// dsaZetas holds ζ^BitRev8(k) mod q for ζ = 1753 (FIPS 204, Appendix B).
var dsaZetas = func() (z [dsaN]uint64) {
	for k := range z {
		e, r, b := uint64(bits.Reverse8(uint8(k))), uint64(1), uint64(1753)
		for ; e > 0; e >>= 1 {
			if e&1 == 1 {
				r = r * b % dsaQ
			}
			b = b * b % dsaQ
		}
		z[k] = r
	}
	return z
}()

// dsaSecretInRange reports whether every coefficient of s1 and s2 in the
// encoded secret key sk is in [−η, η]: each 3-bit field is at most 2η
// (FIPS 204, Algorithm 17, BitPack(s, η, η)). It runs in constant time.
func dsaSecretInRange(sk []byte) bool {
	var bad uint64
	for i := range (dsaL + dsaK) * dsaN {
		v := dsaField(sk[dsaS1At:], i, 3)
		bad |= (2*dsaEta - v) >> 63
	}
	return bad == 0
}

// dsaT0 computes t0 from rho, s1, and s2 of the encoded secret key sk and
// returns its encoding (FIPS 204, Algorithms 6, 24, and 35). The caller
// should wipe it.
func dsaT0(sk []byte) []byte {
	var s1 [dsaL]dsaPoly
	var t dsaPoly
	defer func() {
		clear(s1[:])
		clear(t[:])
	}()
	for j := range s1 {
		dsaUnpackEta(&s1[j], sk[dsaS1At+j*dsaEtaBytes:])
		dsaNTT(&s1[j])
	}
	out := make([]byte, dsaK*dsaT0Bytes)
	var a dsaPoly
	for i := range byte(dsaK) {
		clear(t[:])
		for j := range byte(dsaL) {
			dsaExpandA(&a, sk[:32], i, j)
			for c := range t {
				t[c] = (t[c] + a[c]*s1[j][c]) % dsaQ
			}
		}
		dsaInvNTT(&t)
		var s2 dsaPoly
		dsaUnpackEta(&s2, sk[dsaS2At+int(i)*dsaEtaBytes:])
		for c := range t {
			t[c] = (t[c] + s2[c]) % dsaQ
			r := t[c] & (1<<dsaD - 1)
			dsaPutField(out[int(i)*dsaT0Bytes:], c, dsaD, (3<<(dsaD-1)-r)&(1<<dsaD-1))
		}
		clear(s2[:])
	}
	return out
}

func dsaField(b []byte, i, w int) uint64 {
	var v uint64
	for k := range w {
		p := i*w + k
		v |= uint64(b[p/8]>>(p%8)&1) << k
	}
	return v
}

func dsaPutField(b []byte, i, w int, v uint64) {
	for k := range w {
		p := i*w + k
		b[p/8] |= byte(v>>k&1) << (p % 8)
	}
}

func dsaUnpackEta(p *dsaPoly, b []byte) {
	for c := range p {
		p[c] = (dsaQ + dsaEta - dsaField(b, c, 3)) % dsaQ
	}
}

// dsaExpandA sets a to the entry (i, j) of A, in the NTT domain (FIPS 204,
// Algorithms 30 and 32).
func dsaExpandA(a *dsaPoly, rho []byte, i, j byte) {
	h := sha3.NewShake128()
	_, _ = h.Write(rho)
	_, _ = h.Write([]byte{j, i})
	var b [3]byte
	for c := 0; c < dsaN; {
		_, _ = h.Read(b[:])
		z := uint64(b[0]) | uint64(b[1])<<8 | uint64(b[2]&0x7f)<<16
		if z < dsaQ {
			a[c] = z
			c++
		}
	}
}

// dsaNTT is FIPS 204, Algorithm 41.
func dsaNTT(w *dsaPoly) {
	m := 0
	for n := 128; n >= 1; n /= 2 {
		for start := 0; start < dsaN; start += 2 * n {
			m++
			z := dsaZetas[m]
			for j := start; j < start+n; j++ {
				t := z * w[j+n] % dsaQ
				w[j+n] = (w[j] + dsaQ - t) % dsaQ
				w[j] = (w[j] + t) % dsaQ
			}
		}
	}
}

// dsaInvNTT is FIPS 204, Algorithm 42.
func dsaInvNTT(w *dsaPoly) {
	m := dsaN
	for n := 1; n < dsaN; n *= 2 {
		for start := 0; start < dsaN; start += 2 * n {
			m--
			z := dsaQ - dsaZetas[m]
			for j := start; j < start+n; j++ {
				t := w[j]
				w[j] = (t + w[j+n]) % dsaQ
				w[j+n] = z * ((t + dsaQ - w[j+n]) % dsaQ) % dsaQ
			}
		}
	}
	for j := range w {
		w[j] = w[j] * 8347681 % dsaQ
	}
}

func dsaT0Matches(sk []byte) bool {
	t0 := dsaT0(sk)
	defer wipe(t0)
	return subtle.ConstantTimeCompare(t0, sk[dsaT0At:]) == 1
}
