package shyake

import (
	"bytes"
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
	"unicode/utf8"
)

func seedBytes(f *testing.F, file string, keys ...string) {
	b, err := os.ReadFile(filepath.Join(vectorDir, file))
	if err != nil {
		f.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		f.Fatal(err)
	}
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if s, ok := x.(string); ok && want[k] {
					var h hexb
					if json.Unmarshal([]byte(`"`+s+`"`), &h) == nil {
						f.Add([]byte(h))
					}
					continue
				}
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(doc)
}

func seedStrings(f *testing.F, file string, keys ...string) {
	b, err := os.ReadFile(filepath.Join(vectorDir, file))
	if err != nil {
		f.Fatal(err)
	}
	var doc any
	if err := json.Unmarshal(b, &doc); err != nil {
		f.Fatal(err)
	}
	want := map[string]bool{}
	for _, k := range keys {
		want[k] = true
	}
	var walk func(v any)
	walk = func(v any) {
		switch v := v.(type) {
		case map[string]any:
			for k, x := range v {
				if s, ok := x.(string); ok && want[k] {
					f.Add(s)
					continue
				}
				walk(x)
			}
		case []any:
			for _, x := range v {
				walk(x)
			}
		}
	}
	walk(doc)
}

func FuzzParseEnvelope(f *testing.F) {
	seedBytes(f, "envelope.json", "envelope", "encoded")
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := ParseEnvelope(b)
		if err != nil {
			return
		}
		out, err := e.Marshal()
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-encoding differs: %v", err)
		}
	})
}

func FuzzParseEndorsement(f *testing.F) {
	seedBytes(f, "endorsement.json", "encoded")
	f.Fuzz(func(t *testing.T, b []byte) {
		e, err := ParseEndorsement(b)
		if err != nil {
			return
		}
		if !bytes.Equal(e.Marshal(), b) {
			t.Fatal("re-encoding differs")
		}
	})
}

func FuzzParseContent(f *testing.F) {
	seedBytes(f, "sealed_content.json", "encoded")
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := ParseContent(b)
		if err != nil {
			return
		}
		out, err := c.Marshal()
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-encoding differs: %v", err)
		}
	})
}

func FuzzParseBurnStatement(f *testing.F) {
	seedBytes(f, "burn.json", "encoded")
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseBurnStatement(b)
		if err != nil {
			return
		}
		out, err := s.Marshal()
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-encoding differs: %v", err)
		}
	})
}

func FuzzParseReplacementStatement(f *testing.F) {
	seedBytes(f, "replacement.json", "encoded")
	f.Fuzz(func(t *testing.T, b []byte) {
		s, err := ParseReplacementStatement(b)
		if err != nil {
			return
		}
		out, err := s.Marshal()
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-encoding differs: %v", err)
		}
	})
}

func FuzzParseExportPayload(f *testing.F) {
	seedBytes(f, "export.json", "payload", "encoded")
	f.Fuzz(func(t *testing.T, b []byte) {
		p, err := ParseExportPayload(b)
		if err != nil {
			return
		}
		out, err := p.Marshal()
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-encoding differs: %v", err)
		}
		_ = p.Check() // must not panic
	})
}

func FuzzParseExportContainer(f *testing.F) {
	seedBytes(f, "export.json", "export")
	f.Fuzz(func(t *testing.T, b []byte) {
		c, err := parseExportContainer(b)
		if err != nil {
			return
		}
		w := writer{}
		w.header("SHYX")
		w.u8(c.log2n)
		w.raw(c.salt)
		w.raw(c.nonce)
		w.var32(c.ciphertext)
		if !bytes.Equal(w.b, b) {
			t.Fatal("re-encoding differs")
		}
	})
}

func FuzzParseKeys(f *testing.F) {
	seedBytes(f, "keys.json", "secret_key")
	f.Fuzz(func(t *testing.T, b []byte) {
		if k, err := ParseKEMKey(b); err == nil && !bytes.Equal(k.SecretBytes(), b) {
			t.Fatal("ML-KEM key re-encoding differs")
		}
		if len(b) == DSASecretKeySize {
			var pub DSAPublicKey
			copy(pub[:], b[:32])
			_, _ = ParseSigningKey(b, pub) // must not panic
		}
	})
}

func FuzzParseAddress(f *testing.F) {
	seedStrings(f, "address.json", "input")
	f.Fuzz(func(t *testing.T, s string) {
		if a, err := ParseAddress(s); err == nil {
			if a.String() != s || !isPrintableASCII([]byte(s)) {
				t.Fatalf("accepted %q", s)
			}
			if c, err := CanonicalizeAddress(s); err != nil || c != a {
				t.Fatalf("canonical %q does not canonicalize to itself", s)
			}
		}
		if c, err := CanonicalizeAddress(s); err == nil {
			if again, err := ParseAddress(c.String()); err != nil || again != c {
				t.Fatalf("canonicalized %q is not canonical", c)
			}
		}
		if h, err := ParseHost(s); err == nil && h != s {
			t.Fatalf("host %q", s)
		}
	})
}

func FuzzTextForms(f *testing.F) {
	seedStrings(f, "text_form.json", "text")
	f.Fuzz(func(t *testing.T, s string) {
		if b, err := DecodeBase64(s); err == nil && EncodeBase64(b) != s {
			t.Fatalf("base64url %q decodes to a second encoding", s)
		}
		if b, err := DecodeHex(s, len(s)/2); err == nil && EncodeHex(b) != s {
			t.Fatalf("hex %q", s)
		}
		if n, err := ParsePowNonce(s); err == nil && EncodeBase64(n[:]) != s {
			t.Fatalf("nonce %q", s)
		}
		if a, fp, err := ParseVerificationURI(s); err == nil &&
			VerificationURI(a, fp) != s {
			t.Fatalf("verification URI %q", s)
		}
	})
}

func FuzzParsePhrase(f *testing.F) {
	seedStrings(f, "recovery_phrase.json", "phrase")
	f.Fuzz(func(t *testing.T, s string) {
		if seed, err := ParsePhrase(s); err == nil && EncodePhrase(seed) != s {
			t.Fatalf("phrase %q", s)
		}
		if seed, err := ParsePhraseAbbreviated(s); err == nil {
			if _, err := ParsePhrase(EncodePhrase(seed)); err != nil {
				t.Fatalf("abbreviated %q", s)
			}
		}
	})
}

func identitySeed() string {
	id := SigningKeyFromSeed([DSASeedSize]byte(testSeed("fuzz identity", DSASeedSize)))
	rec := SigningKeyFromSeed([DSASeedSize]byte(testSeed("fuzz recovery", DSASeedSize)))
	kem := kemKeyFromSeed(testSeed("fuzz kem", KEMSeedSize))
	e := must(signEndorsement(detSigner{id}, kem.PublicKey(), 100, 200)).Marshal()
	old := FingerprintOf(rec.PublicKey(), rec.PublicKey())
	st := must(must(signReplacement(
		detSigner{rec}, addr(addrSalmon), old, id.PublicKey(), rec.PublicKey(), 50,
	)).Marshal())
	ik, rk := id.PublicKey(), rec.PublicKey()
	return `{"address":"salmon@eee.coffee","identity_key":"` + EncodeBase64(ik[:]) +
		`","recovery_key":"` + EncodeBase64(rk[:]) +
		`","endorsement":"` + EncodeBase64(e) +
		`","replacements":["` + EncodeBase64(st) + `"],"links":[{"text":"Shyake\n",` +
		`"identity_key":"` + EncodeBase64(ik[:]) +
		`","recovery_key":"` + EncodeBase64(rk[:]) +
		`","signature":"AA","openpgp_signature":"AA"}],"instance":` + descriptorJSON + `}`
}

func FuzzParseJSON(f *testing.F) {
	f.Add([]byte(descriptorJSON))
	f.Add([]byte(`{"a":[1,-0.5e+3,"😀é\n",true,false,null,{}],"b":{"c":[]}}`))
	f.Fuzz(func(t *testing.T, b []byte) {
		v, err := parseJSONObject(b)
		if err != nil {
			return
		}
		if !json.Valid(b) || v.kind != jsonObject {
			t.Fatalf("accepted %q", b)
		}
		var m map[string]json.RawMessage
		if err := json.Unmarshal(b, &m); err != nil {
			t.Fatalf("encoding/json refuses %q: %v", b, err)
		}
		if !utf8.Valid(b) || len(m) != len(v.members) {
			t.Fatalf(
				"encoding/json reads %d members of %q, not %d",
				len(m), b, len(v.members),
			)
		}
	})
}

func FuzzParseInstanceDescriptor(f *testing.F) {
	f.Add([]byte(descriptorJSON))
	f.Fuzz(func(t *testing.T, b []byte) {
		d, err := ParseInstanceDescriptor(b)
		if err != nil {
			return
		}
		out, err := json.Marshal(map[string]any{
			"protocol":          d.Protocol,
			"host":              d.Host,
			"registration":      d.Registration,
			"federation":        d.Federation,
			"max_envelope_size": d.MaxEnvelopeSize,
			"pow_bits":          d.PowBits,
			"implementation":    d.Implementation,
		})
		if err != nil {
			t.Fatal(err)
		}
		if again, err := ParseInstanceDescriptor(out); err != nil || *again != *d {
			t.Fatalf("descriptor does not round-trip: %v", err)
		}
	})
}

func FuzzParseIdentity(f *testing.F) {
	f.Add([]byte(identitySeed()))
	f.Fuzz(func(t *testing.T, b []byte) {
		id, err := ParseIdentity(b, addr(addrSalmon))
		if err != nil {
			return
		}
		if id.Address != addr(addrSalmon) || id.Endorsement == nil ||
			id.Instance == nil || len(id.Replacements) > MaxStatements {
			t.Fatalf("accepted %q", b)
		}
	})
}

func FuzzParseLinkText(f *testing.F) {
	var lf linkFile
	b := must(os.ReadFile(filepath.Join(vectorDir, "link.json")))
	if err := json.Unmarshal(b, &lf); err != nil {
		f.Fatal(err)
	}
	for _, v := range lf.TextValid {
		f.Add([]byte(v.Text))
	}
	for _, v := range lf.TextInvalid {
		f.Add([]byte(v.Text))
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		lt, err := ParseLinkText(b)
		if err != nil {
			return
		}
		out, err := lt.Marshal()
		if err != nil || !bytes.Equal(out, b) {
			t.Fatalf("re-encoding differs: %v", err)
		}
	})
}

func FuzzParseLinksRequest(f *testing.F) {
	var jf jsonBodiesFile
	b := must(os.ReadFile(filepath.Join(vectorDir, "json_bodies.json")))
	if err := json.Unmarshal(b, &jf); err != nil {
		f.Fatal(err)
	}
	for _, v := range jf.LinksValid {
		f.Add(v.bytes())
	}
	for _, v := range jf.LinksInvalid {
		f.Add(v.bytes())
	}
	f.Fuzz(func(t *testing.T, b []byte) {
		links, err := ParseLinksRequest(b)
		if err != nil {
			if !errors.Is(err, ErrJSON) && !errors.Is(err, ErrMalformed) {
				t.Fatalf("refused with %v", err)
			}
			return
		}
		if len(links) > MaxLinks {
			t.Fatalf("accepted %d links", len(links))
		}
		out, err := LinksRequest(links)
		if err != nil {
			return
		}
		again, err := ParseLinksRequest(out)
		if err != nil || !reflect.DeepEqual(again, links) {
			t.Fatalf("re-encoding parses to other links: %v", err)
		}
		if second, err := LinksRequest(again); err != nil || !bytes.Equal(second, out) {
			t.Fatalf("encoding is not stable: %v", err)
		}
	})
}
