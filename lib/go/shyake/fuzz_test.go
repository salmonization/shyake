package shyake

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// Fuzz tests for every decoder of untrusted input. Each one checks the rule
// of SPEC.md §6.1 that every object has exactly one valid encoding: whatever
// a decoder accepts encodes back to the same bytes. Seeds are the encodings
// in conformance/vectors, valid and invalid.
//
//	go test ./shyake -run '^$' -fuzz FuzzParseEnvelope -fuzztime 60s

// seedBytes adds every hex value under the given JSON keys of a vector file.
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

// seedStrings adds every string under the given JSON keys of a vector file.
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
		if a, fp, err := ParseVerificationURI(s); err == nil && VerificationURI(a, fp) != s {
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
