package server

import (
	"bytes"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strconv"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// FuzzServe sends untrusted request targets, headers, and bodies through the
// whole handler: target check, routing, query and body parsing. Every answer
// is either 2xx or an error body of SPEC.md §9.2.
func FuzzServe(f *testing.F) {
	in := newInstance(f, nil)
	sig := shyake.EncodeBase64(make([]byte, shyake.DSASignatureSize))
	for _, seed := range []struct{ method, target, addr, body string }{
		{"GET", "instance", "", ""},
		{"GET", "accounts/salmon@" + in.host, "", ""},
		{"GET", "mail?folder=inbox&limit=5&wait=0&after=3", "salmon@" + in.host, ""},
		{"PUT", "blocks/eee.coffee", "salmon@" + in.host, ""},
		{
			"POST", "accounts", "salmon@" + in.host,
			`{"identity_key":"AA","recovery_key":"AA","endorsement":"AA"}`,
		},
		{"POST", "mail", "salmon@" + in.host, `{"envelope":"U0hZRQE"}`},
		{"POST", "relay", "", `{"envelope":"U0hZRQE","pow":"AAAAAAAAAAAAAAAAAAAAAA"}`},
		{"POST", "relay/burn", "", `{"statement":"U0hZQgE"}`},
		{"POST", "burn", "salmon@" + in.host, `{"statement":"U0hZQgE"}`},
		{"DELETE", "accounts/salmon@" + in.host, "salmon@" + in.host, ""},
		{"GET", "accounts/../instance", "", ""},
		{"GET", "instance?a=1&a=1", "", ""},
	} {
		f.Add(seed.method, seed.target, seed.addr, seed.body)
	}
	f.Fuzz(func(t *testing.T, method, target, addr, body string) {
		r := &http.Request{
			Method:     method,
			RequestURI: "/_shyake/v1/" + target,
			Host:       in.host,
			Header:     http.Header{},
			Body:       io.NopCloser(bytes.NewReader([]byte(body))),
		}
		r = r.WithContext(t.Context())
		if addr != "" {
			r.Header.Set("Shyake-Address", addr)
			r.Header.Set("Shyake-Key", "identity")
			r.Header.Set("Shyake-Time", strconv.FormatUint(unixNow(), 10))
			r.Header.Set("Shyake-Signature", sig)
			r.Header.Set("Shyake-Pow", "AAAAAAAAAAAAAAAAAAAAAA")
		}
		w := httptest.NewRecorder()
		in.srv.ServeHTTP(w, r)
		var obj map[string]any
		if err := json.Unmarshal(w.Body.Bytes(), &obj); err != nil {
			t.Fatalf(
				"%s %q: answer is not a JSON object: %q",
				method, target, w.Body.String(),
			)
		}
		if w.Code >= 200 && w.Code < 300 {
			return
		}
		if _, ok := obj["error"].(string); !ok {
			t.Fatalf(
				"%s %q: error answer %d without a code: %q",
				method, target, w.Code, w.Body.String(),
			)
		}
		if w.Code == http.StatusInternalServerError {
			t.Fatalf("%s %q: internal error: %q", method, target, w.Body.String())
		}
	})
}

func FuzzParseDecimal(f *testing.F) {
	for _, s := range []string{
		"0", "7", "100", "01", "+1", "18446744073709551615", "9999999999999999999",
		"9007199254740991", "9007199254740992",
	} {
		f.Add(s)
	}
	f.Fuzz(func(t *testing.T, s string) {
		n, ok := parseDecimal(s)
		if ok && (n > maxInteger || strconv.FormatUint(n, 10) != s) {
			t.Fatalf("parseDecimal(%q) = %d, which is not the same text", s, n)
		}
	})
}
