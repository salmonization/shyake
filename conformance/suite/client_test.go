package suite

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestClientDoRawPreservesUnnormalizedTarget(t *testing.T) {
	var gotURI string
	var gotHost string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotURI = r.RequestURI
		gotHost = r.Host
		writeError(w, http.StatusBadRequest, "bad_request", "malformed target")
	}))
	defer srv.Close()

	host := strings.TrimPrefix(srv.URL, "http://")
	c := NewClient(host, 16)

	resp, err := c.DoRaw(
		context.Background(), http.MethodGet,
		"accounts/../instance?a=1&a=2", "other.example", nil, nil,
	)
	if err != nil {
		t.Fatalf("DoRaw: %v", err)
	}
	resp.AssertError(t, http.StatusBadRequest, "bad_request")
	if gotURI != "/_shyake/v1/accounts/../instance?a=1&a=2" {
		t.Fatalf("server saw RequestURI = %q, want unnormalized target", gotURI)
	}
	if gotHost != "other.example" {
		t.Fatalf("server saw Host = %q, want %q", gotHost, "other.example")
	}
}
