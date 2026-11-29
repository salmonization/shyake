package outbound

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"testing"
)

func TestIsReservedIP(t *testing.T) {
	reserved := []string{
		"127.0.0.1",
		"10.0.0.1",
		"172.16.0.1",
		"192.168.1.1",
		"169.254.169.254",
		"100.64.0.1",
		"0.0.0.0",
		"224.0.0.1",
		"240.0.0.1",
		"255.255.255.255",
		"::1",
		"::",
		"fc00::1",
		"fe80::1",
		"ff02::1",
		"::ffff:127.0.0.1",
		"::ffff:10.0.0.1",
		"2001:db8::1",
	}
	for _, s := range reserved {
		ip := netip.MustParseAddr(s)
		if !IsReservedIP(ip) {
			t.Errorf("expected %s to be reserved", s)
		}
	}

	public := []string{
		"93.184.216.34",
		"1.1.1.1",
		"8.8.8.8",
		"2606:2800:220:1:248:1893:25c8:1946",
	}
	for _, s := range public {
		ip := netip.MustParseAddr(s)
		if IsReservedIP(ip) {
			t.Errorf("expected %s to be public", s)
		}
	}
}

func TestDevAllowHostsIsolationAndRedirectRefusal(t *testing.T) {
	allowedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if strings.HasSuffix(r.URL.Path, "/redirect") {
			http.Redirect(w, r, "/_shyake/v1/instance", http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer allowedSrv.Close()

	unlistedSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}))
	defer unlistedSrv.Close()

	allowedHost := strings.TrimPrefix(allowedSrv.URL, "http://")
	unlistedHost := strings.TrimPrefix(unlistedSrv.URL, "http://")

	client := New(func(h string) bool { return h == allowedHost })

	// Explicitly allowed loopback host succeeds over plain HTTP.
	resp, err := client.Do(context.Background(), http.MethodGet, allowedHost, "instance", nil, MaxRelayResponseBytes)
	if err != nil || resp.StatusCode != http.StatusOK {
		t.Fatalf("allowed host failed: resp=%+v err=%v", resp, err)
	}

	// Redirect from an allowed host is still refused (SPEC.md §10.5).
	_, err = client.Do(context.Background(), http.MethodGet, allowedHost, "redirect", nil, MaxRelayResponseBytes)
	if !errors.Is(err, ErrRedirect) {
		t.Fatalf("expected ErrRedirect, got %v", err)
	}

	// Unlisted loopback host is refused with ErrRefusedHost (SPEC.md §10.5).
	_, err = client.Do(context.Background(), http.MethodGet, unlistedHost, "instance", nil, MaxRelayResponseBytes)
	if !errors.Is(err, ErrRefusedHost) {
		t.Fatalf("expected ErrRefusedHost for unlisted loopback host, got %v", err)
	}
}
