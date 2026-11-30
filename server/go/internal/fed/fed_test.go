package fed

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
)

func TestReserved(t *testing.T) {
	for _, s := range []string{
		"0.0.0.0", "10.1.2.3", "100.64.0.1", "127.0.0.1", "169.254.169.254",
		"172.16.0.1", "192.0.0.8", "192.0.2.1", "192.168.1.1", "198.18.0.1",
		"203.0.113.9", "224.0.0.1", "240.0.0.1", "255.255.255.255", "::", "::1",
		"::ffff:127.0.0.1", "::ffff:10.0.0.1", "64:ff9b::a00:1", "2001:db8::1",
		"2002:a00:1::1", "fc00::1", "fd12::1", "fe80::1", "ff02::1", "100::1",
	} {
		if !Reserved(netip.MustParseAddr(s)) {
			t.Errorf("%s is not reserved", s)
		}
	}
	for _, s := range []string{
		"1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "2a00:1450::1",
	} {
		if Reserved(netip.MustParseAddr(s)) {
			t.Errorf("%s is reserved", s)
		}
	}
}

type peer struct {
	ts       *httptest.Server
	host     string
	requests atomic.Int64
}

func newPeer(t *testing.T, h http.HandlerFunc) *peer {
	t.Helper()
	p := &peer{}
	p.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		h(w, r)
	}))
	p.host = strings.TrimPrefix(p.ts.URL, "http://")
	t.Cleanup(p.ts.Close)
	return p
}

func TestRefusesReservedHostWithoutConnecting(t *testing.T) {
	p := newPeer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	other := newPeer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	c := New([]string{other.host})
	for _, host := range []string{
		p.host, "10.0.0.1:8080", "localhost:" + strings.Split(p.host, ":")[1],
	} {
		_, err := c.Do(context.Background(), http.MethodGet, host, "instance", nil)
		if !errors.Is(err, ErrRefused) {
			t.Errorf("%s: err = %v, want ErrRefused", host, err)
		}
	}
	if n := p.requests.Load(); n != 0 {
		t.Fatalf("refused host got %d requests", n)
	}
}

func TestDevHostOverPlainHTTP(t *testing.T) {
	var got atomic.Value
	p := newPeer(t, func(w http.ResponseWriter, r *http.Request) {
		got.Store(r.Host + " " + r.URL.Path)
		w.WriteHeader(http.StatusTeapot)
	})
	ans, err := New([]string{p.host}).Do(
		context.Background(), http.MethodGet, p.host, "instance", nil,
	)
	if err != nil || ans.Status != http.StatusTeapot {
		t.Fatalf("Do = %v, %v", ans, err)
	}
	if want := p.host + " /_shyake/v1/instance"; got.Load() != want {
		t.Fatalf("peer saw %v, want %s", got.Load(), want)
	}
}

func TestDoesNotFollowRedirects(t *testing.T) {
	target := newPeer(t, func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	})
	p := newPeer(t, func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, target.ts.URL+"/elsewhere", http.StatusFound)
	})
	ans, err := New([]string{p.host, target.host}).Do(
		context.Background(), http.MethodPost, p.host, "relay", []byte("{}"),
	)
	if err != nil || ans.Status != http.StatusFound {
		t.Fatalf("Do = %v, %v", ans, err)
	}
	if n := target.requests.Load(); n != 0 {
		t.Fatalf("redirect target got %d requests", n)
	}
}
