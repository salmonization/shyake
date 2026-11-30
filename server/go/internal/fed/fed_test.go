package fed

import (
	"context"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
)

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
