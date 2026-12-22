package server

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strconv"
	"sync/atomic"
	"testing"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
	"github.com/salmonization/shyake/server/go/internal/fed"
	"github.com/salmonization/shyake/server/go/internal/store"
)

type testInstance struct {
	host string
	srv  *Server
	st   *store.Store
	ts   *httptest.Server
}

// newInstance starts an instance on a loopback port. edit changes the
// configuration before the instance starts.
func newInstance(t testing.TB, edit func(*config.Config)) *testInstance {
	t.Helper()
	return newInstanceWith(t, edit, nil)
}

// newInstanceWith is newInstance, and setup changes the server before it
// starts.
func newInstanceWith(
	t testing.TB, edit func(*config.Config), setup func(*Server),
) *testInstance {
	t.Helper()
	var handler http.Handler
	ts := httptest.NewUnstartedServer(http.HandlerFunc(
		func(w http.ResponseWriter, r *http.Request) {
			handler.ServeHTTP(w, r)
		},
	))
	host := ts.Listener.Addr().String()
	cfg := &config.Config{
		Host:            host,
		DataDir:         t.TempDir(),
		Registration:    shyake.RegistrationOpen,
		Federation:      shyake.FederationOpen,
		PowBits:         shyake.MinPowBits,
		MaxEnvelopeSize: shyake.MinEnvelopeSize,
	}
	if edit != nil {
		edit(cfg)
	}
	raw, err := json.Marshal(cfg)
	if err != nil {
		t.Fatal(err)
	}
	if cfg, err = config.Parse(raw, true); err != nil {
		t.Fatal(err)
	}
	st, err := store.Open(cfg.DataDir, cfg.Host)
	if err != nil {
		t.Fatal(err)
	}
	srv := New(cfg, st, fed.New(cfg.DevAllowHosts), slog.New(slog.DiscardHandler), "test")
	if setup != nil {
		setup(srv)
	}
	handler = srv
	ts.Start()
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		if err := srv.Shutdown(ctx); err != nil {
			t.Error(err)
		}
		ts.Close()
		_ = st.Close()
	})
	return &testInstance{host: cfg.Host, srv: srv, st: st, ts: ts}
}

type account struct {
	addr     shyake.Address
	identity *shyake.SigningKey
	recovery *shyake.SigningKey
	kem      *shyake.KEMKey
	end      *shyake.VerifiedEndorsement
}

var counter atomic.Uint64

func newAccount(t testing.TB, host, local string) *account {
	t.Helper()
	if local == "" {
		local = fmt.Sprintf("user%d", counter.Add(1))
	}
	addr, err := shyake.ParseAddress(local + "@" + host)
	if err != nil {
		t.Fatal(err)
	}
	a := &account{addr: addr}
	if a.identity, err = shyake.NewSigningKey(); err != nil {
		t.Fatal(err)
	}
	if a.recovery, err = shyake.NewSigningKey(); err != nil {
		t.Fatal(err)
	}
	if a.kem, err = shyake.NewKEMKey(); err != nil {
		t.Fatal(err)
	}
	now := unixNow()
	a.end, err = shyake.SignEndorsement(a.identity, a.kem.PublicKey(), now-60, now+30*24*3600)
	if err != nil {
		t.Fatal(err)
	}
	return a
}

func unixNow() uint64 { return uint64(time.Now().Unix()) }

type answer struct {
	status int
	body   []byte
}

func (a *answer) code() string {
	var e struct {
		Error string `json:"error"`
	}
	_ = json.Unmarshal(a.body, &e)
	return e.Error
}

func (in *testInstance) do(
	t testing.TB, method, target string, headers map[string]string, body []byte,
) *answer {
	t.Helper()
	var rd io.Reader
	if body != nil {
		rd = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(
		context.Background(), method, in.ts.URL+"/_shyake/v1/"+target, rd,
	)
	if err != nil {
		t.Error(err)
		return &answer{}
	}
	req.Host = in.host
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := in.ts.Client().Do(req)
	if err != nil {
		t.Error(err)
		return &answer{}
	}
	defer func() { _ = resp.Body.Close() }()
	b, _ := io.ReadAll(resp.Body)
	return &answer{resp.StatusCode, b}
}

func (in *testInstance) signed(
	t testing.TB, method, target string, a *account, key shyake.KeyKind,
	pow string, body []byte,
) *answer {
	t.Helper()
	h := in.signHeaders(t, method, target, a, key, body)
	if h == nil {
		return &answer{}
	}
	if pow != "" {
		h["Shyake-Pow"] = pow
	}
	return in.do(t, method, target, h, body)
}

// signHeaders are the headers of SPEC.md §9.3 for a request signed now.
func (in *testInstance) signHeaders(
	t testing.TB, method, target string, a *account, key shyake.KeyKind, body []byte,
) map[string]string {
	t.Helper()
	signer := a.identity
	if key == shyake.KeyRecovery {
		signer = a.recovery
	}
	now := unixNow()
	sig, err := shyake.SignRequest(signer, &shyake.Request{
		Method: method, Host: in.host, Path: target,
		Address: a.addr, Key: key, Time: now, Body: body,
	})
	if err != nil {
		t.Error(err)
		return nil
	}
	return map[string]string{
		"Shyake-Address":   a.addr.String(),
		"Shyake-Key":       key.String(),
		"Shyake-Time":      strconv.FormatUint(now, 10),
		"Shyake-Signature": shyake.EncodeBase64(sig[:]),
	}
}

func mint(t testing.TB, challenge []byte) string {
	t.Helper()
	n, err := shyake.MintPow(context.Background(), challenge, shyake.MinPowBits)
	if err != nil {
		t.Error(err)
	}
	return shyake.EncodeBase64(n[:])
}

func jsonBody(t testing.TB, v any) []byte {
	t.Helper()
	b, err := json.Marshal(v)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func (in *testInstance) register(t testing.TB, a *account, invite string) *answer {
	t.Helper()
	id, rec := a.identity.PublicKey(), a.recovery.PublicKey()
	m := map[string]string{
		"identity_key": shyake.EncodeBase64(id[:]),
		"recovery_key": shyake.EncodeBase64(rec[:]),
		"endorsement":  shyake.EncodeBase64(a.end.Marshal()),
	}
	if invite != "" {
		m["invite"] = invite
	}
	pow := mint(t, shyake.RegistrationChallenge(shyake.FingerprintOf(id, rec), a.addr))
	return in.signed(t, http.MethodPost, "accounts", a, shyake.KeyIdentity, pow, jsonBody(t, m))
}

func (in *testInstance) mustRegister(t testing.TB, a *account) {
	t.Helper()
	if ans := in.register(t, a, ""); ans.status != http.StatusCreated {
		t.Fatalf("register: %d %s", ans.status, ans.body)
	}
}

func seal(t *testing.T, from, to *account, subject string) ([]byte, shyake.MailID) {
	t.Helper()
	env, err := shyake.SealEnvelope(
		from.identity,
		shyake.Header{Sender: from.addr, Recipient: to.addr, CreatedAt: unixNow()},
		to.end, from.end,
		&shyake.Content{ContentType: shyake.ContentTypeText, Subject: subject},
	)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := env.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return raw, shyake.MailIDOf(raw)
}

func (in *testInstance) submit(t *testing.T, from *account, raw []byte) *answer {
	t.Helper()
	pow := mint(t, shyake.MailChallenge(shyake.MailIDOf(raw)))
	return in.signed(
		t, http.MethodPost, "mail", from, shyake.KeyIdentity, pow,
		jsonBody(t, map[string]string{"envelope": shyake.EncodeBase64(raw)}),
	)
}

func (in *testInstance) burn(t *testing.T, actor *account, id shyake.MailID) *answer {
	t.Helper()
	st, err := shyake.SignBurn(actor.identity, id, actor.addr, unixNow())
	if err != nil {
		t.Fatal(err)
	}
	raw, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	return in.signed(
		t, http.MethodPost, "burn", actor, shyake.KeyIdentity, "",
		jsonBody(t, map[string]string{"statement": shyake.EncodeBase64(raw)}),
	)
}
