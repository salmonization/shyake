package server

import (
	"bytes"
	"encoding/json"
	"log/slog"
	"net/http"
	"strings"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
	"github.com/salmonization/shyake/server/go/internal/fed"
)

// answerLimit is the literal of SPEC.md §10.5.
const answerLimit = 1048576

// padTo appends the whitespace that makes a JSON body n bytes long.
func padTo(body []byte, n int) []byte {
	return append(bytes.Clone(body), bytes.Repeat([]byte{' '}, n-len(body))...)
}

func respond(status int, body []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(status)
		_, _ = w.Write(body)
	}
}

type limitWorld struct {
	p      *peer
	in     *testInstance
	salmon *account
	remote *account
	// identity is the remote account's identity answer.
	identity []byte
}

func newLimitWorld(t *testing.T) *limitWorld {
	t.Helper()
	w := &limitWorld{p: newPeer(t)}
	w.in = newInstance(t, func(c *config.Config) { c.DevAllowHosts = []string{w.p.host} })
	w.salmon = newAccount(t, w.in.host, "")
	w.in.mustRegister(t, w.salmon)
	w.remote = newAccount(t, w.p.host, "")
	w.p.addAccount(t, w.remote)
	w.identity = w.p.accounts[w.remote.addr.String()]
	return w
}

func expect(t *testing.T, what string, ans *answer, status int, code string) {
	t.Helper()
	if ans.status != status || ans.code() != code {
		t.Errorf("%s: %d %q, want %d %q", what, ans.status, ans.code(), status, code)
	}
}

// SPEC.md §9.5.2, §10.5: the identity proxy returns an answer of the limit
// unchanged, and a longer one of any status is no answer.
func TestAnswerLimitIdentityProxy(t *testing.T) {
	w := newLimitWorld(t)
	get := func() *answer {
		target := "accounts/" + w.remote.addr.String()
		return w.in.signed(t, http.MethodGet, target, w.salmon, shyake.KeyIdentity, "", nil)
	}
	missing := []byte(`{"error":"account_not_found","message":"no"}`)
	for _, tc := range []struct {
		status int
		body   []byte
	}{{http.StatusOK, w.identity}, {http.StatusNotFound, missing}} {
		exact := padTo(tc.body, answerLimit)
		w.p.setAll(respond(tc.status, exact))
		if ans := get(); ans.status != tc.status || !bytes.Equal(ans.body, exact) {
			t.Errorf("%d: got %d, %d bytes", tc.status, ans.status, len(ans.body))
		}
		w.p.setAll(respond(tc.status, padTo(tc.body, answerLimit+1)))
		expect(t, "over the limit", get(), http.StatusBadGateway, "identity_unavailable")
	}
}

// SPEC.md §10.3, §10.5: a relay whose answer is too long failed, even when
// its status says success or refusal, and the sender gets no sent entry.
func TestAnswerLimitRelay(t *testing.T) {
	w := newLimitWorld(t)
	raw, id := seal(t, w.salmon, w.remote, "long answers")
	fetch := func() *answer {
		target := "mail/" + id.String()
		return w.in.signed(t, http.MethodGet, target, w.salmon, shyake.KeyIdentity, "", nil)
	}
	submit := func() *answer { return w.in.submit(t, w.salmon, raw) }
	accepted := []byte(`{"mail_id":"x"}`)
	blocked := []byte(`{"error":"blocked","message":"no"}`)

	w.p.setAll(respond(http.StatusForbidden, padTo(blocked, answerLimit)))
	expect(t, "403 at the limit", submit(), http.StatusForbidden, "blocked")
	w.p.setAll(respond(http.StatusForbidden, padTo(blocked, answerLimit+1)))
	expect(t, "403 over the limit", submit(), http.StatusBadGateway, "relay_unreachable")
	w.p.setAll(respond(http.StatusCreated, padTo(accepted, answerLimit+1)))
	expect(t, "201 over the limit", submit(), http.StatusBadGateway, "relay_unreachable")
	expect(t, "sent entry", fetch(), http.StatusNotFound, "mail_not_found")
	w.p.setAll(respond(http.StatusCreated, padTo(accepted, answerLimit)))
	expect(t, "201 at the limit", submit(), http.StatusCreated, "")
	expect(t, "sent entry", fetch(), http.StatusOK, "")
}

// SPEC.md §11.1 step 6, §10.5: a relayed burn whose answer is too long is
// marked as failed.
func TestAnswerLimitRelayBurn(t *testing.T) {
	w := newLimitWorld(t)
	raw, id := seal(t, w.salmon, w.remote, "burned")
	expect(t, "submit", w.in.submit(t, w.salmon, raw), http.StatusCreated, "")
	for _, tc := range []struct {
		size  int
		relay string
	}{{answerLimit + 1, "failed"}, {answerLimit, "done"}} {
		w.p.setAll(respond(http.StatusOK, padTo([]byte(`{}`), tc.size)))
		ans := w.in.burn(t, w.salmon, id)
		var out burnAnswer
		if err := json.Unmarshal(ans.body, &out); err != nil || out.Relay != tc.relay {
			t.Errorf("%d bytes: %s, want %s", tc.size, ans.body, tc.relay)
		}
	}
}

// SPEC.md §10.4 step 8, §11.2 step 4, §10.5: an inbound relay and relayed
// burn whose identity lookup gets a too long answer change nothing.
func TestAnswerLimitInbound(t *testing.T) {
	w := newLimitWorld(t)
	raw, id := seal(t, w.remote, w.salmon, "inbound")
	pow := mint(t, shyake.MailChallenge(id))
	st, err := shyake.SignBurn(w.remote.identity, id, w.remote.addr, unixNow())
	if err != nil {
		t.Fatal(err)
	}
	stRaw, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	burn := jsonBody(t, map[string]string{"statement": shyake.EncodeBase64(stRaw)})
	relayBurn := func() *answer { return w.in.do(t, http.MethodPost, "relay/burn", nil, burn) }
	held := func(want int) {
		t.Helper()
		if _, ids, _ := w.in.list(t, w.salmon, ""); len(ids) != want {
			t.Errorf("inbox has %d entries, want %d", len(ids), want)
		}
	}
	exact := respond(http.StatusOK, padTo(w.identity, answerLimit))
	long := respond(http.StatusOK, padTo(w.identity, answerLimit+1))

	w.p.setAll(long)
	expect(t, "relay", w.in.relay(t, raw, pow), http.StatusBadGateway, "identity_unavailable")
	held(0)
	w.p.setAll(exact)
	expect(t, "relay", w.in.relay(t, raw, pow), http.StatusCreated, "")
	held(1)
	w.p.setAll(long)
	expect(t, "relay/burn", relayBurn(), http.StatusBadGateway, "identity_unavailable")
	held(1)
	w.p.setAll(exact)
	expect(t, "relay/burn", relayBurn(), http.StatusOK, "")
	held(0)
}

// SPEC.md §4.1.10: implementation has at most 128 bytes, also when a release
// build sets a long version.
func TestImplementationLimit(t *testing.T) {
	in := newInstance(t, nil)
	for _, tc := range []struct{ text, want string }{
		{"shyake-server-go 0.1.0", "shyake-server-go 0.1.0"},
		{strings.Repeat("v", 128), strings.Repeat("v", 128)},
		{strings.Repeat("v", 129), strings.Repeat("v", 128)},
		{strings.Repeat("v", 127) + "é", strings.Repeat("v", 127)},
	} {
		srv := New(in.srv.cfg, in.st, fed.New(nil), slog.New(slog.DiscardHandler), tc.text)
		if got := srv.desc.Implementation; got != tc.want {
			t.Errorf("%d bytes became %q", len(tc.text), got)
		}
	}
}
