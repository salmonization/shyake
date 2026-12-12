package server

import (
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
)

// SPEC.md §9.1: a body that nests arrays and objects more than 64 deep is
// bad_request, before the checks of the endpoint. The body's object is at
// depth 1.
func TestBodyDepth(t *testing.T) {
	in := newInstance(t, nil)
	nonce := shyake.EncodeBase64(make([]byte, len(shyake.PowNonce{})))
	member := func(depth int) []byte {
		inner := strings.Repeat("[", depth-1) + strings.Repeat("]", depth-1)
		return []byte(`{"envelope":"AAAA","pow":"` + nonce + `","x":` + inner + `}`)
	}
	if ans := in.do(t, http.MethodPost, "relay", nil, member(64)); ans.code() != "pow_invalid" {
		t.Errorf("depth 64: %d %s", ans.status, ans.body)
	}
	ans := in.do(t, http.MethodPost, "relay", nil, member(65))
	if ans.status != http.StatusBadRequest || ans.code() != "bad_request" {
		t.Errorf("depth 65: %d %s", ans.status, ans.body)
	}
}

// SPEC.md §9.3: every header is present and has its form before check 1. A
// request that fails this is auth_failed, also when its time is out of the
// window. Shyake-Time is an integer of §9.1, so a larger value is
// auth_failed.
func TestAuthHeaderForm(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	headers := func(at uint64) map[string]string {
		sig, err := shyake.SignRequest(a.identity, &shyake.Request{
			Method: http.MethodGet, Host: in.host,
			Path: "blocks", Address: a.addr, Key: shyake.KeyIdentity, Time: at,
		})
		if err != nil {
			t.Fatal(err)
		}
		return map[string]string{
			"Shyake-Address":   a.addr.String(),
			"Shyake-Key":       "identity",
			"Shyake-Time":      strconv.FormatUint(at, 10),
			"Shyake-Signature": shyake.EncodeBase64(sig[:]),
		}
	}
	for _, tc := range []struct {
		name string
		at   uint64
		edit func(map[string]string)
		code string
	}{
		{"largest integer", 1<<53 - 1, nil, "time_out_of_window"},
		{"above the largest integer", 1 << 53, nil, "auth_failed"},
		{"largest u64", 1<<64 - 1, nil, "auth_failed"},
		{"stale", 1000, nil, "time_out_of_window"},
		{"stale, no address", 1000, func(h map[string]string) {
			delete(h, "Shyake-Address")
		}, "auth_failed"},
		{"stale, no key", 1000, func(h map[string]string) {
			delete(h, "Shyake-Key")
		}, "auth_failed"},
		{"stale, unknown key", 1000, func(h map[string]string) {
			h["Shyake-Key"] = "kem"
		}, "auth_failed"},
		{"stale, no signature", 1000, func(h map[string]string) {
			delete(h, "Shyake-Signature")
		}, "auth_failed"},
		{"stale, short signature", 1000, func(h map[string]string) {
			h["Shyake-Signature"] = "AAAA"
		}, "auth_failed"},
		{"leading zero", 1000, func(h map[string]string) {
			h["Shyake-Time"] = "01000"
		}, "auth_failed"},
	} {
		h := headers(tc.at)
		if tc.edit != nil {
			tc.edit(h)
		}
		ans := in.do(t, http.MethodGet, "blocks", h, nil)
		if ans.status != http.StatusUnauthorized || ans.code() != tc.code {
			t.Errorf("%s: %d %s, want %s", tc.name, ans.status, ans.body, tc.code)
		}
	}
}

// SPEC.md §9.5.4, §7.2: an uploaded endorsement may have a not_after up to
// 300 seconds in the past.
func TestEndorsementNotAfterSkew(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	now := unixNow()
	for _, tc := range []struct {
		notAfter uint64
		status   int
	}{
		{now - 200, http.StatusOK},
		{now - 400, http.StatusUnauthorized},
	} {
		kem := a.kem.PublicKey()
		end, err := shyake.SignEndorsement(a.identity, kem, now-3600, tc.notAfter)
		if err != nil {
			t.Fatal(err)
		}
		body := map[string]string{"endorsement": shyake.EncodeBase64(end.Marshal())}
		ans := in.signed(
			t, http.MethodPut, "accounts/"+a.addr.String()+"/endorsement",
			a, shyake.KeyIdentity, "", jsonBody(t, body),
		)
		if ans.status != tc.status {
			t.Errorf("not_after now-%d: %d %s", now-tc.notAfter, ans.status, ans.body)
		}
	}
}

// SPEC.md §10.4 step 8, §11.2 step 4: a 2xx identity answer that a client
// would reject is identity_unavailable.
func TestUnusableIdentityAnswer(t *testing.T) {
	p := newPeer(t)
	in := newInstance(t, func(c *config.Config) { c.DevAllowHosts = []string{p.host} })
	salmon := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	remote := newAccount(t, p.host, "")
	p.addAccount(t, remote)

	held, heldID := seal(t, remote, salmon, "held")
	pow := mint(t, shyake.MailChallenge(heldID))
	if ans := in.relay(t, held, pow); ans.status != http.StatusCreated {
		t.Fatalf("relay: %d %s", ans.status, ans.body)
	}
	p.mu.Lock()
	p.accounts[remote.addr.String()] = []byte(`{}`)
	p.mu.Unlock()

	raw, id := seal(t, remote, salmon, "unusable identity")
	ans := in.relay(t, raw, mint(t, shyake.MailChallenge(id)))
	if ans.status != http.StatusBadGateway || ans.code() != "identity_unavailable" {
		t.Errorf("relay: %d %s", ans.status, ans.body)
	}
	st, err := shyake.SignBurn(remote.identity, heldID, remote.addr, unixNow())
	if err != nil {
		t.Fatal(err)
	}
	stRaw, err := st.Marshal()
	if err != nil {
		t.Fatal(err)
	}
	ans = in.do(
		t, http.MethodPost, "relay/burn", nil,
		jsonBody(t, map[string]string{"statement": shyake.EncodeBase64(stRaw)}),
	)
	if ans.status != http.StatusBadGateway || ans.code() != "identity_unavailable" {
		t.Errorf("relay/burn: %d %s", ans.status, ans.body)
	}
}

// SPEC.md §11.1: every POST burn sends POST relay/burn, also when the record
// is already marked as relayed.
func TestBurnRelaysEveryTime(t *testing.T) {
	p := newPeer(t)
	in := newInstance(t, func(c *config.Config) { c.DevAllowHosts = []string{p.host} })
	salmon := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	remote := newAccount(t, p.host, "")
	raw, id := seal(t, salmon, remote, "burned twice")
	if ans := in.submit(t, salmon, raw); ans.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", ans.status, ans.body)
	}
	for i := range 3 {
		ans := in.burn(t, salmon, id)
		var out burnAnswer
		if err := json.Unmarshal(ans.body, &out); err != nil || out.Relay != "done" {
			t.Fatalf("burn %d: %d %s", i, ans.status, ans.body)
		}
		if n := p.burns.Load(); n != int64(i+1) {
			t.Fatalf("after burn %d the peer got %d relays", i, n)
		}
	}
}

// SPEC.md §9.1, §9.3: the body is checked after an address in the path and
// before the request authentication. A request with a bad body and a bad
// signature is bad_request.
func TestBodyBeforeAuthentication(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	path := "accounts/" + a.addr.String()
	wrong := shyake.EncodeBase64(make([]byte, shyake.DSASignatureSize))
	for _, tc := range []struct {
		method, target string
		key            shyake.KeyKind
	}{
		{http.MethodPut, path + "/endorsement", shyake.KeyIdentity},
		{http.MethodPost, path + "/replacement", shyake.KeyRecovery},
		{http.MethodPost, "burn", shyake.KeyIdentity},
	} {
		h := map[string]string{
			"Shyake-Address":   a.addr.String(),
			"Shyake-Key":       tc.key.String(),
			"Shyake-Time":      strconv.FormatUint(unixNow(), 10),
			"Shyake-Signature": wrong,
		}
		ans := in.do(t, tc.method, tc.target, h, []byte(`{}`))
		if ans.status != http.StatusBadRequest || ans.code() != "bad_request" {
			t.Errorf("%s %s: %d %s", tc.method, tc.target, ans.status, ans.body)
		}
		h["Shyake-Signature"] = shyake.EncodeBase64(make([]byte, 1))
		h["Shyake-Time"] = "1"
		ans = in.do(t, tc.method, tc.target, h, []byte(`{"x":`))
		if ans.status != http.StatusBadRequest || ans.code() != "bad_request" {
			t.Errorf("%s %s (time): %d %s", tc.method, tc.target, ans.status, ans.body)
		}
	}
}

// SPEC.md §9.1: the form of each value in the path and the query is checked
// before the request authentication. Whether a cursor is one the instance
// issued is checked after it.
func TestTargetFormBeforeAuthentication(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	wrong := map[string]string{
		"Shyake-Address":   a.addr.String(),
		"Shyake-Key":       "identity",
		"Shyake-Time":      strconv.FormatUint(unixNow(), 10),
		"Shyake-Signature": shyake.EncodeBase64(make([]byte, shyake.DSASignatureSize)),
	}
	id := strings.Repeat("ab", 32)
	long := "mail?folder=inbox&after=" + strings.Repeat("A", 129)
	for _, tc := range []struct {
		method, target, code string
	}{
		{http.MethodGet, "mail?folder=junk", "bad_request"},
		{http.MethodGet, "mail?folder=inbox&limit=0", "bad_request"},
		{http.MethodGet, "mail?folder=inbox&wait=31", "bad_request"},
		{http.MethodGet, "mail?folder=inbox&after=a@b", "bad_request"},
		{http.MethodGet, "mail?folder=inbox&after=a%40b", "bad_request"},
		{http.MethodGet, long, "bad_request"},
		{http.MethodGet, "mail/" + id[:63], "bad_request"},
		{http.MethodGet, "mail/" + strings.ToUpper(id), "bad_request"},
		{http.MethodPut, "blocks/Salmon@eee.coffee", "address_invalid"},
		{http.MethodDelete, "blocks/EEE.coffee", "address_invalid"},
		{http.MethodGet, "mail?folder=inbox&after=AAAA.1", "auth_failed"},
	} {
		ans := in.do(t, tc.method, tc.target, wrong, nil)
		if ans.code() != tc.code {
			t.Errorf("%s %s: %d %s", tc.method, tc.target, ans.status, ans.body)
		}
	}
	ans := in.signed(
		t, http.MethodGet, "mail?folder=inbox&after=AAAA.1", a, shyake.KeyIdentity, "", nil,
	)
	if ans.status != http.StatusBadRequest || ans.code() != "bad_request" {
		t.Errorf("signed, cursor of no instance: %d %s", ans.status, ans.body)
	}
}
