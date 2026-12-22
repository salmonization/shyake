package server

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
)

// peer is a stand-in for another instance. Its handlers answer relays,
// relayed burns, and identity lookups.
type peer struct {
	ts       *httptest.Server
	host     string
	mu       sync.Mutex
	relay    http.HandlerFunc
	all      http.HandlerFunc
	accounts map[string][]byte
	requests atomic.Int64
	burns    atomic.Int64
}

func newPeer(t *testing.T) *peer {
	t.Helper()
	p := &peer{accounts: map[string][]byte{}}
	p.ts = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		p.requests.Add(1)
		p.mu.Lock()
		relay, all := p.relay, p.all
		p.mu.Unlock()
		if all != nil {
			all(w, r)
			return
		}
		switch rel := strings.TrimPrefix(r.URL.Path, "/_shyake/v1/"); {
		case rel == "relay" && relay != nil:
			relay(w, r)
		case rel == "relay":
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"mail_id":"x"}`))
		case rel == "relay/burn":
			p.burns.Add(1)
			_, _ = w.Write([]byte(`{}`))
		case strings.HasPrefix(rel, "accounts/"):
			p.mu.Lock()
			body := p.accounts[strings.TrimPrefix(rel, "accounts/")]
			p.mu.Unlock()
			if body == nil {
				w.WriteHeader(http.StatusNotFound)
				_, _ = w.Write([]byte(
					`{"error":"account_not_found","message":"no"}`,
				))
				return
			}
			_, _ = w.Write(body)
		default:
			w.WriteHeader(http.StatusBadRequest)
		}
	}))
	p.host = strings.TrimPrefix(p.ts.URL, "http://")
	t.Cleanup(p.ts.Close)
	return p
}

func (p *peer) setRelay(h http.HandlerFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.relay = h
}

// setAll makes h answer every request.
func (p *peer) setAll(h http.HandlerFunc) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.all = h
}

// addAccount publishes a's identity at the peer, in the form of SPEC.md
// §9.5.2.
func (p *peer) addAccount(t *testing.T, a *account) {
	t.Helper()
	id, rec := a.identity.PublicKey(), a.recovery.PublicKey()
	body := jsonBody(t, map[string]any{
		"address":      a.addr.String(),
		"identity_key": shyake.EncodeBase64(id[:]),
		"recovery_key": shyake.EncodeBase64(rec[:]),
		"endorsement":  shyake.EncodeBase64(a.end.Marshal()),
		"replacements": []string{},
		"links":        []any{},
		"instance": map[string]any{
			"protocol": 1, "host": p.host, "registration": "open",
			"federation": "open", "max_envelope_size": shyake.MinEnvelopeSize,
			"pow_bits": shyake.MinPowBits,
		},
	})
	p.mu.Lock()
	defer p.mu.Unlock()
	p.accounts[a.addr.String()] = body
}

func (in *testInstance) relay(t *testing.T, raw []byte, pow string) *answer {
	t.Helper()
	return in.do(
		t, http.MethodPost, "relay", nil,
		jsonBody(t, map[string]string{"envelope": shyake.EncodeBase64(raw), "pow": pow}),
	)
}

// SPEC.md §13.4: the account limit counts only requests whose signature
// verified, so forged requests that name an account do not spend its limit.
func TestAccountLimitCountsOnlyVerifiedRequests(t *testing.T) {
	const perMinute = 5
	in := newInstance(t, func(c *config.Config) { c.ClientIPHeader = "X-Real-IP" })
	in.srv.limit = newLimiter(perMinute)
	victim := newAccount(t, in.host, "")
	in.mustRegister(t, victim)
	forger := newAccount(t, in.host, victim.addr.Local())

	get := func(a *account, ip string) *answer {
		now := unixNow()
		sig, err := shyake.SignRequest(a.identity, &shyake.Request{
			Method: http.MethodGet, Host: in.host,
			Path: "blocks", Address: a.addr, Key: shyake.KeyIdentity, Time: now,
		})
		if err != nil {
			t.Fatal(err)
		}
		return in.do(t, http.MethodGet, "blocks", map[string]string{
			"X-Real-IP":        ip,
			"Shyake-Address":   a.addr.String(),
			"Shyake-Key":       "identity",
			"Shyake-Time":      strconv.FormatUint(now, 10),
			"Shyake-Signature": shyake.EncodeBase64(sig[:]),
		}, nil)
	}
	for i := range 3 * perMinute {
		if ans := get(forger, "192.0.2."+strconv.Itoa(i)); ans.code() != "auth_failed" {
			t.Fatalf("forged request %d: %d %s", i, ans.status, ans.body)
		}
	}
	for i := range perMinute - 1 {
		if ans := get(victim, "198.51.100."+strconv.Itoa(i)); ans.status != http.StatusOK {
			t.Fatalf(
				"victim request %d after forgeries: %d %s", i, ans.status, ans.body,
			)
		}
	}
	ans := get(victim, "198.51.100.200")
	if ans.code() != "rate_limited" || ans.status != http.StatusTooManyRequests {
		t.Fatalf("request over the account limit: %d %s", ans.status, ans.body)
	}

	if ans := get(victim, "203.0.113.1"); ans.code() != "rate_limited" {
		t.Fatalf("account limit did not hold across addresses: %d %s", ans.status, ans.body)
	}
	for range perMinute {
		get(forger, "203.0.113.9")
	}
	if ans := get(victim, "203.0.113.9"); ans.code() != "rate_limited" {
		t.Fatalf("client address limit did not apply: %d %s", ans.status, ans.body)
	}
}

// SPEC.md §9.5.3: the checks of a registration in their order.
func TestRegistrationCheckOrder(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	id, rec := a.identity.PublicKey(), a.recovery.PublicKey()
	body := jsonBody(t, map[string]string{
		"identity_key": shyake.EncodeBase64(id[:]),
		"recovery_key": shyake.EncodeBase64(rec[:]),
		"endorsement":  shyake.EncodeBase64(a.end.Marshal()),
	})
	zeros := shyake.EncodeBase64(make([]byte, shyake.DSASignatureSize))
	for _, tc := range []struct {
		name    string
		headers map[string]string
		body    []byte
		code    string
	}{
		{"body before address", nil, []byte(`{"identity_key":1}`), "bad_request"},
		{
			"missing address",
			map[string]string{"Shyake-Pow": "AAAAAAAAAAAAAAAAAAAAAA"},
			body, "address_invalid",
		},
		{
			"non-canonical address",
			map[string]string{"Shyake-Address": "Salmon@" + in.host},
			body, "address_invalid",
		},
		{
			"other host",
			map[string]string{"Shyake-Address": "salmon@eee.coffee"},
			body, "address_invalid",
		},
		{
			"pow before signature",
			map[string]string{
				"Shyake-Address":   a.addr.String(),
				"Shyake-Key":       "identity",
				"Shyake-Time":      strconv.FormatUint(unixNow(), 10),
				"Shyake-Signature": zeros,
			},
			body, "pow_invalid",
		},
	} {
		ans := in.do(t, http.MethodPost, "accounts", tc.headers, tc.body)
		if ans.code() != tc.code {
			t.Errorf("%s: %d %s, want %s", tc.name, ans.status, ans.body, tc.code)
		}
	}

	closed := newInstance(t, func(c *config.Config) {
		c.Registration = shyake.RegistrationClosed
		c.ReservedLocals = []string{"admin"}
	})
	ans := closed.register(t, newAccount(t, closed.host, "admin"), "")
	if ans.code() != "registration_closed" {
		t.Fatalf("closed policy before reserved address: %d %s", ans.status, ans.body)
	}
}

// SPEC.md §9.5.5: the endorsement of a replacement passes the time checks of
// §9.5.4.
func TestReplacementEndorsementTimes(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	now := unixNow()
	for _, tc := range []struct {
		name                string
		notBefore, notAfter uint64
	}{
		{"expired", now - 3600, now - 301},
		{"not valid yet", now + 3600, now + 7200},
	} {
		newID, err := shyake.NewSigningKey()
		if err != nil {
			t.Fatal(err)
		}
		kem, err := shyake.NewKEMKey()
		if err != nil {
			t.Fatal(err)
		}
		end, err := shyake.SignEndorsement(
			newID, kem.PublicKey(), tc.notBefore, tc.notAfter,
		)
		if err != nil {
			t.Fatal(err)
		}
		st, err := shyake.SignReplacement(
			a.recovery, a.addr,
			shyake.FingerprintOf(a.identity.PublicKey(), a.recovery.PublicKey()),
			newID.PublicKey(), a.recovery.PublicKey(), now,
		)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := st.Marshal()
		if err != nil {
			t.Fatal(err)
		}
		body := jsonBody(t, map[string]string{
			"statement":   shyake.EncodeBase64(raw),
			"endorsement": shyake.EncodeBase64(end.Marshal()),
		})
		ans := in.signed(
			t, http.MethodPost, "accounts/"+a.addr.String()+"/replacement",
			a, shyake.KeyRecovery, "", body,
		)
		if ans.status != http.StatusUnauthorized || ans.code() != "time_out_of_window" {
			t.Errorf("%s: %d %s", tc.name, ans.status, ans.body)
		}
	}
}

// SPEC.md §10.3 steps 4 and 5: a refusal is forwarded only with a code of
// §9.2.
func TestRelayRefusalNeedsKnownCode(t *testing.T) {
	p := newPeer(t)
	in := newInstance(t, func(c *config.Config) { c.DevAllowHosts = []string{p.host} })
	salmon := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	remote := newAccount(t, p.host, "")
	for _, tc := range []struct {
		status int
		body   string
		want   int
		code   string
	}{
		{
			http.StatusForbidden, `{"error":"blocked","message":"no"}`,
			http.StatusForbidden, "blocked",
		},
		{
			http.StatusInsufficientStorage, `{"error":"mailbox_full","message":"no"}`,
			http.StatusInsufficientStorage, "mailbox_full",
		},
		{
			http.StatusForbidden, `{"error":"not_a_code","message":"no"}`,
			http.StatusBadGateway, "relay_unreachable",
		},
		{
			http.StatusNotFound, `{"message":"no"}`,
			http.StatusBadGateway, "relay_unreachable",
		},
		{http.StatusNotFound, `not json`, http.StatusBadGateway, "relay_unreachable"},
	} {
		p.setRelay(func(w http.ResponseWriter, _ *http.Request) {
			w.WriteHeader(tc.status)
			_, _ = w.Write([]byte(tc.body))
		})
		raw, _ := seal(t, salmon, remote, "refused")
		ans := in.submit(t, salmon, raw)
		if ans.status != tc.want || ans.code() != tc.code {
			t.Errorf(
				"peer %d %s: answered %d %s",
				tc.status, tc.body, ans.status, ans.body,
			)
		}
	}
}

// SPEC.md §9.2: a failure of the instance's own storage is
// 500 internal_error.
func TestStorageFailureIsInternalError(t *testing.T) {
	in := newInstance(t, nil)
	if err := in.srv.st.Close(); err != nil {
		t.Fatal(err)
	}
	ans := in.do(t, http.MethodGet, "accounts/salmon@"+in.host, nil, nil)
	if ans.status != http.StatusInternalServerError || ans.code() != "internal_error" {
		t.Fatalf("answered %d %s", ans.status, ans.body)
	}
}

// SPEC.md §9.3 check 2: the path address binds only the endpoints of
// §9.5.4 to §9.5.6. A proxied lookup names another address.
func TestCheckTwoScope(t *testing.T) {
	p := newPeer(t)
	in := newInstance(t, func(c *config.Config) { c.DevAllowHosts = []string{p.host} })
	salmon := newAccount(t, in.host, "")
	other := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)
	in.mustRegister(t, other)
	remote := newAccount(t, p.host, "")
	p.addAccount(t, remote)

	ans := in.signed(
		t, http.MethodGet, "accounts/"+remote.addr.String(),
		salmon, shyake.KeyIdentity, "", nil,
	)
	if ans.status != http.StatusOK {
		t.Fatalf("proxied lookup: %d %s", ans.status, ans.body)
	}
	if _, err := shyake.ParseIdentity(ans.body, remote.addr); err != nil {
		t.Fatalf("proxied answer: %v", err)
	}
	end := shyake.EncodeBase64(salmon.end.Marshal())
	body := jsonBody(t, map[string]string{"endorsement": end})
	replacement := jsonBody(t, map[string]string{"statement": "AAAA", "endorsement": end})
	for _, tc := range []struct {
		method, target string
		key            shyake.KeyKind
		body           []byte
	}{
		{
			http.MethodPut, "accounts/" + other.addr.String() + "/endorsement",
			shyake.KeyIdentity, body,
		},
		{
			http.MethodPost, "accounts/" + other.addr.String() + "/replacement",
			shyake.KeyRecovery, replacement,
		},
		{http.MethodDelete, "accounts/" + other.addr.String(), shyake.KeyRecovery, nil},
	} {
		ans := in.signed(t, tc.method, tc.target, salmon, tc.key, "", tc.body)
		if ans.code() != "auth_failed" {
			t.Errorf("%s %s: %d %s", tc.method, tc.target, ans.status, ans.body)
		}
	}
}

// SPEC.md §10.4 step 8, §11.1 step 6: a host that Section 10.5 or the policy
// refuses gets no connection. An inbound relay answers federation_refused,
// and an outbound burn reports a failed relay.
func TestRefusedHosts(t *testing.T) {
	listed := newPeer(t)
	unlisted := newPeer(t)
	in := newInstance(t, func(c *config.Config) {
		c.Federation = shyake.FederationAllowlist
		c.FederationAllowlist = []string{listed.host, unlisted.host}
		c.DevAllowHosts = []string{listed.host}
	})
	salmon := newAccount(t, in.host, "")
	in.mustRegister(t, salmon)

	sender := newAccount(t, unlisted.host, "")
	unlisted.addAccount(t, sender)
	raw, id := seal(t, sender, salmon, "from a loopback host")
	ans := in.relay(t, raw, mint(t, shyake.MailChallenge(id)))
	if ans.status != http.StatusForbidden || ans.code() != "federation_refused" {
		t.Fatalf("relay from a reserved host: %d %s", ans.status, ans.body)
	}
	if n := unlisted.requests.Load(); n != 0 {
		t.Fatalf("the reserved host got %d requests", n)
	}

	remote := newAccount(t, listed.host, "")
	raw, id = seal(t, salmon, remote, "then the policy changes")
	if ans := in.submit(t, salmon, raw); ans.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", ans.status, ans.body)
	}
	delete(in.srv.allowed, listed.host)
	ans = in.burn(t, salmon, id)
	var out burnAnswer
	if err := json.Unmarshal(ans.body, &out); err != nil || out.Relay != "failed" {
		t.Fatalf("burn to a refused host: %d %s", ans.status, ans.body)
	}
	if n := listed.burns.Load(); n != 0 {
		t.Fatalf("the refused host got %d burns", n)
	}
}

// SPEC.md §9.1, §9.5.11, §13.1: pow is a REQUIRED member of a relay. A
// missing or undecodable one is bad_request, before the size check of §10.4
// step 1. A nonce that is not 16 bytes is pow_invalid.
func TestRelayPowMember(t *testing.T) {
	in := newInstance(t, nil)
	small := []byte("not an envelope")
	large := make([]byte, shyake.MinEnvelopeSize+1)
	nonce := shyake.EncodeBase64(make([]byte, len(shyake.PowNonce{})))
	for _, tc := range []struct {
		name     string
		envelope []byte
		pow      *string
		status   int
		code     string
	}{
		{"missing", small, nil, http.StatusBadRequest, "bad_request"},
		{"undecodable", small, ptr("@@@"), http.StatusBadRequest, "bad_request"},
		{"not 16 bytes", small, ptr("AAAA"), http.StatusForbidden, "pow_invalid"},
		{"missing, large", large, nil, http.StatusBadRequest, "bad_request"},
		{"undecodable, large", large, ptr("@@@"), http.StatusBadRequest, "bad_request"},
		{"16 bytes, large", large, &nonce, http.StatusRequestEntityTooLarge, ""},
	} {
		body := map[string]string{"envelope": shyake.EncodeBase64(tc.envelope)}
		if tc.pow != nil {
			body["pow"] = *tc.pow
		}
		ans := in.do(t, http.MethodPost, "relay", nil, jsonBody(t, body))
		if ans.status != tc.status || (tc.code != "" && ans.code() != tc.code) {
			t.Errorf("%s: %d %s, want %d", tc.name, ans.status, ans.body, tc.status)
		}
	}
}

func ptr(s string) *string { return &s }
