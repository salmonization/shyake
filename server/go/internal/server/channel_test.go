package server

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"net/http"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/coder/websocket"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
)

type testChannel struct {
	t         *testing.T
	c         *websocket.Conn
	challenge [shyake.NotifyChallengeSize]byte
}

func (in *testInstance) dialChannel(t *testing.T, h http.Header) (*websocket.Conn, error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	url := "ws://" + in.host + "/_shyake/v1/notify"
	c, resp, err := websocket.Dial(ctx, url, &websocket.DialOptions{HTTPHeader: h})
	if resp != nil && resp.Body != nil {
		_ = resp.Body.Close()
	}
	return c, err
}

// SPEC.md §9.6 step 1.
func (in *testInstance) openChannel(t *testing.T) *testChannel {
	t.Helper()
	c, err := in.dialChannel(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = c.CloseNow() })
	tc := &testChannel{t: t, c: c}
	var m struct {
		Challenge string `json:"challenge"`
	}
	if err := json.Unmarshal([]byte(tc.next()), &m); err != nil {
		t.Fatal(err)
	}
	b, err := shyake.DecodeBase64(m.Challenge)
	if err != nil || len(b) != shyake.NotifyChallengeSize {
		t.Fatalf("challenge %q", m.Challenge)
	}
	copy(tc.challenge[:], b)
	return tc
}

func (tc *testChannel) write(typ websocket.MessageType, b []byte) {
	tc.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if err := tc.c.Write(ctx, typ, b); err != nil {
		tc.t.Fatal(err)
	}
}

func (tc *testChannel) send(s string) { tc.write(websocket.MessageText, []byte(s)) }

func (tc *testChannel) next() string {
	tc.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, b, err := tc.c.Read(ctx)
	if err != nil {
		return ""
	}
	return string(b)
}

func (tc *testChannel) closed() websocket.StatusCode {
	tc.t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
	defer cancel()
	for {
		if _, _, err := tc.c.Read(ctx); err != nil {
			return websocket.CloseStatus(err)
		}
	}
}

func (tc *testChannel) loginBody(host string, a *account, signer *shyake.SigningKey) string {
	tc.t.Helper()
	sig, err := shyake.SignNotifyLogin(signer, &shyake.NotifyLogin{
		Host: host, Address: a.addr, Challenge: tc.challenge,
	})
	if err != nil {
		tc.t.Fatal(err)
	}
	return `{"address":"` + a.addr.String() + `","signature":"` +
		shyake.EncodeBase64(sig[:]) + `"}`
}

func (tc *testChannel) login(host string, a *account) {
	tc.t.Helper()
	tc.send(tc.loginBody(host, a, a.identity))
	if m := tc.next(); m != `{"ready":true}` {
		tc.t.Fatalf("login: %q", m)
	}
}

func (tc *testChannel) pingPong() []string {
	tc.t.Helper()
	tc.send("ping")
	var before []string
	for {
		m := tc.next()
		switch m {
		case "pong":
			return before
		case "":
			tc.t.Fatal("channel closed before pong")
		}
		before = append(before, m)
	}
}

const (
	inboxNote = `{"folder":"inbox"}`
	sentNote  = `{"folder":"sent"}`
)

// SPEC.md §9.6.
func TestChannelCloseCodes(t *testing.T) {
	var skew atomic.Int64
	in := newInstanceWith(t, nil, func(s *Server) {
		s.clock = func() time.Time { return time.Now().Add(time.Duration(skew.Load())) }
	})
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	gone := newAccount(t, in.host, "")
	in.mustRegister(t, gone)
	destroyAccount(t, in, gone)
	unknown := newAccount(t, in.host, "")
	other := newAccount(t, "other.example", "")

	pad := func(tc *testChannel, size int) string {
		body := tc.loginBody(in.host, a, a.identity)
		return body[:len(body)-1] + `,"pad":"` +
			strings.Repeat("A", size-len(body)-9) + `"}`
	}
	for _, tc := range []struct {
		name string
		run  func(tc *testChannel)
		want websocket.StatusCode
	}{
		{"wrong signature", func(tc *testChannel) {
			tc.send(tc.loginBody(in.host, a, a.recovery))
		}, closeLoginFailed},
		{"signature not base64url", func(tc *testChannel) {
			tc.send(`{"address":"` + a.addr.String() + `","signature":"a+b/"}`)
		}, closeLoginFailed},
		{"other challenge", func(tc *testChannel) {
			tc.challenge[0] ^= 1
			tc.send(tc.loginBody(in.host, a, a.identity))
		}, closeLoginFailed},
		{"other host in signed bytes", func(tc *testChannel) {
			tc.send(tc.loginBody("other.example", a, a.identity))
		}, closeLoginFailed},
		{"no such account", func(tc *testChannel) {
			tc.send(tc.loginBody(in.host, unknown, unknown.identity))
		}, closeLoginFailed},
		{"account of another host", func(tc *testChannel) {
			tc.send(tc.loginBody(in.host, other, other.identity))
		}, closeLoginFailed},
		{"destroyed account", func(tc *testChannel) {
			tc.send(tc.loginBody(in.host, gone, gone.identity))
		}, closeLoginFailed},
		{"late login", func(tc *testChannel) {
			skew.Store(int64(11 * time.Second))
			defer skew.Store(0)
			tc.send(tc.loginBody(in.host, a, a.identity))
			if code := tc.closed(); code != closeLoginFailed {
				tc.t.Errorf("late login closed with %d", code)
			}
		}, 0},
		{"binary message", func(tc *testChannel) {
			login := tc.loginBody(in.host, a, a.identity)
			tc.write(websocket.MessageBinary, []byte(login))
		}, closeBadMessage},
		{"not JSON", func(tc *testChannel) { tc.send(`{"address":`) }, closeBadMessage},
		{"JSON array", func(tc *testChannel) { tc.send(`[]`) }, closeBadMessage},
		{"no signature", func(tc *testChannel) {
			tc.send(`{"address":"` + a.addr.String() + `"}`)
		}, closeBadMessage},
		{"signature not a string", func(tc *testChannel) {
			tc.send(`{"address":"` + a.addr.String() + `","signature":1}`)
		}, closeBadMessage},
		{"message after ready", func(tc *testChannel) {
			tc.login(in.host, a)
			tc.send(`{"folder":"inbox"}`)
		}, closeBadMessage},
		{"second login", func(tc *testChannel) {
			tc.login(in.host, a)
			tc.send(tc.loginBody(in.host, a, a.identity))
		}, closeBadMessage},
		{"login of 8193 bytes", func(tc *testChannel) {
			m := pad(tc, channelMessageMax+1)
			if len(m) != channelMessageMax+1 {
				tc.t.Fatalf("padded to %d", len(m))
			}
			tc.send(m)
		}, closeBadMessage},
		{"login of 8192 bytes", func(tc *testChannel) {
			m := pad(tc, channelMessageMax)
			if len(m) != channelMessageMax {
				tc.t.Fatalf("padded to %d", len(m))
			}
			tc.send(m)
			if r := tc.next(); r != `{"ready":true}` {
				tc.t.Errorf("8192 bytes: %q", r)
			}
			_ = tc.c.Close(websocket.StatusNormalClosure, "")
		}, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ch := in.openChannel(t)
			ch.t = t
			tc.run(ch)
			if tc.want == 0 {
				return
			}
			if code := ch.closed(); code != tc.want {
				t.Errorf("closed with %d, want %d", code, tc.want)
			}
		})
	}
}

// SPEC.md §9.6.
func TestChannelLoginTimeout(t *testing.T) {
	in := newInstanceWith(t, nil, func(s *Server) { s.loginWithin = 300 * time.Millisecond })
	ch := in.openChannel(t)
	start := time.Now()
	if code := ch.closed(); code != closeLoginFailed {
		t.Fatalf("closed with %d", code)
	}
	if d := time.Since(start); d > 3*time.Second {
		t.Fatalf("closed after %v", d)
	}
}

// SPEC.md §9.6.
func TestChannelLimit(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	idle := in.openChannel(t)
	var open []*testChannel
	for range config.DefaultNotifyChannels {
		ch := in.openChannel(t)
		ch.login(in.host, a)
		open = append(open, ch)
	}
	ninth := in.openChannel(t)
	ninth.send(ninth.loginBody(in.host, a, a.identity))
	if code := ninth.closed(); code != closeTooMany {
		t.Fatalf("9th channel closed with %d", code)
	}
	if m := idle.pingPong(); len(m) != 0 {
		t.Fatalf("idle channel got %q", m)
	}
	_ = open[0].c.Close(websocket.StatusNormalClosure, "")
	eventually(t, "the closed channel leaves", func() bool {
		in.srv.chans.mu.Lock()
		defer in.srv.chans.mu.Unlock()
		return len(in.srv.chans.byAddr[a.addr.String()]) < config.DefaultNotifyChannels
	})
	again := in.openChannel(t)
	again.login(in.host, a)
}

// SPEC.md §9.6.
func TestChannelPing(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	ch := in.openChannel(t)
	if m := ch.pingPong(); len(m) != 0 {
		t.Fatalf("before login: %q", m)
	}
	ch.login(in.host, a)
	if m := ch.pingPong(); len(m) != 0 {
		t.Fatalf("after login: %q", m)
	}
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	go func() { _, _, _ = ch.c.Read(ctx) }()
	if err := ch.c.Ping(ctx); err != nil {
		t.Fatalf("protocol ping: %v", err)
	}
}

func notes(t *testing.T, ch *testChannel, want int) map[string]int {
	t.Helper()
	got := map[string]int{}
	for n := 0; n < want; {
		for _, m := range ch.pingPong() {
			got[m]++
			n++
		}
	}
	if extra := ch.pingPong(); len(extra) != 0 {
		t.Fatalf("more notifications: %q", extra)
	}
	return got
}

// SPEC.md §9.6.
func TestChannelNotifiesFolder(t *testing.T) {
	in := newInstance(t, nil)
	salmon := newAccount(t, in.host, "")
	flat := newAccount(t, in.host, "")
	bystander := newAccount(t, in.host, "")
	for _, a := range []*account{salmon, flat, bystander} {
		in.mustRegister(t, a)
	}
	open := func(a *account) *testChannel {
		ch := in.openChannel(t)
		ch.login(in.host, a)
		return ch
	}
	salmonCh, flatCh, byCh := open(salmon), open(flat), open(bystander)
	flatCh2 := open(flat)

	raw, _ := seal(t, salmon, flat, "to flat")
	if ans := in.submit(t, salmon, raw); ans.status != http.StatusCreated {
		t.Fatalf("submit: %d %s", ans.status, ans.body)
	}
	for name, tc := range map[string]struct {
		ch   *testChannel
		want string
	}{
		"sender": {salmonCh, sentNote}, "recipient": {flatCh, inboxNote},
		"recipient again": {flatCh2, inboxNote},
	} {
		if got := notes(t, tc.ch, 1); got[tc.want] != 1 || len(got) != 1 {
			t.Errorf("%s: %v", name, got)
		}
	}

	raw, _ = seal(t, salmon, salmon, "to self")
	if ans := in.submit(t, salmon, raw); ans.status != http.StatusCreated {
		t.Fatalf("submit to self: %d %s", ans.status, ans.body)
	}
	if got := notes(t, salmonCh, 2); got[inboxNote] != 1 || got[sentNote] != 1 {
		t.Errorf("to self: %v", got)
	}
	for _, ch := range []*testChannel{flatCh, byCh} {
		if m := ch.pingPong(); len(m) != 0 {
			t.Errorf("other account got %q", m)
		}
	}
}

// SPEC.md §9.6.
func TestChannelNotifiesRelayedMail(t *testing.T) {
	p := newPeer(t)
	in := newInstance(t, func(c *config.Config) { c.DevAllowHosts = []string{p.host} })
	flat := newAccount(t, in.host, "")
	in.mustRegister(t, flat)
	remote := newAccount(t, p.host, "")
	p.addAccount(t, remote)
	ch := in.openChannel(t)
	ch.login(in.host, flat)
	raw, id := seal(t, remote, flat, "relayed")
	if ans := in.relay(t, raw, mint(t, shyake.MailChallenge(id))); ans.status != 201 {
		t.Fatalf("relay: %d %s", ans.status, ans.body)
	}
	if got := notes(t, ch, 1); got[inboxNote] != 1 || len(got) != 1 {
		t.Fatalf("relayed: %v", got)
	}
}

func replaceIdentity(t *testing.T, in *testInstance, a *account) {
	t.Helper()
	postReplacement(t, in, a)
}

func postReplacement(t *testing.T, in *testInstance, a *account) *shyake.SigningKey {
	t.Helper()
	newID, err := shyake.NewSigningKey()
	if err != nil {
		t.Fatal(err)
	}
	now := unixNow()
	end, err := shyake.SignEndorsement(newID, a.kem.PublicKey(), now-60, now+3600)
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
	target := "accounts/" + a.addr.String() + "/replacement"
	body := jsonBody(t, map[string]string{
		"statement":   shyake.EncodeBase64(raw),
		"endorsement": shyake.EncodeBase64(end.Marshal()),
	})
	ans := in.signed(t, http.MethodPost, target, a, shyake.KeyRecovery, "", body)
	if ans.status != http.StatusOK {
		t.Fatalf("replace: %d %s", ans.status, ans.body)
	}
	return newID
}

func destroyAccount(t *testing.T, in *testInstance, a *account) {
	t.Helper()
	target := "accounts/" + a.addr.String()
	ans := in.signed(t, http.MethodDelete, target, a, shyake.KeyRecovery, "", nil)
	if ans.status != http.StatusOK {
		t.Fatalf("destroy: %d %s", ans.status, ans.body)
	}
}

// SPEC.md §9.6.
func TestChannelClosedOnIdentityChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, in *testInstance, a *account)
	}{
		{"replace", replaceIdentity},
		{"destroy", destroyAccount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := newInstance(t, nil)
			a := newAccount(t, in.host, "")
			b := newAccount(t, in.host, "")
			in.mustRegister(t, a)
			in.mustRegister(t, b)
			var mine []*testChannel
			for range 3 {
				ch := in.openChannel(t)
				ch.t = t
				ch.login(in.host, a)
				mine = append(mine, ch)
			}
			theirs := in.openChannel(t)
			theirs.t = t
			theirs.login(in.host, b)
			tc.change(t, in, a)
			for i, ch := range mine {
				if code := ch.closed(); code != closeReplaced {
					t.Errorf("channel %d closed with %d", i, code)
				}
			}
			if m := theirs.pingPong(); len(m) != 0 {
				t.Errorf("other account got %q", m)
			}
		})
	}
}

// SPEC.md §9.6.
func TestChannelSlowClient(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	b := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	in.mustRegister(t, b)
	stuck := newChannel()
	code, joined := in.srv.chans.joinIfStillCurrent(
		stuck, in.st, b.addr.String(), b.identity.PublicKey(),
	)
	if !joined {
		t.Fatal(code)
	}
	unread := in.openChannel(t)
	unread.login(in.host, b)
	reader := in.openChannel(t)
	reader.login(in.host, b)
	for i := range 20 {
		raw, _ := seal(t, a, b, "slow")
		start := time.Now()
		if ans := in.submit(t, a, raw); ans.status != http.StatusCreated {
			t.Fatalf("submit %d: %d %s", i, ans.status, ans.body)
		}
		if d := time.Since(start); d > 2*time.Second {
			t.Fatalf("submit %d took %v", i, d)
		}
		if got := notes(t, reader, 1); got[inboxNote] != 1 {
			t.Fatalf("reader after %d: %v", i, got)
		}
	}
	if len(stuck.wake) != 1 || stuck.pending.Load() != pendingInbox {
		t.Fatalf("stuck: %d wake, pending %b", len(stuck.wake), stuck.pending.Load())
	}
}

// SPEC.md §9.6.
func TestChannelNoNoteForRefusedDelivery(t *testing.T) {
	in := newInstance(t, func(c *config.Config) { c.MaxMailboxBytes = 1 })
	a := newAccount(t, in.host, "")
	b := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	in.mustRegister(t, b)
	chA, chB := in.openChannel(t), in.openChannel(t)
	chA.login(in.host, a)
	chB.login(in.host, b)
	raw, _ := seal(t, a, b, "too big")
	if ans := in.submit(t, a, raw); ans.code() != "mailbox_full" {
		t.Fatalf("submit: %d %s", ans.status, ans.body)
	}
	for _, ch := range []*testChannel{chA, chB} {
		if m := ch.pingPong(); len(m) != 0 {
			t.Errorf("got %q", m)
		}
	}
}

// SPEC.md §9.6, §9.1, §13.4.
func TestChannelOpening(t *testing.T) {
	in := newInstance(t, func(c *config.Config) { c.ClientIPHeader = "X-Real-IP" })
	var d struct {
		Notify *bool `json:"notify"`
	}
	desc := in.do(t, http.MethodGet, "instance", nil, nil).body
	if err := json.Unmarshal(desc, &d); err != nil || d.Notify == nil || !*d.Notify {
		t.Fatalf("descriptor notify: %v", d.Notify)
	}
	if ans := in.do(t, http.MethodGet, "notify", nil, nil); ans.code() != "bad_request" {
		t.Errorf("plain GET: %d %s", ans.status, ans.body)
	}
	for _, target := range []string{"notify?x=1", "notify?", "notify/"} {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_, resp, err := websocket.Dial(ctx, "ws://"+in.host+"/_shyake/v1/"+target, nil)
		cancel()
		if err == nil || resp == nil || resp.StatusCode != http.StatusBadRequest {
			t.Errorf("%s: %v", target, err)
		}
		if resp != nil {
			_ = resp.Body.Close()
		}
	}
	h := http.Header{"Origin": {"https://elsewhere.example"}}
	c, err := in.dialChannel(t, h)
	if err != nil {
		t.Fatalf("cross-origin channel: %v", err)
	}
	_ = c.CloseNow()

	in.srv.limit = newLimiter(2)
	h = http.Header{"X-Real-IP": {"192.0.2.7"}}
	for i := range 3 {
		c, err := in.dialChannel(t, h)
		if i < 2 && err != nil {
			t.Fatalf("channel %d: %v", i, err)
		}
		if i == 2 && (err == nil || !strings.Contains(err.Error(), "429")) {
			t.Fatalf("third channel: %v", err)
		}
		if c != nil {
			_ = c.CloseNow()
		}
	}
}

// SPEC.md §9.6.
func TestChannelOff(t *testing.T) {
	in := newInstance(t, func(c *config.Config) { c.Notify = "off" })
	if b := in.do(t, http.MethodGet, "instance", nil, nil).body; strings.Contains(
		string(b), "notify",
	) {
		t.Fatalf("descriptor: %s", b)
	}
	_, err := in.dialChannel(t, nil)
	if err == nil || !strings.Contains(err.Error(), "400") {
		t.Fatalf("dial: %v", err)
	}
}

func channelGoroutines() int {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	n := 0
	for g := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(g, "server.(*Server).openChannel") ||
			strings.Contains(g, "server.(*channelLoop)") {
			n++
		}
	}
	return n
}

func TestChannelShutdown(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	var chs []*testChannel
	for i := range 5 {
		ch := in.openChannel(t)
		if i < 3 {
			ch.login(in.host, a)
		}
		chs = append(chs, ch)
	}
	if n := channelGoroutines(); n != 2*len(chs) {
		t.Fatalf("%d channel goroutines for %d channels", n, len(chs))
	}
	var wg sync.WaitGroup
	for _, ch := range chs {
		wg.Go(func() {
			if code := ch.closed(); code != websocket.StatusGoingAway {
				t.Errorf("closed with %d", code)
			}
		})
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := in.srv.Shutdown(ctx); err != nil {
		t.Fatal(err)
	}
	wg.Wait()
	if n := channelGoroutines(); n != 0 {
		t.Fatalf("%d channel goroutines after Shutdown", n)
	}
	if _, err := in.dialChannel(t, nil); err == nil {
		t.Fatal("a channel opened after Shutdown")
	}
	in.srv.chans.mu.Lock()
	defer in.srv.chans.mu.Unlock()
	if len(in.srv.chans.byAddr) != 0 {
		t.Fatalf("%d accounts still have channels", len(in.srv.chans.byAddr))
	}
}

// SPEC.md §9.6.
func TestChannelJoinNeedsCurrentIdentity(t *testing.T) {
	in := newInstance(t, nil)
	a := newAccount(t, in.host, "")
	b := newAccount(t, in.host, "")
	in.mustRegister(t, a)
	in.mustRegister(t, b)
	join := func(at, signer *account) (websocket.StatusCode, bool) {
		return in.srv.chans.joinIfStillCurrent(
			newChannel(), in.st, at.addr.String(), signer.identity.PublicKey(),
		)
	}
	refused := func(what string, at, signer *account) {
		t.Helper()
		if code, joined := join(at, signer); joined || code != closeLoginFailed {
			t.Fatalf("%s: joined %v, code %d", what, joined, code)
		}
	}
	if code, joined := join(a, a); !joined {
		t.Fatalf("current key refused with %d", code)
	}
	refused("another key", a, b)
	replaceIdentity(t, in, a)
	refused("replaced key", a, a)
	destroyAccount(t, in, b)
	refused("destroyed account", b, b)
	refused("no account", newAccount(t, in.host, ""), b)
}

func blockedInJoin() bool {
	buf := make([]byte, 1<<20)
	buf = buf[:runtime.Stack(buf, true)]
	for g := range strings.SplitSeq(string(buf), "\n\n") {
		if strings.Contains(g, "sync.(*Mutex).Lock") &&
			strings.Contains(g, "server.(*channels).joinIfStillCurrent") {
			return true
		}
	}
	return false
}

// SPEC.md §9.6.
func TestChannelJoinRacesIdentityChange(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(t *testing.T, in *testInstance, a *account)
	}{
		{"replace", replaceIdentity},
		{"destroy", destroyAccount},
	} {
		t.Run(tc.name, func(t *testing.T) {
			in := newInstance(t, nil)
			a := newAccount(t, in.host, "")
			in.mustRegister(t, a)
			key := a.identity.PublicKey()
			chans := in.srv.chans
			joined := make(chan bool, 1)
			chans.mu.Lock()
			go func() {
				_, ok := chans.joinIfStillCurrent(
					newChannel(), in.st, a.addr.String(), key,
				)
				joined <- ok
			}()
			eventually(t, "the join waits for the lock", blockedInJoin)
			var wg sync.WaitGroup
			wg.Go(func() { tc.change(t, in, a) })
			eventually(t, "the change commits", func() bool {
				acc, err := in.st.Account(a.addr.String())
				return err == nil && !bytes.Equal(acc.IdentityKey, key[:])
			})
			chans.mu.Unlock()
			if <-joined {
				t.Error("a channel joined with a key that is no longer current")
			}
			wg.Wait()
		})
	}
}

// SPEC.md §9.6, §10.4.
func TestChannelNoNoteForHeldMail(t *testing.T) {
	p := newPeer(t)
	in := newInstance(t, func(c *config.Config) { c.DevAllowHosts = []string{p.host} })
	flat := newAccount(t, in.host, "")
	in.mustRegister(t, flat)
	remote := newAccount(t, p.host, "")
	p.addAccount(t, remote)
	raw, id := seal(t, remote, flat, "relayed twice")
	pow := mint(t, shyake.MailChallenge(id))
	if ans := in.relay(t, raw, pow); ans.status != http.StatusCreated {
		t.Fatalf("relay: %d %s", ans.status, ans.body)
	}
	ch := in.openChannel(t)
	ch.login(in.host, flat)
	if ans := in.relay(t, raw, pow); ans.status != http.StatusCreated {
		t.Fatalf("second relay: %d %s", ans.status, ans.body)
	}
	if m := ch.pingPong(); len(m) != 0 {
		t.Fatalf("a mail held already notified %q", m)
	}
}

func TestChannelNoCompression(t *testing.T) {
	in := newInstance(t, nil)
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, resp, err := websocket.Dial(
		ctx, "ws://"+in.host+"/_shyake/v1/notify",
		&websocket.DialOptions{CompressionMode: websocket.CompressionContextTakeover},
	)
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = c.CloseNow() }()
	if ext := resp.Header.Get("Sec-WebSocket-Extensions"); ext != "" {
		t.Fatalf("extensions %q", ext)
	}
}

// SPEC.md §9.6, RFC 6455 §4.4.
func TestChannelHandshake(t *testing.T) {
	in := newInstance(t, nil)
	key := base64.StdEncoding.EncodeToString(make([]byte, 16))
	short := base64.StdEncoding.EncodeToString(make([]byte, 15))
	upgrade := func(edit func(h http.Header)) http.Header {
		h := http.Header{
			"Connection":            {"Upgrade"},
			"Upgrade":               {"websocket"},
			"Sec-Websocket-Key":     {key},
			"Sec-Websocket-Version": {"13"},
		}
		if edit != nil {
			edit(h)
		}
		return h
	}
	cases := []struct {
		name    string
		header  http.Header
		status  int
		version string
	}{
		{"upgrade", upgrade(nil), http.StatusSwitchingProtocols, ""},
		{"token list and case", upgrade(func(h http.Header) {
			h.Set("Connection", "keep-alive, Upgrade")
			h.Set("Upgrade", "WebSocket")
		}), http.StatusSwitchingProtocols, ""},
		{"split connection", upgrade(func(h http.Header) {
			h["Connection"] = []string{"keep-alive", "UPGRADE"}
		}), http.StatusSwitchingProtocols, ""},
		{"two upgrade headers", upgrade(func(h http.Header) {
			h["Upgrade"] = []string{"h2c", "websocket"}
		}), http.StatusBadRequest, ""},
		{"upgrade token list", upgrade(func(h http.Header) {
			h.Set("Upgrade", "h2c, websocket")
		}), http.StatusBadRequest, ""},
		{"kelvin sign in upgrade", upgrade(func(h http.Header) {
			h.Set("Upgrade", "websoc\u212Aet")
		}), http.StatusBadRequest, ""},
		{"long s in upgrade", upgrade(func(h http.Header) {
			h.Set("Upgrade", "web\u017Focket")
		}), http.StatusBadRequest, ""},
		{"kelvin sign in connection", upgrade(func(h http.Header) {
			h.Set("Connection", "\u212Aeep-alive")
		}), http.StatusBadRequest, ""},
		{"long s in connection", upgrade(func(h http.Header) {
			h.Set("Connection", "clo\u017Fe")
		}), http.StatusBadRequest, ""},
		{"versions 13 and 8", upgrade(func(h http.Header) {
			h.Add("Sec-WebSocket-Version", "8")
		}), http.StatusBadRequest, "13"},
		{"two versions 13", upgrade(func(h http.Header) {
			h.Add("Sec-WebSocket-Version", "13")
		}), http.StatusBadRequest, ""},
		{"version 8", upgrade(func(h http.Header) {
			h.Set("Sec-WebSocket-Version", "8")
		}), http.StatusBadRequest, "13"},
		{"version 8 and no upgrade", upgrade(func(h http.Header) {
			h.Set("Sec-WebSocket-Version", "8")
			h.Del("Upgrade")
		}), http.StatusBadRequest, "13"},
		{"no version", upgrade(func(h http.Header) {
			h.Del("Sec-WebSocket-Version")
		}), http.StatusBadRequest, ""},
		{"no upgrade", upgrade(func(h http.Header) {
			h.Del("Upgrade")
		}), http.StatusBadRequest, ""},
		{"upgrade token missing", upgrade(func(h http.Header) {
			h.Set("Upgrade", "websocket2")
		}), http.StatusBadRequest, ""},
		{"no connection token", upgrade(func(h http.Header) {
			h.Set("Connection", "keep-alive")
		}), http.StatusBadRequest, ""},
		{"key of 15 bytes", upgrade(func(h http.Header) {
			h.Set("Sec-WebSocket-Key", short)
		}), http.StatusBadRequest, ""},
		{"key not base64", upgrade(func(h http.Header) {
			h.Set("Sec-WebSocket-Key", "!"+key[1:])
		}), http.StatusBadRequest, ""},
		{"two keys", upgrade(func(h http.Header) {
			h.Add("Sec-WebSocket-Key", key)
		}), http.StatusBadRequest, ""},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			url := "http://" + in.host + "/_shyake/v1/notify"
			req, err := http.NewRequest(http.MethodGet, url, nil)
			if err != nil {
				t.Fatal(err)
			}
			req.Header = tc.header
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				t.Fatal(err)
			}
			var body []byte
			if resp.StatusCode != http.StatusSwitchingProtocols {
				body, _ = io.ReadAll(io.LimitReader(resp.Body, 1024))
			}
			_ = resp.Body.Close()
			if resp.StatusCode != tc.status {
				t.Fatalf("status %d, want %d: %s", resp.StatusCode, tc.status, body)
			}
			if tc.status == http.StatusBadRequest &&
				!strings.Contains(string(body), `"bad_request"`) {
				t.Errorf("body %s", body)
			}
			if v := resp.Header.Get("Sec-WebSocket-Version"); v != tc.version {
				t.Errorf("Sec-WebSocket-Version %q, want %q", v, tc.version)
			}
		})
	}
}

// SPEC.md §9.6.
func TestHeaderTokenASCIIFold(t *testing.T) {
	cases := []struct {
		value, token string
		want         bool
	}{
		{"Keep-Alive, Upgrade", "keep-alive", true},
		{"\u212Aeep-alive, Upgrade", "keep-alive", false},
		{"Upgrade, clo\u017Fe", "close", false},
		{"UPGRADE", "upgrade", true},
	}
	for _, tc := range cases {
		h := http.Header{"Connection": {tc.value}}
		if got := headerToken(h, "Connection", tc.token); got != tc.want {
			t.Errorf("headerToken(%q, %q) = %v", tc.value, tc.token, got)
		}
	}
}
