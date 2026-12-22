package server

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/coder/websocket"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/store"
)

// Notification channel limits and closing codes (SPEC.md §9.6).
const (
	channelMessageMax   = 8192
	channelLoginWithin  = 10 * time.Second
	channelWriteTimeout = 10 * time.Second

	closeBadMessage  websocket.StatusCode = 4000
	closeLoginFailed websocket.StatusCode = 4001
	closeReplaced    websocket.StatusCode = 4002
	closeTooMany     websocket.StatusCode = 4003
)

const (
	pendingInbox uint32 = 1 << iota
	pendingSent
)

// channel is one open notification channel. pending holds the folders that
// got entries since the channel last wrote, and wake tells its goroutine
// that pending changed. kick carries the code that ends the channel.
type channel struct {
	pending atomic.Uint32
	wake    chan struct{}
	kick    chan websocket.StatusCode
}

func newChannel() *channel {
	return &channel{wake: make(chan struct{}, 1), kick: make(chan websocket.StatusCode, 1)}
}

// channels are the open notification channels of the instance.
type channels struct {
	mu       sync.Mutex
	byAddr   map[string]map[*channel]struct{}
	perAddr  int
	closed   bool
	shutdown chan struct{}
	running  sync.WaitGroup
}

func newChannels(perAddr int) *channels {
	return &channels{
		byAddr:   map[string]map[*channel]struct{}{},
		perAddr:  perAddr,
		shutdown: make(chan struct{}),
	}
}

// start counts a channel that is about to run. It reports false once the
// server is shutting down.
func (cs *channels) start() bool {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if cs.closed {
		return false
	}
	cs.running.Add(1)
	return true
}

// login adds ch to the channels of addr once current reports that the
// account still has the key the login verified with. It returns the code
// that closes the channel instead, or 0.
func (cs *channels) login(ch *channel, addr string, current func() bool) websocket.StatusCode {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if !current() {
		return closeLoginFailed
	}
	set := cs.byAddr[addr]
	if len(set) >= cs.perAddr {
		return closeTooMany
	}
	if set == nil {
		set = map[*channel]struct{}{}
		cs.byAddr[addr] = set
	}
	set[ch] = struct{}{}
	return 0
}

func (cs *channels) leave(ch *channel, addr string) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	if set := cs.byAddr[addr]; set != nil {
		delete(set, ch)
		if len(set) == 0 {
			delete(cs.byAddr, addr)
		}
	}
}

func (cs *channels) notify(addr, folder string) {
	bit := pendingSent
	if folder == store.FolderInbox {
		bit = pendingInbox
	}
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for ch := range cs.byAddr[addr] {
		ch.pending.Or(bit)
		select {
		case ch.wake <- struct{}{}:
		default:
		}
	}
}

// closeAccount ends every channel of addr with code (SPEC.md §9.6).
func (cs *channels) closeAccount(addr string, code websocket.StatusCode) {
	cs.mu.Lock()
	defer cs.mu.Unlock()
	for ch := range cs.byAddr[addr] {
		select {
		case ch.kick <- code:
		default:
		}
	}
	delete(cs.byAddr, addr)
}

// Shutdown closes every notification channel and waits until their
// goroutines have ended, or until ctx ends.
func (s *Server) Shutdown(ctx context.Context) error {
	s.chans.mu.Lock()
	if !s.chans.closed {
		s.chans.closed = true
		close(s.chans.shutdown)
	}
	s.chans.mu.Unlock()
	done := make(chan struct{})
	go func() {
		s.chans.running.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

// newEntry tells the waiting GET mail requests and the notification
// channels of addr that its folder got an entry. It runs after the store
// commits the entry.
func (s *Server) newEntry(addr, folder string) {
	s.waiters.notify(addr, folder)
	s.chans.notify(addr, folder)
}

// identityChanged ends the notification channels of addr once its identity
// was replaced or the account destroyed (SPEC.md §9.6).
func (s *Server) identityChanged(addr string) {
	s.chans.closeAccount(addr, closeReplaced)
}

// isUpgrade is the WebSocket upgrade test of SPEC.md §9.6. Every request that
// websocket.Accept would refuse fails it, so none gets Accept's own answer.
func isUpgrade(r *http.Request) bool {
	if r.ProtoMajor != 1 || r.ProtoMinor < 1 ||
		!headerToken(r.Header, "Connection", "upgrade") {
		return false
	}
	up := r.Header.Values("Upgrade")
	if len(up) != 1 || !asciiFold(strings.Trim(up[0], " \t"), "websocket") {
		return false
	}
	ver := r.Header.Values("Sec-WebSocket-Version")
	if len(ver) != 1 || ver[0] != "13" {
		return false
	}
	keys := r.Header.Values("Sec-WebSocket-Key")
	if len(keys) != 1 {
		return false
	}
	k, err := base64.StdEncoding.DecodeString(strings.Trim(keys[0], " \t"))
	return err == nil && len(k) == 16
}

func headerToken(h http.Header, name, token string) bool {
	for _, v := range h.Values(name) {
		for t := range strings.SplitSeq(v, ",") {
			if asciiFold(strings.Trim(t, " \t"), token) {
				return true
			}
		}
	}
	return false
}

// asciiFold compares without regard to ASCII case only, as SPEC.md §9.6
// asks. strings.EqualFold also folds U+212A to k and U+017F to s.
func asciiFold(a, b string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range len(a) {
		if lowerASCII(a[i]) != lowerASCII(b[i]) {
			return false
		}
	}
	return true
}

func lowerASCII(c byte) byte {
	if 'A' <= c && c <= 'Z' {
		return c + 'a' - 'A'
	}
	return c
}

// otherVersion reports a Sec-WebSocket-Version other than 13, which gets
// the version header with its 400 (SPEC.md §9.6, RFC 6455 §4.4).
func otherVersion(h http.Header) bool {
	for _, v := range h.Values("Sec-WebSocket-Version") {
		if v != "13" {
			return true
		}
	}
	return false
}

// openChannel is GET notify (SPEC.md §9.6). It returns the status for the
// log once the channel ends.
func (s *Server) openChannel(w http.ResponseWriter, r *http.Request) int {
	if !isUpgrade(r) {
		if otherVersion(r.Header) {
			w.Header().Set("Sec-WebSocket-Version", "13")
		}
		return s.writeError(w, badRequest("The request is not a WebSocket upgrade."))
	}
	if !s.chans.start() {
		return s.writeError(w, errInternal)
	}
	defer s.chans.running.Done()
	rc := http.NewResponseController(w)
	_ = rc.SetReadDeadline(time.Time{})
	_ = rc.SetWriteDeadline(time.Time{})
	// SPEC.md §9.6 forbids refusing a channel for its Origin, which
	// coder/websocket v1.8.16 checks unless InsecureSkipVerify is set.
	conn, err := websocket.Accept(w, r, &websocket.AcceptOptions{
		InsecureSkipVerify: true,
		CompressionMode:    websocket.CompressionDisabled,
	})
	if err != nil {
		return http.StatusInternalServerError
	}
	conn.SetReadLimit(channelMessageMax + 1)
	ctx, cancel := context.WithCancel(context.WithoutCancel(r.Context()))
	defer cancel()
	cl := &channelLoop{
		s:      s,
		conn:   conn,
		ch:     newChannel(),
		opened: s.clock(),
		msgs:   make(chan channelMessage),
	}
	readDone := make(chan struct{})
	go func() {
		defer close(readDone)
		cl.read(ctx)
	}()
	code := cl.run(ctx)
	if cl.addr != "" {
		s.chans.leave(cl.ch, cl.addr)
	}
	if code != 0 {
		_ = conn.Close(code, "")
	}
	_ = conn.CloseNow()
	cancel()
	<-readDone
	return http.StatusSwitchingProtocols
}

type channelMessage struct {
	typ     websocket.MessageType
	data    []byte
	tooLong bool
	err     error
}

type channelLoop struct {
	s         *Server
	conn      *websocket.Conn
	ch        *channel
	opened    time.Time
	challenge [shyake.NotifyChallengeSize]byte
	addr      string
	msgs      chan channelMessage
}

// read passes each message of the client to run. It reads at most one byte
// more than SPEC.md §9.6 allows, so that run closes a longer message with
// 4000 before coder/websocket's own read limit closes it with 1009.
func (cl *channelLoop) read(ctx context.Context) {
	for {
		var m channelMessage
		typ, rd, err := cl.conn.Reader(ctx)
		if err == nil {
			m.typ = typ
			m.data, err = io.ReadAll(io.LimitReader(rd, channelMessageMax+1))
			m.tooLong = len(m.data) > channelMessageMax
		}
		m.err = err
		select {
		case cl.msgs <- m:
		case <-ctx.Done():
			return
		}
		if err != nil || m.tooLong {
			return
		}
	}
}

// run serves the channel until it ends, and returns the code to close it
// with, or 0 when the connection is already gone.
func (cl *channelLoop) run(ctx context.Context) websocket.StatusCode {
	if _, err := rand.Read(cl.challenge[:]); err != nil {
		return websocket.StatusInternalError
	}
	if !cl.send(ctx, map[string]string{"challenge": shyake.EncodeBase64(cl.challenge[:])}) {
		return 0
	}
	deadline := time.NewTimer(cl.s.loginWithin)
	defer deadline.Stop()
	for {
		select {
		case m := <-cl.msgs:
			if code := cl.receive(ctx, m); code != 0 || m.err != nil {
				return code
			}
		case <-deadline.C:
			if cl.addr == "" {
				return closeLoginFailed
			}
		case <-cl.ch.wake:
			if !cl.flush(ctx) {
				return 0
			}
		case code := <-cl.ch.kick:
			return code
		case <-cl.s.chans.shutdown:
			return websocket.StatusGoingAway
		}
	}
}

// receive handles one message of the client and returns the code that
// closes the channel, or 0 to go on.
func (cl *channelLoop) receive(ctx context.Context, m channelMessage) websocket.StatusCode {
	switch {
	case m.err != nil:
		return 0
	case m.typ != websocket.MessageText || m.tooLong:
		return closeBadMessage
	case string(m.data) == "ping":
		cl.write(ctx, []byte("pong"))
		return 0
	case cl.addr != "":
		return closeBadMessage
	}
	return cl.login(ctx, m.data)
}

// login checks a login (SPEC.md §9.6) and answers ready.
func (cl *channelLoop) login(ctx context.Context, data []byte) websocket.StatusCode {
	o, err := shyake.ParseJSONObject(data)
	if err != nil {
		return closeBadMessage
	}
	addrText, err := o.String("address")
	if err != nil {
		return closeBadMessage
	}
	sigText, err := o.String("signature")
	if err != nil {
		return closeBadMessage
	}
	if cl.s.clock().Sub(cl.opened) > cl.s.loginWithin {
		return closeLoginFailed
	}
	addr, err := shyake.ParseAddress(addrText)
	if err != nil || addr.Host() != cl.s.host {
		return closeLoginFailed
	}
	sig, err := shyake.DecodeBase64(sigText)
	if err != nil {
		return closeLoginFailed
	}
	a, err := cl.s.st.Account(addr.String())
	switch {
	case errors.Is(err, store.ErrAccountNotFound):
		return closeLoginFailed
	case err != nil:
		cl.s.log.Error("internal error", "route", routeNotify.pattern, "error", err.Error())
		return websocket.StatusInternalError
	case a.Destroyed:
		return closeLoginFailed
	}
	var pub shyake.DSAPublicKey
	copy(pub[:], a.IdentityKey)
	n := &shyake.NotifyLogin{Host: cl.s.host, Address: addr, Challenge: cl.challenge}
	if shyake.VerifyNotifyLogin(pub, n, sig) != nil {
		return closeLoginFailed
	}
	code := cl.s.chans.login(cl.ch, addr.String(), func() bool {
		return cl.s.stillCurrent(addr.String(), a.IdentityKey)
	})
	if code != 0 {
		return code
	}
	cl.addr = addr.String()
	cl.send(ctx, map[string]bool{"ready": true})
	return 0
}

// stillCurrent reports whether addr is an account that is not destroyed and
// still has the identity key a login verified with. A replacement or a
// destruction that commits after the check closes the channel with 4002.
func (s *Server) stillCurrent(addr string, identity []byte) bool {
	a, err := s.st.Account(addr)
	return err == nil && !a.Destroyed && bytes.Equal(a.IdentityKey, identity)
}

// flush writes one notification for each folder that got entries since the
// last one (SPEC.md §9.6: one message may stand for several entries).
func (cl *channelLoop) flush(ctx context.Context) bool {
	bits := cl.ch.pending.Swap(0)
	if bits&pendingInbox != 0 && !cl.send(ctx, map[string]string{"folder": store.FolderInbox}) {
		return false
	}
	if bits&pendingSent != 0 && !cl.send(ctx, map[string]string{"folder": store.FolderSent}) {
		return false
	}
	return true
}

func (cl *channelLoop) send(ctx context.Context, v any) bool {
	b, err := json.Marshal(v)
	return err == nil && cl.write(ctx, b)
}

// write sends a text message. A client that does not take it within
// channelWriteTimeout loses the connection, and its read then fails.
func (cl *channelLoop) write(ctx context.Context, b []byte) bool {
	wctx, cancel := context.WithTimeout(ctx, channelWriteTimeout)
	defer cancel()
	return cl.conn.Write(wctx, websocket.MessageText, b) == nil
}
