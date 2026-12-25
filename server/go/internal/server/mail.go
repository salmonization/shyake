package server

import (
	"context"
	"encoding/json"
	"net/http"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/store"
)

type mailIDAnswer struct {
	MailID string `json:"mail_id"`
}

// SPEC.md §10.1, §10.2, §10.3.
func (s *Server) submit(q *request) (*reply, error) {
	o, err := s.object(q)
	if err != nil {
		return nil, err
	}
	raw, err := binary(o, "envelope")
	if err != nil {
		return nil, err
	}
	if len(raw) > s.cfg.MaxEnvelopeSize {
		return nil, errTooLarge
	}
	id := shyake.MailIDOf(raw)
	nonce, err := s.checkPow(shyake.MailChallenge(id), powHeader(q))
	if err != nil {
		return nil, err
	}
	p, err := s.authenticate(q, shyake.KeyIdentity, nil)
	if err != nil {
		return nil, err
	}
	env, err := shyake.ParseEnvelope(raw)
	if err != nil {
		return nil, malformed("The envelope does not decode.")
	}
	h := env.Header
	if h.Sender != p.addr {
		return nil, malformed("The envelope's sender is not the account.")
	}
	if !inWindow(h.CreatedAt, q.now) {
		return nil, timeOutOfWindow(
			"created_at is more than 300 seconds from the instance's clock.",
		)
	}
	verified, err := env.Verify(p.keys.Identity())
	if err != nil {
		return nil, malformed("The envelope signature does not verify.")
	}
	e, err := store.NewEnvelope(verified)
	if err != nil {
		return nil, err
	}
	if h.Recipient.Host() != s.host {
		return s.relayOut(q, e, p.keys, nonce)
	}
	answer := mailIDAnswer{id.String()}
	added, err := s.st.DeliverLocal(e, p.keys, s.cfg.MaxMailboxBytes, q.now)
	if err != nil {
		return nil, storeError(err)
	}
	if len(added) == 0 {
		return ok(answer)
	}
	s.newEntries(added)
	return &reply{status: http.StatusCreated, body: answer}, nil
}

var errTooLarge = fail(
	http.StatusRequestEntityTooLarge, "envelope_too_large",
	"The envelope is larger than max_envelope_size.",
)

type listAnswer struct {
	Entries []listEntry `json:"entries"`
	Cursor  string      `json:"cursor"`
}

type listEntry struct {
	MailID     string `json:"mail_id"`
	Sender     string `json:"sender"`
	Recipient  string `json:"recipient"`
	CreatedAt  uint64 `json:"created_at"`
	ReceivedAt uint64 `json:"received_at"`
	Size       int64  `json:"size"`
}

type listQuery struct {
	folder      string
	after       string
	hasAfter    bool
	limit, wait int
}

// SPEC.md §9.1, §9.5.8.
func listParams(query map[string]string) (*listQuery, error) {
	l := &listQuery{folder: query["folder"], limit: 100}
	if l.folder != store.FolderInbox && l.folder != store.FolderSent {
		return nil, badRequest("folder is inbox or sent.")
	}
	if v, found := query["limit"]; found {
		n, valid := parseDecimal(v)
		if !valid || n < 1 || n > 500 {
			return nil, badRequest("limit is 1 to 500.")
		}
		l.limit = int(n)
	}
	if v, found := query["wait"]; found {
		n, valid := parseDecimal(v)
		if !valid || n > 30 {
			return nil, badRequest("wait is 0 to 30.")
		}
		l.wait = int(n)
	}
	l.after, l.hasAfter = query["after"]
	if l.hasAfter && !cursorForm(l.after) {
		return nil, badRequest("after is not a cursor.")
	}
	return l, nil
}

// SPEC.md §9.5.8.
func cursorForm(c string) bool {
	if c == "" || len(c) > 128 {
		return false
	}
	for i := 0; i < len(c); i++ {
		switch ch := c[i]; {
		case ch >= 'A' && ch <= 'Z', ch >= 'a' && ch <= 'z', ch >= '0' && ch <= '9':
		case ch == '.', ch == '_', ch == '~', ch == '-':
		default:
			return false
		}
	}
	return true
}

// SPEC.md §9.5.8.
func makeCursor(key []byte, pos uint64) string {
	return shyake.EncodeBase64(key) + "." + strconv.FormatUint(pos, 10)
}

// SPEC.md §9.5.8, §16.3.
func parseCursor(c string, key []byte) (uint64, bool) {
	k, pos, found := strings.Cut(c, ".")
	if !found || k != shyake.EncodeBase64(key) {
		return 0, false
	}
	return parseDecimal(pos)
}

// SPEC.md §9.5.8.
func (s *Server) list(q *request) (*reply, error) {
	l, err := listParams(q.query)
	if err != nil {
		return nil, err
	}
	p, err := s.authenticate(q, shyake.KeyIdentity, nil)
	if err != nil {
		return nil, err
	}
	var after uint64
	if l.hasAfter {
		var issued bool
		if after, issued = parseCursor(l.after, s.st.CursorKey()); !issued {
			return nil, badRequest("after is not a cursor of this instance.")
		}
	}
	addr := p.addr.String()
	var entries []store.Entry
	var cursor uint64
	read := func() (bool, error) {
		var err error
		entries, cursor, err = s.st.List(addr, l.folder, after, l.hasAfter, l.limit)
		return len(entries) > 0, err
	}
	if l.wait == 0 {
		_, err = read()
	} else {
		timeout := time.Duration(l.wait) * time.Second
		err = s.waiters.readUntil(q.r.Context(), timeout, mailbox{addr, l.folder}, read)
	}
	if err != nil {
		return nil, storeError(err)
	}
	return ok(s.makeList(entries, cursor))
}

func (s *Server) makeList(entries []store.Entry, cursor uint64) listAnswer {
	ans := listAnswer{
		Entries: make([]listEntry, 0, len(entries)),
		Cursor:  makeCursor(s.st.CursorKey(), cursor),
	}
	for _, e := range entries {
		ans.Entries = append(ans.Entries, listEntry{
			MailID:     shyake.EncodeHex(e.MailID),
			Sender:     e.Sender,
			Recipient:  e.Recipient,
			CreatedAt:  e.CreatedAt,
			ReceivedAt: e.ReceivedAt,
			Size:       e.Size,
		})
	}
	return ans
}

type fetchAnswer struct {
	Envelope   string   `json:"envelope"`
	Folders    []string `json:"folders"`
	ReceivedAt uint64   `json:"received_at"`
}

// SPEC.md §9.5.9.
func (s *Server) fetch(q *request) (*reply, error) {
	id, err := shyake.ParseMailID(q.segs[1])
	if err != nil {
		return nil, badRequest("The Mail ID is not 64 lowercase hex digits.")
	}
	p, err := s.authenticate(q, shyake.KeyIdentity, nil)
	if err != nil {
		return nil, err
	}
	raw, folders, receivedAt, err := s.st.Get(p.addr.String(), id[:])
	if err != nil {
		return nil, storeError(err)
	}
	return ok(fetchAnswer{shyake.EncodeBase64(raw), folders, receivedAt})
}

type burnAnswer struct {
	Relay string `json:"relay"`
}

// SPEC.md §11.1.
func (s *Server) burn(q *request) (*reply, error) {
	o, err := s.object(q)
	if err != nil {
		return nil, err
	}
	raw, err := binary(o, "statement")
	if err != nil {
		return nil, err
	}
	p, err := s.authenticate(q, shyake.KeyIdentity, nil)
	if err != nil {
		return nil, err
	}
	st, err := shyake.ParseBurnStatement(raw)
	if err != nil {
		return nil, malformed("The Burn Statement does not decode.")
	}
	if st.Actor != p.addr {
		return nil, malformed("The statement's actor is not the account.")
	}
	if st.Verify(p.keys.Identity()) != nil {
		return nil, malformed(
			"The statement does not verify with the actor's identity key.",
		)
	}
	rec, err := s.st.Burn(st.MailID[:], p.keys, raw, q.now)
	if err != nil {
		return nil, storeError(err)
	}
	other, err := rec.OtherHost(p.addr.String())
	if err != nil {
		return nil, err
	}
	if other == s.host {
		return ok(burnAnswer{"none"})
	}
	if !s.relayBurnOut(q, other, raw) {
		return ok(burnAnswer{"failed"})
	}
	if err := s.st.MarkRelayed(st.MailID[:]); err != nil {
		return nil, err
	}
	return ok(burnAnswer{"done"})
}

// SPEC.md §11.1 step 6.
func (s *Server) relayBurnOut(q *request, host string, statement []byte) bool {
	if !s.federates(host) {
		return false
	}
	body, err := json.Marshal(map[string]string{"statement": shyake.EncodeBase64(statement)})
	if err != nil {
		return false
	}
	ans, err := s.fed.Do(q.r.Context(), http.MethodPost, host, "relay/burn", body)
	return err == nil && ans.Status >= 200 && ans.Status < 300
}

type blocksAnswer struct {
	Blocks []string `json:"blocks"`
}

func (s *Server) blocks(q *request) (*reply, error) {
	p, err := s.authenticate(q, shyake.KeyIdentity, nil)
	if err != nil {
		return nil, err
	}
	list, err := s.st.Blocks(p.addr.String())
	if err != nil {
		return nil, storeError(err)
	}
	return ok(blocksAnswer{list})
}

// SPEC.md §9.5.10.
func blockTarget(seg string) (string, error) {
	if a, err := shyake.ParseAddress(seg); err == nil {
		return a.String(), nil
	}
	if h, err := shyake.ParseHost(seg); err == nil {
		return h, nil
	}
	return "", fail(
		http.StatusBadRequest, "address_invalid",
		"The target is neither a canonical address nor a canonical host.",
	)
}

func (s *Server) block(q *request) (*reply, error)   { return s.changeBlock(q, s.st.Block) }
func (s *Server) unblock(q *request) (*reply, error) { return s.changeBlock(q, s.st.Unblock) }

func (s *Server) changeBlock(q *request, change func(addr, target string) error) (*reply, error) {
	target, err := blockTarget(q.segs[1])
	if err != nil {
		return nil, err
	}
	p, err := s.authenticate(q, shyake.KeyIdentity, nil)
	if err != nil {
		return nil, err
	}
	if err := change(p.addr.String(), target); err != nil {
		return nil, storeError(err)
	}
	return ok(empty{})
}

type notifier struct {
	mu sync.Mutex
	m  map[mailbox]map[chan struct{}]struct{}
}

type mailbox struct{ addr, folder string }

// readUntil calls read until it reports a find, timeout passes, or ctx ends
// (SPEC.md §9.5.8).
func (n *notifier) readUntil(
	ctx context.Context, timeout time.Duration, k mailbox, read func() (found bool, err error),
) error {
	deadline := time.NewTimer(timeout)
	defer deadline.Stop()
	for {
		again, err := n.readOrWait(ctx, deadline.C, k, read)
		if err != nil || !again {
			return err
		}
	}
}

func (n *notifier) readOrWait(
	ctx context.Context, deadline <-chan time.Time, k mailbox, read func() (bool, error),
) (again bool, err error) {
	changed := make(chan struct{})
	n.add(k, changed)
	defer n.remove(k, changed)
	if found, err := read(); found || err != nil {
		return false, err
	}
	select {
	case <-changed:
		return true, nil
	case <-deadline:
		_, err := read()
		return false, err
	case <-ctx.Done():
		return false, nil
	}
}

func (n *notifier) add(k mailbox, c chan struct{}) {
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m[k] == nil {
		n.m[k] = map[chan struct{}]struct{}{}
	}
	n.m[k][c] = struct{}{}
}

func (n *notifier) remove(k mailbox, c chan struct{}) {
	n.mu.Lock()
	defer n.mu.Unlock()
	delete(n.m[k], c)
	if len(n.m[k]) == 0 {
		delete(n.m, k)
	}
}

func (n *notifier) notify(addr, folder string) {
	k := mailbox{addr, folder}
	n.mu.Lock()
	defer n.mu.Unlock()
	for c := range n.m[k] {
		close(c)
	}
	delete(n.m, k)
}
