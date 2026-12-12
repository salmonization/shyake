package server

import (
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

// submit is POST mail. It runs the checks of SPEC.md §10.1 in their order,
// then delivers locally (§10.2) or relays (§10.3).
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
	if _, err := env.Verify(p.identity); err != nil {
		return nil, malformed("The envelope signature does not verify.")
	}
	e := &store.Envelope{
		ID:         id[:],
		Raw:        raw,
		Sender:     h.Sender.String(),
		SenderHost: h.Sender.Host(),
		Recipient:  h.Recipient.String(),
		CreatedAt:  h.CreatedAt,
	}
	answer := mailIDAnswer{id.String()}
	if h.Recipient.Host() != s.host {
		return s.relayOut(q, e, p.keys, nonce, answer)
	}
	held, err := s.st.DeliverLocal(e, p.keys, s.cfg.MaxMailboxBytes, q.now)
	if err != nil {
		return nil, storeError(err)
	}
	if held {
		return ok(answer)
	}
	s.waiters.notify(e.Sender, store.FolderSent)
	s.waiters.notify(e.Recipient, store.FolderInbox)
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

// listQuery is the query of GET mail, with the cursor not yet read.
type listQuery struct {
	folder      string
	after       string
	hasAfter    bool
	limit, wait int
}

// listParams checks the form of the query of GET mail (SPEC.md §9.5.8). It
// needs nothing but the request, so it runs before the request
// authentication (SPEC.md §9.1).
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

// cursorForm reports whether c has the form of a cursor: 1 to 128 characters
// from A-Z a-z 0-9 . _ ~ - (SPEC.md §9.5.8).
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

// makeCursor encodes a position as the store's random value and the position
// (SPEC.md §9.5.8). Both parts use only characters that a cursor may hold.
func makeCursor(key []byte, pos uint64) string {
	return shyake.EncodeBase64(key) + "." + strconv.FormatUint(pos, 10)
}

// parseCursor reads a cursor of makeCursor. It refuses a cursor with another
// random value, such as one from before an import (SPEC.md §9.5.8, §16.3).
func parseCursor(c string, key []byte) (uint64, bool) {
	k, pos, found := strings.Cut(c, ".")
	if !found || k != shyake.EncodeBase64(key) {
		return 0, false
	}
	return parseDecimal(pos)
}

// list is GET mail. With wait, it holds the request open until a new entry
// arrives in the account's mailbox or wait seconds pass (SPEC.md §9.5.8).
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
	read := func() (*reply, error) {
		entries, cursor, err := s.st.List(addr, l.folder, after, l.hasAfter, l.limit)
		if err != nil {
			return nil, storeError(err)
		}
		return ok(s.makeList(entries, cursor))
	}
	if l.wait == 0 {
		return read()
	}
	deadline := time.NewTimer(time.Duration(l.wait) * time.Second)
	defer deadline.Stop()
	for {
		changed, stop := s.waiters.wait(addr, l.folder)
		entries, cursor, err := s.st.List(addr, l.folder, after, l.hasAfter, l.limit)
		if err != nil || len(entries) > 0 {
			stop()
			if err != nil {
				return nil, storeError(err)
			}
			return ok(s.makeList(entries, cursor))
		}
		select {
		case <-changed:
		case <-deadline.C:
			stop()
			return read()
		case <-q.r.Context().Done():
			stop()
			return ok(s.makeList(entries, cursor))
		}
	}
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

// fetch is GET mail/<mail_id> (SPEC.md §9.5.9).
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

// burn is POST burn (SPEC.md §11.1).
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
	if st.Verify(p.identity) != nil {
		return nil, malformed(
			"The statement does not verify with the actor's identity key.",
		)
	}
	rec, err := s.st.Burn(st.MailID[:], p.addr.String(), p.keys, raw, q.now)
	if err != nil {
		return nil, storeError(err)
	}
	other := hostOf(rec.Other(p.addr.String()))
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

// relayBurnOut sends POST relay/burn to host and reports whether it answered
// 2xx (SPEC.md §11.1 step 6).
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

// blockTarget reads a canonical address or a canonical host (SPEC.md
// §9.5.10).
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

// notifier wakes the long polls of one account and folder when that folder
// gets an entry. A waiter takes its channel before it reads the mailbox, so
// that an entry stored after the read closes the channel it waits on.
type notifier struct {
	mu sync.Mutex
	m  map[mailbox]map[chan struct{}]struct{}
}

type mailbox struct{ addr, folder string }

// wait adds a waiter for the folder of addr. stop removes it, if notify has
// not, and must be called when the waiter gives up.
func (n *notifier) wait(addr, folder string) (changed <-chan struct{}, stop func()) {
	k := mailbox{addr, folder}
	c := make(chan struct{})
	n.mu.Lock()
	defer n.mu.Unlock()
	if n.m[k] == nil {
		n.m[k] = map[chan struct{}]struct{}{}
	}
	n.m[k][c] = struct{}{}
	return c, func() {
		n.mu.Lock()
		defer n.mu.Unlock()
		if set := n.m[k]; set != nil {
			delete(set, c)
			if len(set) == 0 {
				delete(n.m, k)
			}
		}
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
