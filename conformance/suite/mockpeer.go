package suite

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// InstanceDescriptor is the JSON shape of GET instance (SPEC.md §4.1.10, §9.5.1).
type InstanceDescriptor struct {
	Protocol        int    `json:"protocol"`
	Host            string `json:"host"`
	Registration    string `json:"registration"`
	Federation      string `json:"federation"`
	MaxEnvelopeSize int    `json:"max_envelope_size"`
	PowBits         int    `json:"pow_bits"`
	Implementation  string `json:"implementation,omitempty"`
}

// IdentityResponse is the JSON shape of GET accounts/<address> (SPEC.md §9.5.2).
type IdentityResponse struct {
	Address      string             `json:"address"`
	IdentityKey  string             `json:"identity_key"`
	RecoveryKey  string             `json:"recovery_key"`
	Endorsement  string             `json:"endorsement"`
	Replacements []string           `json:"replacements"`
	Links        []json.RawMessage  `json:"links"`
	Instance     InstanceDescriptor `json:"instance"`
}

// RecordedRelay captures one POST relay received by MockPeer.
type RecordedRelay struct {
	MailID   shyake.MailID
	Envelope []byte
	Pow      string
}

// RecordedBurn captures one POST relay/burn received by MockPeer.
type RecordedBurn struct {
	Statement []byte
}

// MockPeer is an in-process HTTP server that acts as a controllable peer
// instance for black-box tests of SPEC.md §10.3, §10.4, §10.5, §11, and §19.3.
type MockPeer struct {
	Host    string
	BaseURL string

	srv *httptest.Server

	mu               sync.Mutex
	powBits          int
	maxEnvelopeSize  int
	accounts         map[string]*IdentityResponse
	accountHandlers  map[string]http.HandlerFunc
	relayHandler     http.HandlerFunc
	relayBurnHandler http.HandlerFunc
	lookups          []string
	relays           []RecordedRelay
	burns            []RecordedBurn

	totalRequests atomic.Int64
	redirectHits  atomic.Int64
}

// NewMockPeer starts a MockPeer on a free 127.0.0.1 port.
func NewMockPeer() *MockPeer {
	mp := &MockPeer{
		powBits:         defaultPowBits,
		maxEnvelopeSize: defaultMaxEnvelopeSize,
		accounts:        make(map[string]*IdentityResponse),
		accountHandlers: make(map[string]http.HandlerFunc),
	}
	mp.srv = httptest.NewServer(http.HandlerFunc(mp.serveHTTP))
	mp.Host = strings.TrimPrefix(mp.srv.URL, "http://")
	mp.BaseURL = mp.srv.URL + "/_shyake/v1/"
	return mp
}

// Close shuts down the MockPeer HTTP server.
func (m *MockPeer) Close() {
	m.srv.Close()
}

// Descriptor returns the InstanceDescriptor advertised by this MockPeer.
func (m *MockPeer) Descriptor() InstanceDescriptor {
	m.mu.Lock()
	defer m.mu.Unlock()
	return InstanceDescriptor{
		Protocol:        1,
		Host:            m.Host,
		Registration:    "open",
		Federation:      "open",
		MaxEnvelopeSize: m.maxEnvelopeSize,
		PowBits:         m.powBits,
		Implementation:  "shyake-suite-mockpeer",
	}
}

// AddAccount publishes acct on GET accounts/<address>.
func (m *MockPeer) AddAccount(acct *Account) {
	idPub := acct.Identity.PublicKey()
	recPub := acct.Recovery.PublicKey()
	resp := &IdentityResponse{
		Address:      acct.Address.String(),
		IdentityKey:  shyake.EncodeBase64(idPub[:]),
		RecoveryKey:  shyake.EncodeBase64(recPub[:]),
		Endorsement:  shyake.EncodeBase64(acct.Endorsement.Marshal()),
		Replacements: []string{},
		Links:        []json.RawMessage{},
		Instance:     m.Descriptor(),
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	m.accounts[acct.Address.String()] = resp
	delete(m.accountHandlers, acct.Address.String())
}

// SetAccountHandler installs a custom handler for GET accounts/<addr>. Pass
// nil to clear the override.
func (m *MockPeer) SetAccountHandler(addr string, fn http.HandlerFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if fn == nil {
		delete(m.accountHandlers, addr)
		return
	}
	m.accountHandlers[addr] = fn
}

// SetRelayHandler installs a custom handler for POST relay. Pass nil to
// restore the default accepting handler.
func (m *MockPeer) SetRelayHandler(fn http.HandlerFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.relayHandler = fn
}

// SetRelayBurnHandler installs a custom handler for POST relay/burn. Pass nil
// to restore the default accepting handler.
func (m *MockPeer) SetRelayBurnHandler(fn http.HandlerFunc) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.relayBurnHandler = fn
}

// TotalRequests returns the number of HTTP requests received by this MockPeer.
func (m *MockPeer) TotalRequests() int64 {
	return m.totalRequests.Load()
}

// RedirectHits returns the number of requests that followed a redirect to
// /redirect-target.
func (m *MockPeer) RedirectHits() int64 {
	return m.redirectHits.Load()
}

// RedirectTargetURL returns the URL of /redirect-target on this MockPeer.
func (m *MockPeer) RedirectTargetURL() string {
	return m.srv.URL + "/redirect-target"
}

// RecordedRelays returns a copy of relays accepted by the default handler.
func (m *MockPeer) RecordedRelays() []RecordedRelay {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RecordedRelay, len(m.relays))
	copy(out, m.relays)
	return out
}

// RecordedBurns returns a copy of burns accepted by the default handler.
func (m *MockPeer) RecordedBurns() []RecordedBurn {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]RecordedBurn, len(m.burns))
	copy(out, m.burns)
	return out
}

// RecordedLookups returns a copy of addresses requested via GET accounts/<addr>.
func (m *MockPeer) RecordedLookups() []string {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]string, len(m.lookups))
	copy(out, m.lookups)
	return out
}

// ResetRecords clears recorded lookups, relays, burns, and redirect hits.
func (m *MockPeer) ResetRecords() {
	m.mu.Lock()
	m.lookups = nil
	m.relays = nil
	m.burns = nil
	m.mu.Unlock()
	m.redirectHits.Store(0)
	m.totalRequests.Store(0)
}

func (m *MockPeer) serveHTTP(w http.ResponseWriter, r *http.Request) {
	m.totalRequests.Add(1)

	if r.URL.Path == "/redirect-target" {
		m.redirectHits.Add(1)
		writeJSON(w, http.StatusOK, map[string]any{"redirected": true})
		return
	}

	const prefix = "/_shyake/v1/"
	if !strings.HasPrefix(r.URL.Path, prefix) {
		writeError(w, http.StatusBadRequest, "bad_request", "unknown path")
		return
	}
	rel := strings.TrimPrefix(r.URL.Path, prefix)

	switch {
	case r.Method == http.MethodGet && rel == "instance":
		writeJSON(w, http.StatusOK, m.Descriptor())

	case r.Method == http.MethodGet && strings.HasPrefix(rel, "accounts/"):
		addr := strings.TrimPrefix(rel, "accounts/")
		m.handleGetAccount(w, r, addr)

	case r.Method == http.MethodPost && rel == "relay":
		m.handleRelay(w, r)

	case r.Method == http.MethodPost && rel == "relay/burn":
		m.handleRelayBurn(w, r)

	default:
		writeError(w, http.StatusBadRequest, "bad_request", "no endpoint matches")
	}
}

func (m *MockPeer) handleGetAccount(w http.ResponseWriter, r *http.Request, addr string) {
	m.mu.Lock()
	m.lookups = append(m.lookups, addr)
	handler := m.accountHandlers[addr]
	acct := m.accounts[addr]
	m.mu.Unlock()

	if handler != nil {
		handler(w, r)
		return
	}
	if acct == nil {
		writeError(w, http.StatusNotFound, "account_not_found", "no such account")
		return
	}
	writeJSON(w, http.StatusOK, acct)
}

func (m *MockPeer) handleRelay(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	handler := m.relayHandler
	m.mu.Unlock()
	if handler != nil {
		handler(w, r)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "read body failed")
		return
	}
	var payload struct {
		Envelope string `json:"envelope"`
		Pow      string `json:"pow"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	envBytes, err := shyake.DecodeBase64(payload.Envelope)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid envelope base64")
		return
	}
	mailID := shyake.MailIDOf(envBytes)

	m.mu.Lock()
	m.relays = append(m.relays, RecordedRelay{
		MailID:   mailID,
		Envelope: envBytes,
		Pow:      payload.Pow,
	})
	m.mu.Unlock()

	writeJSON(w, http.StatusCreated, map[string]string{"mail_id": mailID.String()})
}

func (m *MockPeer) handleRelayBurn(w http.ResponseWriter, r *http.Request) {
	m.mu.Lock()
	handler := m.relayBurnHandler
	m.mu.Unlock()
	if handler != nil {
		handler(w, r)
		return
	}

	body, err := io.ReadAll(r.Body)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "read body failed")
		return
	}
	var payload struct {
		Statement string `json:"statement"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid json")
		return
	}
	stmtBytes, err := shyake.DecodeBase64(payload.Statement)
	if err != nil {
		writeError(w, http.StatusBadRequest, "bad_request", "invalid statement base64")
		return
	}

	m.mu.Lock()
	m.burns = append(m.burns, RecordedBurn{Statement: stmtBytes})
	m.mu.Unlock()

	writeJSON(w, http.StatusOK, map[string]any{})
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}

func writeError(w http.ResponseWriter, status int, code, msg string) {
	writeJSON(w, status, map[string]string{"error": code, "message": msg})
}
