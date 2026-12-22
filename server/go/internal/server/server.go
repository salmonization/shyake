// Package server is the HTTP API of a Shyake instance (SPEC.md §9 to §13).
package server

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
	"github.com/salmonization/shyake/server/go/internal/fed"
	"github.com/salmonization/shyake/server/go/internal/store"
)

const basePath = "/_shyake/v1/"

// Server answers the Shyake HTTP API for one host.
type Server struct {
	cfg      *config.Config
	host     string
	st       *store.Store
	fed      *fed.Client
	log      *slog.Logger
	desc     descriptor
	invites  map[string]store.Invite
	reserved map[string]bool
	allowed  map[string]bool
	waiters  notifier
	chans    *channels
	limit    *limiter
	clock    func() time.Time

	loginWithin time.Duration
}

// maxImplementation is the most bytes of the descriptor's implementation
// (SPEC.md §4.1.10).
const maxImplementation = 128

func cutImplementation(s string) string {
	if len(s) > maxImplementation {
		s = strings.ToValidUTF8(s[:maxImplementation], "")
	}
	return s
}

// New returns a Server. implementation is the descriptor's free text that
// names the software and its version, cut to 128 bytes (SPEC.md §4.1.10).
func New(
	cfg *config.Config, st *store.Store, fc *fed.Client,
	log *slog.Logger, implementation string,
) *Server {
	s := &Server{
		cfg:      cfg,
		host:     cfg.Host,
		st:       st,
		fed:      fc,
		log:      log,
		invites:  map[string]store.Invite{},
		reserved: map[string]bool{},
		allowed:  map[string]bool{},
		waiters:  notifier{m: map[mailbox]map[chan struct{}]struct{}{}},
		chans:    newChannels(cfg.NotifyChannels),
		clock:    time.Now,
		desc: descriptor{
			Protocol:        1,
			Host:            cfg.Host,
			Registration:    cfg.Registration,
			Federation:      cfg.Federation,
			MaxEnvelopeSize: cfg.MaxEnvelopeSize,
			PowBits:         cfg.PowBits,
			Implementation:  cutImplementation(implementation),
			Notify:          cfg.NotifyOn(),
		},
		loginWithin: channelLoginWithin,
	}
	for _, inv := range cfg.Invites {
		s.invites[inv.Code] = store.Invite{
			Code:      inv.Code,
			MaxUses:   inv.MaxUses,
			ExpiresAt: inv.ExpiresAt,
		}
	}
	for _, l := range cfg.ReservedLocals {
		s.reserved[l] = true
	}
	for _, h := range cfg.FederationAllowlist {
		s.allowed[h] = true
	}
	if cfg.RateLimit > 0 {
		s.limit = newLimiter(cfg.RateLimit)
	}
	return s
}

// Housekeeping drops burn records that SPEC.md §11.3 no longer needs and
// idle rate limit state. The caller runs it from time to time.
func (s *Server) Housekeeping() error {
	if s.limit != nil {
		s.limit.prune(s.clock())
	}
	return s.st.Prune(s.now())
}

func (s *Server) now() uint64 { return uint64(max(s.clock().Unix(), 0)) }

type descriptor struct {
	Protocol        int    `json:"protocol"`
	Host            string `json:"host"`
	Registration    string `json:"registration"`
	Federation      string `json:"federation"`
	MaxEnvelopeSize int    `json:"max_envelope_size"`
	PowBits         int    `json:"pow_bits"`
	Implementation  string `json:"implementation"`
	Notify          bool   `json:"notify,omitempty"`
}

// apiError is an error answer of SPEC.md §9.2.
type apiError struct {
	status  int
	code    string
	message string
}

func (e *apiError) Error() string { return e.code + ": " + e.message }

func fail(status int, code, message string) *apiError { return &apiError{status, code, message} }

func badRequest(message string) *apiError {
	return fail(http.StatusBadRequest, "bad_request", message)
}

func malformed(message string) *apiError {
	return fail(http.StatusBadRequest, "malformed_object", message)
}

func authFailed() *apiError {
	return fail(
		http.StatusUnauthorized, "auth_failed",
		"The request signature, account, or key is wrong.",
	)
}

func timeOutOfWindow(message string) *apiError {
	return fail(http.StatusUnauthorized, "time_out_of_window", message)
}

var errFederationRefused = fail(
	http.StatusForbidden, "federation_refused", "The instance policy does not allow this host.",
)

var storeErrors = []struct {
	err error
	api *apiError
}{
	{store.ErrAccountNotFound, fail(
		http.StatusNotFound, "account_not_found", "No account has this address.",
	)},
	{store.ErrAccountDestroyed, fail(
		http.StatusGone, "account_destroyed", "The account was destroyed.",
	)},
	{store.ErrAddressTaken, fail(
		http.StatusConflict, "address_taken", "The address is registered or reserved.",
	)},
	{store.ErrRegistrationClosed, fail(
		http.StatusForbidden, "registration_closed",
		"The instance does not accept new accounts.",
	)},
	{store.ErrInviteRequired, fail(
		http.StatusForbidden, "invite_required", "Registration needs an invite code.",
	)},
	{store.ErrInviteInvalid, fail(
		http.StatusForbidden, "invite_invalid",
		"The invite code is unknown, used up, or expired.",
	)},
	{store.ErrKeyChanged, authFailed()},
	{store.ErrTooManyStatements, badRequest("The account has 64 replacement statements.")},
	{store.ErrKeyReused, malformed("The new identity key was used by this account before.")},
	{store.ErrBlocked, fail(
		http.StatusForbidden, "blocked", "The recipient has blocked this sender.",
	)},
	{store.ErrMailboxFull, fail(
		http.StatusInsufficientStorage, "mailbox_full",
		"The recipient's mailbox has no space left.",
	)},
	{store.ErrBurned, fail(
		http.StatusGone, "burned", "The mail was burned and cannot be stored again.",
	)},
	{store.ErrNotAParty, fail(
		http.StatusForbidden, "not_a_party",
		"The burn actor is neither the sender nor the recipient.",
	)},
	{store.ErrMailNotFound, fail(
		http.StatusNotFound, "mail_not_found", "The account has no mail with this ID.",
	)},
}

// storeError gives a store error its answer. Other errors stay internal.
func storeError(err error) error {
	for _, e := range storeErrors {
		if errors.Is(err, e.err) {
			return e.api
		}
	}
	return err
}

// reply is a 2xx answer. raw, when set, is sent as it is: an identity
// answer from another instance (SPEC.md §9.5.2).
type reply struct {
	status int
	body   any
	raw    []byte
}

func ok(body any) (*reply, error) { return &reply{status: http.StatusOK, body: body}, nil }

type empty struct{}

// request is a request that passed the checks of SPEC.md §9.1.
type request struct {
	r      *http.Request
	target string
	segs   []string
	query  map[string]string
	body   []byte
	now    uint64
}

func (q *request) header(name string) (string, bool) {
	v := q.r.Header.Values(name)
	if len(v) != 1 {
		return "", false
	}
	return v[0], true
}

// ServeHTTP answers one request. It logs the route pattern, the status, and
// the time taken, and nothing about who asked or what they sent (SPEC.md
// §13.4).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	start := s.clock()
	pattern := "-"
	defer func() {
		if v := recover(); v != nil {
			s.log.Error("panic", "route", pattern, "value", fmt.Sprint(v))
			s.writeError(w, errInternal)
		}
	}()
	status := s.serve(w, r, &pattern)
	s.log.Info(
		"request", "route", pattern, "status", status,
		"ms", s.clock().Sub(start).Milliseconds(),
	)
}

var errInternal = fail(
	http.StatusInternalServerError, "internal_error", "The instance failed to answer.",
)

func (s *Server) serve(w http.ResponseWriter, r *http.Request, pattern *string) int {
	if h, err := shyake.CanonicalizeHost(r.Host); err != nil || h != s.host {
		return s.writeError(w, fail(
			http.StatusMisdirectedRequest, "wrong_host",
			"The request reached a host that this instance does not serve.",
		))
	}
	target, found := strings.CutPrefix(r.RequestURI, basePath)
	if !found || !shyake.ValidTarget(target) {
		return s.writeError(w, badRequest("The request target is malformed."))
	}
	path, rawQuery, _ := strings.Cut(target, "?")
	segs := strings.Split(path, "/")
	rt := match(r.Method, segs)
	if rt == nil || (rt.channel && !s.desc.Notify) {
		return s.writeError(w, badRequest("No endpoint matches the method and path."))
	}
	*pattern = rt.pattern
	query, qerr := parseQuery(rawQuery, rt.params)
	if qerr != nil {
		return s.writeError(w, qerr)
	}
	if s.limit != nil && !s.limit.allow("ip "+s.clientIP(r), s.clock()) {
		return s.writeError(w, errRateLimited)
	}
	limit := int64(65536)
	if rt.bodyMax != 0 {
		limit = rt.bodyMax
	}
	if rt.envelope {
		limit = int64((s.cfg.MaxEnvelopeSize*4+2)/3) + 4096
	}
	body, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return s.writeError(w, badRequest("The request body could not be read."))
	}
	if int64(len(body)) > limit {
		if rt.envelope {
			return s.writeError(w, fail(
				http.StatusRequestEntityTooLarge, "envelope_too_large",
				"The envelope is larger than max_envelope_size.",
			))
		}
		return s.writeError(w, badRequest("The request body is too large."))
	}
	if rt.channel {
		return s.openChannel(w, r)
	}
	q := &request{r: r, target: target, segs: segs, query: query, body: body, now: s.now()}
	rep, err := rt.handle(s, q)
	if err != nil {
		var api *apiError
		if !errors.As(err, &api) {
			s.log.Error("internal error", "route", rt.pattern, "error", err.Error())
			api = errInternal
		}
		return s.writeError(w, api)
	}
	if rep.raw != nil {
		return writeRaw(w, rep.status, rep.raw)
	}
	b, err := json.Marshal(rep.body)
	if err != nil {
		s.log.Error("encode answer", "route", rt.pattern, "error", err.Error())
		return s.writeError(w, errInternal)
	}
	return writeRaw(w, rep.status, b)
}

func writeRaw(w http.ResponseWriter, status int, b []byte) int {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Content-Length", strconv.Itoa(len(b)))
	w.WriteHeader(status)
	_, _ = w.Write(b)
	return status
}

func (s *Server) writeError(w http.ResponseWriter, e *apiError) int {
	if e == errRateLimited {
		w.Header().Set("Retry-After", "60")
	}
	b, _ := json.Marshal(map[string]string{"error": e.code, "message": e.message})
	return writeRaw(w, e.status, b)
}

// clientIP is the client's network address: the peer of the connection, or
// the last address in client_ip_header when a reverse proxy sets it.
func (s *Server) clientIP(r *http.Request) string {
	ip := r.RemoteAddr
	if h, _, err := net.SplitHostPort(r.RemoteAddr); err == nil {
		ip = h
	}
	if s.cfg.ClientIPHeader != "" {
		if v := r.Header.Values(s.cfg.ClientIPHeader); len(v) > 0 {
			parts := strings.Split(v[len(v)-1], ",")
			ip = strings.TrimSpace(parts[len(parts)-1])
		}
	}
	return ip
}

var errRateLimited = fail(http.StatusTooManyRequests, "rate_limited", "Too many requests.")

// limitAccount counts a request against the account that signed it. It runs
// only after the signature verified (SPEC.md §9.3), so that nobody spends
// the limit of an account they cannot sign for.
func (s *Server) limitAccount(addr shyake.Address) error {
	if s.limit != nil && !s.limit.allow("account "+addr.String(), s.clock()) {
		return errRateLimited
	}
	return nil
}

// BaseContext returns a function for http.Server.BaseContext that gives
// every request ctx, so that long polls end when ctx does.
func BaseContext(ctx context.Context) func(net.Listener) context.Context {
	return func(net.Listener) context.Context { return ctx }
}
