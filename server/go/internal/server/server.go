package server

import (
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/config"
	"github.com/salmonization/shyake/server/go/internal/outbound"
	"github.com/salmonization/shyake/server/go/internal/ratelimit"
	"github.com/salmonization/shyake/server/go/internal/store"
)

const (
	apiPrefix      = "/_shyake/v1/"
	maxDefaultBody = 65536
)

// Server handles the Shyake HTTP API (SPEC.md §9).
type Server struct {
	cfg        *config.Config
	store      *store.Store
	outbound   *outbound.Client
	ipLimiter  *ratelimit.Limiter
	accLimiter *ratelimit.Limiter
	logger     *slog.Logger
	now        func() uint64
}

// New constructs a Server with the given configuration, store, and logger.
func New(cfg *config.Config, st *store.Store, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		cfg:        cfg,
		store:      st,
		outbound:   outbound.New(cfg.DevAllows),
		ipLimiter:  ratelimit.New(cfg.DisableRateLimit, 30, 120),
		accLimiter: ratelimit.New(cfg.DisableRateLimit, 20, 80),
		logger:     logger,
		now: func() uint64 {
			t := time.Now().Unix()
			if t < 0 {
				return 0
			}
			return uint64(t)
		},
	}
}

type errorBody struct {
	Error   string `json:"error"`
	Message string `json:"message"`
}

type descriptorBody struct {
	Protocol        int    `json:"protocol"`
	Host            string `json:"host"`
	Registration    string `json:"registration"`
	Federation      string `json:"federation"`
	MaxEnvelopeSize int    `json:"max_envelope_size"`
	PowBits         int    `json:"pow_bits"`
	Implementation  string `json:"implementation,omitempty"`
}

func (s *Server) descriptor() descriptorBody {
	return descriptorBody{
		Protocol:        1,
		Host:            s.cfg.Host,
		Registration:    s.cfg.Registration,
		Federation:      s.cfg.Federation,
		MaxEnvelopeSize: s.cfg.MaxEnvelopeSize,
		PowBits:         s.cfg.PowBits,
		Implementation:  s.cfg.Implementation,
	}
}

type responseRecorder struct {
	http.ResponseWriter
	status  int
	errCode string
}

func (s *Server) writeJSON(w *responseRecorder, status int, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "bad_request", "internal encoding error")
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.status = status
	w.WriteHeader(status)
	_, _ = w.Write(data)
}

func (s *Server) writeRawJSON(w *responseRecorder, status int, body []byte) {
	w.Header().Set("Content-Type", "application/json")
	w.status = status
	w.WriteHeader(status)
	_, _ = w.Write(body)
}

func (s *Server) writeError(w *responseRecorder, status int, code, msg string) {
	w.errCode = code
	s.writeJSON(w, status, errorBody{Error: code, Message: msg})
}

func clientIPKey(remoteAddr string) string {
	host, _, err := net.SplitHostPort(remoteAddr)
	if err != nil {
		return remoteAddr
	}
	return host
}

// ServeHTTP enforces host matching, raw request target syntax (SPEC.md §9.1), rate limits,
// routing, and privacy-preserving structured logging (SPEC.md §13.4).
func (s *Server) ServeHTTP(rw http.ResponseWriter, r *http.Request) {
	start := time.Now()
	w := &responseRecorder{ResponseWriter: rw}
	route := "unmatched"

	defer func() {
		attrs := []any{
			"method", r.Method,
			"route", route,
			"status", w.status,
			"duration_ms", time.Since(start).Milliseconds(),
		}
		if w.errCode != "" {
			attrs = append(attrs, "error", w.errCode)
		}
		s.logger.Info("http", attrs...)
	}()

	reqHost, err := shyake.CanonicalizeHost(r.Host)
	if err != nil || reqHost != s.cfg.Host {
		route = "wrong_host"
		s.writeError(w, http.StatusMisdirectedRequest, "wrong_host", "request host does not match this instance")
		return
	}

	if ok, retryAfter := s.ipLimiter.Allow(clientIPKey(r.RemoteAddr)); !ok {
		route = "rate_limited"
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests")
		return
	}

	rawTarget := r.RequestURI
	target, hasPrefix := strings.CutPrefix(rawTarget, apiPrefix)
	if !hasPrefix || len(target) > 65535 || !shyake.ValidTarget(target) {
		s.writeError(w, http.StatusBadRequest, "bad_request", "malformed request target")
		return
	}

	pathStr, queryStr, hasQuery := strings.Cut(target, "?")
	var queryParams map[string]string
	if hasQuery {
		var ok bool
		queryParams, ok = parseQueryStrict(queryStr)
		if !ok {
			s.writeError(w, http.StatusBadRequest, "bad_request", "duplicate or malformed query parameter")
			return
		}
	}

	segs := strings.Split(pathStr, "/")
	route = s.dispatch(w, r, target, segs, queryParams, hasQuery)
}

func parseQueryStrict(q string) (map[string]string, bool) {
	params := make(map[string]string)
	for pair := range strings.SplitSeq(q, "&") {
		name, val, ok := strings.Cut(pair, "=")
		if !ok || name == "" || val == "" {
			return nil, false
		}
		if _, dup := params[name]; dup {
			return nil, false
		}
		params[name] = val
	}
	return params, true
}

func (s *Server) dispatch(
	w *responseRecorder,
	r *http.Request,
	target string,
	segs []string,
	query map[string]string,
	hasQuery bool,
) string {
	// Only GET mail defines query parameters (SPEC.md §9.1, §9.5.8).
	if hasQuery && (r.Method != http.MethodGet || len(segs) != 1 || segs[0] != "mail") {
		s.writeError(w, http.StatusBadRequest, "bad_request", "unexpected query parameters")
		return "unmatched"
	}

	switch len(segs) {
	case 1:
		switch segs[0] {
		case "instance":
			if r.Method == http.MethodGet {
				s.handleGetInstance(w)
				return "GET /_shyake/v1/instance"
			}
		case "accounts":
			if r.Method == http.MethodPost {
				s.handlePostAccounts(w, r, target)
				return "POST /_shyake/v1/accounts"
			}
		case "mail":
			switch r.Method {
			case http.MethodPost:
				s.handlePostMail(w, r, target)
				return "POST /_shyake/v1/mail"
			case http.MethodGet:
				s.handleGetMailList(w, r, target, query)
				return "GET /_shyake/v1/mail"
			}
		case "burn":
			if r.Method == http.MethodPost {
				s.handlePostBurn(w, r, target)
				return "POST /_shyake/v1/burn"
			}
		case "blocks":
			if r.Method == http.MethodGet {
				s.handleGetBlocks(w, r, target)
				return "GET /_shyake/v1/blocks"
			}
		case "relay":
			if r.Method == http.MethodPost {
				s.handlePostRelay(w, r)
				return "POST /_shyake/v1/relay"
			}
		}
	case 2:
		switch segs[0] {
		case "accounts":
			switch r.Method {
			case http.MethodGet:
				s.handleGetAccount(w, r, target, segs[1])
				return "GET /_shyake/v1/accounts/{address}"
			case http.MethodDelete:
				s.handleDeleteAccount(w, r, target, segs[1])
				return "DELETE /_shyake/v1/accounts/{address}"
			}
		case "mail":
			if r.Method == http.MethodGet {
				s.handleGetMail(w, r, target, segs[1])
				return "GET /_shyake/v1/mail/{mail_id}"
			}
		case "blocks":
			switch r.Method {
			case http.MethodPut:
				s.handlePutBlock(w, r, target, segs[1])
				return "PUT /_shyake/v1/blocks/{target}"
			case http.MethodDelete:
				s.handleDeleteBlock(w, r, target, segs[1])
				return "DELETE /_shyake/v1/blocks/{target}"
			}
		case "relay":
			if segs[1] == "burn" && r.Method == http.MethodPost {
				s.handlePostRelayBurn(w, r)
				return "POST /_shyake/v1/relay/burn"
			}
		}
	case 3:
		if segs[0] == "accounts" {
			switch segs[2] {
			case "endorsement":
				if r.Method == http.MethodPut {
					s.handlePutEndorsement(w, r, target, segs[1])
					return "PUT /_shyake/v1/accounts/{address}/endorsement"
				}
			case "replacement":
				if r.Method == http.MethodPost {
					s.handlePostReplacement(w, r, target, segs[1])
					return "POST /_shyake/v1/accounts/{address}/replacement"
				}
			}
		}
	}

	s.writeError(w, http.StatusBadRequest, "bad_request", "unknown endpoint")
	return "unmatched"
}

func (s *Server) handleGetInstance(w *responseRecorder) {
	s.writeJSON(w, http.StatusOK, s.descriptor())
}
