package server

import (
	"errors"
	"io"
	"net/http"
	"strconv"
	"unicode/utf8"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/store"
)

var errBodyTooLarge = errors.New("request body too large")

func readBodyLimited(r *http.Request, limit int64) ([]byte, error) {
	if r.Body == nil {
		return nil, nil
	}
	b, err := io.ReadAll(io.LimitReader(r.Body, limit+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > limit {
		return nil, errBodyTooLarge
	}
	return b, nil
}

func parseJSONStrict(body []byte) (*shyake.JSONObject, error) {
	if !utf8.Valid(body) {
		return nil, shyake.ErrJSON
	}
	return shyake.ParseJSONObject(body)
}

func parseUnixTimeHeader(s string) (uint64, bool) {
	if s == "" {
		return 0, false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
	}
	n, err := strconv.ParseUint(s, 10, 64)
	if err != nil {
		return 0, false
	}
	return n, true
}

func withinWindow(t, now uint64) bool {
	if t >= now {
		return t-now <= shyake.ClockSkew
	}
	return now-t <= shyake.ClockSkew
}

type authResult struct {
	addr    shyake.Address
	account *store.AccountSnapshot
}

// authenticate checks SPEC.md §9.3 in order for an existing local account.
// If pathAddr is non-zero, Shyake-Address must equal *pathAddr (SPEC.md §9.3 check 2).
func (s *Server) authenticate(
	w *responseRecorder,
	r *http.Request,
	target string,
	body []byte,
	requiredKey shyake.KeyKind,
	pathAddr *shyake.Address,
) (*authResult, bool) {
	reqTime, ok := parseUnixTimeHeader(r.Header.Get("Shyake-Time"))
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "missing or invalid Shyake-Time")
		return nil, false
	}
	if !withinWindow(reqTime, s.now()) {
		s.writeError(w, http.StatusUnauthorized, "time_out_of_window", "request time is outside the 300-second window")
		return nil, false
	}

	addr, err := shyake.ParseAddress(r.Header.Get("Shyake-Address"))
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "invalid Shyake-Address")
		return nil, false
	}
	if pathAddr != nil && addr != *pathAddr {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "Shyake-Address does not match path address")
		return nil, false
	}

	keyKind, err := shyake.ParseKeyKind(r.Header.Get("Shyake-Key"))
	if err != nil {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "invalid Shyake-Key")
		return nil, false
	}

	sigBytes, err := shyake.DecodeBase64(r.Header.Get("Shyake-Signature"))
	if err != nil || len(sigBytes) != shyake.DSASignatureSize {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "invalid Shyake-Signature")
		return nil, false
	}

	acc, err := s.store.GetAccount(addr)
	if err != nil {
		if errors.Is(err, store.ErrAccountDestroyed) {
			s.writeError(w, http.StatusGone, "account_destroyed", "account was destroyed")
			return nil, false
		}
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "account not found")
		return nil, false
	}

	var pub shyake.DSAPublicKey
	if keyKind == shyake.KeyRecovery {
		pub = acc.RecoveryKey
	} else {
		pub = acc.IdentityKey
	}

	q := &shyake.Request{
		Method:  r.Method,
		Host:    s.cfg.Host,
		Path:    target,
		Address: addr,
		Key:     keyKind,
		Time:    reqTime,
		Body:    body,
	}
	if err := shyake.VerifyRequest(pub, q, sigBytes); err != nil {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "request signature verification failed")
		return nil, false
	}

	if keyKind != requiredKey {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "wrong signing key for this endpoint")
		return nil, false
	}

	if ok, retryAfter := s.accLimiter.Allow(addr.String()); !ok {
		w.Header().Set("Retry-After", strconv.Itoa(retryAfter))
		s.writeError(w, http.StatusTooManyRequests, "rate_limited", "too many requests for account")
		return nil, false
	}

	return &authResult{addr: addr, account: acc}, true
}

func (s *Server) writeStoreError(w *responseRecorder, err error) {
	switch {
	case errors.Is(err, store.ErrAccountNotFound):
		s.writeError(w, http.StatusNotFound, "account_not_found", "account not found")
	case errors.Is(err, store.ErrAccountDestroyed):
		s.writeError(w, http.StatusGone, "account_destroyed", "account was destroyed")
	case errors.Is(err, store.ErrAddressTaken):
		s.writeError(w, http.StatusConflict, "address_taken", "address is already registered or reserved")
	case errors.Is(err, store.ErrRegistrationClosed):
		s.writeError(w, http.StatusForbidden, "registration_closed", "registration is closed")
	case errors.Is(err, store.ErrInviteRequired):
		s.writeError(w, http.StatusForbidden, "invite_required", "registration requires an invite code")
	case errors.Is(err, store.ErrInviteInvalid):
		s.writeError(w, http.StatusForbidden, "invite_invalid", "invite code is unknown, used up, or expired")
	case errors.Is(err, store.ErrBlocked):
		s.writeError(w, http.StatusForbidden, "blocked", "the recipient has blocked this sender")
	case errors.Is(err, store.ErrMailboxFull):
		s.writeError(w, http.StatusInsufficientStorage, "mailbox_full", "recipient mailbox is full")
	case errors.Is(err, store.ErrMailNotFound):
		s.writeError(w, http.StatusNotFound, "mail_not_found", "mail not found")
	case errors.Is(err, store.ErrBurned):
		s.writeError(w, http.StatusGone, "burned", "mail was burned")
	case errors.Is(err, store.ErrNotAParty):
		s.writeError(w, http.StatusForbidden, "not_a_party", "actor is neither sender nor recipient")
	case errors.Is(err, store.ErrReplacementLimit):
		s.writeError(w, http.StatusBadRequest, "bad_request", "replacement statement limit reached")
	case errors.Is(err, store.ErrMalformedObject):
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed object")
	default:
		s.writeError(w, http.StatusInternalServerError, "bad_request", "internal storage error")
	}
}
