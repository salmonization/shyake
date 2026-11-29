package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/outbound"
	"github.com/salmonization/shyake/server/go/internal/store"
)

var errIdentityUnavailable = errors.New("remote identity unavailable")

type relayMailRequest struct {
	Envelope string `json:"envelope"`
	Pow      string `json:"pow"`
}

func (s *Server) proxyGetAccount(w *responseRecorder, r *http.Request, addr shyake.Address) {
	if !s.cfg.FederationAllows(addr.Host()) {
		s.writeError(w, http.StatusForbidden, "federation_refused", "federation policy does not allow this host")
		return
	}

	resp, err := s.outbound.Do(
		r.Context(),
		http.MethodGet,
		addr.Host(),
		"accounts/"+addr.String(),
		nil,
		outbound.MaxIdentityResponseBytes,
	)
	if err != nil {
		if errors.Is(err, outbound.ErrRefusedHost) {
			s.writeError(w, http.StatusForbidden, "federation_refused", "remote host refused by outbound policy")
			return
		}
		s.writeError(w, http.StatusBadGateway, "identity_unavailable", "could not fetch remote identity")
		return
	}

	// SPEC.md §9.5.2: 2xx or 4xx other than 408 and 429 are returned unchanged.
	if (resp.StatusCode >= 200 && resp.StatusCode < 300) ||
		(resp.StatusCode >= 400 && resp.StatusCode < 500 &&
			resp.StatusCode != http.StatusRequestTimeout &&
			resp.StatusCode != http.StatusTooManyRequests) {
		s.writeRawJSON(w, resp.StatusCode, resp.Body)
		return
	}

	s.writeError(w, http.StatusBadGateway, "identity_unavailable", "remote instance returned transient error")
}

func (s *Server) fetchRemoteIdentity(ctx context.Context, addr shyake.Address) (*shyake.Identity, error) {
	resp, err := s.outbound.Do(
		ctx,
		http.MethodGet,
		addr.Host(),
		"accounts/"+addr.String(),
		nil,
		outbound.MaxIdentityResponseBytes,
	)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, errIdentityUnavailable
	}
	id, err := shyake.ParseIdentity(resp.Body, addr)
	if err != nil {
		return nil, errIdentityUnavailable
	}
	return id, nil
}

func (s *Server) relayOutbound(
	w *responseRecorder,
	r *http.Request,
	mailID shyake.MailID,
	env *shyake.Envelope,
	envBytes []byte,
	powHeader string,
	now uint64,
) {
	recipientHost := env.Header.Recipient.Host()

	// SPEC.md §10.3 step 1: federation policy check.
	if !s.cfg.FederationAllows(recipientHost) {
		s.writeError(w, http.StatusForbidden, "federation_refused", "federation policy does not allow recipient host")
		return
	}

	reqBody, err := json.Marshal(relayMailRequest{
		Envelope: shyake.EncodeBase64(envBytes),
		Pow:      powHeader,
	})
	if err != nil {
		s.writeError(w, http.StatusInternalServerError, "bad_request", "failed to encode relay request")
		return
	}

	// SPEC.md §10.3 step 2: synchronous relay with 15-second timeout.
	resp, err := s.outbound.Do(
		r.Context(),
		http.MethodPost,
		recipientHost,
		"relay",
		reqBody,
		outbound.MaxRelayResponseBytes,
	)
	if err != nil {
		if errors.Is(err, outbound.ErrRefusedHost) {
			s.writeError(w, http.StatusForbidden, "federation_refused", "recipient host refused by outbound policy")
			return
		}
		s.writeError(w, http.StatusBadGateway, "relay_unreachable", "recipient instance unreachable")
		return
	}

	// SPEC.md §10.3 step 3: 2xx stores sent entry and answers 201.
	if resp.StatusCode >= 200 && resp.StatusCode < 300 {
		err := s.store.StoreSent(mailID, env.Header.Sender, env.Header.Recipient, env.Header.CreatedAt, now, envBytes)
		if errors.Is(err, store.ErrAlreadyHeld) {
			s.writeJSON(w, http.StatusOK, mailIDResponse{MailID: mailID.String()})
			return
		}
		if err != nil {
			s.writeStoreError(w, err)
			return
		}
		s.writeJSON(w, http.StatusCreated, mailIDResponse{MailID: mailID.String()})
		return
	}

	// SPEC.md §10.3 step 4: 4xx other than 408/429, or 507, forwarded with same status and error code.
	if (resp.StatusCode >= 400 && resp.StatusCode < 500 &&
		resp.StatusCode != http.StatusRequestTimeout &&
		resp.StatusCode != http.StatusTooManyRequests) ||
		resp.StatusCode == http.StatusInsufficientStorage {
		if obj, err := parseJSONStrict(resp.Body); err == nil {
			if code, err := obj.String("error"); err == nil && code != "" {
				w.errCode = code
				s.writeRawJSON(w, resp.StatusCode, resp.Body)
				return
			}
		}
	}

	// SPEC.md §10.3 step 5: any other outcome answers 502 relay_unreachable.
	s.writeError(w, http.StatusBadGateway, "relay_unreachable", "recipient instance returned transient or invalid error")
}

func (s *Server) handlePostRelay(w *responseRecorder, r *http.Request) {
	body, err := readBodyLimited(r, s.cfg.MaxMailBodySize())
	if err != nil {
		if errors.Is(err, errBodyTooLarge) {
			s.writeError(w, http.StatusRequestEntityTooLarge, "envelope_too_large", "request body exceeds maximum envelope size")
			return
		}
		s.writeError(w, http.StatusBadRequest, "bad_request", "unreadable request body")
		return
	}

	obj, err := parseJSONStrict(body)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "malformed JSON body")
		return
	}

	envBytes, err := obj.Binary("envelope")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "missing or invalid envelope")
		return
	}

	powStr, hasPow, err := obj.OptionalString("pow")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "invalid pow field")
		return
	}

	// SPEC.md §10.4 step 1: envelope size check.
	if len(envBytes) > s.cfg.MaxEnvelopeSize {
		s.writeError(w, http.StatusRequestEntityTooLarge, "envelope_too_large", "envelope exceeds max_envelope_size")
		return
	}

	// SPEC.md §10.4 step 2: proof of work check.
	mailID := shyake.MailIDOf(envBytes)
	nonce, err := shyake.ParsePowNonce(powStr)
	if !hasPow || err != nil || !shyake.PowValid(shyake.MailChallenge(mailID), nonce, s.cfg.PowBits) {
		s.writeError(w, http.StatusForbidden, "pow_invalid", "missing or insufficient proof of work")
		return
	}

	// SPEC.md §10.4 step 3: strict envelope decoding.
	env, err := shyake.ParseEnvelope(envBytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed envelope")
		return
	}

	// SPEC.md §10.4 step 4: recipient host is this instance, and account exists and is not destroyed.
	if env.Header.Recipient.Host() != s.cfg.Host {
		s.writeError(w, http.StatusNotFound, "account_not_found", "recipient is not on this instance")
		return
	}
	if err := s.store.CheckRecipientExists(env.Header.Recipient); err != nil {
		s.writeStoreError(w, err)
		return
	}

	// SPEC.md §10.4 step 5: sender host is remote and allowed by federation policy.
	if env.Header.Sender.Host() == s.cfg.Host || !s.cfg.FederationAllows(env.Header.Sender.Host()) {
		s.writeError(w, http.StatusForbidden, "federation_refused", "federation policy does not allow sender host")
		return
	}

	// SPEC.md §10.4 step 6: created_at within 300s window, and Mail ID not burned.
	now := s.now()
	if !withinWindow(env.Header.CreatedAt, now) {
		s.writeError(w, http.StatusUnauthorized, "time_out_of_window", "envelope created_at is outside the 300-second window")
		return
	}
	if s.store.IsBurned(mailID) {
		s.writeError(w, http.StatusGone, "burned", "mail was burned")
		return
	}

	// SPEC.md §10.4 step 7: recipient has not blocked sender address or host.
	if err := s.store.CheckRelayRecipient(env.Header.Recipient, env.Header.Sender); err != nil {
		s.writeStoreError(w, err)
		return
	}

	// SPEC.md §10.4 step 8: fetch sender identity and verify envelope signature.
	id, err := s.fetchRemoteIdentity(r.Context(), env.Header.Sender)
	if err != nil {
		if errors.Is(err, outbound.ErrRefusedHost) {
			s.writeError(w, http.StatusForbidden, "federation_refused", "sender host refused by outbound policy")
			return
		}
		s.writeError(w, http.StatusBadGateway, "identity_unavailable", "could not fetch sender identity")
		return
	}
	if _, err := env.Verify(id.IdentityKey); err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "envelope signature verification failed")
		return
	}

	if err := s.store.DeliverRelay(mailID, env.Header.Sender, env.Header.Recipient, env.Header.CreatedAt, now, envBytes); err != nil {
		s.writeStoreError(w, err)
		return
	}

	s.writeJSON(w, http.StatusCreated, mailIDResponse{MailID: mailID.String()})
}
