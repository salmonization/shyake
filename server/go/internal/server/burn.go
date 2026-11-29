package server

import (
	"encoding/json"
	"errors"
	"net/http"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/outbound"
)

type burnResponse struct {
	Relay string `json:"relay"`
}

type relayBurnRequest struct {
	Statement string `json:"statement"`
}

func (s *Server) handlePostBurn(w *responseRecorder, r *http.Request, target string) {
	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	auth, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, nil)
	if !ok {
		return
	}

	obj, err := parseJSONStrict(body)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "malformed JSON body")
		return
	}

	stmtBytes, err := obj.Binary("statement")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "missing or invalid statement")
		return
	}

	st, err := shyake.ParseBurnStatement(stmtBytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed burn statement")
		return
	}

	if st.Actor != auth.addr || st.Verify(auth.account.IdentityKey) != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "burn statement actor or signature invalid")
		return
	}

	remoteHost, err := s.store.BurnLocal(st.MailID, st.Actor, stmtBytes, s.now())
	if err != nil {
		s.writeStoreError(w, err)
		return
	}

	if remoteHost == "" {
		s.writeJSON(w, http.StatusOK, burnResponse{Relay: "none"})
		return
	}

	if !s.cfg.FederationAllows(remoteHost) {
		s.writeJSON(w, http.StatusOK, burnResponse{Relay: "failed"})
		return
	}

	reqBody, err := json.Marshal(relayBurnRequest{Statement: shyake.EncodeBase64(stmtBytes)})
	if err != nil {
		s.writeJSON(w, http.StatusOK, burnResponse{Relay: "failed"})
		return
	}

	resp, err := s.outbound.Do(r.Context(), http.MethodPost, remoteHost, "relay/burn", reqBody, outbound.MaxRelayResponseBytes)
	if err == nil && resp.StatusCode >= 200 && resp.StatusCode < 300 {
		_ = s.store.MarkBurnRelayed(st.MailID)
		s.writeJSON(w, http.StatusOK, burnResponse{Relay: "done"})
		return
	}

	s.writeJSON(w, http.StatusOK, burnResponse{Relay: "failed"})
}

func (s *Server) handlePostRelayBurn(w *responseRecorder, r *http.Request) {
	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	obj, err := parseJSONStrict(body)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "malformed JSON body")
		return
	}

	stmtBytes, err := obj.Binary("statement")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "missing or invalid statement")
		return
	}

	// SPEC.md §11.2 step 1: strict decode.
	st, err := shyake.ParseBurnStatement(stmtBytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed burn statement")
		return
	}

	// SPEC.md §11.2 step 2: unknown mail answers 200 {}.
	meta := s.store.FindMailMeta(st.MailID)
	if meta == nil {
		s.writeJSON(w, http.StatusOK, struct{}{})
		return
	}

	// SPEC.md §11.2 step 3: actor must be party, remote, and allowed by federation policy.
	if st.Actor.String() != meta.Sender && st.Actor.String() != meta.Recipient {
		s.writeError(w, http.StatusForbidden, "not_a_party", "actor is neither sender nor recipient")
		return
	}
	if st.Actor.Host() == s.cfg.Host || !s.cfg.FederationAllows(st.Actor.Host()) {
		s.writeError(w, http.StatusForbidden, "federation_refused", "federation policy does not allow actor host")
		return
	}

	// SPEC.md §11.2 step 4: fetch actor's identity and verify signature.
	id, err := s.fetchRemoteIdentity(r.Context(), st.Actor)
	if err != nil {
		if errors.Is(err, outbound.ErrRefusedHost) {
			s.writeError(w, http.StatusForbidden, "federation_refused", "actor host refused by outbound policy")
			return
		}
		s.writeError(w, http.StatusBadGateway, "identity_unavailable", "could not fetch actor identity")
		return
	}
	if err := st.Verify(id.IdentityKey); err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "burn statement signature verification failed")
		return
	}

	// SPEC.md §11.2 step 5: delete every entry and keep a burn record.
	if err := s.store.BurnRelayed(st.MailID, s.now()); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, struct{}{})
}
