package server

import (
	"errors"
	"net/http"
	"strconv"
	"time"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/store"
)

type mailIDResponse struct {
	MailID string `json:"mail_id"`
}

type mailListEntry struct {
	MailID     string `json:"mail_id"`
	Sender     string `json:"sender"`
	Recipient  string `json:"recipient"`
	CreatedAt  uint64 `json:"created_at"`
	ReceivedAt uint64 `json:"received_at"`
	Size       int    `json:"size"`
}

type mailListResponse struct {
	Entries []mailListEntry `json:"entries"`
	Cursor  string          `json:"cursor"`
}

type mailDetailResponse struct {
	Envelope   string   `json:"envelope"`
	Folders    []string `json:"folders"`
	ReceivedAt uint64   `json:"received_at"`
}

type blocksResponse struct {
	Blocks []string `json:"blocks"`
}

func (s *Server) handlePostMail(w *responseRecorder, r *http.Request, target string) {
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

	// SPEC.md §10.1 step 1: envelope size check.
	if len(envBytes) > s.cfg.MaxEnvelopeSize {
		s.writeError(w, http.StatusRequestEntityTooLarge, "envelope_too_large", "envelope exceeds max_envelope_size")
		return
	}

	// SPEC.md §10.1 step 2: proof of work check before signature or storage.
	mailID := shyake.MailIDOf(envBytes)
	powHeader := r.Header.Get("Shyake-Pow")
	nonce, err := shyake.ParsePowNonce(powHeader)
	if err != nil || !shyake.PowValid(shyake.MailChallenge(mailID), nonce, s.cfg.PowBits) {
		s.writeError(w, http.StatusForbidden, "pow_invalid", "missing or insufficient proof of work")
		return
	}

	// SPEC.md §10.1 step 3: request authentication.
	auth, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, nil)
	if !ok {
		return
	}

	// SPEC.md §10.1 step 4: strict envelope decoding.
	env, err := shyake.ParseEnvelope(envBytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed envelope")
		return
	}

	// SPEC.md §10.1 step 5: sender matches authenticated account.
	if env.Header.Sender != auth.addr {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "envelope sender does not match authenticated account")
		return
	}

	// SPEC.md §10.1 step 6: created_at within 300s window.
	now := s.now()
	if !withinWindow(env.Header.CreatedAt, now) {
		s.writeError(w, http.StatusUnauthorized, "time_out_of_window", "envelope created_at is outside the 300-second window")
		return
	}

	// SPEC.md §10.1 step 7: envelope signature valid for sender's identity key.
	if _, err := env.Verify(auth.account.IdentityKey); err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "envelope signature verification failed")
		return
	}

	// SPEC.md §10.1 step 8: mail not burned.
	if s.store.IsBurned(mailID) {
		s.writeError(w, http.StatusGone, "burned", "mail was burned")
		return
	}

	if s.store.HasSentMail(auth.addr, mailID) {
		s.writeJSON(w, http.StatusOK, mailIDResponse{MailID: mailID.String()})
		return
	}

	if env.Header.Recipient.Host() == s.cfg.Host {
		err := s.store.DeliverLocal(mailID, env.Header.Sender, env.Header.Recipient, env.Header.CreatedAt, now, envBytes)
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

	s.relayOutbound(w, r, mailID, env, envBytes, powHeader, now)
}

func parseStrictUint(s string) (uint64, bool) {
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

func (s *Server) handleGetMailList(w *responseRecorder, r *http.Request, target string, query map[string]string) {
	for k := range query {
		switch k {
		case "folder", "after", "limit", "wait":
		default:
			s.writeError(w, http.StatusBadRequest, "bad_request", "unknown query parameter")
			return
		}
	}

	folder := query["folder"]
	if folder != "inbox" && folder != "sent" {
		s.writeError(w, http.StatusBadRequest, "bad_request", "folder must be inbox or sent")
		return
	}

	var afterSeq uint64
	afterRaw, hasAfter := query["after"]
	if hasAfter {
		if len(afterRaw) > 128 {
			s.writeError(w, http.StatusBadRequest, "bad_request", "invalid after cursor")
			return
		}
		n, ok := parseStrictUint(afterRaw)
		if !ok {
			s.writeError(w, http.StatusBadRequest, "bad_request", "invalid after cursor")
			return
		}
		afterSeq = n
	}

	limit := 100
	if rawLimit, ok := query["limit"]; ok {
		n, valid := parseStrictUint(rawLimit)
		if !valid || n < 1 || n > 500 {
			s.writeError(w, http.StatusBadRequest, "bad_request", "limit must be between 1 and 500")
			return
		}
		limit = int(n)
	}

	waitSec := 0
	if rawWait, ok := query["wait"]; ok {
		n, valid := parseStrictUint(rawWait)
		if !valid || n > 30 {
			s.writeError(w, http.StatusBadRequest, "bad_request", "wait must be between 0 and 30")
			return
		}
		waitSec = int(n)
	}

	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	auth, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, nil)
	if !ok {
		return
	}

	entries, cursor, ch, unsub, err := s.store.ListMailOrSubscribe(auth.addr, folder, afterSeq, hasAfter, limit, waitSec > 0)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}

	if len(entries) == 0 && ch != nil {
		defer unsub()
		timer := time.NewTimer(time.Duration(waitSec) * time.Second)
		defer timer.Stop()

		select {
		case <-ch:
			entries, cursor, _, _, err = s.store.ListMailOrSubscribe(auth.addr, folder, afterSeq, hasAfter, limit, false)
			if err != nil {
				s.writeStoreError(w, err)
				return
			}
		case <-timer.C:
		case <-r.Context().Done():
			return
		}
	}

	respEntries := make([]mailListEntry, len(entries))
	for i, e := range entries {
		respEntries[i] = mailListEntry{
			MailID:     e.MailID,
			Sender:     e.Sender,
			Recipient:  e.Recipient,
			CreatedAt:  e.CreatedAt,
			ReceivedAt: e.ReceivedAt,
			Size:       e.Size,
		}
	}

	s.writeJSON(w, http.StatusOK, mailListResponse{
		Entries: respEntries,
		Cursor:  cursor,
	})
}

func (s *Server) handleGetMail(w *responseRecorder, r *http.Request, target, rawID string) {
	mailID, err := shyake.ParseMailID(rawID)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "invalid mail_id")
		return
	}

	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	auth, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, nil)
	if !ok {
		return
	}

	m, err := s.store.GetMail(auth.addr, mailID)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}

	s.writeJSON(w, http.StatusOK, mailDetailResponse{
		Envelope:   shyake.EncodeBase64(m.Envelope),
		Folders:    m.Folders,
		ReceivedAt: m.ReceivedAt,
	})
}

func (s *Server) handleGetBlocks(w *responseRecorder, r *http.Request, target string) {
	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	auth, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, nil)
	if !ok {
		return
	}

	blocks, err := s.store.ListBlocks(auth.addr)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}

	s.writeJSON(w, http.StatusOK, blocksResponse{Blocks: blocks})
}

func validBlockTarget(raw string) bool {
	if _, err := shyake.ParseAddress(raw); err == nil {
		return true
	}
	if _, err := shyake.ParseHost(raw); err == nil {
		return true
	}
	return false
}

func (s *Server) handlePutBlock(w *responseRecorder, r *http.Request, target, blockTarget string) {
	if !validBlockTarget(blockTarget) {
		s.writeError(w, http.StatusBadRequest, "address_invalid", "block target is neither a canonical address nor a canonical host")
		return
	}

	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	auth, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, nil)
	if !ok {
		return
	}

	if err := s.store.PutBlock(auth.addr, blockTarget); err != nil {
		s.writeStoreError(w, err)
		return
	}

	s.writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Server) handleDeleteBlock(w *responseRecorder, r *http.Request, target, blockTarget string) {
	if !validBlockTarget(blockTarget) {
		s.writeError(w, http.StatusBadRequest, "address_invalid", "block target is neither a canonical address nor a canonical host")
		return
	}

	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	auth, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, nil)
	if !ok {
		return
	}

	if err := s.store.DeleteBlock(auth.addr, blockTarget); err != nil {
		s.writeStoreError(w, err)
		return
	}

	s.writeJSON(w, http.StatusOK, struct{}{})
}
