package server

import (
	"net/http"

	"github.com/salmonization/shyake/lib/go/shyake"
)

type identityResponse struct {
	Address      string         `json:"address"`
	IdentityKey  string         `json:"identity_key"`
	RecoveryKey  string         `json:"recovery_key"`
	Endorsement  string         `json:"endorsement"`
	Replacements []string       `json:"replacements"`
	Instance     descriptorBody `json:"instance"`
}

func (s *Server) handleGetAccount(w *responseRecorder, r *http.Request, target, rawAddr string) {
	addr, err := shyake.ParseAddress(rawAddr)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "address_invalid", "address is not canonical")
		return
	}

	if addr.Host() != s.cfg.Host {
		body, err := readBodyLimited(r, maxDefaultBody)
		if err != nil {
			s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
			return
		}
		if _, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, nil); !ok {
			return
		}
		s.proxyGetAccount(w, r, addr)
		return
	}

	acc, err := s.store.GetAccount(addr)
	if err != nil {
		s.writeStoreError(w, err)
		return
	}

	repls := make([]string, len(acc.Replacements))
	for i, st := range acc.Replacements {
		repls[i] = shyake.EncodeBase64(st)
	}

	s.writeJSON(w, http.StatusOK, identityResponse{
		Address:      acc.Address,
		IdentityKey:  shyake.EncodeBase64(acc.IdentityKey[:]),
		RecoveryKey:  shyake.EncodeBase64(acc.RecoveryKey[:]),
		Endorsement:  shyake.EncodeBase64(acc.Endorsement),
		Replacements: repls,
		Instance:     s.descriptor(),
	})
}

func (s *Server) handlePostAccounts(w *responseRecorder, r *http.Request, target string) {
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

	addr, err := shyake.ParseAddress(r.Header.Get("Shyake-Address"))
	if err != nil || addr.Host() != s.cfg.Host {
		s.writeError(w, http.StatusBadRequest, "address_invalid", "Shyake-Address is invalid or for another host")
		return
	}

	idKeyBytes, err := obj.Binary("identity_key")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "missing or invalid identity_key")
		return
	}
	recKeyBytes, err := obj.Binary("recovery_key")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "missing or invalid recovery_key")
		return
	}
	endBytes, err := obj.Binary("endorsement")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "missing or invalid endorsement")
		return
	}
	inviteCode, hasInvite, err := obj.OptionalString("invite")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "invalid invite field")
		return
	}

	if len(idKeyBytes) != shyake.DSAPublicKeySize || len(recKeyBytes) != shyake.DSAPublicKeySize {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "invalid ML-DSA-87 public key length")
		return
	}
	var idKey, recKey shyake.DSAPublicKey
	copy(idKey[:], idKeyBytes)
	copy(recKey[:], recKeyBytes)

	// SPEC.md §13.1: check proof of work before verifying any signature or reading storage.
	fp := shyake.FingerprintOf(idKey, recKey)
	nonce, err := shyake.ParsePowNonce(r.Header.Get("Shyake-Pow"))
	if err != nil || !shyake.PowValid(shyake.RegistrationChallenge(fp, addr), nonce, s.cfg.PowBits) {
		s.writeError(w, http.StatusForbidden, "pow_invalid", "missing or insufficient proof of work")
		return
	}

	reqTime, ok := parseUnixTimeHeader(r.Header.Get("Shyake-Time"))
	if !ok {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "missing or invalid Shyake-Time")
		return
	}
	now := s.now()
	if !withinWindow(reqTime, now) {
		s.writeError(w, http.StatusUnauthorized, "time_out_of_window", "request time is outside the 300-second window")
		return
	}

	keyKind, err := shyake.ParseKeyKind(r.Header.Get("Shyake-Key"))
	if err != nil || keyKind != shyake.KeyIdentity {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "registration must be signed with identity key")
		return
	}

	sigBytes, err := shyake.DecodeBase64(r.Header.Get("Shyake-Signature"))
	if err != nil || len(sigBytes) != shyake.DSASignatureSize {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "invalid Shyake-Signature")
		return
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
	if err := shyake.VerifyRequest(idKey, q, sigBytes); err != nil {
		s.writeError(w, http.StatusUnauthorized, "auth_failed", "request signature verification failed")
		return
	}

	end, err := shyake.ParseEndorsement(endBytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed key endorsement")
		return
	}
	if _, err := end.Verify(idKey); err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "endorsement verification failed")
		return
	}
	if !validEndorsementTime(end, now) {
		s.writeError(w, http.StatusUnauthorized, "time_out_of_window", "endorsement validity period is expired or too far in the future")
		return
	}

	if err := s.store.RegisterAccount(addr, idKey, recKey, endBytes, end.NotBefore, inviteCode, hasInvite, now); err != nil {
		s.writeStoreError(w, err)
		return
	}

	s.writeJSON(w, http.StatusCreated, struct{}{})
}

func validEndorsementTime(end *shyake.Endorsement, now uint64) bool {
	if end.NotAfter <= now {
		return false
	}
	if end.NotBefore > now && end.NotBefore-now > shyake.ClockSkew {
		return false
	}
	return true
}

func (s *Server) handlePutEndorsement(w *responseRecorder, r *http.Request, target, rawAddr string) {
	addr, err := shyake.ParseAddress(rawAddr)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "address_invalid", "address is not canonical")
		return
	}

	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	auth, ok := s.authenticate(w, r, target, body, shyake.KeyIdentity, &addr)
	if !ok {
		return
	}

	obj, err := parseJSONStrict(body)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "malformed JSON body")
		return
	}
	endBytes, err := obj.Binary("endorsement")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "missing or invalid endorsement")
		return
	}

	end, err := shyake.ParseEndorsement(endBytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed key endorsement")
		return
	}
	if _, err := end.Verify(auth.account.IdentityKey); err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "endorsement verification failed")
		return
	}
	if !validEndorsementTime(end, s.now()) {
		s.writeError(w, http.StatusUnauthorized, "time_out_of_window", "endorsement validity period is expired or too far in the future")
		return
	}

	if err := s.store.UpdateEndorsement(addr, endBytes, end.NotBefore); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Server) handlePostReplacement(w *responseRecorder, r *http.Request, target, rawAddr string) {
	addr, err := shyake.ParseAddress(rawAddr)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "address_invalid", "address is not canonical")
		return
	}

	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	if _, ok := s.authenticate(w, r, target, body, shyake.KeyRecovery, &addr); !ok {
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
	endBytes, err := obj.Binary("endorsement")
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "missing or invalid endorsement")
		return
	}

	st, err := shyake.ParseReplacementStatement(stmtBytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed replacement statement")
		return
	}
	end, err := shyake.ParseEndorsement(endBytes)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "malformed_object", "malformed key endorsement")
		return
	}

	if err := s.store.ReplaceIdentity(addr, st, stmtBytes, end, endBytes); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, struct{}{})
}

func (s *Server) handleDeleteAccount(w *responseRecorder, r *http.Request, target, rawAddr string) {
	addr, err := shyake.ParseAddress(rawAddr)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "address_invalid", "address is not canonical")
		return
	}

	body, err := readBodyLimited(r, maxDefaultBody)
	if err != nil {
		s.writeError(w, http.StatusBadRequest, "bad_request", "request body too large or unreadable")
		return
	}

	if _, ok := s.authenticate(w, r, target, body, shyake.KeyRecovery, &addr); !ok {
		return
	}

	if err := s.store.DestroyAccount(addr); err != nil {
		s.writeStoreError(w, err)
		return
	}
	s.writeJSON(w, http.StatusOK, struct{}{})
}
