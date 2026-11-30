package server

import (
	"context"
	"encoding/json"
	"errors"
	"net/http"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/fed"
	"github.com/salmonization/shyake/server/go/internal/store"
)

var errRelayUnreachable = fail(http.StatusBadGateway, "relay_unreachable",
	"The other instance did not answer in time, or answered with an error.")

// relayOut relays a submitted mail to the recipient's host (SPEC.md §10.1
// step 8, §10.3). k are the sender's keys that verified the envelope.
func (s *Server) relayOut(q *request, e *store.Envelope, k store.Keys, nonce shyake.PowNonce,
	answer mailIDAnswer,
) (*reply, error) {
	held, err := s.st.CheckOutbound(e.ID)
	if err != nil {
		return nil, storeError(err)
	}
	if held {
		return ok(answer)
	}
	host := hostOf(e.Recipient)
	if !s.federates(host) {
		return nil, errFederationRefused
	}
	body, err := json.Marshal(map[string]string{
		"envelope": shyake.EncodeBase64(e.Raw),
		"pow":      shyake.EncodeBase64(nonce[:]),
	})
	if err != nil {
		return nil, err
	}
	ans, err := s.fed.Do(q.r.Context(), http.MethodPost, host, "relay", body)
	switch {
	case errors.Is(err, fed.ErrRefused):
		return nil, errFederationRefused
	case err != nil:
		return nil, errRelayUnreachable
	case ans.Status >= 200 && ans.Status < 300:
	case forwardRefusal(ans.Status):
		code, valid := errorCode(ans.Body)
		if !valid {
			return nil, errRelayUnreachable
		}
		return nil, fail(ans.Status, code, "The recipient's instance refused the mail.")
	default:
		return nil, errRelayUnreachable
	}
	if err := s.st.StoreSent(e, k, q.now); err != nil {
		return nil, storeError(err)
	}
	s.waiters.notify(e.Sender)
	return &reply{status: http.StatusCreated, body: answer}, nil
}

// forwardRefusal reports whether the refusal of a relay is forwarded with
// its status and code: 4xx other than 408 and 429, or 507 (SPEC.md §10.3
// step 4).
func forwardRefusal(status int) bool {
	return status == http.StatusInsufficientStorage ||
		(status >= 400 && status < 500 && status != http.StatusRequestTimeout && status != http.StatusTooManyRequests)
}

// errorCode reads the error code of another instance's error answer. It
// accepts only a code of SPEC.md §9.2 (SPEC.md §10.3 step 4).
func errorCode(body []byte) (string, bool) {
	o, err := shyake.ParseJSONObject(body)
	if err != nil {
		return "", false
	}
	code, err := o.String("error")
	if err != nil || !errorCodes[code] {
		return "", false
	}
	return code, true
}

// errorCodes are the codes of SPEC.md §9.2.
var errorCodes = map[string]bool{
	"bad_request": true, "malformed_object": true, "address_invalid": true, "auth_failed": true,
	"time_out_of_window": true, "pow_invalid": true, "registration_closed": true,
	"invite_required": true, "invite_invalid": true, "federation_refused": true, "blocked": true,
	"not_a_party": true, "account_not_found": true, "mail_not_found": true, "address_taken": true,
	"account_destroyed": true, "burned": true, "envelope_too_large": true, "wrong_host": true,
	"rate_limited": true, "internal_error": true, "relay_unreachable": true,
	"identity_unavailable": true, "mailbox_full": true,
}

// relayIn is POST relay. It runs the checks of SPEC.md §10.4 in their order.
func (s *Server) relayIn(q *request) (*reply, error) {
	o, err := s.object(q)
	if err != nil {
		return nil, err
	}
	raw, err := binary(o, "envelope")
	if err != nil {
		return nil, err
	}
	nonce, _, err := o.OptionalBinary("pow")
	if err != nil {
		return nil, badRequest("The member pow is not base64url text.")
	}
	if len(raw) > s.cfg.MaxEnvelopeSize {
		return nil, errTooLarge
	}
	id := shyake.MailIDOf(raw)
	if _, err := s.checkPow(shyake.MailChallenge(id), nonce); err != nil {
		return nil, err
	}
	env, err := shyake.ParseEnvelope(raw)
	if err != nil {
		return nil, malformed("The envelope does not decode.")
	}
	h := env.Header
	if h.Recipient.Host() != s.host {
		return nil, storeError(store.ErrAccountNotFound)
	}
	a, err := s.st.Account(h.Recipient.String())
	if err != nil {
		return nil, storeError(err)
	}
	if a.Destroyed {
		return nil, storeError(store.ErrAccountDestroyed)
	}
	if !s.federates(h.Sender.Host()) {
		return nil, errFederationRefused
	}
	if !inWindow(h.CreatedAt, q.now) {
		return nil, timeOutOfWindow("created_at is more than 300 seconds from the instance's clock.")
	}
	e := &store.Envelope{
		ID:         id[:],
		Raw:        raw,
		Sender:     h.Sender.String(),
		SenderHost: h.Sender.Host(),
		Recipient:  h.Recipient.String(),
		CreatedAt:  h.CreatedAt,
	}
	if err := s.st.CheckInbound(e); err != nil {
		return nil, storeError(err)
	}
	identity, err := s.fetchIdentity(q.r.Context(), h.Sender)
	if err != nil {
		return nil, err
	}
	if _, err := env.Verify(identity); err != nil {
		return nil, malformed("The envelope signature does not verify with the sender's identity key.")
	}
	if err := s.st.DeliverInbound(e, s.cfg.MaxMailboxBytes, q.now); err != nil {
		return nil, storeError(err)
	}
	s.waiters.notify(e.Recipient)
	return &reply{status: http.StatusCreated, body: mailIDAnswer{id.String()}}, nil
}

// relayBurnIn is POST relay/burn (SPEC.md §11.2).
func (s *Server) relayBurnIn(q *request) (*reply, error) {
	o, err := s.object(q)
	if err != nil {
		return nil, err
	}
	raw, err := binary(o, "statement")
	if err != nil {
		return nil, err
	}
	st, err := shyake.ParseBurnStatement(raw)
	if err != nil {
		return nil, malformed("The Burn Statement does not decode.")
	}
	sender, recipient, held, err := s.st.MailParties(st.MailID[:])
	if err != nil {
		return nil, err
	}
	if !held {
		return ok(empty{})
	}
	actor := st.Actor.String()
	if actor != sender && actor != recipient {
		return nil, storeError(store.ErrNotAParty)
	}
	if !s.federates(st.Actor.Host()) {
		return nil, errFederationRefused
	}
	identity, err := s.fetchIdentity(q.r.Context(), st.Actor)
	if err != nil {
		return nil, err
	}
	if st.Verify(identity) != nil {
		return nil, malformed("The statement does not verify with the actor's identity key.")
	}
	if err := s.st.BurnRelayed(st.MailID[:], q.now); err != nil {
		return nil, err
	}
	return ok(empty{})
}

// fetchIdentity gets the identity key of a remote address from its own host
// (SPEC.md §10.4 step 8, §11.2 step 4).
func (s *Server) fetchIdentity(ctx context.Context, addr shyake.Address) (shyake.DSAPublicKey, error) {
	ans, err := s.fed.Do(ctx, http.MethodGet, addr.Host(), "accounts/"+addr.String(), nil)
	if errors.Is(err, fed.ErrRefused) {
		return shyake.DSAPublicKey{}, errFederationRefused
	}
	if err != nil || ans.Status < 200 || ans.Status >= 300 {
		return shyake.DSAPublicKey{}, errIdentityUnavailable
	}
	id, err := shyake.ParseIdentity(ans.Body, addr)
	if err != nil {
		return shyake.DSAPublicKey{}, errIdentityUnavailable
	}
	return id.IdentityKey, nil
}

func hostOf(addr string) string {
	a, err := shyake.ParseAddress(addr)
	if err != nil {
		return ""
	}
	return a.Host()
}
