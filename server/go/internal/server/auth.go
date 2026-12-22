package server

import (
	"net/http"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/store"
)

// signed holds the authentication headers of a request (SPEC.md §9.3).
type signed struct {
	addr shyake.Address
	key  shyake.KeyKind
	time uint64
	sig  []byte
}

// principal is the account that signed a request, with the keys it had when
// the signature was checked.
type principal struct {
	addr         shyake.Address
	keys         store.Keys
	identity     shyake.DSAPublicKey
	recovery     shyake.DSAPublicKey
	replacements [][]byte
}

// signedHeaders reads the headers of a signed request and runs check 1 of
// SPEC.md §9.3.
func (s *Server) signedHeaders(q *request) (*signed, error) {
	addrText, ok1 := q.header("Shyake-Address")
	keyText, ok2 := q.header("Shyake-Key")
	timeText, ok3 := q.header("Shyake-Time")
	sigText, ok4 := q.header("Shyake-Signature")
	if !ok1 || !ok2 || !ok3 || !ok4 {
		return nil, authFailed()
	}
	h := &signed{}
	var err error
	if h.addr, err = shyake.ParseAddress(addrText); err != nil {
		return nil, authFailed()
	}
	if h.key, err = shyake.ParseKeyKind(keyText); err != nil {
		return nil, authFailed()
	}
	if h.time, ok1 = parseDecimal(timeText); !ok1 {
		return nil, authFailed()
	}
	if h.sig, err = shyake.DecodeBase64(sigText); err != nil ||
		len(h.sig) != shyake.DSASignatureSize {
		return nil, authFailed()
	}
	if !inWindow(h.time, q.now) {
		return nil, timeOutOfWindow(
			"Shyake-Time is more than 300 seconds from the instance's clock.",
		)
	}
	return h, nil
}

// verifySignature runs check 3 of SPEC.md §9.3 with the key pub.
func (s *Server) verifySignature(q *request, h *signed, pub shyake.DSAPublicKey) error {
	req := &shyake.Request{
		Method:  q.r.Method,
		Host:    s.host,
		Path:    q.target,
		Address: h.addr,
		Key:     h.key,
		Time:    h.time,
		Body:    q.body,
	}
	if shyake.VerifyRequest(pub, req, h.sig) != nil {
		return authFailed()
	}
	return nil
}

// authenticate runs SPEC.md §9.3 for an endpoint that accepts the key want.
// pathAddr is the address in the path of the endpoints that act on that
// account (SPEC.md §9.5.4 to §9.5.6), and nil for every other endpoint.
func (s *Server) authenticate(
	q *request, want shyake.KeyKind, pathAddr *shyake.Address,
) (*principal, error) {
	h, err := s.signedHeaders(q)
	if err != nil {
		return nil, err
	}
	if h.addr.Host() != s.host {
		return nil, authFailed()
	}
	a, err := s.st.Account(h.addr.String())
	switch {
	case err == store.ErrAccountNotFound:
		return nil, authFailed()
	case err != nil:
		return nil, err
	case a.Destroyed:
		return nil, storeError(store.ErrAccountDestroyed)
	}
	if pathAddr != nil && *pathAddr != h.addr {
		return nil, authFailed()
	}
	if h.key != want {
		return nil, authFailed()
	}
	p := &principal{addr: h.addr, keys: a.Keys(), replacements: a.Replacements}
	copy(p.identity[:], a.IdentityKey)
	copy(p.recovery[:], a.RecoveryKey)
	pub := p.identity
	if want == shyake.KeyRecovery {
		pub = p.recovery
	}
	if err := s.verifySignature(q, h, pub); err != nil {
		return nil, err
	}
	if err := s.limitAccount(h.addr); err != nil {
		return nil, err
	}
	return p, nil
}

func inWindow(t, now uint64) bool {
	if t > now {
		return t-now <= shyake.ClockSkew
	}
	return now-t <= shyake.ClockSkew
}

// maxInteger is the largest integer of SPEC.md §9.1.
const maxInteger = 1<<53 - 1

// parseDecimal reads an integer of SPEC.md §9.1 in decimal: digits only, with
// no sign and no leading zero, at most maxInteger.
func parseDecimal(s string) (uint64, bool) {
	if s == "" || len(s) > 16 || (len(s) > 1 && s[0] == '0') {
		return 0, false
	}
	var n uint64
	for i := 0; i < len(s); i++ {
		if s[i] < '0' || s[i] > '9' {
			return 0, false
		}
		n = n*10 + uint64(s[i]-'0')
	}
	return n, n <= maxInteger
}

// checkPow checks a proof of work against the instance's pow_bits (SPEC.md
// §13.1). nonce is the decoded nonce, nil when it is missing.
func (s *Server) checkPow(challenge, nonce []byte) (shyake.PowNonce, error) {
	var n shyake.PowNonce
	if len(nonce) == len(n) {
		copy(n[:], nonce)
		if shyake.PowValid(challenge, n, s.cfg.PowBits) {
			return n, nil
		}
	}
	return n, fail(
		http.StatusForbidden, "pow_invalid", "The proof of work is missing or too weak.",
	)
}

// powHeader decodes the Shyake-Pow header. A missing or undecodable header
// gives nil, which checkPow refuses.
func powHeader(q *request) []byte {
	text, present := q.header("Shyake-Pow")
	if !present {
		return nil
	}
	b, err := shyake.DecodeBase64(text)
	if err != nil {
		return nil
	}
	return b
}
