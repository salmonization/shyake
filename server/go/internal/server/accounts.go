package server

import (
	"errors"
	"net/http"

	"github.com/salmonization/shyake/lib/go/shyake"
	"github.com/salmonization/shyake/server/go/internal/fed"
	"github.com/salmonization/shyake/server/go/internal/store"
)

// identityAnswer is the body of GET accounts/<address> (SPEC.md §9.5.2).
type identityAnswer struct {
	Address      string     `json:"address"`
	IdentityKey  string     `json:"identity_key"`
	RecoveryKey  string     `json:"recovery_key"`
	Endorsement  string     `json:"endorsement"`
	Replacements []string   `json:"replacements"`
	Links        []linkJSON `json:"links"`
	Instance     descriptor `json:"instance"`
}

// linkJSON is a link to an OpenPGP key as GET accounts carries it (SPEC.md
// §8.7).
type linkJSON struct {
	Text             string `json:"text"`
	IdentityKey      string `json:"identity_key"`
	RecoveryKey      string `json:"recovery_key"`
	Signature        string `json:"signature"`
	OpenPGPSignature string `json:"openpgp_signature"`
}

func (s *Server) getInstance(*request) (*reply, error) { return ok(s.desc) }

func (s *Server) object(q *request) (*shyake.JSONObject, error) {
	o, err := shyake.ParseJSONObject(q.body)
	if err != nil {
		return nil, badRequest("The body is not a valid JSON object.")
	}
	return o, nil
}

func binary(o *shyake.JSONObject, name string) ([]byte, error) {
	b, err := o.Binary(name)
	if err != nil {
		return nil, badRequest("The member " + name + " is missing or malformed.")
	}
	return b, nil
}

func pathAddress(seg string) (shyake.Address, error) {
	a, err := shyake.ParseAddress(seg)
	if err != nil {
		return a, fail(
			http.StatusBadRequest, "address_invalid",
			"The address is not valid or not canonical.",
		)
	}
	return a, nil
}

// checkEndorsement verifies an uploaded endorsement with an identity key and
// checks its validity period against the clock (SPEC.md §9.5.4).
func checkEndorsement(
	raw []byte, identity shyake.DSAPublicKey, now uint64,
) (*shyake.Endorsement, error) {
	e, err := shyake.ParseEndorsement(raw)
	if err != nil {
		return nil, malformed("The endorsement does not decode.")
	}
	if _, err := e.Verify(identity); err != nil {
		return nil, malformed("The endorsement does not verify with the identity key.")
	}
	if (now > e.NotAfter && now-e.NotAfter > shyake.ClockSkew) ||
		(e.NotBefore > now && e.NotBefore-now > shyake.ClockSkew) {
		return nil, timeOutOfWindow("The endorsement is expired or not valid yet.")
	}
	return e, nil
}

func (s *Server) getAccount(q *request) (*reply, error) {
	addr, err := pathAddress(q.segs[1])
	if err != nil {
		return nil, err
	}
	if addr.Host() != s.host {
		return s.proxyIdentity(q, addr)
	}
	a, err := s.st.Account(addr.String())
	if err != nil {
		return nil, storeError(err)
	}
	if a.Destroyed {
		return nil, storeError(store.ErrAccountDestroyed)
	}
	ans := identityAnswer{
		Address:      addr.String(),
		IdentityKey:  shyake.EncodeBase64(a.IdentityKey),
		RecoveryKey:  shyake.EncodeBase64(a.RecoveryKey),
		Endorsement:  shyake.EncodeBase64(a.Endorsement),
		Replacements: make([]string, 0, len(a.Replacements)),
		Links:        make([]linkJSON, 0, len(a.Links)),
		Instance:     s.desc,
	}
	for _, st := range a.Replacements {
		ans.Replacements = append(ans.Replacements, shyake.EncodeBase64(st))
	}
	for _, l := range a.Links {
		ans.Links = append(ans.Links, linkJSON{
			Text:             string(l.Text),
			IdentityKey:      shyake.EncodeBase64(l.IdentityKey),
			RecoveryKey:      shyake.EncodeBase64(l.RecoveryKey),
			Signature:        shyake.EncodeBase64(l.Signature),
			OpenPGPSignature: shyake.EncodeBase64(l.OpenPGPSignature),
		})
	}
	return ok(ans)
}

// proxyIdentity answers GET accounts/<address> for another host: it fetches
// the identity there and returns the answer unchanged (SPEC.md §9.5.2).
func (s *Server) proxyIdentity(q *request, addr shyake.Address) (*reply, error) {
	if _, err := s.authenticate(q, shyake.KeyIdentity, nil); err != nil {
		return nil, err
	}
	if !s.federates(addr.Host()) {
		return nil, errFederationRefused
	}
	ans, err := s.fed.Do(
		q.r.Context(), http.MethodGet, addr.Host(), "accounts/"+addr.String(), nil,
	)
	if errors.Is(err, fed.ErrRefused) {
		return nil, errFederationRefused
	}
	if err != nil || !passOn(ans.Status) {
		return nil, errIdentityUnavailable
	}
	return &reply{status: ans.Status, raw: ans.Body}, nil
}

var errIdentityUnavailable = fail(
	http.StatusBadGateway, "identity_unavailable",
	"The instance could not fetch an identity it needs from another instance.",
)

// passOn reports whether an identity answer is returned unchanged: 2xx, or
// 4xx other than 408 and 429 (SPEC.md §9.5.2).
func passOn(status int) bool {
	return (status >= 200 && status < 300) ||
		(status >= 400 && status < 500 &&
			status != http.StatusRequestTimeout &&
			status != http.StatusTooManyRequests)
}

// federates reports whether the federation policy allows another host
// (SPEC.md §12.3). The instance's own host is never another host.
func (s *Server) federates(host string) bool {
	if host == s.host {
		return false
	}
	switch s.cfg.Federation {
	case shyake.FederationOpen:
		return true
	case shyake.FederationAllowlist:
		return s.allowed[host]
	}
	return false
}

// register is POST accounts. It runs the checks of SPEC.md §9.5.3 in their
// order. The store runs steps 6 to 9 in one transaction.
func (s *Server) register(q *request) (*reply, error) {
	o, err := s.object(q)
	if err != nil {
		return nil, err
	}
	idKey, err := o.DSAPublicKey("identity_key")
	if err != nil {
		return nil, badRequest(
			"The member identity_key is missing or is not an ML-DSA-87 public key.",
		)
	}
	recKey, err := o.DSAPublicKey("recovery_key")
	if err != nil {
		return nil, badRequest(
			"The member recovery_key is missing or is not an ML-DSA-87 public key.",
		)
	}
	endRaw, err := binary(o, "endorsement")
	if err != nil {
		return nil, err
	}
	invite, _, err := o.OptionalString("invite")
	if err != nil {
		return nil, badRequest("The member invite is not a string.")
	}
	addrText, _ := q.header("Shyake-Address")
	addr, err := pathAddress(addrText)
	if err != nil {
		return nil, err
	}
	if addr.Host() != s.host {
		return nil, fail(
			http.StatusBadRequest, "address_invalid",
			"The address's host is not this instance.",
		)
	}
	fp := shyake.FingerprintOf(idKey, recKey)
	if _, err := s.checkPow(shyake.RegistrationChallenge(fp, addr), powHeader(q)); err != nil {
		return nil, err
	}
	h, err := s.signedHeaders(q)
	if err != nil {
		return nil, err
	}
	if h.addr != addr || h.key != shyake.KeyIdentity {
		return nil, authFailed()
	}
	if err := s.verifySignature(q, h, idKey); err != nil {
		return nil, err
	}
	if err := s.limitAccount(addr); err != nil {
		return nil, err
	}
	e, err := checkEndorsement(endRaw, idKey, q.now)
	if err != nil {
		return nil, err
	}
	p := store.Policy{Mode: s.cfg.Registration, Reserved: s.reserved[addr.Local()]}
	if inv, found := s.invites[invite]; found {
		p.Invite = &inv
	}
	_, err = s.st.Register(store.Registration{
		Address:     addr.String(),
		IdentityKey: idKey[:],
		RecoveryKey: recKey[:],
		Endorsement: endRaw,
		NotBefore:   e.NotBefore,
		Invite:      invite,
	}, p, q.now)
	if err != nil {
		return nil, storeError(err)
	}
	return &reply{status: http.StatusCreated, body: empty{}}, nil
}

func (s *Server) putEndorsement(q *request) (*reply, error) {
	addr, err := pathAddress(q.segs[1])
	if err != nil {
		return nil, err
	}
	o, err := s.object(q)
	if err != nil {
		return nil, err
	}
	raw, err := binary(o, "endorsement")
	if err != nil {
		return nil, err
	}
	p, err := s.authenticate(q, shyake.KeyIdentity, &addr)
	if err != nil {
		return nil, err
	}
	e, err := checkEndorsement(raw, p.identity, q.now)
	if err != nil {
		return nil, err
	}
	if err := s.st.PutEndorsement(addr.String(), p.keys, raw, e.NotBefore); err != nil {
		return nil, storeError(err)
	}
	return ok(empty{})
}

func (s *Server) replace(q *request) (*reply, error) {
	addr, err := pathAddress(q.segs[1])
	if err != nil {
		return nil, err
	}
	o, err := s.object(q)
	if err != nil {
		return nil, err
	}
	stRaw, err := binary(o, "statement")
	if err != nil {
		return nil, err
	}
	endRaw, err := binary(o, "endorsement")
	if err != nil {
		return nil, err
	}
	p, err := s.authenticate(q, shyake.KeyRecovery, &addr)
	if err != nil {
		return nil, err
	}
	st, err := shyake.ParseReplacementStatement(stRaw)
	if err != nil {
		return nil, malformed("The statement does not decode.")
	}
	if st.Address != addr {
		return nil, malformed("The statement is for another address.")
	}
	if st.OldFingerprint != shyake.FingerprintOf(p.identity, p.recovery) {
		return nil, malformed("The statement does not replace the current identity.")
	}
	if st.Verify(p.recovery) != nil {
		return nil, malformed("The statement does not verify with the recovery key.")
	}
	e, err := checkEndorsement(endRaw, st.NewIdentityKey, q.now)
	if err != nil {
		return nil, err
	}
	err = s.st.Replace(addr.String(), p.keys, store.Replacement{
		Statement:      stRaw,
		NewIdentityKey: st.NewIdentityKey[:],
		NewRecoveryKey: st.NewRecoveryKey[:],
		Endorsement:    endRaw,
		NotBefore:      e.NotBefore,
	})
	if err != nil {
		return nil, storeError(err)
	}
	s.identityChanged(addr.String())
	return ok(empty{})
}

func (s *Server) destroy(q *request) (*reply, error) {
	addr, err := pathAddress(q.segs[1])
	if err != nil {
		return nil, err
	}
	p, err := s.authenticate(q, shyake.KeyRecovery, &addr)
	if err != nil {
		return nil, err
	}
	if err := s.st.Destroy(addr.String(), p.keys); err != nil {
		return nil, storeError(err)
	}
	s.identityChanged(addr.String())
	return ok(empty{})
}

// putLinks is PUT accounts/<address>/links. It checks the body, then the
// request authentication, then every link (SPEC.md §9.1, §9.5.12). The store
// writes the links only if the account still has the keys they were checked
// against.
func (s *Server) putLinks(q *request) (*reply, error) {
	addr, err := pathAddress(q.segs[1])
	if err != nil {
		return nil, err
	}
	links, err := shyake.ParseLinksRequest(q.body)
	if errors.Is(err, shyake.ErrMalformed) {
		return nil, malformed("The request has more than 4 links.")
	}
	if err != nil {
		return nil, badRequest("The body is not a valid links request.")
	}
	p, err := s.authenticate(q, shyake.KeyIdentity, &addr)
	if err != nil {
		return nil, err
	}
	statements := make([]*shyake.ReplacementStatement, len(p.replacements))
	for i, raw := range p.replacements {
		if statements[i], err = shyake.ParseReplacementStatement(raw); err != nil {
			return nil, err
		}
	}
	current := shyake.FingerprintOf(p.identity, p.recovery)
	stored := make([]store.Link, len(links))
	for i := range links {
		l := &links[i]
		if shyake.CheckLinkToStore(addr, l, current, statements) != nil {
			return nil, malformed("A link fails the checks of SPEC.md §9.5.12.")
		}
		stored[i] = store.Link{
			Text:             l.Text,
			IdentityKey:      l.IdentityKey[:],
			RecoveryKey:      l.RecoveryKey[:],
			Signature:        l.Signature,
			OpenPGPSignature: l.OpenPGPSignature,
		}
	}
	if err := s.st.PutLinks(addr.String(), p.keys, stored); err != nil {
		return nil, storeError(err)
	}
	return ok(empty{})
}
