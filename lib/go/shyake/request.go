package shyake

import "strings"

// KeyKind names the key that signs a request: the Shyake-Key header (SPEC.md
// §9.3).
type KeyKind uint8

// Request keys of SPEC.md §9.3.
const (
	KeyIdentity KeyKind = 1
	KeyRecovery KeyKind = 2
)

// String returns the Shyake-Key header value.
func (k KeyKind) String() string {
	switch k {
	case KeyIdentity:
		return "identity"
	case KeyRecovery:
		return "recovery"
	}
	return ""
}

// ParseKeyKind decodes a Shyake-Key header value.
func ParseKeyKind(s string) (KeyKind, error) {
	switch s {
	case "identity":
		return KeyIdentity, nil
	case "recovery":
		return KeyRecovery, nil
	}
	return 0, ErrInvalid
}

// Request holds what a request signature covers (SPEC.md §9.3).
type Request struct {
	Method  string
	Host    string
	Path    string
	Address Address
	Key     KeyKind
	Time    uint64
	Body    []byte
}

// SigningBytes returns the bytes a request signature covers (SPEC.md §9.3).
// It refuses a method that is not uppercase ASCII letters, a host that is not
// canonical, a path outside the characters of SPEC.md §9.1 or with a leading
// "/", and an unknown key.
func (q *Request) SigningBytes() ([]byte, error) {
	if !validMethod(q.Method) || !validPath(q.Path) {
		return nil, ErrInvalid
	}
	if _, err := ParseHost(q.Host); err != nil {
		return nil, err
	}
	if q.Key != KeyIdentity && q.Key != KeyRecovery {
		return nil, ErrInvalid
	}
	body := sha256Sum(q.Body)
	w := writer{}
	w.ascii8(q.Method)
	w.ascii8(q.Host)
	w.var16([]byte(q.Path))
	w.address(q.Address)
	w.u8(uint8(q.Key))
	w.u64(q.Time)
	w.raw(body[:])
	return w.bytes()
}

func validMethod(s string) bool {
	if s == "" {
		return false
	}
	for i := 0; i < len(s); i++ {
		if s[i] < 'A' || s[i] > 'Z' {
			return false
		}
	}
	return true
}

// validPath allows A-Z a-z 0-9 - . _ ~ @ : / in the path, and ? = & as well
// in the query (SPEC.md §9.1).
func validPath(s string) bool {
	if strings.HasPrefix(s, "/") {
		return false
	}
	query := false
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch {
		case isLower(c), isDigit(c), c >= 'A' && c <= 'Z', strings.IndexByte("-._~@:/", c) >= 0:
		case c == '?':
			query = true
		case query && (c == '=' || c == '&'):
		default:
			return false
		}
	}
	return true
}

// SignRequest signs q with k (SPEC.md §9.3). EncodeBase64 of the result is the
// Shyake-Signature header.
func SignRequest(k *SigningKey, q *Request) (Signature, error) { return signRequest(k, q) }

func signRequest(s signer, q *Request) (Signature, error) {
	b, err := q.SigningBytes()
	if err != nil {
		return Signature{}, err
	}
	return s.sign(labelRequest, b)
}

// VerifyRequest checks a request signature (SPEC.md §9.3 check 3). It does
// not check the time or which key the endpoint accepts.
func VerifyRequest(pub DSAPublicKey, q *Request, sig []byte) error {
	b, err := q.SigningBytes()
	if err != nil {
		return err
	}
	if len(sig) != DSASignatureSize {
		return ErrSignature
	}
	if !verifySignature(&pub, labelRequest, b, (*Signature)(sig)) {
		return ErrSignature
	}
	return nil
}
