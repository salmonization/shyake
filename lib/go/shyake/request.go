package shyake

// Request signing bytes (SPEC.md §9.3), context "shyake/v1/request":
//
//	method     ascii8     for example "POST"
//	host       ascii8     canonical host of the instance
//	path       text16     request target after the base URL, no leading "/"
//	address    address    same as Shyake-Address
//	key        u8         1 for identity, 2 for recovery
//	time       u64        same as Shyake-Time
//	body_hash  bytes[32]  SHA-256 of the exact body bytes

// KeyKind names the key that signs a request: the Shyake-Key header.
type KeyKind uint8

// Request keys.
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

// Request holds what a request signature covers.
type Request struct {
	Method  string
	Host    string
	Path    string
	Address Address
	Key     KeyKind
	Time    uint64
	Body    []byte
}

// SigningBytes returns the bytes that the request signature covers. It
// refuses a host that is not canonical and an unknown key.
func (q *Request) SigningBytes() ([]byte, error) {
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
	w.text16(q.Path)
	w.address(q.Address)
	w.u8(uint8(q.Key))
	w.u64(q.Time)
	w.raw(body[:])
	return w.bytes()
}

// SignRequest signs q with k. The result is the Shyake-Signature header after
// EncodeBase64.
func SignRequest(k *SigningKey, q *Request) (Signature, error) { return signRequest(k, q) }

func signRequest(s signer, q *Request) (Signature, error) {
	b, err := q.SigningBytes()
	if err != nil {
		return Signature{}, err
	}
	return s.sign(labelRequest, b)
}

// VerifyRequest checks a request signature. It does not check the time or
// which key the endpoint accepts.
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
