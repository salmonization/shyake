package shyake

// NotifyChallengeSize is the length of a notification channel challenge
// (SPEC.md §9.6).
const NotifyChallengeSize = 32

// NotifyLogin holds what a notification channel login signs (SPEC.md §9.6).
type NotifyLogin struct {
	Host      string
	Address   Address
	Challenge [NotifyChallengeSize]byte
}

// SigningBytes returns the bytes a login signature covers (SPEC.md §9.6). It
// refuses a host that is not canonical.
func (n *NotifyLogin) SigningBytes() ([]byte, error) {
	if _, err := ParseHost(n.Host); err != nil {
		return nil, err
	}
	w := writer{}
	w.ascii8(n.Host)
	w.address(n.Address)
	w.raw(n.Challenge[:])
	return w.bytes()
}

// SignNotifyLogin signs n with the account's identity key k (SPEC.md §9.6).
// EncodeBase64 of the result is the signature member of the login.
func SignNotifyLogin(k *SigningKey, n *NotifyLogin) (Signature, error) {
	return signNotifyLogin(k, n)
}

func signNotifyLogin(s signer, n *NotifyLogin) (Signature, error) {
	b, err := n.SigningBytes()
	if err != nil {
		return Signature{}, err
	}
	return s.sign(labelNotify, b)
}

// VerifyNotifyLogin checks a login signature with the account's identity key
// (SPEC.md §9.6 step 3). It does not check that the account exists.
func VerifyNotifyLogin(pub DSAPublicKey, n *NotifyLogin, sig []byte) error {
	b, err := n.SigningBytes()
	if err != nil {
		return err
	}
	if len(sig) != DSASignatureSize {
		return ErrSignature
	}
	if !verifySignature(&pub, labelNotify, b, (*Signature)(sig)) {
		return ErrSignature
	}
	return nil
}
