package suite

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"math"
	"sync/atomic"
	"time"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"

	"github.com/salmonization/shyake/lib/go/shyake"
)

// Domain separation contexts for ML-DSA-87 signatures (SPEC.md §5.3).
const (
	CtxEndorsement = "shyake/v1/endorsement"
	CtxEnvelope    = "shyake/v1/envelope"
	CtxBurn        = "shyake/v1/burn"
	CtxReplace     = "shyake/v1/replace"
	CtxRequest     = "shyake/v1/request"
	CtxLink        = "shyake/v1/link"
)

var accountCounter atomic.Uint64

// Account holds the keys and current endorsement of a test account.
type Account struct {
	Address     shyake.Address
	Identity    *shyake.SigningKey
	Recovery    *shyake.SigningKey
	KEM         *shyake.KEMKey
	Endorsement *shyake.VerifiedEndorsement
}

// Fingerprint returns the account's identity fingerprint (SPEC.md §5.7).
func (a *Account) Fingerprint() shyake.Fingerprint {
	return shyake.FingerprintOf(a.Identity.PublicKey(), a.Recovery.PublicKey())
}

// NewAccount generates a fresh test account on host with a unique local part
// when local is empty, and signs a valid Key Endorsement (SPEC.md §7.1, §7.2).
func NewAccount(host, local string) (*Account, error) {
	if local == "" {
		n := accountCounter.Add(1)
		local = fmt.Sprintf("user%d", n)
	}
	addr, err := shyake.ParseAddress(local + "@" + host)
	if err != nil {
		return nil, fmt.Errorf("parse address: %w", err)
	}
	idKey, err := shyake.NewSigningKey()
	if err != nil {
		return nil, fmt.Errorf("new identity key: %w", err)
	}
	recKey, err := shyake.NewSigningKey()
	if err != nil {
		return nil, fmt.Errorf("new recovery key: %w", err)
	}
	kemKey, err := shyake.NewKEMKey()
	if err != nil {
		return nil, fmt.Errorf("new kem key: %w", err)
	}
	now := NowUnix()
	end, err := shyake.SignEndorsement(idKey, kemKey.PublicKey(), now-60, now+30*24*3600)
	if err != nil {
		return nil, fmt.Errorf("sign endorsement: %w", err)
	}
	return &Account{
		Address:     addr,
		Identity:    idKey,
		Recovery:    recKey,
		KEM:         kemKey,
		Endorsement: end,
	}, nil
}

// NowUnix returns the current UTC time in Unix seconds (SPEC.md §4.2).
func NowUnix() uint64 {
	t := time.Now().Unix()
	if t < 0 {
		return 0
	}
	return uint64(t)
}

// SignRaw signs msg with k using ML-DSA-87 and the given context string
// (SPEC.md §5.3, §5.6). Used by tests that need a valid signature over
// intentionally rule-breaking content.
func SignRaw(k *shyake.SigningKey, ctx string, msg []byte) (shyake.Signature, error) {
	var sig shyake.Signature
	sec := k.SecretBytes()
	defer clear(sec)

	var sk mldsa87.PrivateKey
	if err := sk.UnmarshalBinary(sec); err != nil {
		return sig, fmt.Errorf("unmarshal mldsa87 secret: %w", err)
	}
	if err := mldsa87.SignTo(&sk, msg, []byte(ctx), true, sig[:]); err != nil {
		return sig, fmt.Errorf("mldsa87 sign: %w", err)
	}
	return sig, nil
}

// CraftEndorsement encodes and signs a Key Endorsement without enforcing
// validity-period limits (SPEC.md §6.4).
func CraftEndorsement(
	id *shyake.SigningKey,
	kem shyake.KEMPublicKey,
	notBefore, notAfter uint64,
) ([]byte, error) {
	buf := make([]byte, 0, shyake.EndorsementSize)
	buf = append(buf, "SHYN"...)
	buf = append(buf, 1)
	buf = append(buf, kem[:]...)
	buf = binary.BigEndian.AppendUint64(buf, notBefore)
	buf = binary.BigEndian.AppendUint64(buf, notAfter)

	sig, err := SignRaw(id, CtxEndorsement, buf)
	if err != nil {
		return nil, err
	}
	buf = append(buf, sig[:]...)
	return buf, nil
}

func appendVar8(dst []byte, s string) ([]byte, error) {
	n := len(s)
	if n < 0 || n > math.MaxUint8 {
		return nil, fmt.Errorf("var8 length %d out of range", n)
	}
	dst = append(dst, uint8(n))
	return append(dst, s...), nil
}

func appendVar16(dst []byte, s string) ([]byte, error) {
	return appendVar16Bytes(dst, []byte(s))
}

func appendVar16Bytes(dst []byte, b []byte) ([]byte, error) {
	n := len(b)
	if n < 0 || n > math.MaxUint16 {
		return nil, fmt.Errorf("var16 length %d out of range", n)
	}
	dst = binary.BigEndian.AppendUint16(dst, uint16(n))
	return append(dst, b...), nil
}

func appendVar32Bytes(dst []byte, b []byte) ([]byte, error) {
	n := len(b)
	if n < 0 || uint64(n) > math.MaxUint32 {
		return nil, fmt.Errorf("var32 length %d out of range", n)
	}
	dst = binary.BigEndian.AppendUint32(dst, uint32(n))
	return append(dst, b...), nil
}

// CraftEnvelope encodes and signs an Envelope with arbitrary header, slots,
// and sealed_content bytes (SPEC.md §6.5).
func CraftEnvelope(
	signer *shyake.SigningKey,
	sender, recipient shyake.Address,
	createdAt uint64,
	recipSlot, senderSlot shyake.KeySlot,
	sealedContent []byte,
) ([]byte, error) {
	return CraftEnvelopeRawRecipient(
		signer, sender, recipient.String(), createdAt,
		recipSlot, senderSlot, sealedContent,
	)
}

// CraftEnvelopeRawRecipient encodes and signs an Envelope with a raw recipient
// string, so tests can craft envelopes with a non-canonical recipient address
// (SPEC.md §6.2, §6.5).
func CraftEnvelopeRawRecipient(
	signer *shyake.SigningKey,
	sender shyake.Address,
	recipient string,
	createdAt uint64,
	recipSlot, senderSlot shyake.KeySlot,
	sealedContent []byte,
) ([]byte, error) {
	sStr := sender.String()
	total := 4 + 1 + 1 + len(sStr) + 1 + len(recipient) + 8 +
		2*shyake.KeySlotSize + 4 + len(sealedContent) + shyake.DSASignatureSize

	buf := make([]byte, 0, total)
	buf = append(buf, "SHYE"...)
	buf = append(buf, 1)
	var err error
	if buf, err = appendVar8(buf, sStr); err != nil {
		return nil, err
	}
	if buf, err = appendVar8(buf, recipient); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, createdAt)

	buf = appendKeySlot(buf, recipSlot)
	buf = appendKeySlot(buf, senderSlot)

	if buf, err = appendVar32Bytes(buf, sealedContent); err != nil {
		return nil, err
	}

	sig, err := SignRaw(signer, CtxEnvelope, buf)
	if err != nil {
		return nil, err
	}
	buf = append(buf, sig[:]...)
	return buf, nil
}

func appendKeySlot(dst []byte, slot shyake.KeySlot) []byte {
	dst = append(dst, slot.KeyID[:]...)
	dst = append(dst, slot.Ciphertext[:]...)
	dst = append(dst, slot.WrappedKey[:]...)
	return dst
}

// DummyKeySlot returns a syntactically valid KeySlot filled with random bytes.
func DummyKeySlot() shyake.KeySlot {
	var slot shyake.KeySlot
	_, _ = rand.Read(slot.KeyID[:])
	_, _ = rand.Read(slot.Ciphertext[:])
	_, _ = rand.Read(slot.WrappedKey[:])
	return slot
}

// CraftValidPaddedSealedContent returns random bytes whose length satisfies the
// Padmé length rule of SPEC.md §6.5 (plaintext length P >= 1024, padme(P) == P,
// plus 16-byte Poly1305 tag).
func CraftValidPaddedSealedContent(plaintextLen uint64) []byte {
	p := shyake.PaddedLen(plaintextLen)
	out := make([]byte, p+16)
	_, _ = rand.Read(out)
	return out
}

// CraftRequestSignature signs raw request signing bytes without validating
// method or target grammar (SPEC.md §9.3).
func CraftRequestSignature(
	k *shyake.SigningKey,
	method, host, path string,
	addr shyake.Address,
	keyKind shyake.KeyKind,
	ts uint64,
	body []byte,
) (shyake.Signature, error) {
	aStr := addr.String()
	bodyHash := sha256.Sum256(body)

	buf := make([]byte, 0, 1+len(method)+1+len(host)+2+len(path)+1+len(aStr)+1+8+32)
	var err error
	if buf, err = appendVar8(buf, method); err != nil {
		return shyake.Signature{}, err
	}
	if buf, err = appendVar8(buf, host); err != nil {
		return shyake.Signature{}, err
	}
	if buf, err = appendVar16(buf, path); err != nil {
		return shyake.Signature{}, err
	}
	if buf, err = appendVar8(buf, aStr); err != nil {
		return shyake.Signature{}, err
	}
	buf = append(buf, byte(keyKind))
	buf = binary.BigEndian.AppendUint64(buf, ts)
	buf = append(buf, bodyHash[:]...)

	return SignRaw(k, CtxRequest, buf)
}

// CraftBurnStatement encodes and signs a Burn Statement with arbitrary fields
// (SPEC.md §6.7).
func CraftBurnStatement(
	signer *shyake.SigningKey,
	mailID shyake.MailID,
	actor shyake.Address,
	issuedAt uint64,
) ([]byte, error) {
	aStr := actor.String()
	buf := make([]byte, 0, 4+1+32+1+len(aStr)+8+shyake.DSASignatureSize)
	buf = append(buf, "SHYB"...)
	buf = append(buf, 1)
	buf = append(buf, mailID[:]...)
	var err error
	if buf, err = appendVar8(buf, aStr); err != nil {
		return nil, err
	}
	buf = binary.BigEndian.AppendUint64(buf, issuedAt)

	sig, err := SignRaw(signer, CtxBurn, buf)
	if err != nil {
		return nil, err
	}
	buf = append(buf, sig[:]...)
	return buf, nil
}

// BuildLink constructs a valid OpenPGP link for (addr, idKey, recKey) using
// lib/go/shyake (SPEC.md §8.7).
func BuildLink(
	addr shyake.Address,
	idKey, recKey *shyake.SigningKey,
	openPGPFP, openPGPSig []byte,
) (shyake.Link, error) {
	idPub := idKey.PublicKey()
	recPub := recKey.PublicKey()
	lt := &shyake.LinkText{
		Address:     addr,
		Fingerprint: shyake.FingerprintOf(idPub, recPub),
		OpenPGP:     openPGPFP,
	}
	text, err := lt.Marshal()
	if err != nil {
		return shyake.Link{}, err
	}
	sig, err := shyake.SignLink(idKey, text)
	if err != nil {
		return shyake.Link{}, err
	}
	return shyake.Link{
		Text:             text,
		IdentityKey:      idPub,
		RecoveryKey:      recPub,
		Signature:        bytes.Clone(sig[:]),
		OpenPGPSignature: bytes.Clone(openPGPSig),
	}, nil
}

// MarshalRawLinksRequest encodes links into a PUT accounts/<address>/links JSON
// body without enforcing SPEC.md §8.7 or §9.5.12 content limits, so tests can
// send intentionally invalid links.
func MarshalRawLinksRequest(links []shyake.Link) ([]byte, error) {
	type rawLink struct {
		Text             string `json:"text"`
		IdentityKey      string `json:"identity_key"`
		RecoveryKey      string `json:"recovery_key"`
		Signature        string `json:"signature"`
		OpenPGPSignature string `json:"openpgp_signature"`
	}
	items := make([]rawLink, len(links))
	for i := range links {
		l := &links[i]
		items[i] = rawLink{
			Text:             string(l.Text),
			IdentityKey:      shyake.EncodeBase64(l.IdentityKey[:]),
			RecoveryKey:      shyake.EncodeBase64(l.RecoveryKey[:]),
			Signature:        shyake.EncodeBase64(l.Signature),
			OpenPGPSignature: shyake.EncodeBase64(l.OpenPGPSignature),
		}
	}
	return json.Marshal(map[string]any{"links": items})
}
