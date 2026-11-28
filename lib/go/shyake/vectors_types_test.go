package shyake

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"

	"github.com/cloudflare/circl/sign/mldsa/mldsa87"
)

// Types shared by the conformance vector generator and checker. They define
// the JSON format that conformance/README.md documents. Everything in this
// file is test code: the deterministic signer below never reaches a
// production build.

// vectorDir is conformance/vectors, relative to this package.
const vectorDir = "../../../conformance/vectors"

// hexb is binary data in lowercase hex.
type hexb []byte

func (h hexb) MarshalJSON() ([]byte, error) { return json.Marshal(EncodeHex(h)) }

func (h *hexb) UnmarshalJSON(b []byte) error {
	var s string
	if err := json.Unmarshal(b, &s); err != nil {
		return err
	}
	if len(s)%2 != 0 {
		return fmt.Errorf("odd hex length")
	}
	v, err := DecodeHex(s, len(s)/2)
	if err != nil {
		return err
	}
	*h = v
	return nil
}

// fileHeader starts every vector file.
type fileHeader struct {
	Topic       string `json:"topic"`
	Spec        string `json:"spec"`
	Description string `json:"description"`
	Source      string `json:"source"`
}

// invalidBytes is an encoding that a strict decoder rejects.
type invalidBytes struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Encoded     hexb   `json:"encoded"`
	Reason      string `json:"reason"`
}

// invalidVerify is an encoding that decodes but does not verify with Key.
type invalidVerify struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Encoded     hexb   `json:"encoded"`
	Key         string `json:"key"`
	Reason      string `json:"reason"`
}

// keys.json

type dsaKeyVector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Seed        hexb   `json:"seed"`
	PublicKey   hexb   `json:"public_key"`
	SecretKey   hexb   `json:"secret_key"`
}

type kemKeyVector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Seed        hexb   `json:"seed"`
	PublicKey   hexb   `json:"public_key"`
	SecretKey   hexb   `json:"secret_key"`
	KeyID       hexb   `json:"key_id"`
}

type keysFile struct {
	fileHeader
	MLDSA87   []dsaKeyVector `json:"ml_dsa_87"`
	MLKEM1024 []kemKeyVector `json:"ml_kem_1024"`
}

// primitives.json

type primitivesFile struct {
	fileHeader
	MLKEMKeyGen  []acvpKEMKeyGen  `json:"ml_kem_keygen"`
	MLKEMEncaps  []acvpKEMEncaps  `json:"ml_kem_encaps"`
	MLKEMDKCheck []acvpKEMDKCheck `json:"ml_kem_decaps_key_check"`
	MLKEMEKCheck []acvpKEMEKCheck `json:"ml_kem_encaps_key_check"`
	MLDSAKeyGen  []acvpDSAKeyGen  `json:"ml_dsa_keygen"`
	MLDSASign    []acvpDSASign    `json:"ml_dsa_sign"`
}

type acvpKEMKeyGen struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	D           hexb   `json:"d"`
	Z           hexb   `json:"z"`
	EK          hexb   `json:"ek"`
	DK          hexb   `json:"dk"`
}

type acvpKEMEncaps struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	EK          hexb   `json:"ek"`
	M           hexb   `json:"m"`
	C           hexb   `json:"c"`
	K           hexb   `json:"k"`
}

type acvpKEMDKCheck struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	DK          hexb   `json:"dk"`
	Valid       bool   `json:"valid"`
}

type acvpKEMEKCheck struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	EK          hexb   `json:"ek"`
	Valid       bool   `json:"valid"`
}

type acvpDSAKeyGen struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Seed        hexb   `json:"seed"`
	PK          hexb   `json:"pk"`
	SK          hexb   `json:"sk"`
}

type acvpDSASign struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	SK          hexb   `json:"sk"`
	PK          hexb   `json:"pk"`
	Message     hexb   `json:"message"`
	Context     hexb   `json:"context"`
	Signature   hexb   `json:"signature"`
}

// address.json

type addressFile struct {
	fileHeader
	Valid        []addressValid   `json:"valid"`
	NonCanonical []addressValid   `json:"noncanonical"`
	Invalid      []addressInvalid `json:"invalid"`
	HostValid    []addressValid   `json:"host_valid"`
	HostInvalid  []addressInvalid `json:"host_invalid"`
}

type addressValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Input       string `json:"input"`
	Canonical   string `json:"canonical"`
}

type addressInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Input       string `json:"input"`
}

// text_form.json

type textFormFile struct {
	fileHeader
	Base64Valid   []textValid   `json:"base64url_valid"`
	Base64Invalid []textInvalid `json:"base64url_invalid"`
	HexValid      []textValid   `json:"hex_valid"`
	HexInvalid    []textInvalid `json:"hex_invalid"`
}

type textValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Text        string `json:"text"`
	Bytes       hexb   `json:"bytes"`
}

type textInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Text        string `json:"text"`
	Length      int    `json:"length,omitempty"`
}

// padme.json

type padmeFile struct {
	fileHeader
	Padme     []padmeVector `json:"padme"`
	PaddedLen []padmeVector `json:"padded_length"`
	ValidRule []padmeRule   `json:"envelope_rule"`
}

type padmeVector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Length      uint64 `json:"length"`
	Padded      uint64 `json:"padded"`
}

type padmeRule struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	P           uint64 `json:"p"`
	Valid       bool   `json:"valid"`
}

// sealed_content.json

type contentFields struct {
	ContentType string  `json:"content_type"`
	Subject     string  `json:"subject"`
	InReplyTo   *string `json:"in_reply_to"`
	Body        string  `json:"body"`
}

type contentValid struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Content     contentFields `json:"content"`
	Encoded     hexb          `json:"encoded"`
}

type contentFile struct {
	fileHeader
	Valid   []contentValid `json:"valid"`
	Invalid []invalidBytes `json:"invalid"`
}

// key_slot.json

type slotValid struct {
	Name         string `json:"name"`
	Description  string `json:"description"`
	Role         uint8  `json:"role"`
	KEMKey       string `json:"kem_key"`
	Header       hexb   `json:"header"`
	ContentKey   hexb   `json:"content_key"`
	EncapsM      hexb   `json:"encaps_m"`
	KeyID        hexb   `json:"kem_key_id"`
	Ciphertext   hexb   `json:"kem_ciphertext"`
	SharedSecret hexb   `json:"shared_secret"`
	WrappingKey  hexb   `json:"wrapping_key"`
	WrappedKey   hexb   `json:"wrapped_key"`
}

type slotInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Role        uint8  `json:"role"`
	KEMKey      string `json:"kem_key"`
	Header      hexb   `json:"header"`
	KeyID       hexb   `json:"kem_key_id"`
	Ciphertext  hexb   `json:"kem_ciphertext"`
	WrappedKey  hexb   `json:"wrapped_key"`
	Reason      string `json:"reason"`
}

type slotFile struct {
	fileHeader
	Valid   []slotValid   `json:"valid"`
	Invalid []slotInvalid `json:"invalid"`
}

// content_encryption.json

type sealValid struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	ContentKey    hexb   `json:"content_key"`
	Header        hexb   `json:"header"`
	Plaintext     hexb   `json:"plaintext"`
	SealedContent hexb   `json:"sealed_content"`
}

type sealInvalid struct {
	Name          string `json:"name"`
	Description   string `json:"description"`
	ContentKey    hexb   `json:"content_key"`
	Header        hexb   `json:"header"`
	SealedContent hexb   `json:"sealed_content"`
	Reason        string `json:"reason"`
}

type sealFile struct {
	fileHeader
	Valid   []sealValid   `json:"valid"`
	Invalid []sealInvalid `json:"invalid"`
}

// envelope.json

type envelopeValid struct {
	Name             string        `json:"name"`
	Description      string        `json:"description"`
	Sender           string        `json:"sender"`
	Recipient        string        `json:"recipient"`
	CreatedAt        uint64        `json:"created_at"`
	SenderIdentity   string        `json:"sender_identity"`
	RecipientKEMKey  string        `json:"recipient_kem_key"`
	SenderKEMKey     string        `json:"sender_kem_key"`
	ContentKey       hexb          `json:"content_key"`
	RecipientEncapsM hexb          `json:"recipient_encaps_m"`
	SenderEncapsM    hexb          `json:"sender_encaps_m"`
	Content          contentFields `json:"content"`
	Header           hexb          `json:"header"`
	Plaintext        hexb          `json:"plaintext"`
	Envelope         hexb          `json:"envelope"`
	MailID           string        `json:"mail_id"`
}

type envelopeOpenInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Envelope    hexb   `json:"envelope"`
	Signer      string `json:"sender_identity"`
	Role        uint8  `json:"role"`
	KEMKey      string `json:"kem_key"`
	Reason      string `json:"reason"`
}

type envelopeFile struct {
	fileHeader
	Valid         []envelopeValid       `json:"valid"`
	InvalidDecode []invalidBytes        `json:"invalid_decode"`
	InvalidVerify []invalidVerify       `json:"invalid_verify"`
	InvalidOpen   []envelopeOpenInvalid `json:"invalid_open"`
}

// endorsement.json

type endorsementValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Identity    string `json:"identity"`
	KEMKey      string `json:"kem_key"`
	NotBefore   uint64 `json:"not_before"`
	NotAfter    uint64 `json:"not_after"`
	Encoded     hexb   `json:"encoded"`
	KeyID       string `json:"kem_key_id"`
}

type validityWindow struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	NotBefore   uint64 `json:"not_before"`
	NotAfter    uint64 `json:"not_after"`
	Now         uint64 `json:"now"`
	Valid       bool   `json:"valid"`
}

type endorsementFile struct {
	fileHeader
	Valid          []endorsementValid `json:"valid"`
	InvalidDecode  []invalidBytes     `json:"invalid_decode"`
	InvalidVerify  []invalidVerify    `json:"invalid_verify"`
	ValidityWindow []validityWindow   `json:"validity_window"`
}

// burn.json

type burnValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Identity    string `json:"identity"`
	MailID      string `json:"mail_id"`
	Actor       string `json:"actor"`
	IssuedAt    uint64 `json:"issued_at"`
	Encoded     hexb   `json:"encoded"`
}

type burnFile struct {
	fileHeader
	Valid         []burnValid     `json:"valid"`
	InvalidDecode []invalidBytes  `json:"invalid_decode"`
	InvalidVerify []invalidVerify `json:"invalid_verify"`
}

// replacement.json

type replacementValid struct {
	Name           string `json:"name"`
	Description    string `json:"description"`
	OldRecovery    string `json:"old_recovery_key"`
	Address        string `json:"address"`
	OldFingerprint string `json:"old_fingerprint"`
	NewIdentity    string `json:"new_identity_key"`
	NewRecovery    string `json:"new_recovery_key"`
	IssuedAt       uint64 `json:"issued_at"`
	Encoded        hexb   `json:"encoded"`
	NewFingerprint string `json:"new_fingerprint"`
}

type replacementFile struct {
	fileHeader
	Valid         []replacementValid `json:"valid"`
	InvalidDecode []invalidBytes     `json:"invalid_decode"`
	InvalidVerify []invalidVerify    `json:"invalid_verify"`
}

// export.json

type exportKEMEntry struct {
	KEMKey      string `json:"kem_key"`
	Endorsement hexb   `json:"endorsement"`
}

type exportContact struct {
	Address      string   `json:"address"`
	IdentityKey  string   `json:"identity_key"`
	RecoveryKey  string   `json:"recovery_key"`
	ReplacedKeys []string `json:"replaced_keys"`
	State        uint8    `json:"state"`
	FirstSeen    uint64   `json:"first_seen"`
}

type exportFields struct {
	Address     string           `json:"address"`
	IdentityKey string           `json:"identity_key"`
	RecoveryKey string           `json:"recovery_key"`
	KEMKeys     []exportKEMEntry `json:"kem_keys"`
	Contacts    []exportContact  `json:"contacts"`
	Statements  []hexb           `json:"statements"`
	ExportedAt  uint64           `json:"exported_at"`
}

type exportValid struct {
	Name        string       `json:"name"`
	Description string       `json:"description"`
	Passphrase  string       `json:"passphrase"`
	Log2N       uint8        `json:"log2_n"`
	Salt        hexb         `json:"salt"`
	Nonce       hexb         `json:"nonce"`
	Fields      exportFields `json:"payload_fields"`
	Payload     hexb         `json:"payload"`
	Key         hexb         `json:"key"`
	Export      hexb         `json:"export"`
}

type exportOpen struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Export      hexb   `json:"export"`
	Passphrase  string `json:"passphrase"`
	Payload     hexb   `json:"payload"`
}

type exportInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Export      hexb   `json:"export"`
	Passphrase  string `json:"passphrase"`
	Reason      string `json:"reason"`
}

type exportFile struct {
	fileHeader
	Valid          []exportValid   `json:"valid"`
	Open           []exportOpen    `json:"open"`
	InvalidOpen    []exportInvalid `json:"invalid_open"`
	InvalidPayload []invalidBytes  `json:"invalid_payload"`
	InvalidImport  []invalidBytes  `json:"invalid_import"`
}

// fingerprint.json

type fingerprintValid struct {
	Name            string `json:"name"`
	Description     string `json:"description"`
	IdentityKey     string `json:"identity_key"`
	RecoveryKey     string `json:"recovery_key"`
	Fingerprint     string `json:"fingerprint"`
	Display         string `json:"display"`
	Address         string `json:"address"`
	VerificationURI string `json:"verification_uri"`
}

type displayVector struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Fingerprint string `json:"fingerprint"`
	Display     string `json:"display"`
}

type uriInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	URI         string `json:"uri"`
}

type fingerprintFile struct {
	fileHeader
	Valid      []fingerprintValid `json:"valid"`
	Display    []displayVector    `json:"display"`
	URIInvalid []uriInvalid       `json:"verification_uri_invalid"`
}

// recovery_phrase.json

type phraseValid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Seed        hexb   `json:"seed"`
	Phrase      string `json:"phrase"`
}

type phraseInvalid struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Phrase      string `json:"phrase"`
	Reason      string `json:"reason"`
}

type phraseFile struct {
	fileHeader
	Valid       []phraseValid   `json:"valid"`
	Abbreviated []phraseValid   `json:"abbreviated"`
	Invalid     []phraseInvalid `json:"invalid"`
}

// randomart.json

type randomartVector struct {
	Name        string   `json:"name"`
	Description string   `json:"description"`
	Fingerprint hexb     `json:"fingerprint"`
	Rows        []string `json:"rows"`
}

type randomartFile struct {
	fileHeader
	Valid []randomartVector `json:"valid"`
}

// request.json

type requestFields struct {
	Method  string `json:"method"`
	Host    string `json:"host"`
	Path    string `json:"path"`
	Address string `json:"address"`
	Key     string `json:"key"`
	Time    uint64 `json:"time"`
	Body    hexb   `json:"body"`
}

type requestValid struct {
	Name            string        `json:"name"`
	Description     string        `json:"description"`
	Request         requestFields `json:"request"`
	SigningBytes    hexb          `json:"signing_bytes"`
	Signer          string        `json:"signer"`
	Signature       hexb          `json:"signature"`
	SignatureHeader string        `json:"signature_header"`
}

type requestInvalid struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Request     requestFields `json:"request"`
}

type requestInvalidVerify struct {
	Name        string        `json:"name"`
	Description string        `json:"description"`
	Request     requestFields `json:"request"`
	Signer      string        `json:"signer"`
	Signature   hexb          `json:"signature"`
	Reason      string        `json:"reason"`
}

type requestFile struct {
	fileHeader
	Valid         []requestValid         `json:"valid"`
	InvalidEncode []requestInvalid       `json:"invalid_encode"`
	InvalidVerify []requestInvalidVerify `json:"invalid_verify"`
}

// pow.json

type powHash struct {
	Name            string `json:"name"`
	Description     string `json:"description"`
	Challenge       hexb   `json:"challenge"`
	Nonce           hexb   `json:"nonce"`
	Hash            hexb   `json:"hash"`
	LeadingZeroBits int    `json:"leading_zero_bits"`
}

type powCheck struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Challenge   hexb   `json:"challenge"`
	Nonce       hexb   `json:"nonce"`
	PowBits     int    `json:"pow_bits"`
	Valid       bool   `json:"valid"`
}

type powChallenge struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Fingerprint string `json:"fingerprint"`
	Address     string `json:"address"`
	Challenge   hexb   `json:"challenge"`
}

type powNonceText struct {
	Name        string `json:"name"`
	Description string `json:"description"`
	Text        string `json:"text"`
	Nonce       hexb   `json:"nonce,omitempty"`
}

type powFile struct {
	fileHeader
	Hash                  []powHash      `json:"hash"`
	Check                 []powCheck     `json:"check"`
	RegistrationChallenge []powChallenge `json:"registration_challenge"`
	NonceValid            []powNonceText `json:"nonce_text_valid"`
	NonceInvalid          []powNonceText `json:"nonce_text_invalid"`
}

// detSigner signs with deterministic ML-DSA (rnd = 32 zero bytes), so that
// the vectors are reproducible (SPEC.md §19.1). Test code only.
type detSigner struct{ k *SigningKey }

func (d detSigner) PublicKey() DSAPublicKey { return d.k.pub }

func (d detSigner) sign(ctx string, msg []byte) (Signature, error) {
	var sig Signature
	err := mldsa87.SignTo(&d.k.priv, msg, []byte(ctx), false, sig[:])
	return sig, err
}

// ctxSigner signs with a fixed context, whatever the object asks for. It
// makes the wrong-context vectors.
type ctxSigner struct {
	k   *SigningKey
	ctx string
}

func (c ctxSigner) PublicKey() DSAPublicKey { return c.k.pub }

func (c ctxSigner) sign(_ string, msg []byte) (Signature, error) {
	return detSigner{c.k}.sign(c.ctx, msg)
}

// testSeed derives a fixed seed from a name. The seeds are listed in
// keys.json, so other implementations never need this derivation.
func testSeed(name string, n int) []byte {
	var out []byte
	for i := 0; len(out) < n; i++ {
		h := sha256.Sum256(fmt.Appendf(nil, "shyake conformance %s %d", name, i))
		out = append(out, h[:]...)
	}
	return out[:n]
}
