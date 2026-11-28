package shyake

import "errors"

// Errors returned by the object layer. Compare them with errors.Is.
var (
	// ErrMalformed is the base of every strict decoding failure (SPEC.md §6.1).
	// The error is a *MalformedError that names the rule that was broken.
	ErrMalformed = errors.New("shyake: malformed object")

	// ErrSignature reports a signature that does not verify.
	ErrSignature = errors.New("shyake: signature invalid")

	// ErrValidity reports a Key Endorsement whose validity period is longer
	// than max_validity (SPEC.md §7.2).
	ErrValidity = errors.New("shyake: endorsement validity too long")

	// ErrSlot reports a key slot that does not open, or a key that does not
	// match the slot (SPEC.md §5.4).
	ErrSlot = errors.New("shyake: key slot does not open")

	// ErrDecrypt reports content or an export that does not decrypt.
	ErrDecrypt = errors.New("shyake: decryption failed")

	// ErrInvalid reports an argument that cannot be encoded.
	ErrInvalid = errors.New("shyake: invalid value")

	// ErrKeyMismatch reports a secret key that does not belong to its public
	// key, or a statement chain that does not lead to the account's identity
	// (SPEC.md §14.3).
	ErrKeyMismatch = errors.New("shyake: key mismatch")
)

// Reasons for a MalformedError. The conformance vectors use the same names.
const (
	ReasonTrailingBytes   = "trailing_bytes"
	ReasonTruncated       = "truncated"
	ReasonMagic           = "bad_magic"
	ReasonVersion         = "bad_version"
	ReasonOptionalTag     = "bad_optional_tag"
	ReasonAddress         = "noncanonical_address"
	ReasonUTF8            = "invalid_utf8"
	ReasonNUL             = "nul_byte"
	ReasonASCII           = "not_printable_ascii"
	ReasonContentType     = "content_type"
	ReasonSubjectControl  = "subject_control_character"
	ReasonSubjectLength   = "subject_too_long"
	ReasonPaddingNonzero  = "padding_not_zero"
	ReasonPaddingLength   = "padding_length"
	ReasonSealedLength    = "sealed_content_length"
	ReasonValidityOrder   = "not_after_before_not_before"
	ReasonContactState    = "contact_state"
	ReasonScryptCost      = "scrypt_cost"
	ReasonStatement       = "statement"
	ReasonKEMKey          = "kem_key"
	ReasonTextForm        = "text_form"
	ReasonPhraseWord      = "unknown_word"
	ReasonPhraseChecksum  = "bad_checksum"
	ReasonPhraseLength    = "word_count"
	ReasonNonceLength     = "nonce_length"
	ReasonVerificationURI = "verification_uri"
)

// MalformedError is a strict decoding failure. Reason is one of the Reason
// constants. Field names the field being decoded, when there is one.
type MalformedError struct {
	Reason string
	Field  string
}

func (e *MalformedError) Error() string {
	if e.Field == "" {
		return "shyake: malformed object: " + e.Reason
	}
	return "shyake: malformed object: " + e.Field + ": " + e.Reason
}

// Is makes every MalformedError match ErrMalformed.
func (e *MalformedError) Is(target error) bool { return target == ErrMalformed }

func malformed(reason, field string) error {
	return &MalformedError{Reason: reason, Field: field}
}

// ReasonOf returns the reason of a MalformedError in err's chain, or "".
func ReasonOf(err error) string {
	var m *MalformedError
	if errors.As(err, &m) {
		return m.Reason
	}
	return ""
}
