package shyake

import "errors"

var (
	// ErrMalformed matches every strict decoding failure (SPEC.md §6.1). The
	// error is a *MalformedError that names the broken rule.
	ErrMalformed = errors.New("shyake: malformed object")

	// ErrSignature reports a signature that does not verify (SPEC.md §5.6).
	ErrSignature = errors.New("shyake: signature invalid")

	// ErrValidity reports a Key Endorsement whose period is longer than
	// max_validity (SPEC.md §7.2).
	ErrValidity = errors.New("shyake: endorsement validity too long")

	// ErrExpired reports an endorsed key used outside its validity period,
	// with the clock difference of SPEC.md §7.2 allowed.
	ErrExpired = errors.New("shyake: endorsement not valid at this time")

	// ErrSlot reports a key slot that does not open, or a key that the slot
	// does not name (SPEC.md §5.4).
	ErrSlot = errors.New("shyake: key slot does not open")

	// ErrDecrypt reports sealed content or an export that does not decrypt.
	ErrDecrypt = errors.New("shyake: decryption failed")

	// ErrInvalid reports a value that cannot be encoded.
	ErrInvalid = errors.New("shyake: invalid value")

	// ErrKeyMismatch reports a secret key that does not belong to its public
	// key (SPEC.md §14.3 step 2), or an own endorsement that the sender did
	// not sign.
	ErrKeyMismatch = errors.New("shyake: key mismatch")

	// ErrChain reports Identity Replacement Statements that break the chain
	// rules of SPEC.md §8.4, or that do not end at the account's identity
	// (SPEC.md §14.3 step 4).
	ErrChain = errors.New("shyake: statement chain invalid")
)

// Reasons of a MalformedError. conformance/README.md uses the same names.
const (
	ReasonTrailingBytes     = "trailing_bytes"
	ReasonTruncated         = "truncated"
	ReasonMagic             = "bad_magic"
	ReasonVersion           = "bad_version"
	ReasonOptionalTag       = "bad_optional_tag"
	ReasonAddress           = "noncanonical_address"
	ReasonUTF8              = "invalid_utf8"
	ReasonNUL               = "nul_byte"
	ReasonASCII             = "not_printable_ascii"
	ReasonContentType       = "content_type"
	ReasonSubjectControl    = "subject_control_character"
	ReasonSubjectLength     = "subject_too_long"
	ReasonPaddingNonzero    = "padding_not_zero"
	ReasonPaddingLength     = "padding_length"
	ReasonSealedLength      = "sealed_content_length"
	ReasonValidityOrder     = "not_after_before_not_before"
	ReasonKEMKey            = "kem_key_check"
	ReasonContactState      = "contact_state"
	ReasonScryptCost        = "scrypt_cost"
	ReasonKEMKeysEmpty      = "kem_keys_empty"
	ReasonKEMKeysOrder      = "kem_keys_order"
	ReasonContactsOrder     = "contacts_order"
	ReasonReplacedKeyRepeat = "replaced_key_repeated"
	ReasonListLength        = "list_too_long"
	ReasonTextForm          = "text_form"
	ReasonPhraseWord        = "unknown_word"
	ReasonPhraseChecksum    = "bad_checksum"
	ReasonPhraseLength      = "word_count"
	ReasonNonceLength       = "nonce_length"
	ReasonVerificationURI   = "verification_uri"
	ReasonJSONSyntax        = "json_syntax"
	ReasonJSONDuplicate     = "json_duplicate_name"
	ReasonJSONType          = "json_type"
	ReasonJSONMissing       = "json_missing_member"
	ReasonLength            = "length"
	ReasonDescriptorValue   = "descriptor_value"
	ReasonAddressMismatch   = "address_mismatch"
	ReasonAttachmentName    = "attachment_name"
	ReasonMediaType         = "media_type"
	ReasonAttachmentPart    = "attachment_part"
	ReasonRecipientRepeated = "recipient_repeated"
	ReasonLinkText          = "link_text"
)

// MalformedError is a strict decoding failure. Reason is one of the Reason
// constants, and Field names the field, when there is one.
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

// ErrJSON matches every JSONError.
var ErrJSON = errors.New("shyake: JSON body malformed")

// JSONError is a JSON body that breaks the rules of SPEC.md §9.1: it is not
// JSON in valid UTF-8, has an unpaired surrogate, repeats a member name, has
// a member of the wrong type, or misses a required member. An instance answers
// it 400 bad_request (SPEC.md §9.1). It does not match ErrMalformed, which is
// malformed_object. Reason is one of ReasonJSONSyntax, ReasonJSONDuplicate,
// ReasonJSONType, ReasonJSONMissing, ReasonTextForm, and ReasonLength.
type JSONError struct {
	Reason string
	Member string
}

func (e *JSONError) Error() string {
	if e.Member == "" {
		return "shyake: JSON body: " + e.Reason
	}
	return "shyake: JSON body: " + e.Member + ": " + e.Reason
}

// Is makes every JSONError match ErrJSON.
func (e *JSONError) Is(target error) bool { return target == ErrJSON }

func jsonError(reason, member string) error {
	return &JSONError{Reason: reason, Member: member}
}

// ReasonOf returns the Reason of the MalformedError or JSONError in err's
// chain, or "".
func ReasonOf(err error) string {
	var m *MalformedError
	if errors.As(err, &m) {
		return m.Reason
	}
	var j *JSONError
	if errors.As(err, &j) {
		return j.Reason
	}
	return ""
}
