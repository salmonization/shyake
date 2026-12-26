#include "crypto.h"
#include "status.h"

enum shyake_status shyake_init(void)
{
	return shy_status(shy_init());
}

const char *shyake_version(void)
{
	return SHYAKE_VERSION;
}

void shyake_wipe(void *buf, size_t len)
{
	shy_wipe(buf, len);
}

const char *shyake_reason(enum shyake_status status)
{
	switch (status) {
	case SHYAKE_ERR_TRAILING_BYTES:
		return "trailing_bytes";
	case SHYAKE_ERR_TRUNCATED:
		return "truncated";
	case SHYAKE_ERR_BAD_MAGIC:
		return "bad_magic";
	case SHYAKE_ERR_BAD_VERSION:
		return "bad_version";
	case SHYAKE_ERR_NONCANONICAL_ADDRESS:
		return "noncanonical_address";
	case SHYAKE_ERR_NOT_PRINTABLE_ASCII:
		return "not_printable_ascii";
	case SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE:
		return "not_after_before_not_before";
	case SHYAKE_ERR_KEM_KEY_CHECK:
		return "kem_key_check";
	case SHYAKE_ERR_LENGTH:
		return "length";
	case SHYAKE_ERR_UNKNOWN_WORD:
		return "unknown_word";
	case SHYAKE_ERR_BAD_CHECKSUM:
		return "bad_checksum";
	case SHYAKE_ERR_WORD_COUNT:
		return "word_count";
	case SHYAKE_ERR_SIGNATURE_INVALID:
		return "signature_invalid";
	case SHYAKE_ERR_VALIDITY_TOO_LONG:
		return "validity_too_long";
	case SHYAKE_ERR_TEXT_FORM:
		return "text_form";
	case SHYAKE_ERR_VERIFICATION_URI:
		return "verification_uri";
	case SHYAKE_ERR_BAD_OPTIONAL_TAG:
		return "bad_optional_tag";
	case SHYAKE_ERR_INVALID_UTF8:
		return "invalid_utf8";
	case SHYAKE_ERR_NUL_BYTE:
		return "nul_byte";
	case SHYAKE_ERR_CONTENT_TYPE:
		return "content_type";
	case SHYAKE_ERR_SUBJECT_CONTROL_CHARACTER:
		return "subject_control_character";
	case SHYAKE_ERR_SUBJECT_TOO_LONG:
		return "subject_too_long";
	case SHYAKE_ERR_PADDING_NOT_ZERO:
		return "padding_not_zero";
	case SHYAKE_ERR_PADDING_LENGTH:
		return "padding_length";
	case SHYAKE_ERR_SEALED_CONTENT_LENGTH:
		return "sealed_content_length";
	case SHYAKE_ERR_LIST_TOO_LONG:
		return "list_too_long";
	case SHYAKE_ERR_RECIPIENT_REPEATED:
		return "recipient_repeated";
	case SHYAKE_ERR_REPLACED_KEY_REPEATED:
		return "replaced_key_repeated";
	case SHYAKE_ERR_ATTACHMENT_NAME:
		return "attachment_name";
	case SHYAKE_ERR_MEDIA_TYPE:
		return "media_type";
	case SHYAKE_ERR_ATTACHMENT_PART:
		return "attachment_part";
	case SHYAKE_ERR_SLOT_UNOPENABLE:
		return "slot_unopenable";
	case SHYAKE_ERR_CONTENT_MALFORMED:
		return "content_malformed";
	case SHYAKE_ERR_KEY_MISMATCH:
		return "key_mismatch";
	case SHYAKE_ERR_CHAIN_INVALID:
		return "chain_invalid";
	case SHYAKE_ERR_PART_MISSING:
		return "part_missing";
	case SHYAKE_ERR_PARTS_DISAGREE:
		return "parts_disagree";
	case SHYAKE_ERR_FILE_SIZE:
		return "file_size";
	case SHYAKE_ERR_FILE_HASH:
		return "file_hash";
	case SHYAKE_ERR_ENVELOPE_MALFORMED:
		return "envelope_malformed";
	case SHYAKE_ERR_MAIL_ID_MISMATCH:
		return "mail_id_mismatch";
	case SHYAKE_ERR_NOT_ADDRESSED_TO_ME:
		return "not_addressed_to_me";
	case SHYAKE_ERR_IDENTITY_CHANGED:
		return "identity_changed";
	case SHYAKE_ERR_SIGNED_BY_REPLACED_KEY:
		return "signed_by_replaced_key";
	case SHYAKE_ERR_ENDORSEMENT_INVALID:
		return "endorsement_invalid";
	case SHYAKE_OK:
	case SHYAKE_ERR_ARGUMENT:
	case SHYAKE_ERR_RANDOM:
	case SHYAKE_ERR_MEMORY:
	case SHYAKE_ERR_INTERNAL:
		break;
	}
	return NULL;
}

enum shyake_status shy_status(enum shy_err err)
{
	switch (err) {
	case SHY_OK:
		return SHYAKE_OK;
	case SHY_ERR_RANDOM:
		return SHYAKE_ERR_RANDOM;
	case SHY_ERR_MEMORY:
		return SHYAKE_ERR_MEMORY;
	case SHY_ERR_SIGNATURE:
		return SHYAKE_ERR_SIGNATURE_INVALID;
	case SHY_ERR_ARGUMENT:
	case SHY_ERR_KEY:
	case SHY_ERR_KEY_PAIR:
	case SHY_ERR_DECRYPT:
	case SHY_ERR_INTERNAL:
		break;
	}
	return SHYAKE_ERR_INTERNAL;
}

enum shyake_status shy_failure(enum shyake_status  status,
			       enum shyake_status  code,
			       enum shyake_status *cause)
{
	if (!shyake_reason(status))
		return status;
	if (cause)
		*cause = status;
	return code;
}
