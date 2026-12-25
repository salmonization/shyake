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
