#include <stddef.h>

#include "internal.h"

shyake_err shy_map_err(enum shy_err err)
{
	switch (err) {
	case SHY_OK:
		return SHYAKE_OK;
	case SHY_ERR_ARGUMENT:
		return SHYAKE_ERR_ARGUMENT;
	case SHY_ERR_RANDOM:
		return SHYAKE_ERR_RANDOM;
	case SHY_ERR_MEMORY:
		return SHYAKE_ERR_MEMORY;
	case SHY_ERR_KEY:
	case SHY_ERR_KEY_PAIR:
		return SHYAKE_ERR_KEY_MISMATCH;
	case SHY_ERR_SIGNATURE:
		return SHYAKE_ERR_SIGNATURE_INVALID;
	case SHY_ERR_DECRYPT:
	case SHY_ERR_INTERNAL:
	default:
		return SHYAKE_ERR_INTERNAL;
	}
}

shyake_err shyake_init(void)
{
	return shy_map_err(shy_crypto_init());
}

const char *shyake_err_reason(shyake_err err)
{
	switch (err) {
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
	case SHYAKE_ERR_UNKNOWN_WORD:
		return "unknown_word";
	case SHYAKE_ERR_BAD_CHECKSUM:
		return "bad_checksum";
	case SHYAKE_ERR_WORD_COUNT:
		return "word_count";
	case SHYAKE_ERR_LENGTH:
		return "length";
	case SHYAKE_ERR_SIGNATURE_INVALID:
		return "signature_invalid";
	case SHYAKE_ERR_VALIDITY_TOO_LONG:
		return "validity_too_long";
	case SHYAKE_ERR_KEY_MISMATCH:
		return "key_mismatch";
	default:
		return NULL;
	}
}

void shyake_wipe(void *buf, size_t len)
{
	if (!buf || len == 0)
		return;
	shy_wipe(buf, len);
}
