#include <string.h>

#include "alloc.h"
#include "fingerprint.h"
#include "key.h"
#include "wire.h"

#define MAGIC "SHYR"

/* The size around the text of the address (SPEC.md §6.8). */
#define FIXED_LEN                                      \
	(SHY_HEADER_LEN + 1 + SHYAKE_FINGERPRINT_LEN + \
	 2 * SHYAKE_PUBLIC_KEY_LEN + 8 + SHY_MLDSA_SIG_LEN)

struct shyake_replacement {
	u8			 bytes[FIXED_LEN + SHYAKE_ADDRESS_MAX];
	usize			 len;
	struct shyake_address	 address;
	u8			 old_fingerprint[SHYAKE_FINGERPRINT_LEN];
	struct shyake_public_key new_identity_key;
	struct shyake_public_key new_recovery_key;
	u8			 new_fingerprint[SHYAKE_FINGERPRINT_LEN];
	u64			 issued_at;
};

static enum shyake_status read(struct shyake_replacement *st, const u8 *bytes,
			       usize len)
{
	struct shy_reader  r = { .next = bytes, .left = len };
	enum shyake_status status;

	shy_read_header(&r, MAGIC);
	shy_read_address(&r, &st->address);
	memcpy(st->old_fingerprint, shy_read_bytes(&r, SHYAKE_FINGERPRINT_LEN),
	       SHYAKE_FINGERPRINT_LEN);
	memcpy(st->new_identity_key.bytes,
	       shy_read_bytes(&r, SHYAKE_PUBLIC_KEY_LEN),
	       SHYAKE_PUBLIC_KEY_LEN);
	memcpy(st->new_recovery_key.bytes,
	       shy_read_bytes(&r, SHYAKE_PUBLIC_KEY_LEN),
	       SHYAKE_PUBLIC_KEY_LEN);
	st->issued_at = shy_read_u64(&r);
	shy_read_bytes(&r, SHY_MLDSA_SIG_LEN);
	status = shy_read_end(&r);
	if (status)
		return status;
	memcpy(st->bytes, bytes, len);
	st->len = len;
	return shy_fingerprint(st->new_fingerprint, &st->new_identity_key,
			       &st->new_recovery_key);
}

enum shyake_status shyake_replacement_decode(struct shyake_replacement **out,
					     const uint8_t *bytes, size_t len)
{
	struct shyake_replacement *st;
	enum shyake_status	   status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!bytes && len)
		return SHYAKE_ERR_ARGUMENT;
	st = shy_alloc(sizeof(*st));
	if (!st)
		return SHYAKE_ERR_MEMORY;
	status = read(st, bytes, len);
	if (status) {
		shyake_replacement_free(st);
		return status;
	}
	*out = st;
	return SHYAKE_OK;
}

enum shyake_status
shyake_replacement_verify(const struct shyake_replacement *replacement,
			  const struct shyake_public_key  *old_recovery_key)
{
	if (!replacement || !old_recovery_key)
		return SHYAKE_ERR_ARGUMENT;
	return shy_verify_object(replacement->bytes, replacement->len,
				 SHY_LABEL_REPLACE, old_recovery_key);
}

static enum shyake_status sign(struct shyake_replacement	   *st,
			       const struct shyake_recovery_secret *recovery)
{
	enum shyake_status status;
	u8		  *end;

	end = shy_write_header(st->bytes, MAGIC);
	end = shy_write_address(end, &st->address);
	end = shy_write_bytes(end, st->old_fingerprint, SHYAKE_FINGERPRINT_LEN);
	end = shy_write_bytes(end, st->new_identity_key.bytes,
			      SHYAKE_PUBLIC_KEY_LEN);
	end = shy_write_bytes(end, st->new_recovery_key.bytes,
			      SHYAKE_PUBLIC_KEY_LEN);
	end = shy_write_u64(end, st->issued_at);
	st->len = (usize)(end - st->bytes) + SHY_MLDSA_SIG_LEN;
	status = shy_fingerprint(st->new_fingerprint, &st->new_identity_key,
				 &st->new_recovery_key);
	if (!status)
		status = shy_sign_object(st->bytes, st->len, SHY_LABEL_REPLACE,
					 recovery->secret_key);
	return status;
}

enum shyake_status
shyake_replacement_sign(struct shyake_replacement	   **out,
			const struct shyake_recovery_secret *old_recovery,
			const struct shyake_address	    *address,
			const uint8_t old_fingerprint[SHYAKE_FINGERPRINT_LEN],
			const struct shyake_public_key *new_identity_key,
			const struct shyake_public_key *new_recovery_key,
			uint64_t			issued_at)
{
	struct shyake_replacement *st;
	enum shyake_status	   status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!old_recovery || !address || !old_fingerprint ||
	    !new_identity_key || !new_recovery_key)
		return SHYAKE_ERR_ARGUMENT;
	st = shy_alloc(sizeof(*st));
	if (!st)
		return SHYAKE_ERR_MEMORY;
	st->address = *address;
	memcpy(st->old_fingerprint, old_fingerprint, SHYAKE_FINGERPRINT_LEN);
	st->new_identity_key = *new_identity_key;
	st->new_recovery_key = *new_recovery_key;
	st->issued_at = issued_at;
	status = sign(st, old_recovery);
	if (status) {
		shyake_replacement_free(st);
		return status;
	}
	*out = st;
	return SHYAKE_OK;
}

const uint8_t *
shyake_replacement_bytes(const struct shyake_replacement *replacement,
			 size_t				 *len)
{
	*len = replacement->len;
	return replacement->bytes;
}

const struct shyake_address *
shyake_replacement_address(const struct shyake_replacement *replacement)
{
	return &replacement->address;
}

const uint8_t *
shyake_replacement_old_fingerprint(const struct shyake_replacement *replacement)
{
	return replacement->old_fingerprint;
}

const uint8_t *
shyake_replacement_new_fingerprint(const struct shyake_replacement *replacement)
{
	return replacement->new_fingerprint;
}

const struct shyake_public_key *shyake_replacement_new_identity_key(
	const struct shyake_replacement *replacement)
{
	return &replacement->new_identity_key;
}

const struct shyake_public_key *shyake_replacement_new_recovery_key(
	const struct shyake_replacement *replacement)
{
	return &replacement->new_recovery_key;
}

uint64_t
shyake_replacement_issued_at(const struct shyake_replacement *replacement)
{
	return replacement->issued_at;
}

void shyake_replacement_free(struct shyake_replacement *replacement)
{
	shy_free(replacement, sizeof(*replacement));
}
