#ifndef FUZZ_OBJECT_H
#define FUZZ_OBJECT_H

#include <string.h>

#include "fuzz.h"
#include "shyake.h"

#define SIG_LEN 4627

struct object {
	u8    buf[12288];
	usize len;
};

static inline void add(struct object *o, const void *bytes, usize len)
{
	REQUIRE(len <= sizeof(o->buf) - o->len);
	memcpy(o->buf + o->len, bytes, len);
	o->len += len;
}

static inline void add_uint(struct object *o, u64 value, int width)
{
	u8 byte;

	while (width--) {
		byte = (u8)(value >> (8 * width));
		add(o, &byte, 1);
	}
}

static inline void add_u64(struct object *o, u64 value)
{
	add_uint(o, value, 8);
}

static inline void add_address(struct object		   *o,
			       const struct shyake_address *address)
{
	const char *text = shyake_address_text(address);
	u8	    len = (u8)strlen(text);

	add(o, &len, 1);
	add(o, text, len);
}

static inline const struct shyake_public_key *any_key(void)
{
	static struct shyake_identity_secret *secret;

	if (!secret)
		REQUIRE(shyake_identity_secret_generate(&secret) == SHYAKE_OK);
	return shyake_identity_secret_public_key(secret);
}

static inline void require_same(struct object *o, const u8 *kept,
				usize kept_len, const u8 *data, usize len)
{
	REQUIRE(kept_len == len && memcmp(kept, data, len) == 0);
	REQUIRE(len >= SIG_LEN);
	add(o, data + len - SIG_LEN, SIG_LEN);
	REQUIRE(o->len == len && memcmp(o->buf, data, len) == 0);
}

/* SPEC.md §6.1, §6.3. */
static inline bool is_decode_error(enum shyake_status status)
{
	return status == SHYAKE_ERR_TRUNCATED ||
	       status == SHYAKE_ERR_TRAILING_BYTES ||
	       status == SHYAKE_ERR_BAD_MAGIC ||
	       status == SHYAKE_ERR_BAD_VERSION;
}

static inline bool is_address_error(enum shyake_status status)
{
	return status == SHYAKE_ERR_NOT_PRINTABLE_ASCII ||
	       status == SHYAKE_ERR_NONCANONICAL_ADDRESS;
}

#endif
