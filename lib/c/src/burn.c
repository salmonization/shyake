#include <string.h>

#include "alloc.h"
#include "key.h"
#include "wire.h"

#define MAGIC	       "SHYB"
#define MAIL_ID_OFFSET SHY_HEADER_LEN

/* The size around the text of the actor (SPEC.md §6.7). */
#define FIXED_LEN \
	(SHY_HEADER_LEN + SHYAKE_MAIL_ID_LEN + 1 + 8 + SHY_MLDSA_SIG_LEN)

struct shyake_burn {
	u8		      bytes[FIXED_LEN + SHYAKE_ADDRESS_MAX];
	usize		      len;
	struct shyake_address actor;
	u64		      issued_at;
};

static enum shyake_status read(struct shyake_burn *burn, const u8 *bytes,
			       usize len)
{
	struct shy_reader  r = { .next = bytes, .left = len };
	enum shyake_status status;

	shy_read_header(&r, MAGIC);
	shy_read_bytes(&r, SHYAKE_MAIL_ID_LEN);
	shy_read_address(&r, &burn->actor);
	burn->issued_at = shy_read_u64(&r);
	shy_read_bytes(&r, SHY_MLDSA_SIG_LEN);
	status = shy_read_end(&r);
	if (status)
		return status;
	memcpy(burn->bytes, bytes, len);
	burn->len = len;
	return SHYAKE_OK;
}

enum shyake_status shyake_burn_decode(struct shyake_burn **out,
				      const uint8_t *bytes, size_t len)
{
	struct shyake_burn *burn;
	enum shyake_status  status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!bytes && len)
		return SHYAKE_ERR_ARGUMENT;
	burn = shy_alloc(sizeof(*burn));
	if (!burn)
		return SHYAKE_ERR_MEMORY;
	status = read(burn, bytes, len);
	if (status) {
		shyake_burn_free(burn);
		return status;
	}
	*out = burn;
	return SHYAKE_OK;
}

enum shyake_status
shyake_burn_verify(const struct shyake_burn	  *burn,
		   const struct shyake_public_key *identity_key)
{
	if (!burn || !identity_key)
		return SHYAKE_ERR_ARGUMENT;
	return shy_verify_object(burn->bytes, burn->len, SHY_LABEL_BURN,
				 identity_key);
}

enum shyake_status
shyake_burn_sign(struct shyake_burn		    **out,
		 const struct shyake_identity_secret *identity,
		 const uint8_t		      mail_id[SHYAKE_MAIL_ID_LEN],
		 const struct shyake_address *actor, uint64_t issued_at)
{
	struct shyake_burn *burn;
	enum shyake_status  status;
	u8		   *end;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!identity || !mail_id || !actor)
		return SHYAKE_ERR_ARGUMENT;
	burn = shy_alloc(sizeof(*burn));
	if (!burn)
		return SHYAKE_ERR_MEMORY;
	burn->actor = *actor;
	burn->issued_at = issued_at;
	end = shy_write_header(burn->bytes, MAGIC);
	end = shy_write_bytes(end, mail_id, SHYAKE_MAIL_ID_LEN);
	end = shy_write_address(end, actor);
	end = shy_write_u64(end, issued_at);
	burn->len = (usize)(end - burn->bytes) + SHY_MLDSA_SIG_LEN;
	status = shy_sign_object(burn->bytes, burn->len, SHY_LABEL_BURN,
				 identity->secret_key);
	if (status) {
		shyake_burn_free(burn);
		return status;
	}
	*out = burn;
	return SHYAKE_OK;
}

const uint8_t *shyake_burn_bytes(const struct shyake_burn *burn, size_t *len)
{
	*len = burn->len;
	return burn->bytes;
}

const uint8_t *shyake_burn_mail_id(const struct shyake_burn *burn)
{
	return burn->bytes + MAIL_ID_OFFSET;
}

const struct shyake_address *shyake_burn_actor(const struct shyake_burn *burn)
{
	return &burn->actor;
}

uint64_t shyake_burn_issued_at(const struct shyake_burn *burn)
{
	return burn->issued_at;
}

void shyake_burn_free(struct shyake_burn *burn)
{
	shy_free(burn, sizeof(*burn));
}
