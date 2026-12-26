#include <string.h>

#include "alloc.h"
#include "key.h"
#include "status.h"
#include "wire.h"

#define MAGIC		"SHYN"
#define ENDORSEMENT_LEN 6216
#define KEM_KEY_OFFSET	SHY_HEADER_LEN

/* SPEC.md §7.2, in seconds. */
#define MAX_VALIDITY 7776000
#define CLOCK_SKEW   300

_Static_assert(SHYAKE_KEM_KEY_LEN == SHY_MLKEM_PK_LEN, "kem_key");
_Static_assert(ENDORSEMENT_LEN == SHY_HEADER_LEN + SHY_MLKEM_PK_LEN + 16 +
					  SHY_MLDSA_SIG_LEN,
	       "SPEC.md §6.4");

struct shyake_endorsement {
	u8  bytes[ENDORSEMENT_LEN];
	u8  kem_key_id[SHYAKE_KEM_KEY_ID_LEN];
	u64 not_before;
	u64 not_after;
};

struct shyake_verified_endorsement {
	struct shyake_endorsement endorsement;
	struct shyake_public_key  identity_key;
};

static enum shyake_status check_kem_key(const u8 kem_key[SHY_MLKEM_PK_LEN])
{
	enum shy_err err = shy_mlkem_check_pk(kem_key);

	return err == SHY_ERR_KEY ? SHYAKE_ERR_KEM_KEY_CHECK : shy_status(err);
}

static enum shyake_status check_order(u64 not_before, u64 not_after)
{
	return not_after > not_before ? SHYAKE_OK :
					SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE;
}

static enum shyake_status check_validity(u64 not_before, u64 not_after)
{
	return not_after - not_before <= MAX_VALIDITY ?
		       SHYAKE_OK :
		       SHYAKE_ERR_VALIDITY_TOO_LONG;
}

static enum shyake_status read(struct shyake_endorsement *e, const u8 *bytes,
			       usize len)
{
	struct shy_reader  r = { .next = bytes, .left = len };
	enum shyake_status status;
	const u8	  *kem_key;

	shy_read_header(&r, MAGIC);
	kem_key = shy_read_bytes(&r, SHY_MLKEM_PK_LEN);
	e->not_before = shy_read_u64(&r);
	e->not_after = shy_read_u64(&r);
	shy_read_bytes(&r, SHY_MLDSA_SIG_LEN);
	status = shy_read_end(&r);
	if (!status)
		status = check_order(e->not_before, e->not_after);
	if (!status)
		status = check_kem_key(kem_key);
	if (status)
		return status;
	memcpy(e->bytes, bytes, sizeof(e->bytes));
	return shy_kem_key_id(e->kem_key_id, kem_key);
}

enum shyake_status shyake_endorsement_decode(struct shyake_endorsement **out,
					     const uint8_t *bytes, size_t len)
{
	struct shyake_endorsement  parsed = { 0 };
	struct shyake_endorsement *e;
	enum shyake_status	   status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!bytes && len)
		return SHYAKE_ERR_ARGUMENT;
	status = read(&parsed, bytes, len);
	if (status)
		return status;
	e = shy_alloc(sizeof(*e));
	if (!e)
		return SHYAKE_ERR_MEMORY;
	*e = parsed;
	*out = e;
	return SHYAKE_OK;
}

enum shyake_status
shyake_endorsement_verify(struct shyake_verified_endorsement **out,
			  const struct shyake_endorsement     *endorsement,
			  const struct shyake_public_key      *identity_key)
{
	struct shyake_verified_endorsement *verified;
	enum shyake_status		    status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!endorsement || !identity_key)
		return SHYAKE_ERR_ARGUMENT;
	status =
		check_validity(endorsement->not_before, endorsement->not_after);
	if (!status)
		status = shy_verify_object(endorsement->bytes, ENDORSEMENT_LEN,
					   SHY_LABEL_ENDORSEMENT, identity_key);
	if (status)
		return status;
	verified = shy_alloc(sizeof(*verified));
	if (!verified)
		return SHYAKE_ERR_MEMORY;
	verified->endorsement = *endorsement;
	verified->identity_key = *identity_key;
	*out = verified;
	return SHYAKE_OK;
}

static enum shyake_status sign(struct shyake_endorsement	   *e,
			       const struct shyake_identity_secret *identity,
			       const struct shyake_kem_secret	   *kem)
{
	u8 *end;

	end = shy_write_header(e->bytes, MAGIC);
	end = shy_write_bytes(end, kem->public_key, SHY_MLKEM_PK_LEN);
	end = shy_write_u64(end, e->not_before);
	shy_write_u64(end, e->not_after);
	return shy_sign_object(e->bytes, ENDORSEMENT_LEN, SHY_LABEL_ENDORSEMENT,
			       identity->secret_key);
}

enum shyake_status
shyake_endorsement_sign(struct shyake_verified_endorsement **out,
			const struct shyake_identity_secret *identity,
			const struct shyake_kem_secret	    *kem,
			uint64_t not_before, uint64_t not_after)
{
	struct shyake_verified_endorsement *verified;
	struct shyake_endorsement	   *e;
	enum shyake_status		    status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!identity || !kem)
		return SHYAKE_ERR_ARGUMENT;
	status = check_order(not_before, not_after);
	if (!status)
		status = check_validity(not_before, not_after);
	if (status)
		return status;
	verified = shy_alloc(sizeof(*verified));
	if (!verified)
		return SHYAKE_ERR_MEMORY;
	verified->identity_key = identity->public_key;
	e = &verified->endorsement;
	memcpy(e->kem_key_id, kem->key_id, sizeof(e->kem_key_id));
	e->not_before = not_before;
	e->not_after = not_after;
	status = sign(e, identity, kem);
	if (status) {
		shyake_verified_endorsement_free(verified);
		return status;
	}
	*out = verified;
	return SHYAKE_OK;
}

const uint8_t *
shyake_endorsement_bytes(const struct shyake_endorsement *endorsement,
			 size_t				 *len)
{
	*len = ENDORSEMENT_LEN;
	return endorsement->bytes;
}

const uint8_t *
shyake_endorsement_kem_key(const struct shyake_endorsement *endorsement)
{
	return endorsement->bytes + KEM_KEY_OFFSET;
}

const uint8_t *
shyake_endorsement_kem_key_id(const struct shyake_endorsement *endorsement)
{
	return endorsement->kem_key_id;
}

uint64_t
shyake_endorsement_not_before(const struct shyake_endorsement *endorsement)
{
	return endorsement->not_before;
}

uint64_t
shyake_endorsement_not_after(const struct shyake_endorsement *endorsement)
{
	return endorsement->not_after;
}

void shyake_endorsement_free(struct shyake_endorsement *endorsement)
{
	shy_free(endorsement, sizeof(*endorsement));
}

const struct shyake_endorsement *shyake_verified_endorsement_get(
	const struct shyake_verified_endorsement *verified)
{
	return &verified->endorsement;
}

const struct shyake_public_key *shyake_verified_endorsement_identity_key(
	const struct shyake_verified_endorsement *verified)
{
	return &verified->identity_key;
}

bool shyake_verified_endorsement_valid_at(
	const struct shyake_verified_endorsement *verified, uint64_t now)
{
	const struct shyake_endorsement *e = &verified->endorsement;

	if (now < e->not_before)
		return e->not_before - now <= CLOCK_SKEW;
	return now <= e->not_after || now - e->not_after <= CLOCK_SKEW;
}

void shyake_verified_endorsement_free(
	struct shyake_verified_endorsement *verified)
{
	shy_free(verified, sizeof(*verified));
}
