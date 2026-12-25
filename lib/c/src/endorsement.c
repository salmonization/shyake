#include <stdlib.h>
#include <string.h>

#include "internal.h"

#define ENDORSEMENT_SIGNED_LEN (4 + 1 + SHY_MLKEM_PK_LEN + 8 + 8)

static void encode_signed(u8 buf[ENDORSEMENT_SIGNED_LEN],
			  const struct shyake_endorsement *e)
{
	struct shy_writer w;

	shy_w_init(&w, buf, ENDORSEMENT_SIGNED_LEN);
	shy_w_header(&w, "SHYN");
	shy_w_raw(&w, e->kem_key.bytes, SHY_MLKEM_PK_LEN);
	shy_w_u64(&w, e->not_before);
	shy_w_u64(&w, e->not_after);
}

static shyake_err encode_endorsement(uint8_t *out, size_t out_cap,
				     size_t			     *out_len,
				     const struct shyake_endorsement *e)
{
	if (!e)
		return SHYAKE_ERR_ARGUMENT;
	if (out_len)
		*out_len = SHYAKE_ENDORSEMENT_LEN;
	if (!out || out_cap < SHYAKE_ENDORSEMENT_LEN)
		return SHYAKE_ERR_BUFFER;
	encode_signed(out, e);
	memcpy(out + ENDORSEMENT_SIGNED_LEN, e->sig, SHY_MLDSA_SIG_LEN);
	return SHYAKE_OK;
}

shyake_err shyake_endorsement_decode(shyake_endorsement **out,
				     const uint8_t *buf, size_t len)
{
	struct shy_reader	   r;
	struct shyake_endorsement *e;
	shyake_err		   err;
	enum shy_err		   cerr;

	if (!out || (!buf && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	e = calloc(1, sizeof(*e));
	if (!e)
		return SHYAKE_ERR_MEMORY;

	shy_r_init(&r, buf, len);
	shy_r_magic(&r, "SHYN");
	shy_r_version(&r);
	shy_r_fixed(&r, e->kem_key.bytes, SHY_MLKEM_PK_LEN);
	e->not_before = shy_r_u64(&r);
	e->not_after = shy_r_u64(&r);
	shy_r_fixed(&r, e->sig, SHY_MLDSA_SIG_LEN);
	err = shy_r_end(&r);
	if (err != SHYAKE_OK) {
		free(e);
		return err;
	}
	if (e->not_after <= e->not_before) {
		free(e);
		return SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE;
	}
	cerr = shy_mlkem_check_pk(e->kem_key.bytes);
	if (cerr != SHY_OK) {
		free(e);
		return cerr == SHY_ERR_KEY ? SHYAKE_ERR_KEM_KEY_CHECK :
					     shy_map_err(cerr);
	}
	*out = e;
	return SHYAKE_OK;
}

shyake_err shyake_endorsement_encode(uint8_t *out, size_t out_cap,
				     size_t		      *out_len,
				     const shyake_endorsement *end)
{
	return encode_endorsement(out, out_cap, out_len, end);
}

const shyake_kem_public_key *
shyake_endorsement_kem_key(const shyake_endorsement *end)
{
	return end ? &end->kem_key : NULL;
}

shyake_err shyake_endorsement_key_id(uint8_t id_out[SHYAKE_KEY_ID_LEN],
				     const shyake_endorsement *end)
{
	if (!id_out || !end)
		return SHYAKE_ERR_ARGUMENT;
	return shy_kem_key_id_raw(id_out, end->kem_key.bytes);
}

uint64_t shyake_endorsement_not_before(const shyake_endorsement *end)
{
	return end ? end->not_before : 0;
}

uint64_t shyake_endorsement_not_after(const shyake_endorsement *end)
{
	return end ? end->not_after : 0;
}

shyake_err shyake_endorsement_verify(shyake_verified_endorsement **out,
				     const shyake_endorsement	  *end,
				     const shyake_dsa_public_key  *identity_pk)
{
	u8				    signed_buf[ENDORSEMENT_SIGNED_LEN];
	struct shyake_verified_endorsement *ve;
	enum shy_err			    cerr;

	if (!out || !end || !identity_pk)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	/* SPEC.md §7.2: period must not exceed max_validity (90 days). */
	if (end->not_after - end->not_before > SHYAKE_ENDORSEMENT_MAX_VALIDITY)
		return SHYAKE_ERR_VALIDITY_TOO_LONG;

	encode_signed(signed_buf, end);
	cerr = shy_mldsa_verify(end->sig, identity_pk->bytes,
				(const u8 *)SHY_LABEL_ENDORSEMENT,
				sizeof(SHY_LABEL_ENDORSEMENT) - 1, signed_buf,
				sizeof(signed_buf));
	if (cerr != SHY_OK)
		return shy_map_err(cerr);

	ve = calloc(1, sizeof(*ve));
	if (!ve)
		return SHYAKE_ERR_MEMORY;
	ve->e = *end;
	*out = ve;
	return SHYAKE_OK;
}

void shyake_endorsement_free(shyake_endorsement *end)
{
	free(end);
}

shyake_err shyake_endorsement_sign(shyake_verified_endorsement **out,
				   const shyake_identity_key	*identity,
				   const shyake_kem_public_key	*kem_key,
				   uint64_t not_before, uint64_t not_after)
{
	u8				    signed_buf[ENDORSEMENT_SIGNED_LEN];
	struct shyake_verified_endorsement *ve;
	enum shy_err			    cerr;

	if (!out || !identity || !kem_key)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (not_after <= not_before)
		return SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE;
	if (not_after - not_before > SHYAKE_ENDORSEMENT_MAX_VALIDITY)
		return SHYAKE_ERR_VALIDITY_TOO_LONG;

	ve = calloc(1, sizeof(*ve));
	if (!ve)
		return SHYAKE_ERR_MEMORY;
	ve->e.kem_key = *kem_key;
	ve->e.not_before = not_before;
	ve->e.not_after = not_after;
	encode_signed(signed_buf, &ve->e);
	cerr = shy_mldsa_sign(ve->e.sig, identity->sk,
			      (const u8 *)SHY_LABEL_ENDORSEMENT,
			      sizeof(SHY_LABEL_ENDORSEMENT) - 1, signed_buf,
			      sizeof(signed_buf));
	if (cerr != SHY_OK) {
		free(ve);
		return shy_map_err(cerr);
	}
	*out = ve;
	return SHYAKE_OK;
}

shyake_err
shyake_verified_endorsement_encode(uint8_t *out, size_t out_cap,
				   size_t			     *out_len,
				   const shyake_verified_endorsement *ve)
{
	return encode_endorsement(out, out_cap, out_len, ve ? &ve->e : NULL);
}

const shyake_kem_public_key *
shyake_verified_endorsement_kem_key(const shyake_verified_endorsement *ve)
{
	return ve ? &ve->e.kem_key : NULL;
}

shyake_err
shyake_verified_endorsement_key_id(uint8_t id_out[SHYAKE_KEY_ID_LEN],
				   const shyake_verified_endorsement *ve)
{
	if (!id_out || !ve)
		return SHYAKE_ERR_ARGUMENT;
	return shy_kem_key_id_raw(id_out, ve->e.kem_key.bytes);
}

uint64_t
shyake_verified_endorsement_not_before(const shyake_verified_endorsement *ve)
{
	return ve ? ve->e.not_before : 0;
}

uint64_t
shyake_verified_endorsement_not_after(const shyake_verified_endorsement *ve)
{
	return ve ? ve->e.not_after : 0;
}

int shyake_verified_endorsement_valid_at(const shyake_verified_endorsement *ve,
					 uint64_t			    now)
{
	bool started, ended;

	if (!ve)
		return 0;
	started = ve->e.not_before <= now ||
		  ve->e.not_before - now <= SHYAKE_CLOCK_SKEW;
	ended = now > ve->e.not_after &&
		now - ve->e.not_after > SHYAKE_CLOCK_SKEW;
	return (started && !ended) ? 1 : 0;
}

void shyake_verified_endorsement_free(shyake_verified_endorsement *ve)
{
	free(ve);
}
