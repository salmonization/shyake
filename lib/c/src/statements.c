#include <stdlib.h>
#include <string.h>

#include "internal.h"

#define BURN_SIGNED_MAX \
	(4 + 1 + SHYAKE_MAIL_ID_LEN + 1 + SHYAKE_ADDRESS_MAX + 8)
#define REPLACE_SIGNED_MAX                                         \
	(4 + 1 + 1 + SHYAKE_ADDRESS_MAX + SHYAKE_FINGERPRINT_LEN + \
	 SHY_MLDSA_PK_LEN + SHY_MLDSA_PK_LEN + 8)

static usize burn_signed_bytes(u8			 buf[BURN_SIGNED_MAX],
			       const struct shyake_burn *b)
{
	struct shy_writer w;

	shy_w_init(&w, buf, BURN_SIGNED_MAX);
	shy_w_header(&w, "SHYB");
	shy_w_raw(&w, b->mail_id, SHYAKE_MAIL_ID_LEN);
	shy_w_address(&w, &b->actor);
	shy_w_u64(&w, b->issued_at);
	return w.pos;
}

shyake_err shyake_burn_decode(shyake_burn **out, const uint8_t *buf, size_t len)
{
	struct shy_reader   r;
	struct shyake_burn *b;
	shyake_err	    err;

	if (!out || (!buf && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	b = calloc(1, sizeof(*b));
	if (!b)
		return SHYAKE_ERR_MEMORY;

	shy_r_init(&r, buf, len);
	shy_r_magic(&r, "SHYB");
	shy_r_version(&r);
	shy_r_fixed(&r, b->mail_id, SHYAKE_MAIL_ID_LEN);
	shy_r_address(&r, &b->actor);
	b->issued_at = shy_r_u64(&r);
	shy_r_fixed(&r, b->sig, SHY_MLDSA_SIG_LEN);
	err = shy_r_end(&r);
	if (err != SHYAKE_OK) {
		free(b);
		return err;
	}
	*out = b;
	return SHYAKE_OK;
}

shyake_err shyake_burn_sign(shyake_burn		     **out,
			    const shyake_identity_key *identity,
			    const uint8_t *mail_id, size_t mail_id_len,
			    const shyake_address *actor, uint64_t issued_at)
{
	u8		    signed_buf[BURN_SIGNED_MAX];
	usize		    signed_len;
	struct shyake_burn *b;
	enum shy_err	    cerr;

	if (!out || !identity || !actor || (!mail_id && mail_id_len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (mail_id_len != SHYAKE_MAIL_ID_LEN)
		return SHYAKE_ERR_LENGTH;

	b = calloc(1, sizeof(*b));
	if (!b)
		return SHYAKE_ERR_MEMORY;
	memcpy(b->mail_id, mail_id, SHYAKE_MAIL_ID_LEN);
	b->actor = *actor;
	b->issued_at = issued_at;
	signed_len = burn_signed_bytes(signed_buf, b);
	cerr = shy_mldsa_sign(b->sig, identity->sk, (const u8 *)SHY_LABEL_BURN,
			      sizeof(SHY_LABEL_BURN) - 1, signed_buf,
			      signed_len);
	if (cerr != SHY_OK) {
		free(b);
		return shy_map_err(cerr);
	}
	*out = b;
	return SHYAKE_OK;
}

shyake_err shyake_burn_encode(uint8_t *out, size_t out_cap, size_t *out_len,
			      const shyake_burn *burn)
{
	u8    signed_buf[BURN_SIGNED_MAX];
	usize signed_len, need;

	if (!burn)
		return SHYAKE_ERR_ARGUMENT;
	signed_len = burn_signed_bytes(signed_buf, burn);
	need = signed_len + SHY_MLDSA_SIG_LEN;
	if (out_len)
		*out_len = need;
	if (!out || out_cap < need)
		return SHYAKE_ERR_BUFFER;
	memcpy(out, signed_buf, signed_len);
	memcpy(out + signed_len, burn->sig, SHY_MLDSA_SIG_LEN);
	return SHYAKE_OK;
}

shyake_err shyake_burn_verify(const shyake_burn		  *burn,
			      const shyake_dsa_public_key *identity_pk)
{
	u8	     signed_buf[BURN_SIGNED_MAX];
	usize	     signed_len;
	enum shy_err cerr;

	if (!burn || !identity_pk)
		return SHYAKE_ERR_ARGUMENT;
	signed_len = burn_signed_bytes(signed_buf, burn);
	cerr = shy_mldsa_verify(burn->sig, identity_pk->bytes,
				(const u8 *)SHY_LABEL_BURN,
				sizeof(SHY_LABEL_BURN) - 1, signed_buf,
				signed_len);
	return shy_map_err(cerr);
}

const uint8_t *shyake_burn_mail_id(const shyake_burn *burn)
{
	return burn ? burn->mail_id : NULL;
}

const shyake_address *shyake_burn_actor(const shyake_burn *burn)
{
	return burn ? &burn->actor : NULL;
}

uint64_t shyake_burn_issued_at(const shyake_burn *burn)
{
	return burn ? burn->issued_at : 0;
}

void shyake_burn_free(shyake_burn *burn)
{
	free(burn);
}

static usize replacement_signed_bytes(u8 buf[REPLACE_SIGNED_MAX],
				      const struct shyake_replacement *rep)
{
	struct shy_writer w;

	shy_w_init(&w, buf, REPLACE_SIGNED_MAX);
	shy_w_header(&w, "SHYR");
	shy_w_address(&w, &rep->address);
	shy_w_raw(&w, rep->old_fingerprint.bytes, SHYAKE_FINGERPRINT_LEN);
	shy_w_raw(&w, rep->new_identity_key.bytes, SHY_MLDSA_PK_LEN);
	shy_w_raw(&w, rep->new_recovery_key.bytes, SHY_MLDSA_PK_LEN);
	shy_w_u64(&w, rep->issued_at);
	return w.pos;
}

shyake_err shyake_replacement_decode(shyake_replacement **out,
				     const uint8_t *buf, size_t len)
{
	struct shy_reader	   r;
	struct shyake_replacement *rep;
	shyake_err		   err;

	if (!out || (!buf && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	rep = calloc(1, sizeof(*rep));
	if (!rep)
		return SHYAKE_ERR_MEMORY;

	shy_r_init(&r, buf, len);
	shy_r_magic(&r, "SHYR");
	shy_r_version(&r);
	shy_r_address(&r, &rep->address);
	shy_r_fixed(&r, rep->old_fingerprint.bytes, SHYAKE_FINGERPRINT_LEN);
	shy_r_fixed(&r, rep->new_identity_key.bytes, SHY_MLDSA_PK_LEN);
	shy_r_fixed(&r, rep->new_recovery_key.bytes, SHY_MLDSA_PK_LEN);
	rep->issued_at = shy_r_u64(&r);
	shy_r_fixed(&r, rep->sig, SHY_MLDSA_SIG_LEN);
	err = shy_r_end(&r);
	if (err != SHYAKE_OK) {
		free(rep);
		return err;
	}
	*out = rep;
	return SHYAKE_OK;
}

shyake_err shyake_replacement_sign(
	shyake_replacement **out, const shyake_recovery_key *old_recovery,
	const shyake_address	    *address,
	const shyake_fingerprint    *old_fingerprint,
	const shyake_dsa_public_key *new_identity_key,
	const shyake_dsa_public_key *new_recovery_key, uint64_t issued_at)
{
	u8			   signed_buf[REPLACE_SIGNED_MAX];
	usize			   signed_len;
	struct shyake_replacement *rep;
	enum shy_err		   cerr;

	if (!out || !old_recovery || !address || !old_fingerprint ||
	    !new_identity_key || !new_recovery_key)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	rep = calloc(1, sizeof(*rep));
	if (!rep)
		return SHYAKE_ERR_MEMORY;
	rep->address = *address;
	rep->old_fingerprint = *old_fingerprint;
	rep->new_identity_key = *new_identity_key;
	rep->new_recovery_key = *new_recovery_key;
	rep->issued_at = issued_at;
	signed_len = replacement_signed_bytes(signed_buf, rep);
	cerr = shy_mldsa_sign(rep->sig, old_recovery->sk,
			      (const u8 *)SHY_LABEL_REPLACE,
			      sizeof(SHY_LABEL_REPLACE) - 1, signed_buf,
			      signed_len);
	if (cerr != SHY_OK) {
		free(rep);
		return shy_map_err(cerr);
	}
	*out = rep;
	return SHYAKE_OK;
}

shyake_err shyake_replacement_encode(uint8_t *out, size_t out_cap,
				     size_t		      *out_len,
				     const shyake_replacement *rep)
{
	u8    signed_buf[REPLACE_SIGNED_MAX];
	usize signed_len, need;

	if (!rep)
		return SHYAKE_ERR_ARGUMENT;
	signed_len = replacement_signed_bytes(signed_buf, rep);
	need = signed_len + SHY_MLDSA_SIG_LEN;
	if (out_len)
		*out_len = need;
	if (!out || out_cap < need)
		return SHYAKE_ERR_BUFFER;
	memcpy(out, signed_buf, signed_len);
	memcpy(out + signed_len, rep->sig, SHY_MLDSA_SIG_LEN);
	return SHYAKE_OK;
}

shyake_err
shyake_replacement_verify(const shyake_replacement    *rep,
			  const shyake_dsa_public_key *old_recovery_pk)
{
	u8	     signed_buf[REPLACE_SIGNED_MAX];
	usize	     signed_len;
	enum shy_err cerr;

	if (!rep || !old_recovery_pk)
		return SHYAKE_ERR_ARGUMENT;
	signed_len = replacement_signed_bytes(signed_buf, rep);
	cerr = shy_mldsa_verify(rep->sig, old_recovery_pk->bytes,
				(const u8 *)SHY_LABEL_REPLACE,
				sizeof(SHY_LABEL_REPLACE) - 1, signed_buf,
				signed_len);
	return shy_map_err(cerr);
}

const shyake_address *shyake_replacement_address(const shyake_replacement *rep)
{
	return rep ? &rep->address : NULL;
}

const shyake_fingerprint *
shyake_replacement_old_fingerprint(const shyake_replacement *rep)
{
	return rep ? &rep->old_fingerprint : NULL;
}

const shyake_dsa_public_key *
shyake_replacement_new_identity_key(const shyake_replacement *rep)
{
	return rep ? &rep->new_identity_key : NULL;
}

const shyake_dsa_public_key *
shyake_replacement_new_recovery_key(const shyake_replacement *rep)
{
	return rep ? &rep->new_recovery_key : NULL;
}

uint64_t shyake_replacement_issued_at(const shyake_replacement *rep)
{
	return rep ? rep->issued_at : 0;
}

shyake_err shyake_replacement_new_fingerprint(shyake_fingerprint      **out,
					      const shyake_replacement *rep)
{
	if (!out || !rep)
		return SHYAKE_ERR_ARGUMENT;
	return shyake_fingerprint_compute(out, &rep->new_identity_key,
					  &rep->new_recovery_key);
}

void shyake_replacement_free(shyake_replacement *rep)
{
	free(rep);
}
