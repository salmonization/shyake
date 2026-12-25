#include <stdlib.h>
#include <string.h>

#include "internal.h"
#include "random.h"

shyake_err shy_kem_key_id_raw(u8       id_out[SHYAKE_KEY_ID_LEN],
			      const u8 kem_pk[SHY_MLKEM_PK_LEN])
{
	u8	     hash[SHY_SHA256_LEN];
	enum shy_err err;

	err = shy_sha256(hash, kem_pk, SHY_MLKEM_PK_LEN);
	if (err) {
		shy_wipe(id_out, SHYAKE_KEY_ID_LEN);
		return shy_map_err(err);
	}
	memcpy(id_out, hash, SHYAKE_KEY_ID_LEN);
	return SHYAKE_OK;
}

shyake_err shyake_dsa_public_key_parse(shyake_dsa_public_key **out,
				       const uint8_t *buf, size_t len)
{
	struct shyake_dsa_public_key *pk;

	if (!out || (!buf && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (len != SHY_MLDSA_PK_LEN)
		return SHYAKE_ERR_LENGTH;
	pk = calloc(1, sizeof(*pk));
	if (!pk)
		return SHYAKE_ERR_MEMORY;
	memcpy(pk->bytes, buf, SHY_MLDSA_PK_LEN);
	*out = pk;
	return SHYAKE_OK;
}

const uint8_t *shyake_dsa_public_key_bytes(const shyake_dsa_public_key *pk)
{
	return pk ? pk->bytes : NULL;
}

int shyake_dsa_public_key_equal(const shyake_dsa_public_key *a,
				const shyake_dsa_public_key *b)
{
	if (!a || !b)
		return 0;
	return shy_equal(a->bytes, b->bytes, sizeof(a->bytes)) ? 1 : 0;
}

void shyake_dsa_public_key_free(shyake_dsa_public_key *pk)
{
	free(pk);
}

shyake_err shyake_kem_public_key_parse(shyake_kem_public_key **out,
				       const uint8_t *buf, size_t len)
{
	struct shyake_kem_public_key *pk;
	enum shy_err		      err;

	if (!out || (!buf && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (len != SHY_MLKEM_PK_LEN)
		return SHYAKE_ERR_LENGTH;
	err = shy_mlkem_check_pk(buf);
	if (err == SHY_ERR_KEY)
		return SHYAKE_ERR_KEM_KEY_CHECK;
	if (err)
		return shy_map_err(err);
	pk = calloc(1, sizeof(*pk));
	if (!pk)
		return SHYAKE_ERR_MEMORY;
	memcpy(pk->bytes, buf, SHY_MLKEM_PK_LEN);
	*out = pk;
	return SHYAKE_OK;
}

const uint8_t *shyake_kem_public_key_bytes(const shyake_kem_public_key *pk)
{
	return pk ? pk->bytes : NULL;
}

shyake_err shyake_kem_public_key_id(uint8_t id_out[SHYAKE_KEY_ID_LEN],
				    const shyake_kem_public_key *pk)
{
	if (!id_out || !pk)
		return SHYAKE_ERR_ARGUMENT;
	return shy_kem_key_id_raw(id_out, pk->bytes);
}

int shyake_kem_public_key_equal(const shyake_kem_public_key *a,
				const shyake_kem_public_key *b)
{
	if (!a || !b)
		return 0;
	return shy_equal(a->bytes, b->bytes, sizeof(a->bytes)) ? 1 : 0;
}

void shyake_kem_public_key_free(shyake_kem_public_key *pk)
{
	free(pk);
}

shyake_err shyake_identity_key_generate(shyake_identity_key **out)
{
	struct shyake_identity_key *key;
	enum shy_err		    err;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	key = calloc(1, sizeof(*key));
	if (!key)
		return SHYAKE_ERR_MEMORY;
	err = shy_mldsa_keypair(key->pub.bytes, key->sk);
	if (err) {
		shy_wipe(key, sizeof(*key));
		free(key);
		return shy_map_err(err);
	}
	*out = key;
	return SHYAKE_OK;
}

const shyake_dsa_public_key *
shyake_identity_key_public(const shyake_identity_key *key)
{
	return key ? &key->pub : NULL;
}

void shyake_identity_key_free(shyake_identity_key *key)
{
	if (!key)
		return;
	shy_wipe(key, sizeof(*key));
	free(key);
}

shyake_err shyake_recovery_key_generate(shyake_recovery_key **out,
					char *phrase_out, size_t phrase_cap,
					size_t *phrase_len)
{
	u8			    seed[SHYAKE_SEED_LEN];
	struct shyake_recovery_key *key = NULL;
	enum shy_err		    cerr;
	shyake_err		    err;

	if (!out || !phrase_out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	cerr = shy_random(seed, sizeof(seed));
	if (cerr) {
		shy_wipe(seed, sizeof(seed));
		return shy_map_err(cerr);
	}
	err = shyake_phrase_encode(phrase_out, phrase_cap, phrase_len, seed,
				   sizeof(seed));
	if (err == SHYAKE_OK)
		err = shyake_recovery_key_from_seed(&key, seed, sizeof(seed));
	shy_wipe(seed, sizeof(seed));
	if (err != SHYAKE_OK) {
		shy_wipe(phrase_out, phrase_cap);
		shyake_recovery_key_free(key);
		return err;
	}
	*out = key;
	return SHYAKE_OK;
}

shyake_err shyake_recovery_key_from_seed(shyake_recovery_key **out,
					 const uint8_t *seed, size_t seed_len)
{
	struct shyake_recovery_key *key;
	enum shy_err		    err;

	if (!out || (!seed && seed_len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (seed_len != SHYAKE_SEED_LEN)
		return SHYAKE_ERR_LENGTH;
	key = calloc(1, sizeof(*key));
	if (!key)
		return SHYAKE_ERR_MEMORY;
	err = shy_mldsa_keypair_from_seed(key->pub.bytes, key->sk, seed);
	if (err) {
		shy_wipe(key, sizeof(*key));
		free(key);
		return shy_map_err(err);
	}
	*out = key;
	return SHYAKE_OK;
}

shyake_err shyake_recovery_key_from_phrase(shyake_recovery_key **out,
					   const char		*phrase,
					   size_t		 phrase_len,
					   int allow_abbreviated)
{
	u8	   seed[SHYAKE_SEED_LEN];
	shyake_err err;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (allow_abbreviated)
		err = shyake_phrase_decode_abbreviated(seed, sizeof(seed),
						       phrase, phrase_len);
	else
		err = shyake_phrase_decode(seed, sizeof(seed), phrase,
					   phrase_len);
	if (err == SHYAKE_OK)
		err = shyake_recovery_key_from_seed(out, seed, sizeof(seed));
	shy_wipe(seed, sizeof(seed));
	return err;
}

const shyake_dsa_public_key *
shyake_recovery_key_public(const shyake_recovery_key *key)
{
	return key ? &key->pub : NULL;
}

void shyake_recovery_key_free(shyake_recovery_key *key)
{
	if (!key)
		return;
	shy_wipe(key, sizeof(*key));
	free(key);
}

shyake_err shyake_kem_key_generate(shyake_kem_key **out)
{
	struct shyake_kem_key *key;
	enum shy_err	       err;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	key = calloc(1, sizeof(*key));
	if (!key)
		return SHYAKE_ERR_MEMORY;
	err = shy_mlkem_keypair(key->pub.bytes, key->sk);
	if (err) {
		shy_wipe(key, sizeof(*key));
		free(key);
		return shy_map_err(err);
	}
	*out = key;
	return SHYAKE_OK;
}

const shyake_kem_public_key *shyake_kem_key_public(const shyake_kem_key *key)
{
	return key ? &key->pub : NULL;
}

void shyake_kem_key_free(shyake_kem_key *key)
{
	if (!key)
		return;
	shy_wipe(key, sizeof(*key));
	free(key);
}
