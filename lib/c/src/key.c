#include <string.h>

#include "alloc.h"
#include "key.h"
#include "phrase.h"
#include "random.h"
#include "status.h"

_Static_assert(SHYAKE_PUBLIC_KEY_LEN == SHY_MLDSA_PK_LEN, "public key");

enum shyake_status shyake_public_key_decode(struct shyake_public_key **out,
					    const uint8_t *bytes, size_t len)
{
	struct shyake_public_key *key;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!bytes && len)
		return SHYAKE_ERR_ARGUMENT;
	if (len != sizeof(key->bytes))
		return SHYAKE_ERR_LENGTH;
	key = shy_alloc(sizeof(*key));
	if (!key)
		return SHYAKE_ERR_MEMORY;
	memcpy(key->bytes, bytes, len);
	*out = key;
	return SHYAKE_OK;
}

const uint8_t *shyake_public_key_bytes(const struct shyake_public_key *key)
{
	return key->bytes;
}

void shyake_public_key_free(struct shyake_public_key *key)
{
	shy_free(key, sizeof(*key));
}

enum shyake_status
shyake_identity_secret_generate(struct shyake_identity_secret **out)
{
	struct shyake_identity_secret *secret;
	enum shyake_status	       status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	secret = shy_alloc(sizeof(*secret));
	if (!secret)
		return SHYAKE_ERR_MEMORY;
	status = shy_status(shy_mldsa_keypair(secret->public_key.bytes,
					      secret->secret_key));
	if (status) {
		shyake_identity_secret_free(secret);
		return status;
	}
	*out = secret;
	return SHYAKE_OK;
}

const struct shyake_public_key *
shyake_identity_secret_public_key(const struct shyake_identity_secret *secret)
{
	return &secret->public_key;
}

void shyake_identity_secret_free(struct shyake_identity_secret *secret)
{
	shy_free(secret, sizeof(*secret));
}

static enum shyake_status finish(struct shyake_recovery_secret **out,
				 struct shyake_recovery_secret	*secret,
				 enum shyake_status		 status)
{
	if (!status)
		status = shy_status(shy_mldsa_keypair_from_seed(
			secret->public_key.bytes, secret->secret_key,
			secret->seed));
	if (status) {
		shyake_recovery_secret_free(secret);
		return status;
	}
	*out = secret;
	return SHYAKE_OK;
}

enum shyake_status
shyake_recovery_secret_generate(struct shyake_recovery_secret **out)
{
	struct shyake_recovery_secret *secret;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	secret = shy_alloc(sizeof(*secret));
	if (!secret)
		return SHYAKE_ERR_MEMORY;
	return finish(
		out, secret,
		shy_status(shy_random(secret->seed, sizeof(secret->seed))));
}

static enum shyake_status from_phrase(struct shyake_recovery_secret **out,
				      const char *phrase, usize len,
				      bool short_words)
{
	struct shyake_recovery_secret *secret;
	u8			       seed[SHY_MLDSA_SEED_LEN];
	enum shyake_status	       status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!phrase && len)
		return SHYAKE_ERR_ARGUMENT;
	status = shy_phrase_decode(seed, phrase, len, short_words);
	if (status)
		return status;
	secret = shy_alloc(sizeof(*secret));
	if (secret)
		memcpy(secret->seed, seed, sizeof(seed));
	shy_wipe(seed, sizeof(seed));
	return secret ? finish(out, secret, SHYAKE_OK) : SHYAKE_ERR_MEMORY;
}

enum shyake_status
shyake_recovery_secret_from_phrase(struct shyake_recovery_secret **out,
				   const char *phrase, size_t len)
{
	return from_phrase(out, phrase, len, false);
}

enum shyake_status
shyake_recovery_secret_from_short_phrase(struct shyake_recovery_secret **out,
					 const char *phrase, size_t len)
{
	return from_phrase(out, phrase, len, true);
}

enum shyake_status
shyake_recovery_secret_phrase(char *out, size_t size,
			      const struct shyake_recovery_secret *secret)
{
	enum shyake_status status;

	if (!out || size < SHYAKE_PHRASE_SIZE || !secret)
		return SHYAKE_ERR_ARGUMENT;
	status = shy_phrase_encode(out, secret->seed);
	if (status)
		shy_wipe(out, size);
	return status;
}

const struct shyake_public_key *
shyake_recovery_secret_public_key(const struct shyake_recovery_secret *secret)
{
	return &secret->public_key;
}

void shyake_recovery_secret_free(struct shyake_recovery_secret *secret)
{
	shy_free(secret, sizeof(*secret));
}

enum shyake_status shyake_kem_secret_generate(struct shyake_kem_secret **out)
{
	struct shyake_kem_secret *secret;
	enum shyake_status	  status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	secret = shy_alloc(sizeof(*secret));
	if (!secret)
		return SHYAKE_ERR_MEMORY;
	status = shy_status(
		shy_mlkem_keypair(secret->public_key, secret->secret_key));
	if (!status)
		status = shy_kem_key_id(secret->key_id, secret->public_key);
	if (status) {
		shyake_kem_secret_free(secret);
		return status;
	}
	*out = secret;
	return SHYAKE_OK;
}

const uint8_t *
shyake_kem_secret_public_key(const struct shyake_kem_secret *secret)
{
	return secret->public_key;
}

const uint8_t *shyake_kem_secret_key_id(const struct shyake_kem_secret *secret)
{
	return secret->key_id;
}

void shyake_kem_secret_free(struct shyake_kem_secret *secret)
{
	shy_free(secret, sizeof(*secret));
}

enum shyake_status shy_kem_key_id(u8	   key_id[SHYAKE_KEM_KEY_ID_LEN],
				  const u8 kem_key[SHY_MLKEM_PK_LEN])
{
	u8		   hash[SHY_SHA256_LEN];
	enum shyake_status status;

	status = shy_status(shy_sha256(hash, kem_key, SHY_MLKEM_PK_LEN));
	memcpy(key_id, hash, SHYAKE_KEM_KEY_ID_LEN);
	return status;
}

bool shy_same_key(const struct shyake_public_key *a,
		  const struct shyake_public_key *b)
{
	return memcmp(a->bytes, b->bytes, sizeof(a->bytes)) == 0;
}

enum shyake_status shy_sign_object(u8 *object, usize len, const char *label,
				   const u8 secret_key[SHY_MLDSA_SK_LEN])
{
	usize signed_len = len - SHY_MLDSA_SIG_LEN;

	return shy_status(shy_mldsa_sign(object + signed_len, secret_key,
					 (const u8 *)label, strlen(label),
					 object, signed_len));
}

enum shyake_status shy_verify_object(const u8 *object, usize len,
				     const char			    *label,
				     const struct shyake_public_key *key)
{
	usize signed_len = len - SHY_MLDSA_SIG_LEN;

	return shy_status(shy_mldsa_verify(object + signed_len, key->bytes,
					   (const u8 *)label, strlen(label),
					   object, signed_len));
}
