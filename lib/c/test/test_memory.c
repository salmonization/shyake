#include <string.h>

#include "check.h"
#include "fake_alloc.h"
#include "fake_random.h"
#include "shyake.h"

static const u8 zero[SHYAKE_PUBLIC_KEY_LEN];

#define NO_MEMORY(out, call)                           \
	do {                                           \
		fake_alloc_fail();                     \
		CHECK_STATUS(call, SHYAKE_ERR_MEMORY); \
		CHECK(!(out));                         \
		fake_random_set(zero, 32);             \
		CHECK_STATUS(call, SHYAKE_OK);         \
		CHECK((out) != NULL);                  \
	} while (0)

#define NO_RANDOM(out, call)                           \
	do {                                           \
		fake_random_set(zero, 31);             \
		CHECK_STATUS(call, SHYAKE_ERR_RANDOM); \
		CHECK(!(out));                         \
	} while (0)

static void start(void)
{
	struct shyake_public_key      *key;
	struct shyake_recovery_secret *secret;
	u8			       fp[SHYAKE_FINGERPRINT_LEN];
	char			       phrase[SHYAKE_PHRASE_SIZE + 9];

	check_case("start");
	CHECK_STATUS(shyake_public_key_decode(&key, zero, sizeof(zero)),
		     SHYAKE_OK);
	fake_random_set(zero, 32);
	CHECK_STATUS(shyake_recovery_secret_generate(&secret), SHYAKE_OK);
	fake_random_set(NULL, 0);
	CHECK_STATUS(shyake_init(), SHYAKE_ERR_RANDOM);
	memset(fp, 0xff, sizeof(fp));
	CHECK_STATUS(shyake_fingerprint(fp, key, key), SHYAKE_ERR_RANDOM);
	CHECK_MEM(fp, zero, sizeof(fp));
	memset(phrase, 0xff, sizeof(phrase));
	CHECK_STATUS(shyake_recovery_secret_phrase(phrase, sizeof(phrase),
						   secret),
		     SHYAKE_ERR_RANDOM);
	CHECK_MEM(phrase, zero, sizeof(phrase));
	fake_random_set(zero, 1);
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	CHECK(fake_random_used());
	fake_random_set(NULL, 0);
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	CHECK_STATUS(shyake_fingerprint(fp, key, key), SHYAKE_OK);
	shyake_public_key_free(key);
	shyake_recovery_secret_free(secret);
}

static void invalid_without_memory(void)
{
	struct shyake_address *address;
	struct shyake_host    *host;
	u8		       fp[SHYAKE_FINGERPRINT_LEN];

	check_case("an invalid text without memory");
	fake_alloc_fail();
	CHECK_STATUS(shyake_address_parse(&address, "Salmon@eee.coffee", 17),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(shyake_address_canonicalize(&address, "salmon", 6),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(shyake_host_parse(&host, "EEE.coffee", 10),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(shyake_host_canonicalize(&host, "eee_coffee", 10),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(shyake_verification_uri_decode(&address, fp, "https:", 6),
		     SHYAKE_ERR_VERIFICATION_URI);
	CHECK_STATUS(shyake_address_parse(&address, "salmon@eee.coffee", 17),
		     SHYAKE_ERR_MEMORY);
}

int main(void)
{
	static const u8			    kem_key[SHYAKE_KEM_KEY_LEN];
	struct shyake_identity_secret	   *identity;
	struct shyake_recovery_secret	   *recovery, *derived, *other_secret;
	const struct shyake_public_key	   *id_key, *rec_key;
	struct shyake_public_key	   *key;
	struct shyake_address		   *address, *other, *no_address;
	struct shyake_host		   *host;
	struct shyake_verified_endorsement *own, *verified;
	struct shyake_endorsement	   *endorsement;
	struct shyake_burn		   *burn, *burn_copy;
	struct shyake_replacement	   *st, *st_copy;
	char				    text[SHYAKE_URI_SIZE];
	u8				    fp[SHYAKE_FINGERPRINT_LEN];
	const u8			   *bytes;
	usize				    len;

	start();
	invalid_without_memory();
	check_case("every handle");
	NO_RANDOM(identity, shyake_identity_secret_generate(&identity));
	NO_MEMORY(identity, shyake_identity_secret_generate(&identity));
	NO_RANDOM(recovery, shyake_recovery_secret_generate(&recovery));
	NO_MEMORY(recovery, shyake_recovery_secret_generate(&recovery));
	id_key = shyake_identity_secret_public_key(identity);
	rec_key = shyake_recovery_secret_public_key(recovery);
	NO_MEMORY(key, shyake_public_key_decode(&key, zero, sizeof(zero)));

	CHECK_STATUS(shyake_recovery_secret_phrase(text, sizeof(text),
						   recovery),
		     SHYAKE_OK);
	NO_MEMORY(derived, shyake_recovery_secret_from_phrase(&derived, text,
							      strlen(text)));
	shyake_recovery_secret_free(derived);
	NO_MEMORY(derived, shyake_recovery_secret_from_short_phrase(
				   &derived, text, strlen(text)));
	CHECK_STATUS(shyake_recovery_secret_from_phrase(&other_secret, "x", 1),
		     SHYAKE_ERR_WORD_COUNT);

	NO_MEMORY(address,
		  shyake_address_parse(&address, "salmon@eee.coffee", 17));
	NO_MEMORY(other,
		  shyake_address_canonicalize(&other, "Salmon@eee.coffee", 17));
	shyake_address_free(other);
	NO_MEMORY(host, shyake_host_parse(&host, "eee.coffee", 10));
	shyake_host_free(host);
	NO_MEMORY(host, shyake_host_canonicalize(&host, "EEE.coffee", 10));
	CHECK_STATUS(shyake_fingerprint(fp, id_key, rec_key), SHYAKE_OK);
	shyake_verification_uri_encode(text, address, fp);
	fake_alloc_fail();
	memset(fp, 0xff, sizeof(fp));
	CHECK_STATUS(shyake_verification_uri_decode(&other, fp, text,
						    strlen(text)),
		     SHYAKE_ERR_MEMORY);
	CHECK(!other);
	CHECK_MEM(fp, zero, sizeof(fp));
	CHECK_STATUS(shyake_verification_uri_decode(&other, fp, text,
						    strlen(text)),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_verification_uri_decode(&no_address, fp, text, 30),
		     SHYAKE_ERR_TEXT_FORM);

	NO_RANDOM(own, shyake_endorsement_sign(&own, identity, kem_key, 1, 2));
	NO_MEMORY(own, shyake_endorsement_sign(&own, identity, kem_key, 1, 2));
	CHECK_STATUS(shyake_endorsement_sign(&verified, identity, kem_key, 2,
					     1),
		     SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE);
	bytes = shyake_endorsement_bytes(shyake_verified_endorsement_get(own),
					 &len);
	NO_MEMORY(endorsement,
		  shyake_endorsement_decode(&endorsement, bytes, len));
	NO_MEMORY(verified,
		  shyake_endorsement_verify(&verified, endorsement, id_key));

	NO_RANDOM(burn, shyake_burn_sign(&burn, identity, fp, address, 1));
	NO_MEMORY(burn, shyake_burn_sign(&burn, identity, fp, address, 1));
	bytes = shyake_burn_bytes(burn, &len);
	NO_MEMORY(burn_copy, shyake_burn_decode(&burn_copy, bytes, len));

	NO_RANDOM(st, shyake_replacement_sign(&st, recovery, address, fp, key,
					      key, 1));
	NO_MEMORY(st, shyake_replacement_sign(&st, recovery, address, fp, key,
					      key, 1));
	bytes = shyake_replacement_bytes(st, &len);
	NO_MEMORY(st_copy, shyake_replacement_decode(&st_copy, bytes, len));

	shyake_replacement_free(st_copy);
	shyake_replacement_free(st);
	shyake_burn_free(burn_copy);
	shyake_burn_free(burn);
	shyake_verified_endorsement_free(verified);
	shyake_verified_endorsement_free(own);
	shyake_endorsement_free(endorsement);
	shyake_address_free(address);
	shyake_address_free(other);
	shyake_host_free(host);
	shyake_public_key_free(key);
	shyake_recovery_secret_free(derived);
	shyake_recovery_secret_free(recovery);
	shyake_identity_secret_free(identity);
	CHECK(fake_alloc_balanced());
	return check_done("test_memory");
}
