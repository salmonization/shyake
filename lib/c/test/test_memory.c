#include <string.h>

#include "check.h"
#include "fake_alloc.h"
#include "fake_random.h"
#include "shyake.h"
#include "user.h"

#define RANDOM_MAX 256

static const u8		  zero[SHYAKE_PUBLIC_KEY_LEN];
static enum shyake_status status;

#define NO_MEMORY(out, call)                                     \
	do {                                                     \
		usize nth;                                       \
                                                                 \
		for (nth = 1;; nth++) {                          \
			fake_random_set(zero, RANDOM_MAX);       \
			fake_alloc_fail(nth);                    \
			status = call;                           \
			if (!fake_alloc_failed())                \
				break;                           \
			CHECK_STATUS(status, SHYAKE_ERR_MEMORY); \
			CHECK(!(out));                           \
		}                                                \
		CHECK_STATUS(status, SHYAKE_OK);                 \
		CHECK((out) != NULL && nth > 1);                 \
	} while (0)

#define NO_RANDOM(out, len, call)                              \
	do {                                                   \
		usize given;                                   \
                                                               \
		for (given = 0; given < (len); given += 16) {  \
			fake_random_set(zero, given);          \
			CHECK_STATUS(call, SHYAKE_ERR_RANDOM); \
			CHECK(!(out));                         \
		}                                              \
		fake_random_set(zero, (len) - 1);              \
		CHECK_STATUS(call, SHYAKE_ERR_RANDOM);         \
		CHECK(!(out));                                 \
	} while (0)

#define REFUSED(out, call, want)          \
	do {                              \
		fake_alloc_fail(1);       \
		CHECK_STATUS(call, want); \
		CHECK(!(out));            \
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
	static u8		       object[16384];
	struct shyake_address	      *address;
	struct shyake_host	      *host;
	struct shyake_endorsement     *e;
	struct shyake_burn	      *burn;
	struct shyake_replacement     *st;
	struct shyake_recovery_secret *secret;
	struct shyake_content	      *content;
	struct shyake_sealed_mail     *sealed;
	struct shyake_attachment      *a;
	struct shyake_parts	      *parts;
	struct shyake_address	      *own;
	enum shyake_status	       cause;
	u8			       fp[SHYAKE_FINGERPRINT_LEN];

	check_case("an invalid text without memory");
	REFUSED(address,
		shyake_address_parse(&address, "Salmon@eee.coffee", 17),
		SHYAKE_ERR_NONCANONICAL_ADDRESS);
	REFUSED(address, shyake_address_canonicalize(&address, "salmon", 6),
		SHYAKE_ERR_NONCANONICAL_ADDRESS);
	REFUSED(host, shyake_host_parse(&host, "EEE.coffee", 10),
		SHYAKE_ERR_NONCANONICAL_ADDRESS);
	REFUSED(host, shyake_host_canonicalize(&host, "eee_coffee", 10),
		SHYAKE_ERR_NONCANONICAL_ADDRESS);
	REFUSED(address,
		shyake_verification_uri_decode(&address, fp, "https:", 6),
		SHYAKE_ERR_VERIFICATION_URI);
	REFUSED(secret, shyake_recovery_secret_from_phrase(&secret, "x", 1),
		SHYAKE_ERR_WORD_COUNT);
	REFUSED(secret,
		shyake_recovery_secret_from_short_phrase(&secret, "x", 1),
		SHYAKE_ERR_WORD_COUNT);
	REFUSED(a, shyake_attachment_new(&a, "", 0, "a/b", 3, NULL, 0),
		SHYAKE_ERR_ATTACHMENT_NAME);
	REFUSED(parts, shyake_parts_split(&parts, "a", 1, "a", 1, NULL, 0, 1),
		SHYAKE_ERR_MEDIA_TYPE);

	check_case("an invalid object without memory");
	memset(object, 0, sizeof(object));
	REFUSED(e, shyake_endorsement_decode(&e, object, 6216),
		SHYAKE_ERR_BAD_MAGIC);
	memcpy(object, "SHYN\1", 5);
	REFUSED(e, shyake_endorsement_decode(&e, object, 6216),
		SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE);
	memcpy(object, "SHYB\1", 5);
	REFUSED(burn, shyake_burn_decode(&burn, object, 4800),
		SHYAKE_ERR_NONCANONICAL_ADDRESS);
	memcpy(object, "SHYR\1", 5);
	REFUSED(st, shyake_replacement_decode(&st, object, sizeof(object)),
		SHYAKE_ERR_NONCANONICAL_ADDRESS);
	REFUSED(content, shyake_content_decode(&content, object, 1024),
		SHYAKE_ERR_BAD_VERSION);

	fake_alloc_fail(2);
	CHECK_STATUS(shyake_address_parse(&own, "salmon@eee.coffee", 17),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_mail_receive(&sealed, &cause, object, 5, NULL, own),
		     SHYAKE_ERR_ENVELOPE_MALFORMED);
	CHECK(cause == SHYAKE_ERR_BAD_MAGIC);
	CHECK(!fake_alloc_failed());
	shyake_address_free(own);
}

static void mail(void)
{
	static const u8			    data[40] = { 1 };
	struct user			    salmon, flat_white;
	struct shyake_contact		   *contact, *sender, *next;
	const struct shyake_public_key	   *key, *rec;
	const struct shyake_attachment	   *list[2];
	const struct shyake_kem_secret	   *keys[1];
	struct shyake_verified_endorsement *endorsement;
	struct shyake_kem_secret	   *kem;
	struct shyake_attachment	   *a, *joined;
	struct shyake_parts		   *parts;
	struct shyake_content		   *content, *decoded;
	struct shyake_reply		   *reply;
	struct shyake_envelope		   *envelope;
	struct shyake_sealed_mail	   *sealed;
	struct shyake_mail		   *opened;
	struct shyake_recovery_secret	   *recovery;
	struct shyake_replacement	   *st;
	const struct shyake_replacement	   *replacements[1];
	enum shyake_status		    cause;
	const u8			   *bytes;
	u8				    fp[SHYAKE_FINGERPRINT_LEN];
	usize				    len;

	check_case("every handle of mail");
	fake_random_set(zero, 2 * USER_RANDOM);
	user_make(&salmon, "salmon@eee.coffee", 1);
	user_make(&flat_white, "flat_white@shyake-latte.workers.dev", 1);
	CHECK(fake_random_used());
	sender = user_contact(&salmon);
	key = shyake_identity_secret_public_key(flat_white.identity);

	NO_RANDOM(kem, 64, shyake_kem_secret_generate(&kem));
	NO_MEMORY(kem, shyake_kem_secret_generate(&kem));
	shyake_kem_secret_free(kem);

	NO_MEMORY(contact,
		  shyake_contact_new(&contact, flat_white.address, key, key,
				     SHYAKE_CONTACT_TOFU, 1, NULL, 0));
	NO_MEMORY(next, shyake_contact_with_state(&next, contact,
						  SHYAKE_CONTACT_VERIFIED));
	shyake_contact_free(next);
	bytes = shyake_endorsement_bytes(
		shyake_verified_endorsement_get(flat_white.endorsement), &len);
	NO_MEMORY(endorsement,
		  shyake_contact_check_endorsement(&endorsement, &cause,
						   contact, bytes, len, 1));
	CHECK(cause == SHYAKE_OK);

	fake_random_set(zero, 32);
	CHECK_STATUS(shyake_recovery_secret_generate(&recovery), SHYAKE_OK);
	rec = shyake_recovery_secret_public_key(recovery);
	NO_MEMORY(next, shyake_contact_follow(&next, &cause, contact, key, key,
					      NULL, 0));
	shyake_contact_free(next);
	shyake_contact_free(contact);
	CHECK_STATUS(shyake_contact_new(&contact, flat_white.address, key, rec,
					SHYAKE_CONTACT_TOFU, 1, NULL, 0),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_fingerprint(fp, key, rec), SHYAKE_OK);
	fake_random_set(zero, 32);
	CHECK_STATUS(shyake_replacement_sign(
			     &st, recovery, flat_white.address, fp,
			     shyake_contact_identity_key(sender), rec, 1),
		     SHYAKE_OK);
	replacements[0] = st;
	NO_MEMORY(next,
		  shyake_contact_follow(&next, &cause, contact,
					shyake_replacement_new_identity_key(st),
					rec, replacements, 1));
	shyake_contact_free(next);
	shyake_replacement_free(st);
	shyake_recovery_secret_free(recovery);

	NO_MEMORY(a, shyake_attachment_new(&a, "a", 1, "a/b", 3, data, 40));
	NO_RANDOM(parts, 16,
		  shyake_parts_split(&parts, "a", 1, "a/b", 3, data, 40, 20));
	NO_MEMORY(parts,
		  shyake_parts_split(&parts, "a", 1, "a/b", 3, data, 40, 20));
	list[0] = shyake_parts_get(parts, 0);
	list[1] = shyake_parts_get(parts, 1);
	NO_MEMORY(joined, shyake_attachment_join(&joined, list, 2));

	list[0] = a;
	NO_RANDOM(content, 16,
		  shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
				     NULL, 0, "a", 1, NULL, "b", 1, list, 1));
	NO_MEMORY(content,
		  shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
				     NULL, 0, "a", 1, NULL, "b", 1, list, 1));
	bytes = shyake_content_bytes(content, &len);
	NO_MEMORY(decoded, shyake_content_decode(&decoded, bytes, len));
	NO_MEMORY(reply, shyake_reply_all(&reply, content, salmon.address,
					  flat_white.address));

	NO_RANDOM(envelope, 128,
		  shyake_envelope_seal(&envelope, content, salmon.identity,
				       salmon.address, salmon.endorsement,
				       contact, endorsement, 1));
	NO_MEMORY(envelope,
		  shyake_envelope_seal(&envelope, content, salmon.identity,
				       salmon.address, salmon.endorsement,
				       contact, endorsement, 1));
	bytes = shyake_envelope_bytes(envelope, &len);
	NO_MEMORY(sealed, shyake_mail_receive(&sealed, &cause, bytes, len, NULL,
					      flat_white.address));
	CHECK(cause == SHYAKE_OK);
	keys[0] = flat_white.kem;
	NO_MEMORY(opened,
		  shyake_mail_open(&opened, &cause, sealed, sender, keys, 1));
	CHECK(cause == SHYAKE_OK);

	shyake_mail_free(opened);
	shyake_sealed_mail_free(sealed);
	shyake_envelope_free(envelope);
	shyake_reply_free(reply);
	shyake_content_free(decoded);
	shyake_content_free(content);
	shyake_attachment_free(joined);
	shyake_attachment_free(a);
	shyake_parts_free(parts);
	shyake_verified_endorsement_free(endorsement);
	shyake_contact_free(contact);
	shyake_contact_free(sender);
	user_free(&salmon);
	user_free(&flat_white);
	CHECK(fake_alloc_balanced());
}

int main(void)
{
	struct shyake_kem_secret	   *kem;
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
	mail();
	check_case("every handle");
	NO_RANDOM(identity, 32, shyake_identity_secret_generate(&identity));
	NO_MEMORY(identity, shyake_identity_secret_generate(&identity));
	NO_RANDOM(recovery, 32, shyake_recovery_secret_generate(&recovery));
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
	fake_alloc_fail(1);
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

	NO_MEMORY(kem, shyake_kem_secret_generate(&kem));
	NO_RANDOM(own, 32, shyake_endorsement_sign(&own, identity, kem, 1, 2));
	NO_MEMORY(own, shyake_endorsement_sign(&own, identity, kem, 1, 2));
	CHECK_STATUS(shyake_endorsement_sign(&verified, identity, kem, 2, 1),
		     SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE);
	bytes = shyake_endorsement_bytes(shyake_verified_endorsement_get(own),
					 &len);
	NO_MEMORY(endorsement,
		  shyake_endorsement_decode(&endorsement, bytes, len));
	NO_MEMORY(verified,
		  shyake_endorsement_verify(&verified, endorsement, id_key));

	NO_RANDOM(burn, 32, shyake_burn_sign(&burn, identity, fp, address, 1));
	NO_MEMORY(burn, shyake_burn_sign(&burn, identity, fp, address, 1));
	bytes = shyake_burn_bytes(burn, &len);
	NO_MEMORY(burn_copy, shyake_burn_decode(&burn_copy, bytes, len));

	NO_RANDOM(st, 32,
		  shyake_replacement_sign(&st, recovery, address, fp, key, key,
					  1));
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
	shyake_kem_secret_free(kem);
	shyake_recovery_secret_free(derived);
	shyake_recovery_secret_free(recovery);
	shyake_identity_secret_free(identity);
	CHECK(fake_alloc_balanced());
	return check_done("test_memory");
}
