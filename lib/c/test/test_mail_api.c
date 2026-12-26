#include <stdlib.h>
#include <string.h>

#include "attachment.h"
#include "check.h"
#include "envelope.h"
#include "key.h"
#include "padme.h"
#include "shyake.h"
#include "user.h"

#define NOW 1764213600
#define DAY 86400

static struct user salmon, flat_white, mocha;

#define REFUSED(out, call, want)          \
	do {                              \
		(out) = NULL;             \
		CHECK_STATUS(call, want); \
		CHECK(!(out));            \
	} while (0)

#define ARGUMENT(out, call) REFUSED(out, call, SHYAKE_ERR_ARGUMENT)

static const struct shyake_public_key *key_of(const struct user *user)
{
	return shyake_identity_secret_public_key(user->identity);
}

static struct shyake_public_key *numbered_key(int n)
{
	struct shyake_public_key *key;
	u8			  bytes[SHYAKE_PUBLIC_KEY_LEN] = { 0 };

	bytes[SHYAKE_PUBLIC_KEY_LEN - 1] = (u8)n;
	CHECK_STATUS(shyake_public_key_decode(&key, bytes, sizeof(bytes)),
		     SHYAKE_OK);
	return key;
}

static enum shyake_status receive(struct shyake_sealed_mail   **out,
				  const struct shyake_envelope *envelope,
				  const struct shyake_address  *own)
{
	usize	  len;
	const u8 *bytes = shyake_envelope_bytes(envelope, &len);

	return shyake_mail_receive(
		out, NULL, bytes, len,
		shyake_header_mail_id(shyake_envelope_header(envelope)), own);
}

static enum shyake_status open_as(struct shyake_mail		 **out,
				  const struct shyake_sealed_mail *sealed,
				  const struct shyake_contact	  *sender,
				  const struct user		  *user)
{
	const struct shyake_kem_secret *const keys[] = { mocha.kem, user->kem };

	return shyake_mail_open(out, NULL, sealed, sender, keys, 2);
}

static void check_reads(const struct shyake_envelope *envelope,
			const struct user *reader, const char *want, bool sent)
{
	struct shyake_contact	  *sender = user_contact(&salmon);
	struct shyake_sealed_mail *sealed;
	struct shyake_mail	  *mail;
	const char		  *body;
	usize			   len;

	CHECK_STATUS(receive(&sealed, envelope, reader->address), SHYAKE_OK);
	CHECK(shyake_sealed_mail_sent(sealed) == sent);
	CHECK_STATUS(open_as(&mail, sealed, sender, reader), SHYAKE_OK);
	CHECK(shyake_mail_sent(mail) == sent);
	body = shyake_content_body(shyake_mail_content(mail), &len);
	CHECK(len == strlen(want));
	CHECK_MEM(body, want, len);
	shyake_mail_free(mail);
	shyake_sealed_mail_free(sealed);
	shyake_contact_free(sender);
}

static void sealing(void)
{
	static const char	text[] = "Want to get a flat white at 3?";
	struct shyake_content  *content = user_content(&flat_white, text);
	struct shyake_envelope *first, *second, *self;
	const u8	       *a, *b;
	usize			a_len, b_len, at;

	check_case("one content for two recipients and for oneself");
	CHECK_STATUS(user_seal(&first, content, &salmon, &flat_white, NOW),
		     SHYAKE_OK);
	CHECK_STATUS(user_seal(&second, content, &salmon, &flat_white, NOW),
		     SHYAKE_OK);
	CHECK_STATUS(user_seal(&self, content, &salmon, &salmon, NOW),
		     SHYAKE_OK);
	check_reads(first, &flat_white, text, false);
	check_reads(first, &salmon, text, true);
	check_reads(self, &salmon, text, false);

	check_case("nothing random repeats");
	a = shyake_envelope_bytes(first, &a_len);
	b = shyake_envelope_bytes(second, &b_len);
	CHECK(a_len == b_len);
	CHECK_MEM(a, b, first->header_len);
	for (at = first->header_len; at + 1024 < a_len; at += 812)
		CHECK(memcmp(a + at + 8, b + at + 8, 32) != 0);
	shyake_envelope_free(first);
	shyake_envelope_free(second);
	shyake_envelope_free(self);
	shyake_content_free(content);
}

static void refused_sealing(void)
{
	struct shyake_content  *content = user_content(&flat_white, "x");
	struct shyake_contact  *contact = user_contact(&flat_white);
	struct shyake_envelope *e;
	struct user		other = salmon;
	struct shyake_verified_endorsement *later;

	check_case("an endorsement of another identity");
	other.endorsement = mocha.endorsement;
	REFUSED(e, user_seal(&e, content, &other, &flat_white, NOW),
		SHYAKE_ERR_KEY_MISMATCH);
	REFUSED(e,
		shyake_envelope_seal(&e, content, salmon.identity,
				     salmon.address, salmon.endorsement,
				     contact, mocha.endorsement, NOW),
		SHYAKE_ERR_KEY_MISMATCH);

	check_case("an endorsement that is not valid at created_at");
	CHECK_STATUS(shyake_endorsement_sign(&later, salmon.identity,
					     salmon.kem, NOW + 2 * DAY,
					     NOW + 3 * DAY),
		     SHYAKE_OK);
	other.endorsement = later;
	REFUSED(e, user_seal(&e, content, &other, &flat_white, NOW),
		SHYAKE_ERR_ENDORSEMENT_INVALID);
	REFUSED(e, user_seal(&e, content, &other, &flat_white, NOW + 2 * DAY),
		SHYAKE_ERR_ENDORSEMENT_INVALID);
	shyake_verified_endorsement_free(later);

	check_case("arguments of shyake_envelope_seal");
	CHECK_STATUS(user_seal(NULL, content, &salmon, &flat_white, NOW),
		     SHYAKE_ERR_ARGUMENT);
	ARGUMENT(e, user_seal(&e, NULL, &salmon, &flat_white, NOW));
	ARGUMENT(e, shyake_envelope_seal(&e, content, NULL, salmon.address,
					 salmon.endorsement, contact,
					 flat_white.endorsement, NOW));
	ARGUMENT(e, shyake_envelope_seal(&e, content, salmon.identity, NULL,
					 salmon.endorsement, contact,
					 flat_white.endorsement, NOW));
	ARGUMENT(e, shyake_envelope_seal(&e, content, salmon.identity,
					 salmon.address, NULL, contact,
					 flat_white.endorsement, NOW));
	ARGUMENT(e, shyake_envelope_seal(&e, content, salmon.identity,
					 salmon.address, salmon.endorsement,
					 NULL, flat_white.endorsement, NOW));
	ARGUMENT(e, shyake_envelope_seal(&e, content, salmon.identity,
					 salmon.address, salmon.endorsement,
					 contact, NULL, NOW));
	shyake_contact_free(contact);
	shyake_content_free(content);
}

static void endorsements(void)
{
	struct shyake_contact		   *contact = user_contact(&flat_white);
	struct shyake_verified_endorsement *v;
	enum shyake_status		    cause;
	const u8			   *bytes, *other;
	usize				    len, other_len;

	bytes = shyake_endorsement_bytes(
		shyake_verified_endorsement_get(flat_white.endorsement), &len);
	other = shyake_endorsement_bytes(
		shyake_verified_endorsement_get(mocha.endorsement), &other_len);

	check_case("a fetched endorsement");
	cause = SHYAKE_ERR_LENGTH;
	CHECK_STATUS(shyake_contact_check_endorsement(&v, &cause, contact,
						      bytes, len, NOW),
		     SHYAKE_OK);
	CHECK(cause == SHYAKE_OK);
	CHECK(shy_same_key(shyake_verified_endorsement_identity_key(v),
			   key_of(&flat_white)));
	shyake_verified_endorsement_free(v);
	REFUSED(v,
		shyake_contact_check_endorsement(&v, &cause, contact, bytes,
						 len - 1, NOW),
		SHYAKE_ERR_ENDORSEMENT_INVALID);
	CHECK(cause == SHYAKE_ERR_TRUNCATED);
	REFUSED(v,
		shyake_contact_check_endorsement(&v, &cause, contact, other,
						 other_len, NOW),
		SHYAKE_ERR_ENDORSEMENT_INVALID);
	CHECK(cause == SHYAKE_ERR_SIGNATURE_INVALID);
	REFUSED(v,
		shyake_contact_check_endorsement(&v, &cause, contact, bytes,
						 len, NOW + 2 * DAY),
		SHYAKE_ERR_ENDORSEMENT_INVALID);
	CHECK(cause == SHYAKE_OK);
	REFUSED(v,
		shyake_contact_check_endorsement(&v, NULL, contact, NULL, 0,
						 NOW),
		SHYAKE_ERR_ENDORSEMENT_INVALID);

	check_case("arguments of shyake_contact_check_endorsement");
	cause = SHYAKE_ERR_LENGTH;
	CHECK_STATUS(shyake_contact_check_endorsement(NULL, &cause, contact,
						      bytes, len, NOW),
		     SHYAKE_ERR_ARGUMENT);
	ARGUMENT(v, shyake_contact_check_endorsement(&v, &cause, NULL, bytes,
						     len, NOW));
	ARGUMENT(v, shyake_contact_check_endorsement(&v, &cause, contact, NULL,
						     1, NOW));
	CHECK(cause == SHYAKE_ERR_LENGTH);
	shyake_contact_free(contact);
}

static void sign_again(u8 *bytes, usize len, const struct user *user)
{
	CHECK_STATUS(shy_sign_object(bytes, len, SHY_LABEL_ENVELOPE,
				     user->identity->secret_key),
		     SHYAKE_OK);
}

static void order_of_steps(void)
{
	static const u8	       other_id[SHYAKE_MAIL_ID_LEN];
	struct shyake_content *content = user_content(&flat_white, "x");
	struct shyake_contact *sender = user_contact(&salmon);
	const struct shyake_public_key *replaced[] = { key_of(&salmon) };
	struct shyake_contact	       *replaced_sender;
	struct shyake_envelope	       *envelope;
	struct shyake_sealed_mail      *sealed;
	struct shyake_mail	       *mail;
	enum shyake_status		cause = SHYAKE_ERR_LENGTH;
	usize				len, header_len;
	const u8		       *encoded;
	u8			       *bytes;

	CHECK_STATUS(user_seal(&envelope, content, &salmon, &flat_white, NOW),
		     SHYAKE_OK);
	encoded = shyake_envelope_bytes(envelope, &len);
	header_len = envelope->header_len;
	bytes = malloc(len);
	memcpy(bytes, encoded, len);

	check_case("the order of the steps");
	REFUSED(sealed,
		shyake_mail_receive(&sealed, &cause, bytes, len - 1, other_id,
				    mocha.address),
		SHYAKE_ERR_ENVELOPE_MALFORMED);
	CHECK(cause == SHYAKE_ERR_TRUNCATED);
	REFUSED(sealed,
		shyake_mail_receive(&sealed, &cause, bytes, len, other_id,
				    mocha.address),
		SHYAKE_ERR_MAIL_ID_MISMATCH);
	CHECK(cause == SHYAKE_OK);
	bytes[len - 1] ^= 1;
	REFUSED(sealed,
		shyake_mail_receive(&sealed, NULL, bytes, len, NULL,
				    mocha.address),
		SHYAKE_ERR_NOT_ADDRESSED_TO_ME);
	bytes[header_len] ^= 1;
	CHECK_STATUS(shyake_mail_receive(&sealed, NULL, bytes, len, NULL,
					 flat_white.address),
		     SHYAKE_OK);
	REFUSED(mail, open_as(&mail, sealed, sender, &flat_white),
		SHYAKE_ERR_SIGNATURE_INVALID);
	shyake_sealed_mail_free(sealed);

	bytes[header_len + 2 * SHY_SLOT_LEN + 4] ^= 1;
	sign_again(bytes, len, &salmon);
	CHECK_STATUS(shyake_mail_receive(&sealed, NULL, bytes, len, NULL,
					 flat_white.address),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_contact_new(&replaced_sender, salmon.address,
					key_of(&mocha), key_of(&mocha),
					SHYAKE_CONTACT_TOFU, 1, replaced, 1),
		     SHYAKE_OK);
	REFUSED(mail, open_as(&mail, sealed, replaced_sender, &flat_white),
		SHYAKE_ERR_SIGNED_BY_REPLACED_KEY);
	REFUSED(mail, open_as(&mail, sealed, sender, &flat_white),
		SHYAKE_ERR_SLOT_UNOPENABLE);
	shyake_contact_free(replaced_sender);
	shyake_sealed_mail_free(sealed);

	bytes[header_len] ^= 1;
	sign_again(bytes, len, &salmon);
	CHECK_STATUS(shyake_mail_receive(&sealed, NULL, bytes, len, NULL,
					 flat_white.address),
		     SHYAKE_OK);
	REFUSED(mail, open_as(&mail, sealed, sender, &flat_white),
		SHYAKE_ERR_CONTENT_MALFORMED);
	shyake_sealed_mail_free(sealed);
	free(bytes);
	shyake_envelope_free(envelope);
	shyake_contact_free(sender);
	shyake_content_free(content);
}

static void many_replaced_keys(void)
{
	struct shyake_content	       *content = user_content(&mocha, "x");
	struct shyake_public_key       *first = numbered_key(1);
	struct shyake_public_key       *second = numbered_key(2);
	const struct shyake_public_key *replaced[] = { first, second,
						       key_of(&salmon) };
	const struct shyake_kem_secret *keys[] = { mocha.kem };
	struct shyake_contact	       *sender;
	struct shyake_envelope	       *envelope;
	struct shyake_sealed_mail      *sealed;
	struct shyake_mail	       *mail;

	check_case("a mail that the last of three replaced keys signed");
	CHECK_STATUS(user_seal(&envelope, content, &salmon, &mocha, NOW),
		     SHYAKE_OK);
	CHECK_STATUS(receive(&sealed, envelope, mocha.address), SHYAKE_OK);
	CHECK_STATUS(shyake_contact_new(&sender, salmon.address, key_of(&mocha),
					key_of(&mocha), SHYAKE_CONTACT_TOFU, 1,
					replaced, 3),
		     SHYAKE_OK);
	REFUSED(mail, shyake_mail_open(&mail, NULL, sealed, sender, keys, 1),
		SHYAKE_ERR_SIGNED_BY_REPLACED_KEY);
	CHECK_STATUS(shyake_mail_open_signed_by_replaced_key(
			     &mail, NULL, sealed, sender, keys, 1),
		     SHYAKE_OK);
	CHECK(shyake_mail_is_signed_by_replaced_key(mail));
	shyake_mail_free(mail);
	shyake_sealed_mail_free(sealed);
	shyake_contact_free(sender);
	shyake_envelope_free(envelope);
	shyake_public_key_free(second);
	shyake_public_key_free(first);
	shyake_content_free(content);
}

static void slot_of_another_key_id(void)
{
	static const u8			 key[SHY_CONTENT_KEY_LEN] = { 1 };
	const struct shyake_endorsement *endorsement =
		shyake_verified_endorsement_get(mocha.endorsement);
	const struct shy_span	 header = { key, sizeof(key) };
	struct shyake_kem_secret other = *mocha.kem;
	u8			 slot[SHY_SLOT_LEN];
	u8			 got[SHY_CONTENT_KEY_LEN];

	check_case("a slot that names another key");
	CHECK_STATUS(shy_slot_seal(slot, SHY_RECIPIENT_SLOT, endorsement,
				   &header, key),
		     SHYAKE_OK);
	CHECK_STATUS(shy_slot_open(got, slot, SHY_RECIPIENT_SLOT, &other,
				   &header),
		     SHYAKE_OK);
	CHECK_MEM(got, key, sizeof(key));
	other.key_id[0] ^= 1;
	CHECK_STATUS(shy_slot_open(got, slot, SHY_RECIPIENT_SLOT, &other,
				   &header),
		     SHYAKE_ERR_SLOT_UNOPENABLE);
}

static void mail_arguments(void)
{
	struct shyake_content *content = user_content(&flat_white, "x");
	struct shyake_contact *sender = user_contact(&salmon);
	struct shyake_contact *not_sender = user_contact(&flat_white);
	const struct shyake_kem_secret *const keys[] = { flat_white.kem, NULL };
	struct shyake_envelope		     *envelope;
	struct shyake_sealed_mail	     *sealed;
	struct shyake_mail		     *mail;
	enum shyake_status		      cause = SHYAKE_ERR_LENGTH;
	usize				      len;
	const u8			     *bytes;

	check_case("arguments of shyake_mail_receive");
	CHECK_STATUS(user_seal(&envelope, content, &salmon, &flat_white, NOW),
		     SHYAKE_OK);
	bytes = shyake_envelope_bytes(envelope, &len);
	CHECK_STATUS(shyake_mail_receive(NULL, &cause, bytes, len, NULL,
					 salmon.address),
		     SHYAKE_ERR_ARGUMENT);
	ARGUMENT(sealed, shyake_mail_receive(&sealed, &cause, NULL, 1, NULL,
					     salmon.address));
	ARGUMENT(sealed,
		 shyake_mail_receive(&sealed, &cause, bytes, len, NULL, NULL));
	CHECK_STATUS(receive(&sealed, envelope, flat_white.address), SHYAKE_OK);

	check_case("arguments of shyake_mail_open");
	CHECK_STATUS(shyake_mail_open(NULL, &cause, sealed, sender, keys, 1),
		     SHYAKE_ERR_ARGUMENT);
	ARGUMENT(mail, shyake_mail_open(&mail, &cause, NULL, sender, keys, 1));
	ARGUMENT(mail, shyake_mail_open(&mail, &cause, sealed, NULL, keys, 1));
	ARGUMENT(mail,
		 shyake_mail_open(&mail, &cause, sealed, sender, NULL, 1));
	ARGUMENT(mail,
		 shyake_mail_open(&mail, &cause, sealed, sender, keys, 2));
	ARGUMENT(mail,
		 shyake_mail_open(&mail, &cause, sealed, not_sender, keys, 1));
	CHECK(cause == SHYAKE_ERR_LENGTH);
	REFUSED(mail, shyake_mail_open(&mail, &cause, sealed, sender, NULL, 0),
		SHYAKE_ERR_SLOT_UNOPENABLE);
	CHECK(cause == SHYAKE_OK);
	shyake_sealed_mail_free(sealed);
	shyake_envelope_free(envelope);
	shyake_contact_free(not_sender);
	shyake_contact_free(sender);
	shyake_content_free(content);
}

static enum shyake_status new_contact(struct shyake_contact	    **out,
				      const struct shyake_public_key *id,
				      struct shyake_public_key	    **replaced,
				      usize			      count)
{
	return shyake_contact_new(
		out, salmon.address, id, id, SHYAKE_CONTACT_VERIFIED, NOW,
		(const struct shyake_public_key *const *)replaced, count);
}

static void contacts(void)
{
	const struct shyake_public_key *id = key_of(&salmon);
	struct shyake_public_key       *keys[65], *hole[3];
	struct shyake_contact	       *contact, *copy;
	usize				i;

	check_case("replaced keys of a contact");
	for (i = 0; i < 65; i++)
		keys[i] = numbered_key((int)i);
	REFUSED(contact, new_contact(&contact, id, keys, 65),
		SHYAKE_ERR_LIST_TOO_LONG);
	CHECK_STATUS(new_contact(&contact, id, keys, 64), SHYAKE_OK);
	CHECK(shyake_contact_replaced_key_count(contact) == 64);
	for (i = 0; i < 64; i++)
		CHECK(shy_same_key(shyake_contact_replaced_key(contact, i),
				   keys[i]));

	check_case("a contact in another state");
	CHECK_STATUS(shyake_contact_with_state(&copy, contact,
					       SHYAKE_CONTACT_TOFU),
		     SHYAKE_OK);
	CHECK(shyake_contact_state(contact) == SHYAKE_CONTACT_VERIFIED);
	CHECK(shyake_contact_state(copy) == SHYAKE_CONTACT_TOFU);
	CHECK(shyake_contact_first_seen(copy) == NOW);
	CHECK(shyake_contact_replaced_key_count(copy) == 64);
	CHECK(shy_same_key(shyake_contact_replaced_key(copy, 63), keys[63]));
	shyake_contact_free(copy);

	check_case("arguments of shyake_contact_with_state");
	CHECK_STATUS(shyake_contact_with_state(NULL, contact,
					       SHYAKE_CONTACT_TOFU),
		     SHYAKE_ERR_ARGUMENT);
	ARGUMENT(copy,
		 shyake_contact_with_state(&copy, NULL, SHYAKE_CONTACT_TOFU));
	ARGUMENT(copy, shyake_contact_with_state(&copy, contact,
						 (enum shyake_contact_state)0));
	ARGUMENT(copy, shyake_contact_with_state(&copy, contact,
						 (enum shyake_contact_state)3));
	shyake_contact_free(contact);

	check_case("arguments of shyake_contact_new");
	hole[0] = keys[5];
	hole[1] = keys[5];
	REFUSED(contact, new_contact(&contact, id, hole, 2),
		SHYAKE_ERR_REPLACED_KEY_REPEATED);
	hole[1] = keys[6];
	hole[2] = keys[5];
	REFUSED(contact, new_contact(&contact, id, hole, 3),
		SHYAKE_ERR_REPLACED_KEY_REPEATED);
	hole[1] = NULL;
	ARGUMENT(contact, new_contact(&contact, id, hole, 2));
	ARGUMENT(contact, new_contact(&contact, id, NULL, 1));
	ARGUMENT(contact, new_contact(&contact, NULL, NULL, 0));
	CHECK_STATUS(new_contact(NULL, id, NULL, 0), SHYAKE_ERR_ARGUMENT);
	ARGUMENT(contact,
		 shyake_contact_new(&contact, NULL, id, id, SHYAKE_CONTACT_TOFU,
				    NOW, NULL, 0));
	ARGUMENT(contact,
		 shyake_contact_new(&contact, salmon.address, id, NULL,
				    SHYAKE_CONTACT_TOFU, NOW, NULL, 0));
	ARGUMENT(contact, shyake_contact_new(&contact, salmon.address, id, id,
					     (enum shyake_contact_state)0, NOW,
					     NULL, 0));
	for (i = 0; i < 65; i++)
		shyake_public_key_free(keys[i]);
}

static void following(void)
{
	const struct shyake_public_key	*old = key_of(&salmon);
	struct shyake_public_key	*next = numbered_key(1);
	const struct shyake_public_key	*replaced[] = { old };
	const struct shyake_replacement *list[65];
	struct shyake_recovery_secret	*recovery;
	const struct shyake_public_key	*rec;
	static const u8			 zero[SHYAKE_FINGERPRINT_LEN];
	struct shyake_public_key	*keys[3];
	struct shyake_replacement	*st, *other;
	struct shyake_contact		*contact, *odd, *out;
	enum shyake_status		 cause = SHYAKE_ERR_LENGTH;
	u8				 fp[SHYAKE_FINGERPRINT_LEN];
	usize				 i;

	CHECK_STATUS(shyake_recovery_secret_generate(&recovery), SHYAKE_OK);
	rec = shyake_recovery_secret_public_key(recovery);
	CHECK_STATUS(shyake_fingerprint(fp, old, rec), SHYAKE_OK);
	CHECK_STATUS(shyake_replacement_sign(&st, recovery, salmon.address, fp,
					     next, rec, NOW),
		     SHYAKE_OK);
	for (i = 0; i < 65; i++)
		list[i] = st;
	CHECK_STATUS(shyake_contact_new(&contact, salmon.address, old, rec,
					SHYAKE_CONTACT_VERIFIED, NOW, NULL, 0),
		     SHYAKE_OK);

	check_case("an identity that did not change needs no statement");
	CHECK_STATUS(shyake_contact_follow(&out, &cause, contact, old, rec,
					   list, 65),
		     SHYAKE_OK);
	CHECK(cause == SHYAKE_OK);
	CHECK(shyake_contact_replaced_key_count(out) == 0);
	shyake_contact_free(out);

	check_case("a proven replacement");
	CHECK_STATUS(shyake_contact_follow(&out, NULL, contact, next, rec, list,
					   1),
		     SHYAKE_OK);
	CHECK(shyake_contact_replaced_key_count(out) == 1);
	CHECK(shy_same_key(shyake_contact_replaced_key(out, 0), old));
	CHECK(shy_same_key(shyake_contact_identity_key(out), next));
	CHECK(shyake_contact_state(out) == SHYAKE_CONTACT_VERIFIED);
	shyake_contact_free(out);

	check_case("64 statements");
	CHECK_STATUS(shyake_replacement_sign(&other, recovery, salmon.address,
					     zero, next, rec, NOW),
		     SHYAKE_OK);
	for (i = 0; i < 63; i++)
		list[i] = other;
	CHECK_STATUS(shyake_contact_follow(&out, NULL, contact, next, rec, list,
					   64),
		     SHYAKE_OK);
	shyake_contact_free(out);
	shyake_replacement_free(other);
	list[0] = st;

	check_case("a key that the statement before introduced");
	CHECK_STATUS(shyake_fingerprint(fp, next, rec), SHYAKE_OK);
	CHECK_STATUS(shyake_replacement_sign(&other, recovery, salmon.address,
					     fp, next, old, NOW),
		     SHYAKE_OK);
	list[1] = other;
	REFUSED(out,
		shyake_contact_follow(&out, &cause, contact, next, old, list,
				      2),
		SHYAKE_ERR_IDENTITY_CHANGED);
	CHECK(cause == SHYAKE_ERR_CHAIN_INVALID);
	shyake_replacement_free(other);

	check_case("the last of three replaced keys");
	keys[0] = numbered_key(2);
	keys[1] = numbered_key(3);
	keys[2] = next;
	CHECK_STATUS(shyake_contact_new(
			     &odd, salmon.address, old, rec,
			     SHYAKE_CONTACT_TOFU, NOW,
			     (const struct shyake_public_key *const *)keys, 3),
		     SHYAKE_OK);
	REFUSED(out,
		shyake_contact_follow(&out, &cause, odd, next, rec, list, 1),
		SHYAKE_ERR_IDENTITY_CHANGED);
	CHECK(cause == SHYAKE_ERR_CHAIN_INVALID);
	shyake_contact_free(odd);
	shyake_public_key_free(keys[1]);
	shyake_public_key_free(keys[0]);

	check_case("a pinned key among the replaced keys");
	CHECK_STATUS(shyake_contact_new(&odd, salmon.address, old, rec,
					SHYAKE_CONTACT_TOFU, NOW, replaced, 1),
		     SHYAKE_OK);
	REFUSED(out,
		shyake_contact_follow(&out, &cause, odd, next, rec, list, 1),
		SHYAKE_ERR_IDENTITY_CHANGED);
	CHECK(cause == SHYAKE_ERR_CHAIN_INVALID);
	shyake_contact_free(odd);

	check_case("arguments of shyake_contact_follow");
	cause = SHYAKE_ERR_LENGTH;
	CHECK_STATUS(shyake_contact_follow(NULL, &cause, contact, next, rec,
					   list, 1),
		     SHYAKE_ERR_ARGUMENT);
	ARGUMENT(out,
		 shyake_contact_follow(&out, &cause, NULL, next, rec, list, 1));
	ARGUMENT(out, shyake_contact_follow(&out, &cause, contact, NULL, rec,
					    list, 1));
	ARGUMENT(out, shyake_contact_follow(&out, &cause, contact, next, NULL,
					    list, 1));
	ARGUMENT(out, shyake_contact_follow(&out, &cause, contact, next, rec,
					    NULL, 1));
	list[1] = NULL;
	ARGUMENT(out, shyake_contact_follow(&out, &cause, contact, next, rec,
					    list, 2));
	CHECK(cause == SHYAKE_ERR_LENGTH);
	shyake_contact_free(contact);
	shyake_replacement_free(st);
	shyake_public_key_free(next);
	shyake_recovery_secret_free(recovery);
}

static struct shyake_address *numbered_address(int n)
{
	char		       text[] = "cup_aa@eee.coffee";
	struct shyake_address *a;

	text[4] = (char)('a' + n / 26);
	text[5] = (char)('a' + n % 26);
	CHECK_STATUS(shyake_address_parse(&a, text, strlen(text)), SHYAKE_OK);
	return a;
}

static enum shyake_status lists_of(struct shyake_address *const *to,
				   usize			 to_count,
				   struct shyake_address *const *cc,
				   usize			 cc_count)
{
	struct shyake_content *content;
	enum shyake_status     status;

	status = shyake_content_new(&content, SHYAKE_CONTENT_TEXT,
				    (const struct shyake_address *const *)to,
				    to_count,
				    (const struct shyake_address *const *)cc,
				    cc_count, NULL, 0, NULL, NULL, 0, NULL, 0);
	CHECK((content != NULL) == (status == SHYAKE_OK));
	shyake_content_free(content);
	return status;
}

static enum shyake_status texts_of(const char *subject, usize subject_len,
				   const char *body, usize body_len)
{
	struct shyake_content *content;
	enum shyake_status     status;

	status = shyake_content_new(&content, SHYAKE_CONTENT_JSON, NULL, 0,
				    NULL, 0, subject, subject_len, NULL, body,
				    body_len, NULL, 0);
	CHECK((content != NULL) == (status == SHYAKE_OK));
	shyake_content_free(content);
	return status;
}

static void contents(void)
{
	struct shyake_address *list[65], *odd[2];
	struct shyake_content *content;
	char		       subject[257];
	int		       i;

	check_case("recipients");
	for (i = 0; i < 65; i++)
		list[i] = numbered_address(i);
	CHECK_STATUS(lists_of(list, 64, NULL, 0), SHYAKE_OK);
	CHECK_STATUS(lists_of(NULL, 0, list, 64), SHYAKE_OK);
	CHECK_STATUS(lists_of(list, 40, list + 40, 24), SHYAKE_OK);
	CHECK_STATUS(lists_of(list, 65, NULL, 0), SHYAKE_ERR_LIST_TOO_LONG);
	CHECK_STATUS(lists_of(NULL, 0, list, 65), SHYAKE_ERR_LIST_TOO_LONG);
	CHECK_STATUS(lists_of(list, 40, list + 40, 25),
		     SHYAKE_ERR_LIST_TOO_LONG);
	CHECK_STATUS(lists_of(list, 1, list, 1), SHYAKE_ERR_RECIPIENT_REPEATED);
	odd[0] = list[0];
	odd[1] = list[0];
	CHECK_STATUS(lists_of(odd, 2, NULL, 0), SHYAKE_ERR_RECIPIENT_REPEATED);
	odd[1] = NULL;
	CHECK_STATUS(lists_of(odd, 2, NULL, 0), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(lists_of(NULL, 0, odd, 2), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(lists_of(NULL, 1, NULL, 0), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(lists_of(NULL, 0, NULL, 1), SHYAKE_ERR_ARGUMENT);
	for (i = 0; i < 65; i++)
		shyake_address_free(list[i]);

	check_case("texts");
	memset(subject, 'a', sizeof(subject));
	CHECK_STATUS(texts_of(subject, 256, NULL, 0), SHYAKE_OK);
	CHECK_STATUS(texts_of(subject, 257, NULL, 0),
		     SHYAKE_ERR_SUBJECT_TOO_LONG);
	CHECK_STATUS(texts_of("a\nb", 3, NULL, 0),
		     SHYAKE_ERR_SUBJECT_CONTROL_CHARACTER);
	CHECK_STATUS(texts_of("a\177", 2, NULL, 0),
		     SHYAKE_ERR_SUBJECT_CONTROL_CHARACTER);
	CHECK_STATUS(texts_of("a\0b", 3, NULL, 0), SHYAKE_ERR_NUL_BYTE);
	CHECK_STATUS(texts_of("\355\240\200", 3, NULL, 0),
		     SHYAKE_ERR_INVALID_UTF8);
	CHECK_STATUS(texts_of(NULL, 0, "a\nb\177", 4), SHYAKE_OK);
	CHECK_STATUS(texts_of(NULL, 0, "a\0", 2), SHYAKE_ERR_NUL_BYTE);
	CHECK_STATUS(texts_of(NULL, 0, "\300\200", 2), SHYAKE_ERR_INVALID_UTF8);
	CHECK_STATUS(texts_of(NULL, 1, NULL, 0), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(texts_of(NULL, 0, NULL, 1), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(texts_of(NULL, 0, "x", UINT32_MAX), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(texts_of(NULL, 0, "x", SIZE_MAX), SHYAKE_ERR_ARGUMENT);

	check_case("arguments of a content");
	ARGUMENT(content, shyake_content_new(
				  &content, (enum shyake_content_type)0, NULL,
				  0, NULL, 0, NULL, 0, NULL, NULL, 0, NULL, 0));
	ARGUMENT(content,
		 shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
				    NULL, 0, NULL, 0, NULL, NULL, 0, NULL, 1));
	CHECK_STATUS(shyake_content_new(NULL, SHYAKE_CONTENT_TEXT, NULL, 0,
					NULL, 0, NULL, 0, NULL, NULL, 0, NULL,
					0),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_content_decode(NULL, NULL, 0), SHYAKE_ERR_ARGUMENT);
	ARGUMENT(content, shyake_content_decode(&content, NULL, 1));
	REFUSED(content, shyake_content_decode(&content, NULL, 0),
		SHYAKE_ERR_TRUNCATED);
}

static enum shyake_status attach(const char *name, usize name_len,
				 const char *type)
{
	struct shyake_attachment *a;
	struct shyake_parts	 *parts;
	enum shyake_status	  status;

	status = shyake_attachment_new(&a, name, name_len, type,
				       type ? strlen(type) : 0, NULL, 0);
	CHECK((a != NULL) == (status == SHYAKE_OK));
	shyake_attachment_free(a);
	CHECK_STATUS(shyake_parts_split(&parts, name, name_len, type,
					type ? strlen(type) : 0, NULL, 0, 1),
		     status);
	CHECK((parts != NULL) == (status == SHYAKE_OK));
	shyake_parts_free(parts);
	return status;
}

static void attachments(void)
{
	static const u8			data[UINT16_MAX + 1] = { 1, 2, 3 };
	const struct shyake_attachment *list[65];
	struct shyake_attachment       *a, *joined, odd;
	struct shyake_content	       *content;
	struct shyake_parts	       *parts;
	const struct shyake_part       *part;
	const u8		       *got;
	char				name[256];
	usize				len, i;

	check_case("names and media types");
	memset(name, 'a', sizeof(name));
	CHECK_STATUS(attach("beans.txt", 9, "text/plain"), SHYAKE_OK);
	CHECK_STATUS(attach(name, 255, "text/plain"), SHYAKE_OK);
	CHECK_STATUS(attach("...", 3, "a/b"), SHYAKE_OK);
	CHECK_STATUS(attach(name, 256, "text/plain"),
		     SHYAKE_ERR_ATTACHMENT_NAME);
	CHECK_STATUS(attach("", 0, "text/plain"), SHYAKE_ERR_ATTACHMENT_NAME);
	CHECK_STATUS(attach("..", 2, "text/plain"), SHYAKE_ERR_ATTACHMENT_NAME);
	CHECK_STATUS(attach("a/b", 3, "text/plain"),
		     SHYAKE_ERR_ATTACHMENT_NAME);
	CHECK_STATUS(attach("a\\b", 3, "text/plain"),
		     SHYAKE_ERR_ATTACHMENT_NAME);
	CHECK_STATUS(attach("a\0", 2, "text/plain"), SHYAKE_ERR_NUL_BYTE);
	CHECK_STATUS(attach("\377", 1, "text/plain"), SHYAKE_ERR_INVALID_UTF8);
	CHECK_STATUS(attach("a", 1, NULL), SHYAKE_ERR_MEDIA_TYPE);
	CHECK_STATUS(attach("a", 1, "Text/plain"), SHYAKE_ERR_MEDIA_TYPE);
	CHECK_STATUS(attach("a", 1, "text/"), SHYAKE_ERR_MEDIA_TYPE);
	CHECK_STATUS(attach("a", 1, "text plain"),
		     SHYAKE_ERR_NOT_PRINTABLE_ASCII);
	CHECK_STATUS(attach(NULL, 1, "text/plain"), SHYAKE_ERR_ARGUMENT);

	check_case("64 attachments in a content");
	CHECK_STATUS(shyake_attachment_new(&a, "a", 1, "a/b", 3, data, 3),
		     SHYAKE_OK);
	CHECK(!shyake_attachment_part(a));
	got = shyake_attachment_data(a, &len);
	CHECK(len == 3);
	CHECK_MEM(got, data, 3);
	for (i = 0; i < 65; i++)
		list[i] = a;
	REFUSED(content,
		shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0, NULL,
				   0, NULL, 0, NULL, NULL, 0, list, 65),
		SHYAKE_ERR_LIST_TOO_LONG);
	CHECK_STATUS(shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
					NULL, 0, NULL, 0, NULL, NULL, 0, list,
					64),
		     SHYAKE_OK);
	CHECK(shyake_content_attachment_count(content) == 64);
	shyake_content_free(content);
	list[1] = NULL;
	ARGUMENT(content,
		 shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
				    NULL, 0, NULL, 0, NULL, NULL, 0, list, 2));

	check_case("a file in 65535 parts");
	ARGUMENT(parts, shyake_parts_split(&parts, "a", 1, "a/b", 3, data,
					   UINT16_MAX + 1, 1));
	CHECK_STATUS(shyake_parts_split(&parts, "a", 1, "a/b", 3, data,
					UINT16_MAX, 1),
		     SHYAKE_OK);
	CHECK(shyake_parts_count(parts) == UINT16_MAX);
	part = shyake_attachment_part(shyake_parts_get(parts, UINT16_MAX - 1));
	CHECK(shyake_part_index(part) == UINT16_MAX - 1);
	CHECK(shyake_part_count(part) == UINT16_MAX);
	shyake_parts_free(parts);

	check_case("arguments of shyake_parts_split");
	ARGUMENT(parts,
		 shyake_parts_split(&parts, "a", 1, "a/b", 3, data, 3, 0));
	ARGUMENT(parts,
		 shyake_parts_split(&parts, "a", 1, "a/b", 3, NULL, 3, 2));
	ARGUMENT(parts,
		 shyake_parts_split(&parts, "a", 1, NULL, 3, data, 3, 2));
	CHECK_STATUS(shyake_parts_split(NULL, "a", 1, "a/b", 3, data, 3, 2),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_attachment_new(NULL, "a", 1, "a/b", 3, data, 3),
		     SHYAKE_ERR_ARGUMENT);
	ARGUMENT(joined,
		 shyake_attachment_new(&joined, "a", 1, "a/b", 3, NULL, 3));
	ARGUMENT(joined, shyake_attachment_new(&joined, "a", 1, "a/b", 3, data,
					       SIZE_MAX));

	check_case("arguments of shyake_attachment_join");
	CHECK_STATUS(shyake_parts_split(&parts, "a", 1, "a/b", 3, data, 3, 2),
		     SHYAKE_OK);
	list[0] = shyake_parts_get(parts, 0);
	list[1] = shyake_parts_get(parts, 1);
	CHECK_STATUS(shyake_attachment_join(&joined, list, 2), SHYAKE_OK);
	shyake_attachment_free(joined);
	check_case("parts that give two sizes of the file");
	odd = *list[1];
	odd.part.file_size++;
	list[1] = &odd;
	REFUSED(joined, shyake_attachment_join(&joined, list, 2),
		SHYAKE_ERR_PARTS_DISAGREE);

	check_case("arguments of shyake_attachment_join");
	list[1] = a;
	ARGUMENT(joined, shyake_attachment_join(&joined, list, 2));
	list[1] = NULL;
	ARGUMENT(joined, shyake_attachment_join(&joined, list, 2));
	ARGUMENT(joined, shyake_attachment_join(&joined, list + 1, 1));
	ARGUMENT(joined, shyake_attachment_join(&joined, list, 0));
	ARGUMENT(joined, shyake_attachment_join(&joined, NULL, 1));
	CHECK_STATUS(shyake_attachment_join(NULL, list, 1),
		     SHYAKE_ERR_ARGUMENT);
	list[0] = a;
	ARGUMENT(joined, shyake_attachment_join(&joined, list, 1));
	shyake_parts_free(parts);
	shyake_attachment_free(a);
}

static void replies(void)
{
	struct shyake_content *content = user_content(&flat_white, "x");
	struct shyake_reply   *reply;

	check_case("arguments of shyake_reply_all");
	CHECK_STATUS(shyake_reply_all(NULL, content, salmon.address,
				      flat_white.address),
		     SHYAKE_ERR_ARGUMENT);
	ARGUMENT(reply, shyake_reply_all(&reply, NULL, salmon.address,
					 flat_white.address));
	ARGUMENT(reply,
		 shyake_reply_all(&reply, content, NULL, flat_white.address));
	ARGUMENT(reply,
		 shyake_reply_all(&reply, content, salmon.address, NULL));
	shyake_content_free(content);
}

static void large_padded_lengths(void)
{
	const u64 one = 1;

	check_case("padded lengths over 32 bits");
	CHECK(shy_padded_len((one << 40) + 1) == (one << 40) + (one << 34));
	CHECK(shy_padded_len((one << 63) - 1) == one << 63);
	CHECK(shy_is_padded_len((one << 40) + (one << 34)));
	CHECK(!shy_is_padded_len((one << 40) + (one << 33)));
}

static void free_null(void)
{
	check_case("free of NULL");
	shyake_contact_free(NULL);
	shyake_attachment_free(NULL);
	shyake_parts_free(NULL);
	shyake_content_free(NULL);
	shyake_reply_free(NULL);
	shyake_envelope_free(NULL);
	shyake_sealed_mail_free(NULL);
	shyake_mail_free(NULL);
}

int main(void)
{
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	user_make(&salmon, "salmon@eee.coffee", NOW);
	user_make(&flat_white, "flat_white@shyake-latte.workers.dev", NOW);
	user_make(&mocha, "mocha@eee.coffee", NOW);
	sealing();
	refused_sealing();
	endorsements();
	order_of_steps();
	many_replaced_keys();
	slot_of_another_key_id();
	mail_arguments();
	contacts();
	following();
	contents();
	attachments();
	replies();
	large_padded_lengths();
	free_null();
	user_free(&salmon);
	user_free(&flat_white);
	user_free(&mocha);
	return check_done("test_mail_api");
}
