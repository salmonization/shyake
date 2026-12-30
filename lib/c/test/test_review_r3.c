#include <string.h>

#include "attachment.h"
#include "check.h"
#include "fake_alloc.h"
#include "fake_random.h"
#include "shyake.h"
#include "user.h"

#define NOW 1764213600
#define DAY 86400

static const u8	   zero[1024];
static struct user salmon, flat_white, mocha;

static struct shyake_address *numbered_address(int n)
{
	char		       text[] = "cup_aa@eee.coffee";
	struct shyake_address *a;

	text[4] = (char)('a' + n / 26);
	text[5] = (char)('a' + n % 26);
	CHECK_STATUS(shyake_address_parse(&a, text, strlen(text)), SHYAKE_OK);
	return a;
}

static void open_replaced_clobbers_cause(void)
{
	const struct shyake_kem_secret *const keys[] = { flat_white.kem };
	struct shyake_content		     *content;
	struct shyake_contact		     *sender;
	struct shyake_envelope		     *envelope;
	struct shyake_sealed_mail	     *sealed;
	struct shyake_mail		     *mail;
	enum shyake_status		      cause = SHYAKE_ERR_LENGTH;
	const u8			     *bytes;
	usize				      len;

	check_case("open_signed_by_replaced_key preserves cause on ARGUMENT");
	fake_random_set(zero, sizeof(zero));
	content = user_content(&flat_white, "hello");
	CHECK_STATUS(user_seal(&envelope, content, &salmon, &flat_white, NOW),
		     SHYAKE_OK);
	bytes = shyake_envelope_bytes(envelope, &len);
	CHECK_STATUS(shyake_mail_receive(&sealed, NULL, bytes, len, NULL,
					 flat_white.address),
		     SHYAKE_OK);
	sender = user_contact(&salmon);
	CHECK_STATUS(shyake_mail_open_signed_by_replaced_key(
			     &mail, &cause, sealed, sender, keys, 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK(!mail);
	CHECK_STATUS(cause, SHYAKE_ERR_LENGTH);
	shyake_contact_free(sender);
	shyake_sealed_mail_free(sealed);
	shyake_envelope_free(envelope);
	shyake_content_free(content);
}

static void join_overflow_guard(void)
{
	static const u8			      data[4] = { 1, 2, 3, 4 };
	struct shyake_parts		     *parts;
	struct shyake_attachment	      p0, p1;
	const struct shyake_attachment *const list[] = { &p0, &p1 };
	struct shyake_attachment	     *joined;

	check_case("attachment_join guards allocation size overflow");
	fake_random_set(zero, 16);
	CHECK_STATUS(shyake_parts_split(&parts, "a", 1, "a/b", 3, data, 4, 2),
		     SHYAKE_OK);
	p0 = *shyake_parts_get(parts, 0);
	p1 = *shyake_parts_get(parts, 1);
	p0.data.len = SIZE_MAX - 16;
	p1.data.len = 0;
	p0.part.file_size = p0.data.len;
	p1.part.file_size = p0.data.len;
	fake_alloc_fail(2);
	CHECK_STATUS(shyake_attachment_join(&joined, list, 2),
		     SHYAKE_ERR_MEMORY);
	CHECK(!joined);
	CHECK(!fake_alloc_failed());
	shyake_parts_free(parts);
}

static void join_argument_and_oom(void)
{
	static const u8			data[4] = { 1, 2, 3, 4 };
	struct shyake_parts	       *parts;
	struct shyake_attachment       *whole, *joined, other;
	const struct shyake_attachment *list[3];

	check_case(
		"attachment_join checks all arguments before protocol/memory");
	fake_random_set(zero, 16);
	CHECK_STATUS(shyake_parts_split(&parts, "a", 1, "a/b", 3, data, 4, 2),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_attachment_new(&whole, "a", 1, "a/b", 3, data, 4),
		     SHYAKE_OK);
	other = *shyake_parts_get(parts, 1);
	other.part.file_size++;

	list[0] = shyake_parts_get(parts, 0);
	list[1] = &other;
	list[2] = NULL;
	CHECK_STATUS(shyake_attachment_join(&joined, list, 3),
		     SHYAKE_ERR_ARGUMENT);
	CHECK(!joined);

	list[1] = NULL;
	fake_alloc_fail(1);
	CHECK_STATUS(shyake_attachment_join(&joined, list, 2),
		     SHYAKE_ERR_ARGUMENT);
	CHECK(!fake_alloc_failed());

	list[1] = whole;
	fake_alloc_fail(1);
	CHECK_STATUS(shyake_attachment_join(&joined, list, 2),
		     SHYAKE_ERR_ARGUMENT);
	CHECK(!fake_alloc_failed());

	list[1] = &other;
	fake_alloc_fail(1);
	CHECK_STATUS(shyake_attachment_join(&joined, list, 2),
		     SHYAKE_ERR_PARTS_DISAGREE);
	CHECK(!fake_alloc_failed());

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_attachment_join(&joined, list, 1),
		     SHYAKE_ERR_PART_MISSING);
	CHECK(!fake_alloc_failed());

	shyake_attachment_free(whole);
	shyake_parts_free(parts);
}

static void receive_checked_before_memory(void)
{
	static const u8		   wrong_id[SHYAKE_MAIL_ID_LEN] = { 1 };
	struct shyake_content	  *content;
	struct shyake_envelope	  *envelope;
	struct shyake_sealed_mail *sealed;
	enum shyake_status	   cause;
	const u8		  *bytes;
	usize			   len;

	check_case("mail_receive checks steps 2 and 3 before allocating");
	fake_random_set(zero, sizeof(zero));
	content = user_content(&flat_white, "hello");
	CHECK_STATUS(user_seal(&envelope, content, &salmon, &flat_white, NOW),
		     SHYAKE_OK);
	bytes = shyake_envelope_bytes(envelope, &len);

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_mail_receive(&sealed, &cause, bytes, len, wrong_id,
					 flat_white.address),
		     SHYAKE_ERR_MAIL_ID_MISMATCH);
	CHECK(!sealed);
	CHECK(!fake_alloc_failed());

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_mail_receive(&sealed, &cause, bytes, len, NULL,
					 mocha.address),
		     SHYAKE_ERR_NOT_ADDRESSED_TO_ME);
	CHECK(!sealed);
	CHECK(!fake_alloc_failed());

	shyake_envelope_free(envelope);
	shyake_content_free(content);
}

static void check_endorsement_before_memory(void)
{
	struct shyake_contact		   *contact = user_contact(&flat_white);
	struct shyake_verified_endorsement *v;
	enum shyake_status		    cause;
	const u8			   *bytes, *other;
	usize				    len, other_len;

	check_case("contact_check_endorsement verifies before allocating");
	bytes = shyake_endorsement_bytes(
		shyake_verified_endorsement_get(flat_white.endorsement), &len);
	other = shyake_endorsement_bytes(
		shyake_verified_endorsement_get(mocha.endorsement), &other_len);

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_contact_check_endorsement(&v, &cause, contact,
						      other, other_len, NOW),
		     SHYAKE_ERR_ENDORSEMENT_INVALID);
	CHECK(!v);
	CHECK_STATUS(cause, SHYAKE_ERR_SIGNATURE_INVALID);
	CHECK(!fake_alloc_failed());

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_contact_check_endorsement(
			     &v, &cause, contact, bytes, len, NOW + 2 * DAY),
		     SHYAKE_ERR_ENDORSEMENT_INVALID);
	CHECK(!v);
	CHECK_STATUS(cause, SHYAKE_OK);
	CHECK(!fake_alloc_failed());

	shyake_contact_free(contact);
}

static void content_new_before_memory_and_random(void)
{
	struct shyake_address *addrs[65];
	struct shyake_content *content;
	int		       i;

	check_case("content_new validates before memory and random");
	for (i = 0; i < 65; i++)
		addrs[i] = numbered_address(i);

	CHECK_STATUS(shyake_content_new(
			     &content, SHYAKE_CONTENT_TEXT,
			     (const struct shyake_address *const *)addrs, 65,
			     NULL, 1, NULL, 0, NULL, NULL, 0, NULL, 0),
		     SHYAKE_ERR_ARGUMENT);

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_content_new(
			     &content, SHYAKE_CONTENT_TEXT,
			     (const struct shyake_address *const *)addrs, 40,
			     (const struct shyake_address *const *)(addrs + 40),
			     25, NULL, 0, NULL, NULL, 0, NULL, 0),
		     SHYAKE_ERR_LIST_TOO_LONG);
	CHECK(!fake_alloc_failed());

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_content_new(
			     &content, SHYAKE_CONTENT_TEXT,
			     (const struct shyake_address *const *)addrs, 1,
			     (const struct shyake_address *const *)addrs, 1,
			     NULL, 0, NULL, NULL, 0, NULL, 0),
		     SHYAKE_ERR_RECIPIENT_REPEATED);
	CHECK(!fake_alloc_failed());

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
					NULL, 0, NULL, 0, NULL, "a\0b", 3, NULL,
					0),
		     SHYAKE_ERR_NUL_BYTE);
	CHECK(!fake_alloc_failed());

	fake_alloc_fail(1);
	CHECK_STATUS(shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
					NULL, 0, NULL, 0, NULL, "\377", 1, NULL,
					0),
		     SHYAKE_ERR_INVALID_UTF8);
	CHECK(!fake_alloc_failed());

	fake_random_set(NULL, 0);
	CHECK_STATUS(shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
					NULL, 0, NULL, 0, NULL, "a\0b", 3, NULL,
					0),
		     SHYAKE_ERR_NUL_BYTE);
	CHECK_STATUS(shyake_content_new(
			     &content, SHYAKE_CONTENT_TEXT,
			     (const struct shyake_address *const *)addrs, 1,
			     (const struct shyake_address *const *)addrs, 1,
			     NULL, 0, NULL, NULL, 0, NULL, 0),
		     SHYAKE_ERR_RECIPIENT_REPEATED);

	for (i = 0; i < 65; i++)
		shyake_address_free(addrs[i]);
}

int main(void)
{
	fake_random_set(zero, 1);
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	fake_random_set(zero, 3 * USER_RANDOM);
	user_make(&salmon, "salmon@eee.coffee", NOW);
	user_make(&flat_white, "flat_white@shyake-latte.workers.dev", NOW);
	user_make(&mocha, "mocha@eee.coffee", NOW);

	open_replaced_clobbers_cause();
	join_overflow_guard();
	join_argument_and_oom();
	receive_checked_before_memory();
	check_endorsement_before_memory();
	content_new_before_memory_and_random();

	user_free(&mocha);
	user_free(&flat_white);
	user_free(&salmon);
	CHECK(fake_alloc_balanced());
	return check_done("test_review_r3");
}
