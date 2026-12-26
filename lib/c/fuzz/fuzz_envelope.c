#include "object.h"

#define SLOT_LEN 1624

/* SPEC.md §6.5, §6.6. */
static bool is_padded(usize len)
{
	usize step = len < 2048	 ? 64 :
		     len < 4096	 ? 128 :
		     len < 8192	 ? 256 :
		     len < 16384 ? 512 :
				   1024;

	return len >= 1024 && len % step == 0;
}

static struct shyake_address *any_address(void)
{
	static struct shyake_address *a;

	if (!a)
		REQUIRE(shyake_address_parse(&a, "salmon@eee.coffee", 17) ==
			SHYAKE_OK);
	return a;
}

static const struct shyake_kem_secret *any_kem(void)
{
	static struct shyake_kem_secret *kem;

	if (!kem)
		REQUIRE(shyake_kem_secret_generate(&kem) == SHYAKE_OK);
	return kem;
}

static void open_it(const struct shyake_sealed_mail *sealed)
{
	const struct shyake_kem_secret *const keys[] = { any_kem() };
	const struct shyake_public_key	     *key = any_key();
	struct shyake_contact		     *contact;
	struct shyake_mail		     *mail;
	const struct shyake_address	     *sender =
		shyake_header_sender(shyake_sealed_mail_header(sealed));

	REQUIRE(shyake_contact_new(&contact, sender, key, key,
				   SHYAKE_CONTACT_TOFU, 0, &key,
				   1) == SHYAKE_OK);
	REQUIRE(shyake_mail_open(&mail, NULL, sealed, contact, keys, 1) ==
		SHYAKE_ERR_SIGNATURE_INVALID);
	REQUIRE(!mail);
	shyake_contact_free(contact);
}

static void check_header(const struct shyake_header *h, const u8 *data,
			 usize len)
{
	struct object o = { .len = 0 };
	u8	      hash[SHY_SHA256_LEN];
	usize	      sealed_len, at;

	add(&o, "SHYE\1", 5);
	add_address(&o, shyake_header_sender(h));
	add_address(&o, shyake_header_recipient(h));
	add_u64(&o, shyake_header_created_at(h));
	at = o.len + 2 * SLOT_LEN;
	REQUIRE(len > at + 4 + SIG_LEN);
	sealed_len = len - at - 4 - SIG_LEN;
	REQUIRE(memcmp(o.buf, data, o.len) == 0);
	o.len = 0;
	add_uint(&o, sealed_len, 4);
	REQUIRE(memcmp(o.buf, data + at, 4) == 0);
	REQUIRE(sealed_len >= 16 && is_padded(sealed_len - 16));
	REQUIRE(shy_sha256(hash, data, len) == SHY_OK);
	REQUIRE(memcmp(hash, shyake_header_mail_id(h), sizeof(hash)) == 0);
}

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const struct shyake_address *own = any_address();
	const struct shyake_header  *header;
	struct shyake_sealed_mail   *sealed;
	enum shyake_status	     cause;
	enum shyake_status	     status =
		shyake_mail_receive(&sealed, &cause, data, len, NULL, own);
	const char *text = shyake_address_text(own);

	if (status == SHYAKE_ERR_ENVELOPE_MALFORMED) {
		REQUIRE(!sealed);
		REQUIRE(is_decode_error(cause) || is_address_error(cause) ||
			cause == SHYAKE_ERR_SEALED_CONTENT_LENGTH);
		return 0;
	}
	REQUIRE(cause == SHYAKE_OK);
	if (status) {
		REQUIRE(status == SHYAKE_ERR_NOT_ADDRESSED_TO_ME);
		REQUIRE(!sealed);
		return 0;
	}
	header = shyake_sealed_mail_header(sealed);
	check_header(header, data, len);
	REQUIRE(shyake_sealed_mail_sent(sealed) ==
		(strcmp(shyake_address_text(shyake_header_recipient(header)),
			text) != 0));
	open_it(sealed);
	shyake_sealed_mail_free(sealed);
	return 0;
}
