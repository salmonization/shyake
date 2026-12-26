#include <limits.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "crypto.h"
#include "hex.h"
#include "phrase.h"
#include "shyake.h"
#include "words.h"

#define SIG_LEN 4627
#define NOW	1764213600

static struct shyake_identity_secret  *identity;
static struct shyake_recovery_secret  *recovery;
static const struct shyake_public_key *identity_key;
static const struct shyake_public_key *recovery_key;
static struct shyake_kem_secret	      *kem;
static struct shyake_address	      *salmon;

static const u8 mail_id[SHYAKE_MAIL_ID_LEN] = { 7 };
static const u8 fp[SHYAKE_FINGERPRINT_LEN] = { 9 };

/* FIPS 203 allows a key whose coefficients are all zero. */
static const u8 kem_key[SHYAKE_KEM_KEY_LEN];

enum where { FIRST_COLUMN, ANYWHERE };

static bool is_in(const char *path, const char *heading, const char *reason,
		  enum where where)
{
	char  line[2048], want[80];
	char *end, *at;
	FILE *f = fopen(path, "r");
	bool  inside = false;
	bool  found = false;

	if (!f) {
		perror(path);
		exit(2);
	}
	snprintf(want, sizeof(want), "`%s`", reason);
	while (fgets(line, sizeof(line), f)) {
		if (strncmp(line, "### ", 4) == 0)
			inside = strstr(line, heading) != NULL;
		if (!inside)
			continue;
		end = line + strlen(line);
		if (where == FIRST_COLUMN) {
			end = strncmp(line, "| `", 3) == 0 ?
				      strchr(line + 1, '|') :
				      line;
		}
		at = strstr(line, want);
		if (at && at < end)
			found = true;
	}
	fclose(f);
	return found;
}

static bool in_readme(const char *readme, const char *reason)
{
	return is_in(readme, "`reason`", reason, FIRST_COLUMN) ||
	       is_in(readme, "File parts", reason, FIRST_COLUMN);
}

static void reasons(const char *readme, const char *spec)
{
	const char *reason, *other;
	int	    i, j;
	int	    n = 0;

	check_case("reasons");
	CHECK(!in_readme(readme, "Reason"));
	CHECK(!in_readme(readme, "not_account_identity"));
	for (i = -1; i <= 1000; i++) {
		reason = shyake_reason((enum shyake_status)i);
		CHECK((reason != NULL) ==
		      (i >= SHYAKE_ERR_TRAILING_BYTES &&
		       i <= SHYAKE_ERR_ENDORSEMENT_INVALID));
		if (!reason)
			continue;
		n++;
		if (i < SHYAKE_ERR_ENVELOPE_MALFORMED)
			CHECK(in_readme(readme, reason));
		else
			CHECK(is_in(spec, "17.1 ", reason, ANYWHERE));
		for (j = 0; j < i; j++) {
			other = shyake_reason((enum shyake_status)j);
			CHECK(!other || strcmp(other, reason) != 0);
		}
	}
	printf("%d reasons, all in %s or %s\n", n, readme, spec);
	CHECK(strcmp(shyake_version(), SHYAKE_VERSION) == 0);
}

struct bytes {
	u8    buf[12000];
	usize len;
};

static void put(struct bytes *b, const void *data, usize len)
{
	memcpy(b->buf + b->len, data, len);
	b->len += len;
}

static void put_zero(struct bytes *b, usize len)
{
	memset(b->buf + b->len, 0, len);
	b->len += len;
}

static void put_address(struct bytes *b, const char *text, usize len)
{
	u8 n = (u8)len;

	put(b, &n, 1);
	put(b, text, len);
}

typedef enum shyake_status (*decode_fn)(const u8 *bytes, usize len);

static enum shyake_status decode_endorsement(const u8 *bytes, usize len)
{
	struct shyake_endorsement *e;
	enum shyake_status status = shyake_endorsement_decode(&e, bytes, len);

	CHECK((e != NULL) == (status == SHYAKE_OK));
	shyake_endorsement_free(e);
	return status;
}

static enum shyake_status decode_burn(const u8 *bytes, usize len)
{
	struct shyake_burn *burn;
	enum shyake_status  status = shyake_burn_decode(&burn, bytes, len);

	CHECK((burn != NULL) == (status == SHYAKE_OK));
	shyake_burn_free(burn);
	return status;
}

static enum shyake_status decode_replacement(const u8 *bytes, usize len)
{
	struct shyake_replacement *st;
	enum shyake_status status = shyake_replacement_decode(&st, bytes, len);

	CHECK((st != NULL) == (status == SHYAKE_OK));
	shyake_replacement_free(st);
	return status;
}

static void strict(decode_fn decode, struct bytes *b)
{
	usize len;
	int   i;

	CHECK_STATUS(decode(b->buf, b->len), SHYAKE_OK);
	for (len = 0; len < b->len; len++)
		if (decode(b->buf, len) != SHYAKE_ERR_TRUNCATED)
			break;
	CHECK(len == b->len);
	b->buf[b->len] = 0;
	CHECK_STATUS(decode(b->buf, b->len + 1), SHYAKE_ERR_TRAILING_BYTES);
	for (i = 0; i < 4; i++) {
		b->buf[i] ^= 0x20;
		CHECK_STATUS(decode(b->buf, b->len), SHYAKE_ERR_BAD_MAGIC);
		b->buf[i] ^= 0x20;
	}
	b->buf[4] = 0;
	CHECK_STATUS(decode(b->buf, b->len), SHYAKE_ERR_BAD_VERSION);
	b->buf[4] = 2;
	CHECK_STATUS(decode(b->buf, b->len), SHYAKE_ERR_BAD_VERSION);
	b->buf[4] = 1;
	CHECK_STATUS(decode(NULL, 0), SHYAKE_ERR_TRUNCATED);
	CHECK_STATUS(decode(NULL, 1), SHYAKE_ERR_ARGUMENT);
}

static void put_burn(struct bytes *b, const char *actor, usize len)
{
	b->len = 0;
	put(b, "SHYB\1", 5);
	put(b, mail_id, sizeof(mail_id));
	put_address(b, actor, len);
	put_zero(b, 8 + SIG_LEN);
}

static void put_replacement(struct bytes *b, const char *address, usize len)
{
	b->len = 0;
	put(b, "SHYR\1", 5);
	put_address(b, address, len);
	put_zero(b, SHYAKE_FINGERPRINT_LEN + 2 * SHYAKE_PUBLIC_KEY_LEN + 8 +
			    SIG_LEN);
}

static void addresses_in(decode_fn decode,
			 void (*make)(struct bytes *, const char *, usize))
{
	static struct bytes b;
	char		    longest[SHYAKE_ADDRESS_MAX + 1];
	int		    i;

	make(&b, "salmon@eee.coffee", 17);
	strict(decode, &b);
	make(&b, "", 0);
	CHECK_STATUS(decode(b.buf, b.len), SHYAKE_ERR_NONCANONICAL_ADDRESS);
	make(&b, "salmon@eee.coffee:443", 21);
	CHECK_STATUS(decode(b.buf, b.len), SHYAKE_ERR_NONCANONICAL_ADDRESS);
	make(&b, "salmon~!@eee.coffee", 19);
	CHECK_STATUS(decode(b.buf, b.len), SHYAKE_ERR_NONCANONICAL_ADDRESS);
	make(&b, "salmon@eee.coffee ", 18);
	CHECK_STATUS(decode(b.buf, b.len), SHYAKE_ERR_NOT_PRINTABLE_ASCII);
	make(&b, "sal\177mon@eee.coffee", 18);
	CHECK_STATUS(decode(b.buf, b.len), SHYAKE_ERR_NOT_PRINTABLE_ASCII);
	make(&b, "salmon\0@eee.coffee", 18);
	CHECK_STATUS(decode(b.buf, b.len), SHYAKE_ERR_NOT_PRINTABLE_ASCII);
	make(&b, "salmon@\303\253ee.coffee", 18);
	CHECK_STATUS(decode(b.buf, b.len), SHYAKE_ERR_NOT_PRINTABLE_ASCII);

	strcpy(longest, "salmon@");
	for (i = 7; i < SHYAKE_ADDRESS_MAX; i++)
		longest[i] = i % 32 == 6 ? '.' : 'a';
	make(&b, longest, SHYAKE_ADDRESS_MAX);
	strict(decode, &b);
}

static void objects(void)
{
	static struct bytes b;

	check_case("burn");
	addresses_in(decode_burn, put_burn);
	check_case("replacement");
	addresses_in(decode_replacement, put_replacement);

	check_case("endorsement");
	put(&b, "SHYN\1", 5);
	put(&b, kem_key, sizeof(kem_key));
	put_zero(&b, 8 + 7);
	put(&b, "\1", 1);
	put_zero(&b, SIG_LEN);
	strict(decode_endorsement, &b);
	/* FIPS 203: a coefficient is at most q - 1, and q is 0xd01. */
	b.buf[5] = 0x00;
	b.buf[6] = 0x0d;
	CHECK_STATUS(decode_endorsement(b.buf, b.len), SHYAKE_OK);
	b.buf[5] = 0x01;
	CHECK_STATUS(decode_endorsement(b.buf, b.len),
		     SHYAKE_ERR_KEM_KEY_CHECK);
}

static enum shyake_status sign(struct shyake_verified_endorsement **out,
			       u64 not_before, u64 not_after)
{
	return shyake_endorsement_sign(out, identity, kem, not_before,
				       not_after);
}

static void validity(void)
{
	struct shyake_verified_endorsement *v;

	check_case("the period of an endorsement");
	CHECK_STATUS(sign(&v, NOW, NOW),
		     SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE);
	CHECK(!v);
	CHECK_STATUS(sign(&v, 1, 0), SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE);
	CHECK_STATUS(sign(&v, NOW, NOW + 7776001),
		     SHYAKE_ERR_VALIDITY_TOO_LONG);
	CHECK(!v);
	CHECK_STATUS(sign(&v, 0, UINT64_MAX), SHYAKE_ERR_VALIDITY_TOO_LONG);
	CHECK_STATUS(sign(&v, NOW, NOW + 7776000), SHYAKE_OK);
	shyake_verified_endorsement_free(v);

	check_case("times at the ends of their range");
	CHECK_STATUS(sign(&v, UINT64_MAX - 1, UINT64_MAX), SHYAKE_OK);
	CHECK(shyake_verified_endorsement_valid_at(v, UINT64_MAX));
	CHECK(shyake_verified_endorsement_valid_at(v, UINT64_MAX - 301));
	CHECK(!shyake_verified_endorsement_valid_at(v, UINT64_MAX - 302));
	CHECK(!shyake_verified_endorsement_valid_at(v, 0));
	shyake_verified_endorsement_free(v);
	CHECK_STATUS(sign(&v, 0, 1), SHYAKE_OK);
	CHECK(shyake_verified_endorsement_valid_at(v, 0));
	CHECK(shyake_verified_endorsement_valid_at(v, 301));
	CHECK(!shyake_verified_endorsement_valid_at(v, 302));
	CHECK(!shyake_verified_endorsement_valid_at(v, UINT64_MAX));
	shyake_verified_endorsement_free(v);
}

static void signatures(void)
{
	struct shyake_verified_endorsement *v;
	struct shyake_burn		   *first, *second;
	struct shyake_replacement	   *st;
	const u8			   *a, *b;
	usize				    a_len, b_len;

	check_case("hedged signatures");
	CHECK_STATUS(shyake_burn_sign(&first, identity, mail_id, salmon, NOW),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_burn_sign(&second, identity, mail_id, salmon, NOW),
		     SHYAKE_OK);
	a = shyake_burn_bytes(first, &a_len);
	b = shyake_burn_bytes(second, &b_len);
	CHECK(a_len == b_len);
	CHECK_MEM(a, b, a_len - SIG_LEN);
	CHECK(memcmp(a, b, a_len) != 0);
	CHECK_STATUS(shyake_burn_verify(first, identity_key), SHYAKE_OK);
	CHECK_STATUS(shyake_burn_verify(second, identity_key), SHYAKE_OK);
	CHECK_STATUS(shyake_burn_verify(first, recovery_key),
		     SHYAKE_ERR_SIGNATURE_INVALID);
	shyake_burn_free(first);
	shyake_burn_free(second);

	check_case("the key that signs");
	CHECK_STATUS(shyake_replacement_sign(&st, recovery, salmon, fp,
					     identity_key, recovery_key, NOW),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_replacement_verify(st, recovery_key), SHYAKE_OK);
	CHECK_STATUS(shyake_replacement_verify(st, identity_key),
		     SHYAKE_ERR_SIGNATURE_INVALID);
	shyake_replacement_free(st);

	CHECK_STATUS(sign(&v, NOW, NOW + 1), SHYAKE_OK);
	shyake_verified_endorsement_free(v);
}

static enum shyake_status parse(const char *text, usize len)
{
	struct shyake_address *a;
	enum shyake_status     status = shyake_address_parse(&a, text, len);

	CHECK((a != NULL) == (status == SHYAKE_OK));
	shyake_address_free(a);
	return status;
}

static enum shyake_status canonicalize(const char *text, usize len)
{
	struct shyake_address *a;
	enum shyake_status status = shyake_address_canonicalize(&a, text, len);

	CHECK((a != NULL) == (status == SHYAKE_OK));
	shyake_address_free(a);
	return status;
}

static void addresses(void)
{
	static const char *const bad[] = {
		"salmon@eee.coffee:443:443",
		"salmon@eee.coffee:0443",
		"salmon@:443",
		"salmon:443",
		"salmon@8.8.8.8:443",
		"salmon@192.169.0.1",
		"salmon@172.15.0.1",
		"salmon@172.32.0.1",
		"salmon@10.0.0.1000",
		"salmon@10.0.0.",
		"salmon@10..0.1",
		"salmon@eee.coffee:99999999999999999999",
		"salmon@eee.coffee:+80",
		"salmon@eee.coffee:80a",
		"salmon@eee`.coffee",
		"salmon@eee{.coffee",
		"salmo[@eee.coffee",
		"salmo/@eee.coffee",
		"salmo:@eee.coffee",
	};
	static const struct {
		const char	  *host;
		enum shyake_status status;
	} ipv4[] = {
		{ "9.255.255.255", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "10.0.0.0", SHYAKE_OK },
		{ "10.255.255.255", SHYAKE_OK },
		{ "11.0.0.0", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "126.255.255.255", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "127.0.0.0", SHYAKE_OK },
		{ "127.255.255.255", SHYAKE_OK },
		{ "128.0.0.0", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "128.0.0.1", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "172.15.255.255", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "172.16.0.0", SHYAKE_OK },
		{ "172.31.255.255", SHYAKE_OK },
		{ "172.32.0.0", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "192.167.255.255", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "192.168.0.0", SHYAKE_OK },
		{ "192.168.255.255", SHYAKE_OK },
		{ "192.169.0.0", SHYAKE_ERR_NONCANONICAL_ADDRESS },
	};
	struct shyake_host *h;
	char		    text[300];
	usize		    i;

	check_case("addresses");
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++) {
		CHECK_STATUS(parse(bad[i], strlen(bad[i])),
			     SHYAKE_ERR_NONCANONICAL_ADDRESS);
		CHECK_STATUS(canonicalize(bad[i], strlen(bad[i])),
			     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	}
	CHECK_STATUS(parse("salmon@eee.coffee\0", 18),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(parse("salmon@eee.coffeeXX", 17), SHYAKE_OK);
	CHECK_STATUS(parse(NULL, 0), SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(parse(NULL, 1), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(canonicalize(NULL, 0), SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(canonicalize(NULL, 1), SHYAKE_ERR_ARGUMENT);

	for (i = 0; i < sizeof(ipv4) / sizeof(ipv4[0]); i++) {
		check_case(ipv4[i].host);
		CHECK_STATUS(shyake_host_parse(&h, ipv4[i].host,
					       strlen(ipv4[i].host)),
			     ipv4[i].status);
		shyake_host_free(h);
	}

	check_case("the longest address and host");
	memset(text, 'A', sizeof(text));
	for (i = 63; i < sizeof(text); i += 64)
		text[i] = '.';
	memcpy(text, "LATTE@", 6);
	memcpy(text + 255, ":443", 4);
	CHECK_STATUS(canonicalize(text, 259), SHYAKE_OK);
	CHECK_STATUS(canonicalize(text, 255), SHYAKE_OK);
	text[254] = 'a';
	text[255] = 'a';
	memcpy(text + 256, ":443", 4);
	CHECK_STATUS(canonicalize(text, 260), SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(canonicalize(text, 300), SHYAKE_ERR_NONCANONICAL_ADDRESS);

	check_case("the ends of the uppercase letters");
	CHECK_STATUS(shyake_host_canonicalize(&h, "AZ.az", 5), SHYAKE_OK);
	CHECK(strcmp(shyake_host_text(h), "az.az") == 0);
	shyake_host_free(h);
	CHECK_STATUS(shyake_host_canonicalize(&h, NULL, 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_host_parse(&h, NULL, 1), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_host_canonicalize(&h, NULL, 0),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(shyake_host_parse(&h, NULL, 0),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);

	check_case("the longest host");
	memset(text, 'a', sizeof(text));
	for (i = 40; i < sizeof(text); i += 40)
		text[i] = '.';
	CHECK_STATUS(shyake_host_parse(&h, text, 250), SHYAKE_OK);
	CHECK(strlen(shyake_host_text(h)) == 250);
	shyake_host_free(h);
	CHECK_STATUS(shyake_host_parse(&h, text, 251),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK_STATUS(shyake_host_canonicalize(&h, text, 251),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	memcpy(text + 250, ":443", 4);
	CHECK_STATUS(shyake_host_canonicalize(&h, text, 254), SHYAKE_OK);
	CHECK(strlen(shyake_host_text(h)) == 250);
	shyake_host_free(h);
	memcpy(text + 245, ":8443", 5);
	CHECK_STATUS(shyake_host_parse(&h, text, 250), SHYAKE_OK);
	shyake_host_free(h);
	memcpy(text + 246, ":8443", 5);
	text[245] = 'a';
	CHECK_STATUS(shyake_host_parse(&h, text, 251),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
}

static void text_forms(void)
{
	static const u8 zero[8];
	const u8	data[4] = { 0xff, 0xee, 0xdd, 0xcc };
	char		text[16];
	u8		out[8];
	usize		len;

	check_case("base64url buffers");
	memset(text, 'x', sizeof(text));
	CHECK_STATUS(shyake_base64url_encode(text, 6, data, 4),
		     SHYAKE_ERR_ARGUMENT);
	CHECK(text[0] == 'x');
	CHECK_STATUS(shyake_base64url_encode(text, 7, data, 4), SHYAKE_OK);
	CHECK(strcmp(text, "_-7dzA") == 0 && text[7] == 'x');
	CHECK_STATUS(shyake_base64url_encode(text, 16, data, SIZE_MAX),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_base64url_encode(text, 16, NULL, 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_base64url_encode(NULL, 16, data, 1),
		     SHYAKE_ERR_ARGUMENT);
	memset(out, 0xff, sizeof(out));
	CHECK_STATUS(shyake_base64url_decode(out, 3, &len, "_-7dzA", 6),
		     SHYAKE_ERR_ARGUMENT);
	CHECK(out[0] == 0xff);
	CHECK_STATUS(shyake_base64url_decode(out, 4, &len, "_-7dzA", 6),
		     SHYAKE_OK);
	CHECK(len == 4 && out[4] == 0xff);
	CHECK_MEM(out, data, 4);
	CHECK_STATUS(shyake_base64url_decode(out, 8, &len, "_-7dz\0", 6),
		     SHYAKE_ERR_TEXT_FORM);
	CHECK(len == 0);
	CHECK_MEM(out, zero, 8);
	CHECK_STATUS(shyake_base64url_decode(NULL, 0, &len, NULL, 0),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_base64url_decode(out, 8, NULL, "AA", 2),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_base64url_encode(text, SIZE_MAX, data,
					     SIZE_MAX / 2 + 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_base64url_encode(text, 1, NULL, 0), SHYAKE_OK);
	CHECK(text[0] == '\0');
	len = 9;
	CHECK_STATUS(shyake_base64url_decode(NULL, 10, &len, "", 0),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_base64url_decode(NULL, 10, &len, "a", 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_base64url_decode(NULL, 10, &len, "AA", 2),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_base64url_decode(out, 8, &len, NULL, 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK(len == 9);
	CHECK_STATUS(shyake_base64url_decode(out, 8, &len, NULL, 0), SHYAKE_OK);
	CHECK(len == 0);
	memset(out, 0xff, sizeof(out));
	CHECK_STATUS(shyake_base64url_decode(out, 8, &len, "A", 1),
		     SHYAKE_ERR_TEXT_FORM);
	CHECK_MEM(out, zero, 8);
	memset(out, 0xff, sizeof(out));
	CHECK_STATUS(shyake_base64url_decode(out, 8, &len, "AB", 2),
		     SHYAKE_ERR_TEXT_FORM);
	CHECK_MEM(out, zero, 8);

	check_case("hex buffers");
	CHECK_STATUS(shyake_hex_encode(text, 8, data, 4), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_hex_encode(text, 9, data, 4), SHYAKE_OK);
	CHECK(strcmp(text, "ffeeddcc") == 0);
	CHECK_STATUS(shyake_hex_encode(text, 16, data, SIZE_MAX / 2 + 1),
		     SHYAKE_ERR_ARGUMENT);
	memset(out, 0xff, sizeof(out));
	CHECK_STATUS(shyake_hex_decode(out, 8, "ffeeddcc", 8),
		     SHYAKE_ERR_TEXT_FORM);
	CHECK_MEM(out, zero, 8);
	CHECK_STATUS(shyake_hex_decode(out, 4, "ffeeddc", 7),
		     SHYAKE_ERR_TEXT_FORM);
	CHECK_STATUS(shyake_hex_decode(out, 3, "ffeeddcc", 8),
		     SHYAKE_ERR_TEXT_FORM);
	CHECK_STATUS(shyake_hex_decode(NULL, 0, "f", 1), SHYAKE_ERR_TEXT_FORM);
	CHECK_STATUS(shyake_hex_decode(NULL, 0, "ff", 2), SHYAKE_ERR_TEXT_FORM);
	CHECK_MEM(out, zero, 8);
	CHECK_STATUS(shyake_hex_decode(out, 4, "ffeeddc/", 8),
		     SHYAKE_ERR_TEXT_FORM);
	CHECK_MEM(out, zero, 8);
	CHECK_STATUS(shyake_hex_decode(out, 4, "ffeeddc\0", 8),
		     SHYAKE_ERR_TEXT_FORM);
	CHECK_STATUS(shyake_hex_decode(NULL, 0, NULL, 0), SHYAKE_OK);
	CHECK_STATUS(shyake_hex_decode(NULL, 4, "ffeeddcc", 8),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_hex_decode(NULL, 4, "", 0), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_hex_decode(out, 4, NULL, 8), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_hex_encode(NULL, 9, data, 4), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_hex_encode(text, 9, NULL, 4), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_hex_encode(text, 1, NULL, 0), SHYAKE_OK);
	CHECK(text[0] == '\0');
}

static void phrases(void)
{
	static const char *const bad[] = {
		"  abandon",
		" abandon",
		"abandon ",
		"abandon\tabandon",
	};
	struct shyake_recovery_secret *secret;
	char			       phrase[SHYAKE_PHRASE_SIZE + 16];
	usize			       i, len;
	u8			       seed[32];
	const u8		       zero[32] = { 0 };

	check_case("phrases");
	CHECK_STATUS(shyake_recovery_secret_phrase(phrase, sizeof(phrase),
						   recovery),
		     SHYAKE_OK);
	len = strlen(phrase);
	CHECK_STATUS(shyake_recovery_secret_from_phrase(&secret, phrase, len),
		     SHYAKE_OK);
	CHECK_MEM(shyake_public_key_bytes(
			  shyake_recovery_secret_public_key(secret)),
		  shyake_public_key_bytes(recovery_key), SHYAKE_PUBLIC_KEY_LEN);
	shyake_recovery_secret_free(secret);
	CHECK_STATUS(shyake_recovery_secret_from_phrase(&secret, phrase,
							len + 1),
		     SHYAKE_ERR_UNKNOWN_WORD);
	phrase[len] = ' ';
	CHECK_STATUS(shyake_recovery_secret_from_phrase(&secret, phrase,
							len + 1),
		     SHYAKE_ERR_WORD_COUNT);
	for (i = 0; i < sizeof(bad) / sizeof(bad[0]); i++)
		CHECK_STATUS(shyake_recovery_secret_from_phrase(&secret, bad[i],
								strlen(bad[i])),
			     SHYAKE_ERR_WORD_COUNT);

	check_case("no seed after an error");
	memset(seed, 1, sizeof(seed));
	memset(phrase, 0, sizeof(phrase));
	for (i = 0; i < 24; i++)
		memcpy(phrase + 4 * i, "zoo ", 4);
	CHECK_STATUS(shy_phrase_decode(seed, phrase, 95, false),
		     SHYAKE_ERR_BAD_CHECKSUM);
	CHECK_MEM(seed, zero, sizeof(seed));
	memset(seed, 1, sizeof(seed));
	CHECK_STATUS(shy_phrase_decode(seed, "zoo", 3, false),
		     SHYAKE_ERR_WORD_COUNT);
	CHECK_MEM(seed, zero, sizeof(seed));

	check_case("words cut to three or five letters");
	for (i = 3; i <= 5; i += 2) {
		len = 0;
		while (len < 24 * (i + 1)) {
			memcpy(phrase + len, "abandon", i);
			phrase[len + i] = ' ';
			len += i + 1;
		}
		CHECK_STATUS(shyake_recovery_secret_from_short_phrase(
				     &secret, phrase, len - 1),
			     SHYAKE_ERR_UNKNOWN_WORD);
	}
	CHECK_STATUS(shyake_recovery_secret_from_phrase(&secret, NULL, 0),
		     SHYAKE_ERR_WORD_COUNT);
	CHECK_STATUS(shyake_recovery_secret_from_short_phrase(&secret, NULL, 0),
		     SHYAKE_ERR_WORD_COUNT);
}

/* bip-0039/english.txt of bitcoin/bips, one word on each line. */
static void word_list(void)
{
	static u8 file[SHY_WORDS * (SHY_WORD_MAX + 1)];
	u8	  got[32], want[32];
	usize	  i;
	usize	  len = 0;

	check_case("the word list");
	for (i = 0; i < SHY_WORDS; i++) {
		memcpy(file + len, shy_words[i], strlen(shy_words[i]));
		len += strlen(shy_words[i]);
		file[len++] = '\n';
	}
	hex(want, sizeof(want),
	    "2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda");
	CHECK_OK(shy_sha256(got, file, len));
	CHECK_MEM(got, want, sizeof(got));
}

static enum shyake_status decode_uri(const char *text, usize len)
{
	struct shyake_address *a;
	u8		       out[SHYAKE_FINGERPRINT_LEN];
	enum shyake_status     status;

	status = shyake_verification_uri_decode(&a, out, text, len);
	CHECK((a != NULL) == (status == SHYAKE_OK));
	shyake_address_free(a);
	return status;
}

static void uris(void)
{
	static const struct {
		const char	  *before, *after;
		enum shyake_status status;
	} cases[] = {
		{ "shyake:salmon@eee.coffee?fp=", "", SHYAKE_OK },
		{ "Shyake:salmon@eee.coffee?fp=", "",
		  SHYAKE_ERR_VERIFICATION_URI },
		{ "salmon@eee.coffee?fp=", "", SHYAKE_ERR_VERIFICATION_URI },
		{ "shyake:salmon@eee.coffee", "", SHYAKE_ERR_VERIFICATION_URI },
		{ "shyake:salmon@eee.coffee?Fp=", "",
		  SHYAKE_ERR_VERIFICATION_URI },
		{ "shyake:salmon@eee.coffee&fp=", "",
		  SHYAKE_ERR_VERIFICATION_URI },
		{ "shyake:Salmon@eee.coffee?x=1", "",
		  SHYAKE_ERR_VERIFICATION_URI },
		{ "shyake:?fp=", "", SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "shyake:shyake:salmon@eee.coffee?fp=", "",
		  SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "shyake:salmon@eee.coffee??fp=", "",
		  SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "shyake:salmon@eee.coffee?x=1?fp=", "",
		  SHYAKE_ERR_NONCANONICAL_ADDRESS },
		{ "shyake:salmon@eee.coffee?fp=?fp=", "",
		  SHYAKE_ERR_TEXT_FORM },
		{ "shyake:salmon@eee.coffee?fp=", "0", SHYAKE_ERR_TEXT_FORM },
		{ "shyake:salmon@eee.coffee?fp=", "00", SHYAKE_ERR_TEXT_FORM },
		{ "shyake:salmon@eee.coffee?fp=", "&x=1",
		  SHYAKE_ERR_TEXT_FORM },
	};
	char  digits[SHYAKE_HEX_SIZE(SHYAKE_FINGERPRINT_LEN)];
	char  uri[SHYAKE_URI_SIZE + 1];
	char *at, *query;
	usize i, len;

	CHECK_STATUS(shyake_hex_encode(digits, sizeof(digits), fp, sizeof(fp)),
		     SHYAKE_OK);
	for (i = 0; i < sizeof(cases) / sizeof(cases[0]); i++) {
		snprintf(uri, sizeof(uri), "%s%s%s", cases[i].before, digits,
			 cases[i].after);
		check_case(uri);
		CHECK_STATUS(decode_uri(uri, strlen(uri)), cases[i].status);
	}

	check_case("verification URIs");
	shyake_verification_uri_encode(uri, salmon, fp);
	len = strlen(uri);
	CHECK_STATUS(decode_uri(uri, len), SHYAKE_OK);
	CHECK_STATUS(decode_uri(uri, len + 1), SHYAKE_ERR_TEXT_FORM);
	CHECK_STATUS(decode_uri(uri, len - 1), SHYAKE_ERR_TEXT_FORM);
	CHECK_STATUS(decode_uri(uri, len - 64), SHYAKE_ERR_TEXT_FORM);
	CHECK_STATUS(decode_uri(uri, len - 65), SHYAKE_ERR_VERIFICATION_URI);
	CHECK_STATUS(decode_uri(uri, 7), SHYAKE_ERR_VERIFICATION_URI);
	CHECK_STATUS(decode_uri(uri, 6), SHYAKE_ERR_VERIFICATION_URI);
	CHECK_STATUS(decode_uri(NULL, 0), SHYAKE_ERR_VERIFICATION_URI);
	CHECK_STATUS(decode_uri(NULL, 1), SHYAKE_ERR_ARGUMENT);
	query = strchr(uri, '?');
	for (at = uri; at < query + 4; at++) {
		if (at == uri + 7)
			at = query;
		for (i = 1; i < 256; i++) {
			*at = (char)((u8)*at ^ i);
			CHECK_STATUS(decode_uri(uri, len),
				     SHYAKE_ERR_VERIFICATION_URI);
			*at = (char)((u8)*at ^ i);
		}
	}
	uri[len - 1] = 'g';
	CHECK_STATUS(decode_uri(uri, len), SHYAKE_ERR_TEXT_FORM);
	uri[len - 1] = 'A';
	CHECK_STATUS(decode_uri(uri, len), SHYAKE_ERR_TEXT_FORM);
}

#define NULL_ARGUMENT(out, call)                         \
	do {                                             \
		CHECK_STATUS(call, SHYAKE_ERR_ARGUMENT); \
		CHECK(!(out));                           \
	} while (0)

static void arguments(void)
{
	struct shyake_verified_endorsement *v;
	struct shyake_endorsement	   *e;
	struct shyake_burn		   *burn;
	struct shyake_replacement	   *st;
	struct shyake_public_key	   *key;
	struct shyake_recovery_secret	   *secret;
	struct shyake_address		   *a;
	u8	  buf[SHYAKE_PUBLIC_KEY_LEN + 1] = { 0 };
	char	  phrase[SHYAKE_PHRASE_SIZE];
	static u8 bytes[6216];
	const u8 *encoded;
	usize	  len;

	check_case("public keys");
	CHECK_STATUS(shyake_public_key_decode(&key, buf, sizeof(buf)),
		     SHYAKE_ERR_LENGTH);
	CHECK(!key);
	CHECK_STATUS(shyake_public_key_decode(&key, buf, sizeof(buf) - 2),
		     SHYAKE_ERR_LENGTH);
	CHECK_STATUS(shyake_public_key_decode(&key, NULL, 0),
		     SHYAKE_ERR_LENGTH);
	NULL_ARGUMENT(key, shyake_public_key_decode(&key, NULL, 2592));

	check_case("arguments that are NULL");
	CHECK_STATUS(shyake_identity_secret_generate(NULL),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_kem_secret_generate(NULL), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_recovery_secret_generate(NULL),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_recovery_secret_from_phrase(NULL, "", 0),
		     SHYAKE_ERR_ARGUMENT);
	NULL_ARGUMENT(secret,
		      shyake_recovery_secret_from_phrase(&secret, NULL, 1));
	CHECK_STATUS(shyake_recovery_secret_phrase(
			     phrase, SHYAKE_PHRASE_SIZE - 1, recovery),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_recovery_secret_phrase(NULL, 999, recovery),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_recovery_secret_phrase(phrase, sizeof(phrase),
						   NULL),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_address_parse(NULL, "", 0), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_address_canonicalize(NULL, "", 0),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_host_parse(NULL, "", 0), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_host_canonicalize(NULL, "", 0),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_public_key_decode(NULL, buf, 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_endorsement_decode(NULL, buf, 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_burn_decode(NULL, buf, 1), SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_replacement_decode(NULL, buf, 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_fingerprint(NULL, identity_key, recovery_key),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_fingerprint(buf, NULL, recovery_key),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_fingerprint(buf, identity_key, NULL),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_verification_uri_decode(NULL, buf, "", 0),
		     SHYAKE_ERR_ARGUMENT);
	NULL_ARGUMENT(a, shyake_verification_uri_decode(&a, NULL, "", 0));

	NULL_ARGUMENT(v, shyake_endorsement_sign(&v, NULL, kem, 0, 1));
	NULL_ARGUMENT(v, shyake_endorsement_sign(&v, identity, NULL, 0, 1));
	CHECK_STATUS(shyake_endorsement_sign(NULL, identity, kem, 0, 1),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_burn_sign(&burn, identity, mail_id, salmon, 0),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_burn_verify(burn, NULL), SHYAKE_ERR_ARGUMENT);
	shyake_burn_free(burn);
	CHECK_STATUS(shyake_replacement_sign(&st, recovery, salmon, fp,
					     identity_key, recovery_key, 0),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_replacement_verify(st, NULL), SHYAKE_ERR_ARGUMENT);
	shyake_replacement_free(st);
	NULL_ARGUMENT(burn, shyake_burn_sign(&burn, NULL, mail_id, salmon, 0));
	NULL_ARGUMENT(burn, shyake_burn_sign(&burn, identity, NULL, salmon, 0));
	NULL_ARGUMENT(burn,
		      shyake_burn_sign(&burn, identity, mail_id, NULL, 0));
	CHECK_STATUS(shyake_burn_sign(NULL, identity, mail_id, salmon, 0),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_burn_verify(NULL, identity_key),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_replacement_verify(NULL, recovery_key),
		     SHYAKE_ERR_ARGUMENT);
	CHECK_STATUS(shyake_replacement_sign(NULL, recovery, salmon, fp,
					     identity_key, recovery_key, 0),
		     SHYAKE_ERR_ARGUMENT);
	NULL_ARGUMENT(st,
		      shyake_replacement_sign(&st, NULL, salmon, fp,
					      identity_key, recovery_key, 0));
	NULL_ARGUMENT(st,
		      shyake_replacement_sign(&st, recovery, NULL, fp,
					      identity_key, recovery_key, 0));
	NULL_ARGUMENT(st,
		      shyake_replacement_sign(&st, recovery, salmon, NULL,
					      identity_key, recovery_key, 0));
	NULL_ARGUMENT(st, shyake_replacement_sign(&st, recovery, salmon, fp,
						  NULL, recovery_key, 0));
	NULL_ARGUMENT(st, shyake_replacement_sign(&st, recovery, salmon, fp,
						  identity_key, NULL, 0));

	CHECK_STATUS(sign(&v, 0, 1), SHYAKE_OK);
	encoded = shyake_endorsement_bytes(shyake_verified_endorsement_get(v),
					   &len);
	CHECK(len == sizeof(bytes));
	memcpy(bytes, encoded, sizeof(bytes));
	shyake_verified_endorsement_free(v);
	CHECK_STATUS(shyake_endorsement_decode(&e, bytes, len), SHYAKE_OK);
	CHECK_STATUS(shyake_endorsement_verify(NULL, e, identity_key),
		     SHYAKE_ERR_ARGUMENT);
	NULL_ARGUMENT(v, shyake_endorsement_verify(&v, e, NULL));
	NULL_ARGUMENT(v, shyake_endorsement_verify(&v, NULL, identity_key));
	CHECK_STATUS(shyake_endorsement_verify(&v, e, identity_key), SHYAKE_OK);
	shyake_verified_endorsement_free(v);
	shyake_endorsement_free(e);

	check_case("free of NULL");
	shyake_address_free(NULL);
	shyake_host_free(NULL);
	shyake_public_key_free(NULL);
	shyake_identity_secret_free(NULL);
	shyake_recovery_secret_free(NULL);
	shyake_kem_secret_free(NULL);
	shyake_endorsement_free(NULL);
	shyake_verified_endorsement_free(NULL);
	shyake_burn_free(NULL);
	shyake_replacement_free(NULL);

	check_case("wipe");
	memset(buf, 0xff, sizeof(buf));
	shyake_wipe(buf, 8);
	CHECK(buf[0] == 0 && buf[7] == 0 && buf[8] == 0xff);
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s <conformance/README.md> <SPEC.md>\n",
			argv[0]);
		return 2;
	}
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	CHECK_STATUS(shyake_identity_secret_generate(&identity), SHYAKE_OK);
	CHECK_STATUS(shyake_recovery_secret_generate(&recovery), SHYAKE_OK);
	CHECK_STATUS(shyake_kem_secret_generate(&kem), SHYAKE_OK);
	CHECK_STATUS(shyake_address_parse(&salmon, "salmon@eee.coffee", 17),
		     SHYAKE_OK);
	if (!identity || !recovery || !kem || !salmon)
		return 1;
	identity_key = shyake_identity_secret_public_key(identity);
	recovery_key = shyake_recovery_secret_public_key(recovery);
	reasons(argv[1], argv[2]);
	objects();
	validity();
	signatures();
	addresses();
	text_forms();
	phrases();
	word_list();
	uris();
	arguments();
	shyake_address_free(salmon);
	shyake_kem_secret_free(kem);
	shyake_recovery_secret_free(recovery);
	shyake_identity_secret_free(identity);
	return check_done("test_api");
}
