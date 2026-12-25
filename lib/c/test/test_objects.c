#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "fake_random.h"
#include "json.h"
#include "phrase.h"
#include "shyake.h"

static const u8	    zero[32];
static struct json *keys;

/* That status is an error, and has the reason of the vector if it has one. */
static void check_reason(const struct json *v, enum shyake_status status)
{
	const char	  *reason = shyake_reason(status);
	const struct json *m;

	CHECK(status >= SHYAKE_ERR_TEXT_FORM);
	for (m = v->first; m; m = m->next)
		if (strcmp(m->key, "reason") == 0)
			CHECK(reason && strcmp(reason, m->text) == 0);
}

static u64 number(const struct json *v, const char *member)
{
	return strtoull(json_get(v, member)->text, NULL, 10);
}

static const struct json *find_key(const char *list, const char *name)
{
	const struct json *k;

	for (k = json_get(keys, list)->first; k; k = k->next)
		if (strcmp(json_text(k, "name"), name) == 0)
			return k;
	fprintf(stderr, "no key %s\n", name);
	exit(2);
}

static struct shyake_public_key *public_key(const struct json *v,
					    const char	      *member)
{
	struct shyake_public_key *key;
	u8			  bytes[SHYAKE_PUBLIC_KEY_LEN];

	json_bytes(find_key("ml_dsa_87", json_text(v, member)), "public_key",
		   bytes, sizeof(bytes));
	CHECK_STATUS(shyake_public_key_decode(&key, bytes, sizeof(bytes)),
		     SHYAKE_OK);
	return key;
}

/* The operating system's random bytes are the seed of the named key. */
static struct shyake_identity_secret *identity(const struct json *v,
					       const char	 *member)
{
	struct shyake_identity_secret *secret;
	const struct json *k = find_key("ml_dsa_87", json_text(v, member));
	u8		   seed[32], want[SHYAKE_PUBLIC_KEY_LEN];

	json_bytes(k, "seed", seed, sizeof(seed));
	json_bytes(k, "public_key", want, sizeof(want));
	fake_random_set(seed, sizeof(seed));
	CHECK_STATUS(shyake_identity_secret_generate(&secret), SHYAKE_OK);
	CHECK(fake_random_used());
	CHECK_MEM(shyake_public_key_bytes(
			  shyake_identity_secret_public_key(secret)),
		  want, sizeof(want));
	return secret;
}

static struct shyake_recovery_secret *recovery(const struct json *v,
					       const char	 *member)
{
	struct shyake_recovery_secret *secret;
	const struct json *k = find_key("ml_dsa_87", json_text(v, member));
	u8		   seed[32], want[SHYAKE_PUBLIC_KEY_LEN];

	json_bytes(k, "seed", seed, sizeof(seed));
	json_bytes(k, "public_key", want, sizeof(want));
	fake_random_set(seed, sizeof(seed));
	CHECK_STATUS(shyake_recovery_secret_generate(&secret), SHYAKE_OK);
	CHECK(fake_random_used());
	CHECK_MEM(shyake_public_key_bytes(
			  shyake_recovery_secret_public_key(secret)),
		  want, sizeof(want));
	return secret;
}

static void check_encoding(const struct json *v, const u8 *got, usize len)
{
	usize want_len;
	u8   *want = json_hex(v, "encoded", &want_len);

	CHECK(len == want_len);
	if (len == want_len)
		CHECK_MEM(got, want, len);
	free(want);
}

static struct shyake_address *address(const struct json *v, const char *member)
{
	struct shyake_address *a;
	const char	      *text = json_text(v, member);

	CHECK_STATUS(shyake_address_parse(&a, text, strlen(text)), SHYAKE_OK);
	return a;
}

static void address_valid(const struct json *v)
{
	struct shyake_address *a = address(v, "input");
	const char	      *want = json_text(v, "canonical");
	const char	      *input = json_text(v, "input");

	CHECK(strcmp(shyake_address_text(a), want) == 0);
	CHECK(strcmp(shyake_address_host(a), strchr(want, '@') + 1) == 0);
	shyake_address_free(a);
	CHECK_STATUS(shyake_address_canonicalize(&a, input, strlen(input)),
		     SHYAKE_OK);
	CHECK(strcmp(shyake_address_text(a), want) == 0);
	shyake_address_free(a);
}

static void address_noncanonical(const struct json *v)
{
	struct shyake_address *a;
	const char	      *input = json_text(v, "input");

	CHECK_STATUS(shyake_address_parse(&a, input, strlen(input)),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK(!a);
	CHECK_STATUS(shyake_address_canonicalize(&a, input, strlen(input)),
		     SHYAKE_OK);
	CHECK(strcmp(shyake_address_text(a), json_text(v, "canonical")) == 0);
	shyake_address_free(a);
}

static void address_invalid(const struct json *v)
{
	struct shyake_address *a;
	const char	      *input = json_text(v, "input");

	CHECK_STATUS(shyake_address_parse(&a, input, strlen(input)),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK(!a);
	CHECK_STATUS(shyake_address_canonicalize(&a, input, strlen(input)),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK(!a);
}

static void host_valid(const struct json *v)
{
	struct shyake_host *h;
	const char	   *input = json_text(v, "input");
	const char	   *want = json_text(v, "canonical");

	CHECK_STATUS(shyake_host_canonicalize(&h, input, strlen(input)),
		     SHYAKE_OK);
	CHECK(strcmp(shyake_host_text(h), want) == 0);
	shyake_host_free(h);
	CHECK_STATUS(shyake_host_parse(&h, input, strlen(input)),
		     strcmp(input, want) == 0 ?
			     SHYAKE_OK :
			     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	shyake_host_free(h);
}

static void host_invalid(const struct json *v)
{
	struct shyake_host *h;
	const char	   *input = json_text(v, "input");

	CHECK_STATUS(shyake_host_parse(&h, input, strlen(input)),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK(!h);
	CHECK_STATUS(shyake_host_canonicalize(&h, input, strlen(input)),
		     SHYAKE_ERR_NONCANONICAL_ADDRESS);
	CHECK(!h);
}

static void base64url_valid(const struct json *v)
{
	const char *text = json_text(v, "text");
	char	    out[64];
	u8	    bytes[64];
	usize	    len, got;
	u8	   *want = json_hex(v, "bytes", &len);

	CHECK_STATUS(shyake_base64url_encode(out, SHYAKE_BASE64URL_SIZE(len),
					     want, len),
		     SHYAKE_OK);
	CHECK(strcmp(out, text) == 0);
	CHECK_STATUS(shyake_base64url_decode(bytes, len, &got, text,
					     strlen(text)),
		     SHYAKE_OK);
	CHECK(got == len);
	CHECK_MEM(bytes, want, len);
	free(want);
}

static void base64url_invalid(const struct json *v)
{
	const char *text = json_text(v, "text");
	u8	    bytes[64];
	usize	    got;

	check_reason(v, shyake_base64url_decode(bytes, sizeof(bytes), &got,
						text, strlen(text)));
	CHECK(got == 0);
}

static void hex_valid(const struct json *v)
{
	const char *text = json_text(v, "text");
	char	    out[64];
	u8	    bytes[64];
	usize	    len;
	u8	   *want = json_hex(v, "bytes", &len);

	CHECK_STATUS(shyake_hex_encode(out, SHYAKE_HEX_SIZE(len), want, len),
		     SHYAKE_OK);
	CHECK(strcmp(out, text) == 0);
	CHECK_STATUS(shyake_hex_decode(bytes, len, text, strlen(text)),
		     SHYAKE_OK);
	CHECK_MEM(bytes, want, len);
	free(want);
}

static void hex_invalid(const struct json *v)
{
	const char *text = json_text(v, "text");
	u8	    bytes[64];

	check_reason(v, shyake_hex_decode(bytes, (usize)number(v, "length"),
					  text, strlen(text)));
}

static void check_endorsement(const struct json		      *v,
			      const struct shyake_endorsement *e)
{
	const struct json *k = find_key("ml_kem_1024", json_text(v, "kem_key"));
	u8	  kem_key[SHYAKE_KEM_KEY_LEN], id[SHYAKE_KEM_KEY_ID_LEN];
	usize	  len;
	const u8 *bytes = shyake_endorsement_bytes(e, &len);

	json_bytes(k, "public_key", kem_key, sizeof(kem_key));
	json_bytes(v, "kem_key_id", id, sizeof(id));
	check_encoding(v, bytes, len);
	CHECK_MEM(shyake_endorsement_kem_key(e), kem_key, sizeof(kem_key));
	CHECK_MEM(shyake_endorsement_kem_key_id(e), id, sizeof(id));
	CHECK(shyake_endorsement_not_before(e) == number(v, "not_before"));
	CHECK(shyake_endorsement_not_after(e) == number(v, "not_after"));
}

static struct shyake_endorsement *decode_endorsement(const struct json *v)
{
	struct shyake_endorsement *e;
	usize			   len;
	u8			  *bytes = json_hex(v, "encoded", &len);

	CHECK_STATUS(shyake_endorsement_decode(&e, bytes, len), SHYAKE_OK);
	free(bytes);
	return e;
}

static void endorsement_valid(const struct json *v)
{
	struct shyake_identity_secret	   *secret = identity(v, "identity");
	struct shyake_endorsement	   *e = decode_endorsement(v);
	struct shyake_verified_endorsement *verified;
	u8				    kem_key[SHYAKE_KEM_KEY_LEN];

	check_endorsement(v, e);
	CHECK_STATUS(shyake_endorsement_verify(
			     &verified, e,
			     shyake_identity_secret_public_key(secret)),
		     SHYAKE_OK);
	shyake_endorsement_free(e);
	check_endorsement(v, shyake_verified_endorsement_get(verified));
	shyake_verified_endorsement_free(verified);

	json_bytes(find_key("ml_kem_1024", json_text(v, "kem_key")),
		   "public_key", kem_key, sizeof(kem_key));
	fake_random_set(zero, sizeof(zero));
	CHECK_STATUS(shyake_endorsement_sign(&verified, secret, kem_key,
					     number(v, "not_before"),
					     number(v, "not_after")),
		     SHYAKE_OK);
	CHECK(fake_random_used());
	check_endorsement(v, shyake_verified_endorsement_get(verified));
	shyake_verified_endorsement_free(verified);
	shyake_identity_secret_free(secret);
}

static void endorsement_invalid_decode(const struct json *v)
{
	struct shyake_endorsement *e;
	usize			   len;
	u8			  *bytes = json_hex(v, "encoded", &len);

	check_reason(v, shyake_endorsement_decode(&e, bytes, len));
	CHECK(!e);
	free(bytes);
}

static void endorsement_invalid_verify(const struct json *v)
{
	struct shyake_endorsement	   *e = decode_endorsement(v);
	struct shyake_public_key	   *key = public_key(v, "key");
	struct shyake_verified_endorsement *verified;

	check_reason(v, shyake_endorsement_verify(&verified, e, key));
	CHECK(!verified);
	shyake_public_key_free(key);
	shyake_endorsement_free(e);
}

static void validity_window(const struct json *v)
{
	struct shyake_identity_secret	   *secret;
	struct shyake_verified_endorsement *verified;
	u8				    kem_key[SHYAKE_KEM_KEY_LEN];

	json_bytes(json_get(keys, "ml_kem_1024")->first, "public_key", kem_key,
		   sizeof(kem_key));
	fake_random_set(zero, sizeof(zero));
	CHECK_STATUS(shyake_identity_secret_generate(&secret), SHYAKE_OK);
	fake_random_set(zero, sizeof(zero));
	CHECK_STATUS(shyake_endorsement_sign(&verified, secret, kem_key,
					     number(v, "not_before"),
					     number(v, "not_after")),
		     SHYAKE_OK);
	CHECK(shyake_verified_endorsement_valid_at(verified,
						   number(v, "now")) ==
	      (json_get(v, "valid")->type == JSON_TRUE));
	shyake_verified_endorsement_free(verified);
	shyake_identity_secret_free(secret);
}

static void check_burn(const struct json *v, const struct shyake_burn *burn)
{
	u8	  mail_id[SHYAKE_MAIL_ID_LEN];
	usize	  len;
	const u8 *bytes = shyake_burn_bytes(burn, &len);

	json_bytes(v, "mail_id", mail_id, sizeof(mail_id));
	check_encoding(v, bytes, len);
	CHECK_MEM(shyake_burn_mail_id(burn), mail_id, sizeof(mail_id));
	CHECK(strcmp(shyake_address_text(shyake_burn_actor(burn)),
		     json_text(v, "actor")) == 0);
	CHECK(shyake_burn_issued_at(burn) == number(v, "issued_at"));
}

static struct shyake_burn *decode_burn(const struct json *v)
{
	struct shyake_burn *burn;
	usize		    len;
	u8		   *bytes = json_hex(v, "encoded", &len);

	CHECK_STATUS(shyake_burn_decode(&burn, bytes, len), SHYAKE_OK);
	free(bytes);
	return burn;
}

static void burn_valid(const struct json *v)
{
	struct shyake_identity_secret *secret = identity(v, "identity");
	struct shyake_address	      *actor = address(v, "actor");
	struct shyake_burn	      *burn = decode_burn(v);
	u8			       mail_id[SHYAKE_MAIL_ID_LEN];

	check_burn(v, burn);
	CHECK_STATUS(shyake_burn_verify(
			     burn, shyake_identity_secret_public_key(secret)),
		     SHYAKE_OK);
	shyake_burn_free(burn);

	json_bytes(v, "mail_id", mail_id, sizeof(mail_id));
	fake_random_set(zero, sizeof(zero));
	CHECK_STATUS(shyake_burn_sign(&burn, secret, mail_id, actor,
				      number(v, "issued_at")),
		     SHYAKE_OK);
	CHECK(fake_random_used());
	check_burn(v, burn);
	shyake_burn_free(burn);
	shyake_address_free(actor);
	shyake_identity_secret_free(secret);
}

static void burn_invalid_decode(const struct json *v)
{
	struct shyake_burn *burn;
	usize		    len;
	u8		   *bytes = json_hex(v, "encoded", &len);

	check_reason(v, shyake_burn_decode(&burn, bytes, len));
	CHECK(!burn);
	free(bytes);
}

static void burn_invalid_verify(const struct json *v)
{
	struct shyake_burn	 *burn = decode_burn(v);
	struct shyake_public_key *key = public_key(v, "key");

	check_reason(v, shyake_burn_verify(burn, key));
	shyake_public_key_free(key);
	shyake_burn_free(burn);
}

static void check_replacement(const struct json		      *v,
			      const struct shyake_replacement *st)
{
	struct shyake_public_key *new_identity =
		public_key(v, "new_identity_key");
	struct shyake_public_key *new_recovery =
		public_key(v, "new_recovery_key");
	u8	  old[SHYAKE_FINGERPRINT_LEN], new[SHYAKE_FINGERPRINT_LEN];
	usize	  len;
	const u8 *bytes = shyake_replacement_bytes(st, &len);

	json_bytes(v, "old_fingerprint", old, sizeof(old));
	json_bytes(v, "new_fingerprint", new, sizeof(new));
	check_encoding(v, bytes, len);
	CHECK(strcmp(shyake_address_text(shyake_replacement_address(st)),
		     json_text(v, "address")) == 0);
	CHECK_MEM(shyake_replacement_old_fingerprint(st), old, sizeof(old));
	CHECK_MEM(shyake_replacement_new_fingerprint(st), new, sizeof(new));
	CHECK_MEM(shyake_public_key_bytes(
			  shyake_replacement_new_identity_key(st)),
		  shyake_public_key_bytes(new_identity), SHYAKE_PUBLIC_KEY_LEN);
	CHECK_MEM(shyake_public_key_bytes(
			  shyake_replacement_new_recovery_key(st)),
		  shyake_public_key_bytes(new_recovery), SHYAKE_PUBLIC_KEY_LEN);
	CHECK(shyake_replacement_issued_at(st) == number(v, "issued_at"));
	shyake_public_key_free(new_identity);
	shyake_public_key_free(new_recovery);
}

static struct shyake_replacement *decode_replacement(const struct json *v)
{
	struct shyake_replacement *st;
	usize			   len;
	u8			  *bytes = json_hex(v, "encoded", &len);

	CHECK_STATUS(shyake_replacement_decode(&st, bytes, len), SHYAKE_OK);
	free(bytes);
	return st;
}

static void replacement_valid(const struct json *v)
{
	struct shyake_recovery_secret *old = recovery(v, "old_recovery_key");
	struct shyake_address	      *account = address(v, "address");
	struct shyake_replacement     *st = decode_replacement(v);
	struct shyake_public_key      *new_identity;
	struct shyake_public_key      *new_recovery;
	u8			       fp[SHYAKE_FINGERPRINT_LEN];

	check_replacement(v, st);
	CHECK_STATUS(shyake_replacement_verify(
			     st, shyake_recovery_secret_public_key(old)),
		     SHYAKE_OK);
	shyake_replacement_free(st);

	new_identity = public_key(v, "new_identity_key");
	new_recovery = public_key(v, "new_recovery_key");
	json_bytes(v, "old_fingerprint", fp, sizeof(fp));
	fake_random_set(zero, sizeof(zero));
	CHECK_STATUS(shyake_replacement_sign(&st, old, account, fp,
					     new_identity, new_recovery,
					     number(v, "issued_at")),
		     SHYAKE_OK);
	CHECK(fake_random_used());
	check_replacement(v, st);
	shyake_replacement_free(st);
	shyake_public_key_free(new_identity);
	shyake_public_key_free(new_recovery);
	shyake_address_free(account);
	shyake_recovery_secret_free(old);
}

static void replacement_invalid_decode(const struct json *v)
{
	struct shyake_replacement *st;
	usize			   len;
	u8			  *bytes = json_hex(v, "encoded", &len);

	check_reason(v, shyake_replacement_decode(&st, bytes, len));
	CHECK(!st);
	free(bytes);
}

static void replacement_invalid_verify(const struct json *v)
{
	struct shyake_replacement *st = decode_replacement(v);
	struct shyake_public_key  *key = public_key(v, "key");

	check_reason(v, shyake_replacement_verify(st, key));
	shyake_public_key_free(key);
	shyake_replacement_free(st);
}

static void check_display(const struct json *v)
{
	u8   fp[SHYAKE_FINGERPRINT_LEN];
	char display[SHYAKE_DISPLAY_SIZE];

	json_bytes(v, "fingerprint", fp, sizeof(fp));
	shyake_fingerprint_display(display, fp);
	CHECK(strcmp(display, json_text(v, "display")) == 0);
}

static void fingerprint_valid(const struct json *v)
{
	struct shyake_public_key *id = public_key(v, "identity_key");
	struct shyake_public_key *rec = public_key(v, "recovery_key");
	struct shyake_address	 *a = address(v, "address");
	const char		 *want_uri = json_text(v, "verification_uri");
	u8   fp[SHYAKE_FINGERPRINT_LEN], want[SHYAKE_FINGERPRINT_LEN];
	char uri[SHYAKE_URI_SIZE];

	json_bytes(v, "fingerprint", want, sizeof(want));
	CHECK_STATUS(shyake_fingerprint(fp, id, rec), SHYAKE_OK);
	CHECK_MEM(fp, want, sizeof(fp));
	check_display(v);
	shyake_verification_uri_encode(uri, a, fp);
	CHECK(strcmp(uri, want_uri) == 0);
	shyake_address_free(a);

	memset(fp, 0xff, sizeof(fp));
	CHECK_STATUS(shyake_verification_uri_decode(&a, fp, want_uri,
						    strlen(want_uri)),
		     SHYAKE_OK);
	CHECK_MEM(fp, want, sizeof(fp));
	CHECK(strcmp(shyake_address_text(a), json_text(v, "address")) == 0);
	shyake_address_free(a);
	shyake_public_key_free(id);
	shyake_public_key_free(rec);
}

static void uri_invalid(const struct json *v)
{
	const char	      *uri = json_text(v, "uri");
	struct shyake_address *a;
	u8		       fp[SHYAKE_FINGERPRINT_LEN];

	memset(fp, 0xff, sizeof(fp));
	check_reason(v,
		     shyake_verification_uri_decode(&a, fp, uri, strlen(uri)));
	CHECK(!a);
	CHECK_MEM(fp, zero, sizeof(fp));
}

static void check_phrase(const struct json *v, bool short_words)
{
	const char		      *phrase = json_text(v, "phrase");
	struct shyake_recovery_secret *generated, *derived;
	char			       text[SHYAKE_PHRASE_SIZE];
	char			       again[SHYAKE_PHRASE_SIZE];
	u8			       seed[32], got[32];

	json_bytes(v, "seed", seed, sizeof(seed));
	fake_random_set(seed, sizeof(seed));
	CHECK_STATUS(shyake_recovery_secret_generate(&generated), SHYAKE_OK);
	CHECK_STATUS(shyake_recovery_secret_phrase(text, sizeof(text),
						   generated),
		     SHYAKE_OK);
	if (!short_words)
		CHECK(strcmp(text, phrase) == 0);

	CHECK_STATUS(shy_phrase_decode(got, phrase, strlen(phrase),
				       short_words),
		     SHYAKE_OK);
	CHECK_MEM(got, seed, sizeof(seed));
	if (short_words)
		CHECK_STATUS(shyake_recovery_secret_from_short_phrase(
				     &derived, phrase, strlen(phrase)),
			     SHYAKE_OK);
	else
		CHECK_STATUS(shyake_recovery_secret_from_phrase(
				     &derived, phrase, strlen(phrase)),
			     SHYAKE_OK);
	CHECK_STATUS(shyake_recovery_secret_phrase(again, sizeof(again),
						   derived),
		     SHYAKE_OK);
	CHECK(strcmp(text, again) == 0);
	CHECK_MEM(shyake_public_key_bytes(
			  shyake_recovery_secret_public_key(derived)),
		  shyake_public_key_bytes(
			  shyake_recovery_secret_public_key(generated)),
		  SHYAKE_PUBLIC_KEY_LEN);
	shyake_recovery_secret_free(generated);
	shyake_recovery_secret_free(derived);
}

static void phrase_valid(const struct json *v)
{
	const char		      *phrase = json_text(v, "phrase");
	struct shyake_recovery_secret *secret;

	check_phrase(v, false);
	CHECK_STATUS(shyake_recovery_secret_from_short_phrase(&secret, phrase,
							      strlen(phrase)),
		     SHYAKE_OK);
	shyake_recovery_secret_free(secret);
}

static void phrase_abbreviated(const struct json *v)
{
	const char		      *phrase = json_text(v, "phrase");
	struct shyake_recovery_secret *secret;

	check_phrase(v, true);
	CHECK_STATUS(shyake_recovery_secret_from_phrase(&secret, phrase,
							strlen(phrase)),
		     SHYAKE_ERR_UNKNOWN_WORD);
	CHECK(!secret);
}

static void phrase_invalid(const struct json *v)
{
	const char		      *phrase = json_text(v, "phrase");
	struct shyake_recovery_secret *secret;

	check_reason(v, shyake_recovery_secret_from_phrase(&secret, phrase,
							   strlen(phrase)));
	CHECK(!secret);
	check_reason(v, shyake_recovery_secret_from_short_phrase(
				&secret, phrase, strlen(phrase)));
	CHECK(!secret);
}

static void randomart_valid(const struct json *v)
{
	const struct json *row = json_get(v, "rows")->first;
	u8		   fp[SHYAKE_FINGERPRINT_LEN];
	char rows[SHYAKE_RANDOMART_HEIGHT][SHYAKE_RANDOMART_WIDTH + 1];
	int  i;

	json_bytes(v, "fingerprint", fp, sizeof(fp));
	shyake_fingerprint_randomart(rows, fp);
	for (i = 0; i < SHYAKE_RANDOMART_HEIGHT; i++, row = row->next)
		CHECK(strcmp(rows[i], row->text) == 0);
	CHECK(!row);
}

static const struct {
	const char *file;
	const char *list;
	void (*run)(const struct json *);
} lists[] = {
	{ "address.json", "valid", address_valid },
	{ "address.json", "noncanonical", address_noncanonical },
	{ "address.json", "invalid", address_invalid },
	{ "address.json", "host_valid", host_valid },
	{ "address.json", "host_invalid", host_invalid },
	{ "text_form.json", "base64url_valid", base64url_valid },
	{ "text_form.json", "base64url_invalid", base64url_invalid },
	{ "text_form.json", "hex_valid", hex_valid },
	{ "text_form.json", "hex_invalid", hex_invalid },
	{ "endorsement.json", "valid", endorsement_valid },
	{ "endorsement.json", "invalid_decode", endorsement_invalid_decode },
	{ "endorsement.json", "invalid_verify", endorsement_invalid_verify },
	{ "endorsement.json", "validity_window", validity_window },
	{ "burn.json", "valid", burn_valid },
	{ "burn.json", "invalid_decode", burn_invalid_decode },
	{ "burn.json", "invalid_verify", burn_invalid_verify },
	{ "replacement.json", "valid", replacement_valid },
	{ "replacement.json", "invalid_decode", replacement_invalid_decode },
	{ "replacement.json", "invalid_verify", replacement_invalid_verify },
	{ "fingerprint.json", "valid", fingerprint_valid },
	{ "fingerprint.json", "display", check_display },
	{ "fingerprint.json", "verification_uri_invalid", uri_invalid },
	{ "recovery_phrase.json", "valid", phrase_valid },
	{ "recovery_phrase.json", "abbreviated", phrase_abbreviated },
	{ "recovery_phrase.json", "invalid", phrase_invalid },
	{ "randomart.json", "valid", randomart_valid },
};

#define LISTS (sizeof(lists) / sizeof(lists[0]))

/* Every list of the file has a runner, so that a new one is not missed. */
static void check_lists(const struct json *file, const char *name)
{
	const struct json *m;
	usize		   i;

	for (m = file->first; m; m = m->next) {
		if (m->type != JSON_ARRAY)
			continue;
		check_case(m->key);
		for (i = 0; i < LISTS; i++)
			if (strcmp(lists[i].file, name) == 0 &&
			    strcmp(lists[i].list, m->key) == 0)
				break;
		CHECK(i < LISTS);
	}
}

int main(int argc, char **argv)
{
	struct json	  *file = NULL;
	const struct json *v;
	usize		   i;
	int		   n;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <vector directory>\n", argv[0]);
		return 2;
	}
	fake_random_set(zero, 1);
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	keys = json_load(argv[1], "keys.json");
	for (i = 0; i < LISTS; i++) {
		if (i == 0 || strcmp(lists[i].file, lists[i - 1].file) != 0) {
			json_free(file);
			file = json_load(argv[1], lists[i].file);
			check_lists(file, lists[i].file);
		}
		n = 0;
		for (v = json_get(file, lists[i].list)->first; v; v = v->next) {
			check_case(json_text(v, "name"));
			lists[i].run(v);
			n++;
		}
		CHECK(n > 0);
		printf("%s %s: %d vectors\n", lists[i].file, lists[i].list, n);
	}
	json_free(file);
	json_free(keys);
	return check_done("test_objects");
}
