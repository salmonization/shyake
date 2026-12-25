#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "fake_random.h"
#include "hex.h"
#include "json.h"
#include "shyake.h"

static u64 json_u64(const struct json *obj, const char *key)
{
	const struct json *v = json_get(obj, key);

	CHECK(v->type == JSON_NUMBER);
	return (u64)strtoull(v->text, NULL, 10);
}

static bool json_bool(const struct json *obj, const char *key)
{
	const struct json *v = json_get(obj, key);

	CHECK(v->type == JSON_TRUE || v->type == JSON_FALSE);
	return v->type == JSON_TRUE;
}

static const struct json *find_named(const struct json *keys, const char *list,
				     const char *name)
{
	const struct json *v = json_get(keys, list)->first;

	while (v && strcmp(json_text(v, "name"), name) != 0)
		v = v->next;
	CHECK(v != NULL);
	return v;
}

static shyake_dsa_public_key *load_dsa_pk(const struct json *keys,
					  const char	    *name)
{
	const struct json     *v = find_named(keys, "ml_dsa_87", name);
	u8		       raw[SHYAKE_DSA_PUBLIC_KEY_LEN];
	shyake_dsa_public_key *pk = NULL;

	json_bytes(v, "public_key", raw, sizeof(raw));
	CHECK(shyake_dsa_public_key_parse(&pk, raw, sizeof(raw)) == SHYAKE_OK);
	return pk;
}

static shyake_identity_key *load_identity_key(const struct json *keys,
					      const char	*name)
{
	const struct json   *v = find_named(keys, "ml_dsa_87", name);
	u8		     seed[SHYAKE_SEED_LEN];
	u8		     want_pk[SHYAKE_DSA_PUBLIC_KEY_LEN];
	shyake_identity_key *key = NULL;

	json_bytes(v, "seed", seed, sizeof(seed));
	json_bytes(v, "public_key", want_pk, sizeof(want_pk));
	fake_random_set(seed, sizeof(seed));
	CHECK(shyake_identity_key_generate(&key) == SHYAKE_OK);
	CHECK(fake_random_used());
	CHECK_MEM(shyake_dsa_public_key_bytes(shyake_identity_key_public(key)),
		  want_pk, sizeof(want_pk));
	return key;
}

static shyake_recovery_key *load_recovery_key(const struct json *keys,
					      const char	*name)
{
	const struct json   *v = find_named(keys, "ml_dsa_87", name);
	u8		     seed[SHYAKE_SEED_LEN];
	u8		     want_pk[SHYAKE_DSA_PUBLIC_KEY_LEN];
	shyake_recovery_key *key = NULL;

	json_bytes(v, "seed", seed, sizeof(seed));
	json_bytes(v, "public_key", want_pk, sizeof(want_pk));
	CHECK(shyake_recovery_key_from_seed(&key, seed, sizeof(seed)) ==
	      SHYAKE_OK);
	CHECK_MEM(shyake_dsa_public_key_bytes(shyake_recovery_key_public(key)),
		  want_pk, sizeof(want_pk));
	return key;
}

static shyake_kem_public_key *load_kem_pk(const struct json *keys,
					  const char	    *name)
{
	const struct json     *v = find_named(keys, "ml_kem_1024", name);
	u8		       raw[SHYAKE_KEM_PUBLIC_KEY_LEN];
	shyake_kem_public_key *pk = NULL;

	json_bytes(v, "public_key", raw, sizeof(raw));
	CHECK(shyake_kem_public_key_parse(&pk, raw, sizeof(raw)) == SHYAKE_OK);
	return pk;
}

static void check_reason(shyake_err err, const char *want)
{
	const char *got = shyake_err_reason(err);

	CHECK(err != SHYAKE_OK);
	CHECK(got != NULL && strcmp(got, want) == 0);
}

/* Every reason string returned by shyake_err_reason must be in conformance/README.md. */
static void test_reason_table(const char *readme_path)
{
	static const shyake_err all_errs[] = {
		SHYAKE_OK,
		SHYAKE_ERR_ARGUMENT,
		SHYAKE_ERR_BUFFER,
		SHYAKE_ERR_MEMORY,
		SHYAKE_ERR_RANDOM,
		SHYAKE_ERR_INTERNAL,
		SHYAKE_ERR_MALFORMED,
		SHYAKE_ERR_TRAILING_BYTES,
		SHYAKE_ERR_TRUNCATED,
		SHYAKE_ERR_BAD_MAGIC,
		SHYAKE_ERR_BAD_VERSION,
		SHYAKE_ERR_NONCANONICAL_ADDRESS,
		SHYAKE_ERR_NOT_PRINTABLE_ASCII,
		SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE,
		SHYAKE_ERR_KEM_KEY_CHECK,
		SHYAKE_ERR_UNKNOWN_WORD,
		SHYAKE_ERR_BAD_CHECKSUM,
		SHYAKE_ERR_WORD_COUNT,
		SHYAKE_ERR_LENGTH,
		SHYAKE_ERR_SIGNATURE_INVALID,
		SHYAKE_ERR_VALIDITY_TOO_LONG,
		SHYAKE_ERR_KEY_MISMATCH,
	};
	FILE *f;
	long  sz;
	char *text;
	usize i, count = 0;

	check_case("reason codes listed in conformance/README.md");
	f = fopen(readme_path, "rb");
	CHECK(f != NULL);
	if (!f)
		return;
	CHECK(fseek(f, 0, SEEK_END) == 0);
	sz = ftell(f);
	CHECK(sz > 0 && fseek(f, 0, SEEK_SET) == 0);
	text = calloc(1, (usize)sz + 1);
	CHECK(text != NULL);
	if (text) {
		CHECK(fread(text, 1, (usize)sz, f) == (usize)sz);
		for (i = 0; i < sizeof(all_errs) / sizeof(all_errs[0]); i++) {
			const char *r = shyake_err_reason(all_errs[i]);
			char	    needle[128];

			if (!r)
				continue;
			snprintf(needle, sizeof(needle), "`%s`", r);
			CHECK(strstr(text, needle) != NULL);
			count++;
		}
		CHECK(count == 15);
		CHECK(shyake_err_reason(SHYAKE_OK) == NULL);
		CHECK(shyake_err_reason(SHYAKE_ERR_MEMORY) == NULL);
		CHECK(shyake_err_reason((shyake_err)9999) == NULL);
	}
	free(text);
	fclose(f);
}

static void test_address(const char *dir)
{
	struct json	  *f = json_load(dir, "address.json");
	const struct json *v;
	int		   n_valid = 0, n_nc = 0, n_inv = 0;
	int		   n_hvalid = 0, n_hinv = 0;

	for (v = json_get(f, "valid")->first; v; v = v->next, n_valid++) {
		const char     *in = json_text(v, "input");
		const char     *want = json_text(v, "canonical");
		shyake_address *a = NULL, *b = NULL;
		const char     *at = strchr(want, '@');

		check_case(json_text(v, "name"));
		CHECK(shyake_address_parse(&a, in, strlen(in)) == SHYAKE_OK);
		CHECK(a != NULL);
		CHECK(strcmp(shyake_address_str(a), want) == 0);
		CHECK(shyake_address_len(a) == strlen(want));
		CHECK(at != NULL);
		CHECK(strlen(shyake_address_local(a)) == (usize)(at - want));
		CHECK(memcmp(shyake_address_local(a), want,
			     (usize)(at - want)) == 0);
		CHECK(strcmp(shyake_address_host(a), at + 1) == 0);

		CHECK(shyake_address_canonicalize(&b, in, strlen(in)) ==
		      SHYAKE_OK);
		CHECK(shyake_address_equal(a, b) == 1);
		shyake_address_free(a);
		shyake_address_free(b);
	}
	for (v = json_get(f, "noncanonical")->first; v; v = v->next, n_nc++) {
		const char     *in = json_text(v, "input");
		const char     *want = json_text(v, "canonical");
		shyake_address *a = NULL;

		check_case(json_text(v, "name"));
		check_reason(shyake_address_parse(&a, in, strlen(in)),
			     "noncanonical_address");
		CHECK(a == NULL);
		CHECK(shyake_address_canonicalize(&a, in, strlen(in)) ==
		      SHYAKE_OK);
		CHECK(strcmp(shyake_address_str(a), want) == 0);
		shyake_address_free(a);
	}
	for (v = json_get(f, "invalid")->first; v; v = v->next, n_inv++) {
		const char     *in = json_text(v, "input");
		shyake_address *a = NULL;

		check_case(json_text(v, "name"));
		check_reason(shyake_address_parse(&a, in, strlen(in)),
			     "noncanonical_address");
		CHECK(a == NULL);
		check_reason(shyake_address_canonicalize(&a, in, strlen(in)),
			     "noncanonical_address");
		CHECK(a == NULL);
	}
	for (v = json_get(f, "host_valid")->first; v; v = v->next, n_hvalid++) {
		const char  *in = json_text(v, "input");
		const char  *want = json_text(v, "canonical");
		shyake_host *h = NULL;
		shyake_err   err;

		check_case(json_text(v, "name"));
		CHECK(shyake_host_canonicalize(&h, in, strlen(in)) ==
		      SHYAKE_OK);
		CHECK(strcmp(shyake_host_str(h), want) == 0);
		CHECK(shyake_host_len(h) == strlen(want));
		shyake_host_free(h);
		h = NULL;

		err = shyake_host_parse(&h, in, strlen(in));
		if (strcmp(in, want) == 0) {
			CHECK(err == SHYAKE_OK);
			CHECK(strcmp(shyake_host_str(h), want) == 0);
		} else {
			check_reason(err, "noncanonical_address");
			CHECK(h == NULL);
		}
		shyake_host_free(h);
	}
	for (v = json_get(f, "host_invalid")->first; v; v = v->next, n_hinv++) {
		const char  *in = json_text(v, "input");
		shyake_host *h = NULL;

		check_case(json_text(v, "name"));
		check_reason(shyake_host_parse(&h, in, strlen(in)),
			     "noncanonical_address");
		CHECK(h == NULL);
		check_reason(shyake_host_canonicalize(&h, in, strlen(in)),
			     "noncanonical_address");
		CHECK(h == NULL);
	}
	json_free(f);
	printf("address.json: valid=%d noncanonical=%d invalid=%d "
	       "host_valid=%d host_invalid=%d\n",
	       n_valid, n_nc, n_inv, n_hvalid, n_hinv);
}

static void test_text_form(const char *dir)
{
	struct json	  *f = json_load(dir, "text_form.json");
	const struct json *v;
	int		   n_bv = 0, n_bi = 0, n_hv = 0, n_hi = 0;

	for (v = json_get(f, "base64url_valid")->first; v;
	     v = v->next, n_bv++) {
		const char *text = json_text(v, "text");
		usize	    blen = 0, out_len = 0;
		u8	   *want = json_hex(v, "bytes", &blen);
		char	    enc[64];
		u8	    dec[64];

		check_case(json_text(v, "name"));
		CHECK(shyake_base64url_encoded_len(blen) == strlen(text));
		CHECK(shyake_base64url_encode(enc, sizeof(enc), &out_len, want,
					      blen) == SHYAKE_OK);
		CHECK(out_len == strlen(text) && strcmp(enc, text) == 0);
		CHECK(shyake_base64url_decode(dec, sizeof(dec), &out_len, text,
					      strlen(text)) == SHYAKE_OK);
		CHECK(out_len == blen);
		if (blen > 0)
			CHECK_MEM(dec, want, blen);
		free(want);
	}
	for (v = json_get(f, "base64url_invalid")->first; v;
	     v = v->next, n_bi++) {
		const char *text = json_text(v, "text");
		u8	    dec[64];
		usize	    out_len = 99;

		check_case(json_text(v, "name"));
		CHECK(shyake_base64url_decode(dec, sizeof(dec), &out_len, text,
					      strlen(text)) ==
		      SHYAKE_ERR_MALFORMED);
	}
	for (v = json_get(f, "hex_valid")->first; v; v = v->next, n_hv++) {
		const char *text = json_text(v, "text");
		usize	    blen = 0, out_len = 0;
		u8	   *want = json_hex(v, "bytes", &blen);
		char	    enc[64];
		u8	    dec[64];

		check_case(json_text(v, "name"));
		CHECK(shyake_hex_encoded_len(blen) == strlen(text));
		CHECK(shyake_hex_encode(enc, sizeof(enc), &out_len, want,
					blen) == SHYAKE_OK);
		CHECK(out_len == strlen(text) && strcmp(enc, text) == 0);
		CHECK(shyake_hex_decode(dec, sizeof(dec), text, strlen(text),
					blen) == SHYAKE_OK);
		if (blen > 0)
			CHECK_MEM(dec, want, blen);
		free(want);
	}
	for (v = json_get(f, "hex_invalid")->first; v; v = v->next, n_hi++) {
		const char *text = json_text(v, "text");
		usize	    want_len = (usize)json_u64(v, "length");
		u8	    dec[64];
		shyake_err  err;

		check_case(json_text(v, "name"));
		err = shyake_hex_decode(dec, sizeof(dec), text, strlen(text),
					want_len);
		CHECK(err == SHYAKE_ERR_MALFORMED || err == SHYAKE_ERR_LENGTH);
	}
	json_free(f);
	printf("text_form.json: b64_valid=%d b64_invalid=%d hex_valid=%d "
	       "hex_invalid=%d\n",
	       n_bv, n_bi, n_hv, n_hi);
}

static void test_endorsement(const char *dir, const struct json *keys)
{
	static const u8	   zero_rnd[32] = { 0 };
	struct json	  *f = json_load(dir, "endorsement.json");
	const struct json *v;
	int		   n_val = 0, n_id = 0, n_iv = 0, n_win = 0;

	for (v = json_get(f, "valid")->first; v; v = v->next, n_val++) {
		shyake_identity_key *id =
			load_identity_key(keys, json_text(v, "identity"));
		shyake_kem_public_key *kem =
			load_kem_pk(keys, json_text(v, "kem_key"));
		u64   nb = json_u64(v, "not_before");
		u64   na = json_u64(v, "not_after");
		usize elen = 0, got_len = 0;
		u8   *want = json_hex(v, "encoded", &elen);
		u8    want_kid[SHYAKE_KEY_ID_LEN];
		u8    got_kid[SHYAKE_KEY_ID_LEN];
		u8    buf[SHYAKE_ENDORSEMENT_LEN];
		shyake_verified_endorsement *ve = NULL, *ve2 = NULL;
		shyake_endorsement	    *e = NULL;

		check_case(json_text(v, "name"));
		json_bytes(v, "kem_key_id", want_kid, sizeof(want_kid));

		fake_random_set(zero_rnd, sizeof(zero_rnd));
		CHECK(shyake_endorsement_sign(&ve, id, kem, nb, na) ==
		      SHYAKE_OK);
		CHECK(fake_random_used());
		CHECK(shyake_verified_endorsement_encode(
			      buf, sizeof(buf), &got_len, ve) == SHYAKE_OK);
		CHECK(got_len == elen && elen == SHYAKE_ENDORSEMENT_LEN);
		CHECK_MEM(buf, want, elen);
		CHECK(shyake_verified_endorsement_key_id(got_kid, ve) ==
		      SHYAKE_OK);
		CHECK_MEM(got_kid, want_kid, sizeof(want_kid));
		CHECK(shyake_verified_endorsement_not_before(ve) == nb);
		CHECK(shyake_verified_endorsement_not_after(ve) == na);
		CHECK(shyake_kem_public_key_equal(
			      shyake_verified_endorsement_kem_key(ve), kem) ==
		      1);

		CHECK(shyake_endorsement_decode(&e, want, elen) == SHYAKE_OK);
		CHECK(shyake_endorsement_not_before(e) == nb);
		CHECK(shyake_endorsement_not_after(e) == na);
		CHECK(shyake_kem_public_key_equal(shyake_endorsement_kem_key(e),
						  kem) == 1);
		CHECK(shyake_endorsement_key_id(got_kid, e) == SHYAKE_OK);
		CHECK_MEM(got_kid, want_kid, sizeof(want_kid));
		CHECK(shyake_endorsement_encode(buf, sizeof(buf), &got_len,
						e) == SHYAKE_OK);
		CHECK(got_len == elen);
		CHECK_MEM(buf, want, elen);

		CHECK(shyake_endorsement_verify(
			      &ve2, e, shyake_identity_key_public(id)) ==
		      SHYAKE_OK);
		CHECK(shyake_verified_endorsement_not_after(ve2) == na);

		shyake_endorsement_free(e);
		shyake_verified_endorsement_free(ve);
		shyake_verified_endorsement_free(ve2);
		shyake_identity_key_free(id);
		shyake_kem_public_key_free(kem);
		free(want);
	}
	for (v = json_get(f, "invalid_decode")->first; v; v = v->next, n_id++) {
		usize		    elen = 0;
		u8		   *enc = json_hex(v, "encoded", &elen);
		shyake_endorsement *e = NULL;

		check_case(json_text(v, "name"));
		check_reason(shyake_endorsement_decode(&e, enc, elen),
			     json_text(v, "reason"));
		CHECK(e == NULL);
		free(enc);
	}
	for (v = json_get(f, "invalid_verify")->first; v; v = v->next, n_iv++) {
		usize		       elen = 0;
		u8		      *enc = json_hex(v, "encoded", &elen);
		shyake_dsa_public_key *pk =
			load_dsa_pk(keys, json_text(v, "key"));
		shyake_endorsement	    *e = NULL;
		shyake_verified_endorsement *ve = NULL;

		check_case(json_text(v, "name"));
		CHECK(shyake_endorsement_decode(&e, enc, elen) == SHYAKE_OK);
		check_reason(shyake_endorsement_verify(&ve, e, pk),
			     json_text(v, "reason"));
		CHECK(ve == NULL);
		shyake_endorsement_free(e);
		shyake_dsa_public_key_free(pk);
		free(enc);
	}
	{
		shyake_identity_key *id =
			load_identity_key(keys, "salmon_identity");
		shyake_kem_public_key *kem = load_kem_pk(keys, "salmon_kem_1");

		for (v = json_get(f, "validity_window")->first; v;
		     v = v->next, n_win++) {
			u64  nb = json_u64(v, "not_before");
			u64  na = json_u64(v, "not_after");
			u64  now = json_u64(v, "now");
			bool want = json_bool(v, "valid");
			shyake_verified_endorsement *ve = NULL;

			check_case(json_text(v, "name"));
			fake_random_set(zero_rnd, sizeof(zero_rnd));
			CHECK(shyake_endorsement_sign(&ve, id, kem, nb, na) ==
			      SHYAKE_OK);
			CHECK((shyake_verified_endorsement_valid_at(ve, now) ==
			       1) == want);
			shyake_verified_endorsement_free(ve);
		}
		shyake_identity_key_free(id);
		shyake_kem_public_key_free(kem);
	}
	json_free(f);
	printf("endorsement.json: valid=%d invalid_decode=%d invalid_verify=%d "
	       "validity_window=%d\n",
	       n_val, n_id, n_iv, n_win);
}

static void test_burn(const char *dir, const struct json *keys)
{
	static const u8	   zero_rnd[32] = { 0 };
	struct json	  *f = json_load(dir, "burn.json");
	const struct json *v;
	int		   n_val = 0, n_id = 0, n_iv = 0;

	for (v = json_get(f, "valid")->first; v; v = v->next, n_val++) {
		shyake_identity_key *id =
			load_identity_key(keys, json_text(v, "identity"));
		const char     *actor_s = json_text(v, "actor");
		u64		issued = json_u64(v, "issued_at");
		u8		mail_id[SHYAKE_MAIL_ID_LEN];
		usize		elen = 0, got_len = 0;
		u8	       *want = json_hex(v, "encoded", &elen);
		u8		buf[SHYAKE_BURN_MAX_LEN];
		shyake_address *actor = NULL;
		shyake_burn    *b = NULL, *b2 = NULL;

		check_case(json_text(v, "name"));
		json_bytes(v, "mail_id", mail_id, sizeof(mail_id));
		CHECK(shyake_address_parse(&actor, actor_s, strlen(actor_s)) ==
		      SHYAKE_OK);

		fake_random_set(zero_rnd, sizeof(zero_rnd));
		CHECK(shyake_burn_sign(&b, id, mail_id, sizeof(mail_id), actor,
				       issued) == SHYAKE_OK);
		CHECK(fake_random_used());
		CHECK(shyake_burn_encode(buf, sizeof(buf), &got_len, b) ==
		      SHYAKE_OK);
		CHECK(got_len == elen);
		CHECK_MEM(buf, want, elen);

		CHECK(shyake_burn_decode(&b2, want, elen) == SHYAKE_OK);
		CHECK_MEM(shyake_burn_mail_id(b2), mail_id, sizeof(mail_id));
		CHECK(shyake_address_equal(shyake_burn_actor(b2), actor) == 1);
		CHECK(shyake_burn_issued_at(b2) == issued);
		CHECK(shyake_burn_verify(b2, shyake_identity_key_public(id)) ==
		      SHYAKE_OK);

		shyake_burn_free(b);
		shyake_burn_free(b2);
		shyake_address_free(actor);
		shyake_identity_key_free(id);
		free(want);
	}
	for (v = json_get(f, "invalid_decode")->first; v; v = v->next, n_id++) {
		usize	     elen = 0;
		u8	    *enc = json_hex(v, "encoded", &elen);
		shyake_burn *b = NULL;

		check_case(json_text(v, "name"));
		check_reason(shyake_burn_decode(&b, enc, elen),
			     json_text(v, "reason"));
		CHECK(b == NULL);
		free(enc);
	}
	for (v = json_get(f, "invalid_verify")->first; v; v = v->next, n_iv++) {
		usize		       elen = 0;
		u8		      *enc = json_hex(v, "encoded", &elen);
		shyake_dsa_public_key *pk =
			load_dsa_pk(keys, json_text(v, "key"));
		shyake_burn *b = NULL;

		check_case(json_text(v, "name"));
		CHECK(shyake_burn_decode(&b, enc, elen) == SHYAKE_OK);
		check_reason(shyake_burn_verify(b, pk), json_text(v, "reason"));
		shyake_burn_free(b);
		shyake_dsa_public_key_free(pk);
		free(enc);
	}
	json_free(f);
	printf("burn.json: valid=%d invalid_decode=%d invalid_verify=%d\n",
	       n_val, n_id, n_iv);
}

static void test_replacement(const char *dir, const struct json *keys)
{
	static const u8	   zero_rnd[32] = { 0 };
	struct json	  *f = json_load(dir, "replacement.json");
	const struct json *v;
	int		   n_val = 0, n_id = 0, n_iv = 0;

	for (v = json_get(f, "valid")->first; v; v = v->next, n_val++) {
		shyake_recovery_key *old_rec = load_recovery_key(
			keys, json_text(v, "old_recovery_key"));
		shyake_dsa_public_key *new_id =
			load_dsa_pk(keys, json_text(v, "new_identity_key"));
		shyake_dsa_public_key *new_rec =
			load_dsa_pk(keys, json_text(v, "new_recovery_key"));
		const char	   *addr_s = json_text(v, "address");
		const char	   *old_fp_s = json_text(v, "old_fingerprint");
		const char	   *new_fp_s = json_text(v, "new_fingerprint");
		u64		    issued = json_u64(v, "issued_at");
		usize		    elen = 0, got_len = 0;
		u8		   *want = json_hex(v, "encoded", &elen);
		u8		   *buf = malloc(SHYAKE_REPLACEMENT_MAX_LEN);
		shyake_address	   *addr = NULL;
		shyake_fingerprint *old_fp = NULL, *want_nfp = NULL;
		shyake_fingerprint *got_nfp = NULL;
		shyake_replacement *r = NULL, *r2 = NULL;

		check_case(json_text(v, "name"));
		CHECK(buf != NULL);
		CHECK(shyake_address_parse(&addr, addr_s, strlen(addr_s)) ==
		      SHYAKE_OK);
		CHECK(shyake_fingerprint_from_hex(&old_fp, old_fp_s,
						  strlen(old_fp_s)) ==
		      SHYAKE_OK);
		CHECK(shyake_fingerprint_from_hex(&want_nfp, new_fp_s,
						  strlen(new_fp_s)) ==
		      SHYAKE_OK);

		fake_random_set(zero_rnd, sizeof(zero_rnd));
		CHECK(shyake_replacement_sign(&r, old_rec, addr, old_fp, new_id,
					      new_rec, issued) == SHYAKE_OK);
		CHECK(fake_random_used());
		CHECK(shyake_replacement_encode(buf, SHYAKE_REPLACEMENT_MAX_LEN,
						&got_len, r) == SHYAKE_OK);
		CHECK(got_len == elen);
		CHECK_MEM(buf, want, elen);

		CHECK(shyake_replacement_decode(&r2, want, elen) == SHYAKE_OK);
		CHECK(shyake_address_equal(shyake_replacement_address(r2),
					   addr) == 1);
		CHECK(shyake_fingerprint_equal(
			      shyake_replacement_old_fingerprint(r2), old_fp) ==
		      1);
		CHECK(shyake_dsa_public_key_equal(
			      shyake_replacement_new_identity_key(r2),
			      new_id) == 1);
		CHECK(shyake_dsa_public_key_equal(
			      shyake_replacement_new_recovery_key(r2),
			      new_rec) == 1);
		CHECK(shyake_replacement_issued_at(r2) == issued);
		CHECK(shyake_replacement_verify(
			      r2, shyake_recovery_key_public(old_rec)) ==
		      SHYAKE_OK);
		CHECK(shyake_replacement_new_fingerprint(&got_nfp, r2) ==
		      SHYAKE_OK);
		CHECK(shyake_fingerprint_equal(got_nfp, want_nfp) == 1);

		shyake_replacement_free(r);
		shyake_replacement_free(r2);
		shyake_fingerprint_free(old_fp);
		shyake_fingerprint_free(want_nfp);
		shyake_fingerprint_free(got_nfp);
		shyake_address_free(addr);
		shyake_dsa_public_key_free(new_id);
		shyake_dsa_public_key_free(new_rec);
		shyake_recovery_key_free(old_rec);
		free(buf);
		free(want);
	}
	for (v = json_get(f, "invalid_decode")->first; v; v = v->next, n_id++) {
		usize		    elen = 0;
		u8		   *enc = json_hex(v, "encoded", &elen);
		shyake_replacement *r = NULL;

		check_case(json_text(v, "name"));
		check_reason(shyake_replacement_decode(&r, enc, elen),
			     json_text(v, "reason"));
		CHECK(r == NULL);
		free(enc);
	}
	for (v = json_get(f, "invalid_verify")->first; v; v = v->next, n_iv++) {
		usize		       elen = 0;
		u8		      *enc = json_hex(v, "encoded", &elen);
		shyake_dsa_public_key *pk =
			load_dsa_pk(keys, json_text(v, "key"));
		shyake_replacement *r = NULL;

		check_case(json_text(v, "name"));
		CHECK(shyake_replacement_decode(&r, enc, elen) == SHYAKE_OK);
		check_reason(shyake_replacement_verify(r, pk),
			     json_text(v, "reason"));
		shyake_replacement_free(r);
		shyake_dsa_public_key_free(pk);
		free(enc);
	}
	json_free(f);
	printf("replacement.json: valid=%d invalid_decode=%d "
	       "invalid_verify=%d\n",
	       n_val, n_id, n_iv);
}

static void test_fingerprint(const char *dir, const struct json *keys)
{
	struct json	  *f = json_load(dir, "fingerprint.json");
	const struct json *v;
	int		   n_val = 0, n_disp = 0, n_inv = 0;

	for (v = json_get(f, "valid")->first; v; v = v->next, n_val++) {
		shyake_dsa_public_key *id =
			load_dsa_pk(keys, json_text(v, "identity_key"));
		shyake_dsa_public_key *rec =
			load_dsa_pk(keys, json_text(v, "recovery_key"));
		const char	   *want_hex = json_text(v, "fingerprint");
		const char	   *want_disp = json_text(v, "display");
		const char	   *addr_s = json_text(v, "address");
		const char	   *want_uri = json_text(v, "verification_uri");
		shyake_fingerprint *fp = NULL, *fp2 = NULL;
		shyake_address	   *addr = NULL, *addr2 = NULL;
		char		    hex_buf[SHYAKE_FINGERPRINT_HEX_LEN + 1];
		char  disp_buf[SHYAKE_FINGERPRINT_DISPLAY_LEN + 1];
		char  uri_buf[SHYAKE_VERIFICATION_URI_MAX + 1];
		usize out_len = 0;

		check_case(json_text(v, "name"));
		CHECK(shyake_fingerprint_compute(&fp, id, rec) == SHYAKE_OK);
		CHECK(shyake_fingerprint_hex(hex_buf, sizeof(hex_buf), &out_len,
					     fp) == SHYAKE_OK);
		CHECK(out_len == SHYAKE_FINGERPRINT_HEX_LEN &&
		      strcmp(hex_buf, want_hex) == 0);
		CHECK(shyake_fingerprint_display(disp_buf, sizeof(disp_buf),
						 &out_len, fp) == SHYAKE_OK);
		CHECK(out_len == SHYAKE_FINGERPRINT_DISPLAY_LEN &&
		      strcmp(disp_buf, want_disp) == 0);

		CHECK(shyake_address_parse(&addr, addr_s, strlen(addr_s)) ==
		      SHYAKE_OK);
		CHECK(shyake_verification_uri_encode(uri_buf, sizeof(uri_buf),
						     &out_len, addr,
						     fp) == SHYAKE_OK);
		CHECK(out_len == strlen(want_uri) &&
		      strcmp(uri_buf, want_uri) == 0);

		CHECK(shyake_verification_uri_parse(&addr2, &fp2, want_uri,
						    strlen(want_uri)) ==
		      SHYAKE_OK);
		CHECK(shyake_address_equal(addr, addr2) == 1);
		CHECK(shyake_fingerprint_equal(fp, fp2) == 1);

		shyake_fingerprint_free(fp);
		shyake_fingerprint_free(fp2);
		shyake_address_free(addr);
		shyake_address_free(addr2);
		shyake_dsa_public_key_free(id);
		shyake_dsa_public_key_free(rec);
	}
	for (v = json_get(f, "display")->first; v; v = v->next, n_disp++) {
		const char	   *fp_hex = json_text(v, "fingerprint");
		const char	   *want = json_text(v, "display");
		shyake_fingerprint *fp = NULL;
		char disp_buf[SHYAKE_FINGERPRINT_DISPLAY_LEN + 1];

		check_case(json_text(v, "name"));
		CHECK(shyake_fingerprint_from_hex(&fp, fp_hex,
						  strlen(fp_hex)) == SHYAKE_OK);
		CHECK(shyake_fingerprint_display(disp_buf, sizeof(disp_buf),
						 NULL, fp) == SHYAKE_OK);
		CHECK(strcmp(disp_buf, want) == 0);
		shyake_fingerprint_free(fp);
	}
	for (v = json_get(f, "verification_uri_invalid")->first; v;
	     v = v->next, n_inv++) {
		const char	   *uri = json_text(v, "uri");
		shyake_address	   *a = NULL;
		shyake_fingerprint *fp = NULL;

		check_case(json_text(v, "name"));
		CHECK(shyake_verification_uri_parse(&a, &fp, uri,
						    strlen(uri)) != SHYAKE_OK);
		CHECK(a == NULL && fp == NULL);
	}
	json_free(f);
	printf("fingerprint.json: valid=%d display=%d uri_invalid=%d\n", n_val,
	       n_disp, n_inv);
}

static void test_recovery_phrase(const char *dir, const struct json *keys)
{
	struct json	  *f = json_load(dir, "recovery_phrase.json");
	const struct json *v;
	int		   n_val = 0, n_abbr = 0, n_inv = 0;

	for (v = json_get(f, "valid")->first; v; v = v->next, n_val++) {
		const char *name = json_text(v, "name");
		const char *want = json_text(v, "phrase");
		u8	    seed[SHYAKE_SEED_LEN], got[SHYAKE_SEED_LEN];
		char	    phrase[SHYAKE_PHRASE_MAX + 1];
		usize	    out_len = 0;

		check_case(name);
		json_bytes(v, "seed", seed, sizeof(seed));
		CHECK(shyake_phrase_encode(phrase, sizeof(phrase), &out_len,
					   seed, sizeof(seed)) == SHYAKE_OK);
		CHECK(out_len == strlen(want) && strcmp(phrase, want) == 0);
		CHECK(shyake_phrase_decode(got, sizeof(got), want,
					   strlen(want)) == SHYAKE_OK);
		CHECK_MEM(got, seed, sizeof(seed));
		CHECK(shyake_phrase_decode_abbreviated(got, sizeof(got), want,
						       strlen(want)) ==
		      SHYAKE_OK);
		CHECK_MEM(got, seed, sizeof(seed));

		if (strcmp(name, "salmon_recovery") == 0) {
			shyake_recovery_key   *rk = NULL;
			shyake_dsa_public_key *want_pk =
				load_dsa_pk(keys, "salmon_recovery");

			CHECK(shyake_recovery_key_from_phrase(
				      &rk, want, strlen(want), 0) == SHYAKE_OK);
			CHECK(shyake_dsa_public_key_equal(
				      shyake_recovery_key_public(rk),
				      want_pk) == 1);
			shyake_recovery_key_free(rk);
			shyake_dsa_public_key_free(want_pk);
		}
	}
	for (v = json_get(f, "abbreviated")->first; v; v = v->next, n_abbr++) {
		const char *phrase = json_text(v, "phrase");
		u8	    seed[SHYAKE_SEED_LEN], got[SHYAKE_SEED_LEN];

		check_case(json_text(v, "name"));
		json_bytes(v, "seed", seed, sizeof(seed));
		check_reason(shyake_phrase_decode(got, sizeof(got), phrase,
						  strlen(phrase)),
			     "unknown_word");
		CHECK(shyake_phrase_decode_abbreviated(got, sizeof(got), phrase,
						       strlen(phrase)) ==
		      SHYAKE_OK);
		CHECK_MEM(got, seed, sizeof(seed));
	}
	for (v = json_get(f, "invalid")->first; v; v = v->next, n_inv++) {
		const char *phrase = json_text(v, "phrase");
		const char *reason = json_text(v, "reason");
		u8	    got[SHYAKE_SEED_LEN];

		check_case(json_text(v, "name"));
		check_reason(shyake_phrase_decode(got, sizeof(got), phrase,
						  strlen(phrase)),
			     reason);
		check_reason(shyake_phrase_decode_abbreviated(
				     got, sizeof(got), phrase, strlen(phrase)),
			     reason);
	}
	json_free(f);
	printf("recovery_phrase.json: valid=%d abbreviated=%d invalid=%d\n",
	       n_val, n_abbr, n_inv);
}

static void test_randomart(const char *dir)
{
	struct json	  *f = json_load(dir, "randomart.json");
	const struct json *v;
	int		   n_val = 0;

	for (v = json_get(f, "valid")->first; v; v = v->next, n_val++) {
		const char	   *fp_hex = json_text(v, "fingerprint");
		const struct json  *row = json_get(v, "rows")->first;
		shyake_fingerprint *fp = NULL;
		char		    art[SHYAKE_RANDOMART_LEN + 1];
		char		    framed[SHYAKE_RANDOMART_FRAMED_LEN + 1];
		usize		    out_len = 0, r = 0;

		check_case(json_text(v, "name"));
		CHECK(shyake_fingerprint_from_hex(&fp, fp_hex,
						  strlen(fp_hex)) == SHYAKE_OK);
		CHECK(shyake_fingerprint_randomart(art, sizeof(art), &out_len,
						   fp) == SHYAKE_OK);
		CHECK(out_len == SHYAKE_RANDOMART_LEN);
		CHECK(shyake_fingerprint_randomart_framed(
			      framed, sizeof(framed), &out_len, fp) ==
		      SHYAKE_OK);
		CHECK(out_len == SHYAKE_RANDOMART_FRAMED_LEN);
		CHECK(memcmp(framed, "+---[ML-DSA-87]---+\n", 20) == 0);
		CHECK(memcmp(framed + 10 * 20, "+----[SHA256]-----+\n", 20) ==
		      0);

		for (; row; row = row->next, r++) {
			CHECK(r < SHYAKE_RANDOMART_HEIGHT);
			CHECK(strlen(row->text) == SHYAKE_RANDOMART_WIDTH);
			CHECK(memcmp(art + r * 18, row->text,
				     SHYAKE_RANDOMART_WIDTH) == 0);
			CHECK(art[r * 18 + SHYAKE_RANDOMART_WIDTH] == '\n');
			CHECK(framed[(r + 1) * 20] == '|');
			CHECK(memcmp(framed + (r + 1) * 20 + 1, row->text,
				     SHYAKE_RANDOMART_WIDTH) == 0);
			CHECK(framed[(r + 1) * 20 + 18] == '|');
			CHECK(framed[(r + 1) * 20 + 19] == '\n');
		}
		CHECK(r == SHYAKE_RANDOMART_HEIGHT);
		shyake_fingerprint_free(fp);
	}
	json_free(f);
	printf("randomart.json: valid=%d\n", n_val);
}

static void test_extra_negatives_and_api(const struct json *keys)
{
	static const u8		     seed[64] = { 1, 2, 3, 4 };
	u8			     buf[SHYAKE_BURN_MAX_LEN];
	shyake_burn		    *b = NULL;
	shyake_replacement	    *r = NULL;
	shyake_identity_key	    *id = NULL;
	shyake_recovery_key	    *rec = NULL, *rec2 = NULL;
	shyake_kem_key		    *kem = NULL;
	shyake_verified_endorsement *ve = NULL;
	shyake_endorsement	    *end = NULL;
	shyake_address		    *addr = NULL;
	shyake_fingerprint	    *fp = NULL;
	char			     phrase[SHYAKE_PHRASE_MAX + 1];
	usize			     plen = 0, blen = 0;

	check_case("not_printable_ascii in wire address");
	{
		shyake_identity_key *sid =
			load_identity_key(keys, "salmon_identity");
		u8	     mid[SHYAKE_MAIL_ID_LEN] = { 0 };
		shyake_burn *sb = NULL;

		CHECK(shyake_address_parse(&addr, "salmon@eee.coffee", 17) ==
		      SHYAKE_OK);
		fake_random_set(seed, 32);
		CHECK(shyake_burn_sign(&sb, sid, mid, sizeof(mid), addr,
				       1000) == SHYAKE_OK);
		CHECK(shyake_burn_encode(buf, sizeof(buf), &blen, sb) ==
		      SHYAKE_OK);
		buf[38] = ' ';
		check_reason(shyake_burn_decode(&b, buf, blen),
			     "not_printable_ascii");
		buf[38] = 0x7f;
		check_reason(shyake_burn_decode(&b, buf, blen),
			     "not_printable_ascii");
		buf[38] = 0x00;
		check_reason(shyake_burn_decode(&b, buf, blen),
			     "not_printable_ascii");
		shyake_burn_free(sb);
		shyake_address_free(addr);
		shyake_identity_key_free(sid);
		addr = NULL;
	}

	check_case("endorsement sign rejections and clock edge cases");
	{
		shyake_identity_key *sid =
			load_identity_key(keys, "salmon_identity");
		shyake_kem_public_key *kpk = load_kem_pk(keys, "salmon_kem_1");

		check_reason(shyake_endorsement_sign(&ve, sid, kpk, 100, 100),
			     "not_after_before_not_before");
		check_reason(shyake_endorsement_sign(&ve, sid, kpk, 101, 100),
			     "not_after_before_not_before");
		check_reason(shyake_endorsement_sign(
				     &ve, sid, kpk, 100,
				     100 + SHYAKE_ENDORSEMENT_MAX_VALIDITY + 1),
			     "validity_too_long");
		fake_random_set(seed, 32);
		CHECK(shyake_endorsement_sign(&ve, sid, kpk, 100, 500) ==
		      SHYAKE_OK);
		CHECK(shyake_verified_endorsement_valid_at(ve, 0) == 1);
		CHECK(shyake_verified_endorsement_valid_at(ve, 800) == 1);
		CHECK(shyake_verified_endorsement_valid_at(ve, 801) == 0);
		shyake_verified_endorsement_free(ve);
		ve = NULL;

		fake_random_set(seed, 32);
		CHECK(shyake_endorsement_sign(&ve, sid, kpk, UINT64_MAX - 500,
					      UINT64_MAX - 100) == SHYAKE_OK);
		CHECK(shyake_verified_endorsement_valid_at(ve, UINT64_MAX) ==
		      1);
		shyake_verified_endorsement_free(ve);
		ve = NULL;
		shyake_identity_key_free(sid);
		shyake_kem_public_key_free(kpk);
	}

	check_case("key generation lifecycle and secret wiping");
	fake_random_set(seed, 32);
	CHECK(shyake_identity_key_generate(&id) == SHYAKE_OK);
	fake_random_set(seed, 64);
	CHECK(shyake_kem_key_generate(&kem) == SHYAKE_OK);
	fake_random_set(seed, 32);
	CHECK(shyake_recovery_key_generate(&rec, phrase, sizeof(phrase),
					   &plen) == SHYAKE_OK);
	CHECK(plen == strlen(phrase));
	CHECK(shyake_recovery_key_from_phrase(&rec2, phrase, plen, 0) ==
	      SHYAKE_OK);
	CHECK(shyake_dsa_public_key_equal(shyake_recovery_key_public(rec),
					  shyake_recovery_key_public(rec2)) ==
	      1);
	shyake_wipe(phrase, sizeof(phrase));
	CHECK(phrase[0] == '\0');
	shyake_identity_key_free(id);
	shyake_recovery_key_free(rec);
	shyake_recovery_key_free(rec2);
	shyake_kem_key_free(kem);
	id = NULL;
	rec = NULL;
	rec2 = NULL;
	kem = NULL;

	{
		char small[16];

		memset(small, 'X', sizeof(small));
		fake_random_set(seed, 32);
		CHECK(shyake_recovery_key_generate(&rec2, small, sizeof(small),
						   &plen) == SHYAKE_ERR_BUFFER);
		CHECK(rec2 == NULL && small[0] == '\0' && small[15] == '\0');
	}
	fake_random_set(NULL, 0);
	CHECK(shyake_recovery_key_generate(&rec2, phrase, sizeof(phrase),
					   &plen) == SHYAKE_ERR_RANDOM);
	CHECK(rec2 == NULL);
	CHECK(shyake_identity_key_generate(&id) == SHYAKE_ERR_RANDOM &&
	      id == NULL);

	check_case("NULL, length, and buffer checks");
	CHECK(shyake_address_parse(NULL, "salmon@eee.coffee", 17) ==
	      SHYAKE_ERR_ARGUMENT);
	CHECK(shyake_address_parse(&addr, NULL, 5) == SHYAKE_ERR_ARGUMENT);
	CHECK(shyake_dsa_public_key_parse(NULL, seed, 32) ==
	      SHYAKE_ERR_ARGUMENT);
	{
		shyake_dsa_public_key *dpk = NULL;
		shyake_kem_public_key *kpk = NULL;

		check_reason(shyake_dsa_public_key_parse(&dpk, seed, 32),
			     "length");
		check_reason(shyake_kem_public_key_parse(&kpk, seed, 32),
			     "length");
		check_reason(shyake_fingerprint_from_bytes(&fp, seed, 31),
			     "length");
		check_reason(shyake_recovery_key_from_seed(&rec, seed, 31),
			     "length");
		check_reason(shyake_phrase_encode(phrase, sizeof(phrase), NULL,
						  seed, 31),
			     "length");
	}
	CHECK(shyake_endorsement_decode(&end, NULL, 1) == SHYAKE_ERR_ARGUMENT);
	CHECK(shyake_burn_decode(&b, NULL, 1) == SHYAKE_ERR_ARGUMENT);
	CHECK(shyake_replacement_decode(&r, NULL, 1) == SHYAKE_ERR_ARGUMENT);
	CHECK(shyake_base64url_encode(phrase, 2, &plen, seed, 3) ==
	      SHYAKE_ERR_BUFFER);
	CHECK(plen == 4);
	CHECK(shyake_hex_encode(phrase, 4, &plen, seed, 3) ==
	      SHYAKE_ERR_BUFFER);
	CHECK(plen == 6);
	shyake_address_free(NULL);
	shyake_host_free(NULL);
	shyake_dsa_public_key_free(NULL);
	shyake_kem_public_key_free(NULL);
	shyake_identity_key_free(NULL);
	shyake_recovery_key_free(NULL);
	shyake_kem_key_free(NULL);
	shyake_fingerprint_free(NULL);
	shyake_endorsement_free(NULL);
	shyake_verified_endorsement_free(NULL);
	shyake_burn_free(NULL);
	shyake_replacement_free(NULL);
	shyake_wipe(NULL, 0);
}

int main(int argc, char **argv)
{
	static const u8 one[1] = { 1 };
	struct json    *keys;

	if (argc != 3) {
		fprintf(stderr, "usage: %s <vector directory> <readme>\n",
			argv[0]);
		return 2;
	}
	fake_random_set(one, sizeof(one));
	CHECK(shyake_init() == SHYAKE_OK);
	CHECK(fake_random_used());
	CHECK(shyake_init() == SHYAKE_OK);

	test_reason_table(argv[2]);
	keys = json_load(argv[1], "keys.json");
	test_address(argv[1]);
	test_text_form(argv[1]);
	test_endorsement(argv[1], keys);
	test_burn(argv[1], keys);
	test_replacement(argv[1], keys);
	test_fingerprint(argv[1], keys);
	test_recovery_phrase(argv[1], keys);
	test_randomart(argv[1]);
	test_extra_negatives_and_api(keys);
	json_free(keys);
	return check_done("test_objects");
}
