#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "json.h"

static void part(FILE *f, const u8 *buf, usize len)
{
	REQUIRE(fwrite(buf, 1, len, f) == len);
}

static FILE *open_seed(const char *dir, const char *target, const char *name)
{
	char  path[4096];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s/%s", dir, target, name);
	f = fopen(path, "wb");
	REQUIRE(f != NULL);
	return f;
}

static void write_seed(const char *dir, const char *target, const char *name,
		       const void *buf, usize len)
{
	FILE *f = open_seed(dir, target, name);

	if (len > 0)
		part(f, (const u8 *)buf, len);
	REQUIRE(fclose(f) == 0);
}

static void seed_text_list(const char *dir, const char *target,
			   const struct json *file, const char *list,
			   const char *field)
{
	const struct json *v;

	for (v = json_get(file, list)->first; v; v = v->next) {
		const char *s = json_text(v, field);

		write_seed(dir, target, json_text(v, "name"), s, strlen(s));
	}
}

static void seed_hex_list(const char *dir, const char *target,
			  const struct json *file, const char *list,
			  const char *field)
{
	const struct json *v;

	for (v = json_get(file, list)->first; v; v = v->next) {
		usize len = 0;
		u8   *buf = json_hex(v, field, &len);

		write_seed(dir, target, json_text(v, "name"), buf, len);
		free(buf);
	}
}

/* Writes valid vector seeds for each fuzz target. */
int main(int argc, char **argv)
{
	static const u8 text[] = "\4test a message";
	static const u8 zero[SHY_MLKEM_CT_LEN];
	u8		kem_pk[SHY_MLKEM_PK_LEN], kem_sk[SHY_MLKEM_SK_LEN];
	u8		dsa_pk[SHY_MLDSA_PK_LEN], dsa_sk[SHY_MLDSA_SK_LEN];
	u8		sig[SHY_MLDSA_SIG_LEN];
	FILE	       *f;
	struct json    *jf;

	REQUIRE(argc == 3);
	REQUIRE(shy_mlkem_keypair(kem_pk, kem_sk) == SHY_OK);
	REQUIRE(shy_mldsa_keypair(dsa_pk, dsa_sk) == SHY_OK);
	REQUIRE(shy_mldsa_sign(sig, dsa_sk, text + 1, 4, text + 5,
			       sizeof(text) - 5) == SHY_OK);

	f = open_seed(argv[1], "mldsa_verify", "valid");
	part(f, dsa_pk, sizeof(dsa_pk));
	part(f, sig, sizeof(sig));
	part(f, text, sizeof(text));
	REQUIRE(fclose(f) == 0);
	f = open_seed(argv[1], "mldsa_key", "valid");
	part(f, dsa_sk, sizeof(dsa_sk));
	part(f, dsa_pk, sizeof(dsa_pk));
	REQUIRE(fclose(f) == 0);
	write_seed(argv[1], "mlkem_decaps", "valid", zero, sizeof(zero));
	f = open_seed(argv[1], "mlkem_key", "valid");
	part(f, kem_sk, sizeof(kem_sk));
	part(f, kem_pk, sizeof(kem_pk));
	REQUIRE(fclose(f) == 0);

	jf = json_load(argv[2], "address.json");
	seed_text_list(argv[1], "address", jf, "valid", "input");
	seed_text_list(argv[1], "address", jf, "noncanonical", "input");
	seed_text_list(argv[1], "address", jf, "host_valid", "input");
	json_free(jf);

	jf = json_load(argv[2], "text_form.json");
	seed_text_list(argv[1], "textform", jf, "base64url_valid", "text");
	seed_text_list(argv[1], "textform", jf, "hex_valid", "text");
	json_free(jf);

	jf = json_load(argv[2], "endorsement.json");
	seed_hex_list(argv[1], "endorsement", jf, "valid", "encoded");
	json_free(jf);

	jf = json_load(argv[2], "burn.json");
	seed_hex_list(argv[1], "burn", jf, "valid", "encoded");
	json_free(jf);

	jf = json_load(argv[2], "replacement.json");
	seed_hex_list(argv[1], "replacement", jf, "valid", "encoded");
	json_free(jf);

	jf = json_load(argv[2], "recovery_phrase.json");
	seed_text_list(argv[1], "phrase", jf, "valid", "phrase");
	seed_text_list(argv[1], "phrase", jf, "abbreviated", "phrase");
	json_free(jf);

	jf = json_load(argv[2], "fingerprint.json");
	seed_text_list(argv[1], "uri", jf, "valid", "verification_uri");
	json_free(jf);
	return 0;
}
