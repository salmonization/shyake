#include <stdio.h>

#include "fuzz.h"

static void part(FILE *f, const u8 *buf, usize len)
{
	REQUIRE(fwrite(buf, 1, len, f) == len);
}

static FILE *seed(const char *dir, const char *target)
{
	char  path[4096];
	FILE *f;

	snprintf(path, sizeof(path), "%s/%s/valid", dir, target);
	f = fopen(path, "wb");
	REQUIRE(f != NULL);
	return f;
}

/* Writes one valid input for each fuzz target. */
int main(int argc, char **argv)
{
	static const u8 text[] = "\4test a message";
	static const u8 zero[SHY_MLKEM_CT_LEN];
	u8		kem_pk[SHY_MLKEM_PK_LEN], kem_sk[SHY_MLKEM_SK_LEN];
	u8		dsa_pk[SHY_MLDSA_PK_LEN], dsa_sk[SHY_MLDSA_SK_LEN];
	u8		sig[SHY_MLDSA_SIG_LEN];
	FILE	       *f;

	REQUIRE(argc == 2);
	REQUIRE(shy_mlkem_keypair(kem_pk, kem_sk) == SHY_OK);
	REQUIRE(shy_mldsa_keypair(dsa_pk, dsa_sk) == SHY_OK);
	REQUIRE(shy_mldsa_sign(sig, dsa_sk, text + 1, 4, text + 5,
			       sizeof(text) - 5) == SHY_OK);

	f = seed(argv[1], "mldsa_verify");
	part(f, dsa_pk, sizeof(dsa_pk));
	part(f, sig, sizeof(sig));
	part(f, text, sizeof(text));
	REQUIRE(fclose(f) == 0);
	f = seed(argv[1], "mldsa_key");
	part(f, dsa_sk, sizeof(dsa_sk));
	part(f, dsa_pk, sizeof(dsa_pk));
	REQUIRE(fclose(f) == 0);
	f = seed(argv[1], "mlkem_decaps");
	part(f, zero, sizeof(zero));
	REQUIRE(fclose(f) == 0);
	f = seed(argv[1], "mlkem_key");
	part(f, kem_sk, sizeof(kem_sk));
	part(f, kem_pk, sizeof(kem_pk));
	REQUIRE(fclose(f) == 0);
	return 0;
}
