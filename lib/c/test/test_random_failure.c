#include <stdio.h>

#include "check.h"
#include "crypto.h"
#include "fake_random.h"
#include "json.h"

static bool is_zero(const u8 *buf, usize len)
{
	usize i;

	for (i = 0; i < len; i++)
		if (buf[i] != 0)
			return false;
	return true;
}

/*
 * Every operation that takes random bytes gets one byte too few. The outputs
 * start at zero, so a failed operation leaves them zero.
 */
static void operations(const u8 *kem_pk, const u8 *kem_sk, const u8 *dsa_sk)
{
	static const u8 bytes[64] = { 1 };
	u8 kpk[SHY_MLKEM_PK_LEN] = { 0 }, ksk[SHY_MLKEM_SK_LEN] = { 0 };
	u8 ct[SHY_MLKEM_CT_LEN] = { 0 }, ss[SHY_MLKEM_SS_LEN] = { 0 };
	u8 dpk[SHY_MLDSA_PK_LEN] = { 0 }, dsk[SHY_MLDSA_SK_LEN] = { 0 };
	u8 sig[SHY_MLDSA_SIG_LEN] = { 0 };

	check_case("ml-kem keypair");
	fake_random_set(bytes, 63);
	CHECK_ERR(shy_mlkem_keypair(kpk, ksk), SHY_ERR_RANDOM);
	CHECK(is_zero(kpk, sizeof(kpk)) && is_zero(ksk, sizeof(ksk)));
	fake_random_set(bytes, 64);
	CHECK_OK(shy_mlkem_keypair(kpk, ksk));
	CHECK(fake_random_used());

	check_case("ml-kem encaps");
	fake_random_set(bytes, 31);
	CHECK_ERR(shy_mlkem_encaps(ct, ss, kem_pk), SHY_ERR_RANDOM);
	CHECK(is_zero(ct, sizeof(ct)) && is_zero(ss, sizeof(ss)));
	fake_random_set(bytes, 32);
	CHECK_OK(shy_mlkem_encaps(ct, ss, kem_pk));
	CHECK(fake_random_used());

	check_case("ml-kem check pair");
	fake_random_set(bytes, 31);
	CHECK_ERR(shy_mlkem_check_pair(kem_sk, kem_pk), SHY_ERR_RANDOM);
	fake_random_set(bytes, 32);
	CHECK_OK(shy_mlkem_check_pair(kem_sk, kem_pk));
	/* Another ek is refused before the trial encapsulation. */
	fake_random_set(NULL, 0);
	CHECK_ERR(shy_mlkem_check_pair(kem_sk, kpk), SHY_ERR_KEY_PAIR);

	check_case("ml-dsa keypair");
	fake_random_set(bytes, 31);
	CHECK_ERR(shy_mldsa_keypair(dpk, dsk), SHY_ERR_RANDOM);
	CHECK(is_zero(dpk, sizeof(dpk)) && is_zero(dsk, sizeof(dsk)));
	fake_random_set(bytes, 32);
	CHECK_OK(shy_mldsa_keypair(dpk, dsk));
	CHECK(fake_random_used());

	check_case("ml-dsa sign");
	fake_random_set(bytes, 31);
	CHECK_ERR(shy_mldsa_sign(sig, dsa_sk, NULL, 0, bytes, 1),
		  SHY_ERR_RANDOM);
	CHECK(is_zero(sig, sizeof(sig)));
	fake_random_set(bytes, 32);
	CHECK_OK(shy_mldsa_sign(sig, dsa_sk, NULL, 0, bytes, 1));
	CHECK(fake_random_used());
}

/* libsodium starts only once it can have random bytes, and then once. */
static void sodium_start(void)
{
	static const u8 one[1];
	u8		buf[48] = { 0 }, key[32] = { 0 }, nonce[12] = { 0 };

	check_case("libsodium without random bytes");
	fake_random_set(NULL, 0);
	CHECK_ERR(shy_sha256(buf, NULL, 0), SHY_ERR_RANDOM);
	CHECK_ERR(shy_hmac_sha256(buf, key, 32, NULL, 0), SHY_ERR_RANDOM);
	CHECK_ERR(shy_hkdf_extract(buf, NULL, 0, key, 32), SHY_ERR_RANDOM);
	CHECK_ERR(shy_hkdf_expand(buf, 48, key, NULL, 0), SHY_ERR_RANDOM);
	CHECK_ERR(shy_hkdf(buf, 48, NULL, 0, key, 32, NULL, 0), SHY_ERR_RANDOM);
	CHECK_ERR(shy_scrypt(buf, 48, NULL, 0, NULL, 0, 16, 1, 1),
		  SHY_ERR_RANDOM);
	CHECK_ERR(shy_aead_seal(buf, key, nonce, NULL, 0, key, 32),
		  SHY_ERR_RANDOM);
	CHECK_ERR(shy_aead_open(buf, key, nonce, NULL, 0, key, 32),
		  SHY_ERR_RANDOM);
	CHECK(is_zero(buf, sizeof(buf)));

	check_case("libsodium with random bytes");
	fake_random_set(one, sizeof(one));
	CHECK_OK(shy_sha256(buf, NULL, 0));
	CHECK(fake_random_used());
	CHECK_OK(shy_sha256(buf, NULL, 0));
	CHECK(fake_random_used());
}

int main(int argc, char **argv)
{
	u8	     kem_pk[SHY_MLKEM_PK_LEN], kem_sk[SHY_MLKEM_SK_LEN];
	u8	     dsa_sk[SHY_MLDSA_SK_LEN];
	struct json *keys;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <vector directory>\n", argv[0]);
		return 2;
	}
	keys = json_load(argv[1], "keys.json");
	json_bytes(json_get(keys, "ml_kem_1024")->first, "public_key", kem_pk,
		   sizeof(kem_pk));
	json_bytes(json_get(keys, "ml_kem_1024")->first, "secret_key", kem_sk,
		   sizeof(kem_sk));
	json_bytes(json_get(keys, "ml_dsa_87")->first, "secret_key", dsa_sk,
		   sizeof(dsa_sk));
	json_free(keys);

	operations(kem_pk, kem_sk, dsa_sk);
	sodium_start();
	return check_done("test_random_failure");
}
