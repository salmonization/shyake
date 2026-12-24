#include <stdio.h>
#include <string.h>

#include "check.h"
#include "crypto.h"
#include "fake_random.h"
#include "json.h"

static const u8 ctx[] = "shyake/v1/request";

#define CTX ctx, sizeof(ctx) - 1

/* Output starts as 0xff, so that a zero is one that the library wrote. */
#define DIRTY(buf) memset(buf, 0xff, sizeof(buf))

/* That the first len bytes are zero, and that no byte after them changed. */
static bool is_wiped(const u8 *buf, usize size, usize len)
{
	usize i;

	for (i = 0; i < size; i++)
		if (buf[i] != (i < len ? 0 : 0xff))
			return false;
	return true;
}

#define WIPED(buf) is_wiped(buf, sizeof(buf), sizeof(buf))

/* Every operation that takes random bytes gets one byte too few. */
static void operations(const u8 *kem_pk, const u8 *kem_sk, const u8 *dsa_sk)
{
	static const u8 bytes[64] = { 1 };
	u8		kpk[SHY_MLKEM_PK_LEN], ksk[SHY_MLKEM_SK_LEN];
	u8		ct[SHY_MLKEM_CT_LEN], ss[SHY_MLKEM_SS_LEN];
	u8		dpk[SHY_MLDSA_PK_LEN], dsk[SHY_MLDSA_SK_LEN];
	u8		sig[SHY_MLDSA_SIG_LEN];

	check_case("ml-kem keypair");
	DIRTY(kpk);
	DIRTY(ksk);
	fake_random_set(bytes, 63);
	CHECK_ERR(shy_mlkem_keypair(kpk, ksk), SHY_ERR_RANDOM);
	CHECK(WIPED(kpk) && WIPED(ksk));
	fake_random_set(bytes, 64);
	CHECK_OK(shy_mlkem_keypair(kpk, ksk));
	CHECK(fake_random_used());

	check_case("ml-kem encaps");
	DIRTY(ct);
	DIRTY(ss);
	fake_random_set(bytes, 31);
	CHECK_ERR(shy_mlkem_encaps(ct, ss, kem_pk), SHY_ERR_RANDOM);
	CHECK(WIPED(ct) && WIPED(ss));
	fake_random_set(bytes, 32);
	CHECK_OK(shy_mlkem_encaps(ct, ss, kem_pk));
	CHECK(fake_random_used());

	check_case("ml-kem check pair");
	fake_random_set(bytes, 31);
	CHECK_ERR(shy_mlkem_check_pair(kem_sk, kem_pk), SHY_ERR_RANDOM);
	fake_random_set(bytes, 32);
	CHECK_OK(shy_mlkem_check_pair(kem_sk, kem_pk));
	/* Another ek is refused before the trial encapsulation. */
	memcpy(kpk, kem_pk, sizeof(kpk));
	kpk[sizeof(kpk) - 1] ^= 1;
	fake_random_set(NULL, 0);
	CHECK_ERR(shy_mlkem_check_pair(kem_sk, kpk), SHY_ERR_KEY_PAIR);

	check_case("ml-dsa keypair");
	DIRTY(dpk);
	DIRTY(dsk);
	fake_random_set(bytes, 31);
	CHECK_ERR(shy_mldsa_keypair(dpk, dsk), SHY_ERR_RANDOM);
	CHECK(WIPED(dpk) && WIPED(dsk));
	fake_random_set(bytes, 32);
	CHECK_OK(shy_mldsa_keypair(dpk, dsk));
	CHECK(fake_random_used());

	check_case("ml-dsa sign");
	DIRTY(sig);
	fake_random_set(bytes, 31);
	CHECK_ERR(shy_mldsa_sign(sig, dsa_sk, CTX, bytes, 1), SHY_ERR_RANDOM);
	CHECK(WIPED(sig));
	fake_random_set(bytes, 32);
	CHECK_OK(shy_mldsa_sign(sig, dsa_sk, CTX, bytes, 1));
	CHECK(fake_random_used());
}

/* An operation that fails, and the length of its output at buf. */
#define REFUSED(call, len)                                \
	do {                                              \
		DIRTY(buf);                               \
		CHECK_ERR(call, SHY_ERR_RANDOM);          \
		CHECK(is_wiped(buf, sizeof(buf), (len))); \
	} while (0)

/* libsodium starts only once it can have random bytes, and then once. */
static void sodium_start(void)
{
	static const u8 one[1], key[32], nonce[12], in[48];
	u8		buf[80];

	check_case("libsodium without random bytes");
	fake_random_set(NULL, 0);
	REFUSED(shy_sha256(buf, NULL, 0), 32);
	REFUSED(shy_hmac_sha256(buf, key, 32, NULL, 0), 32);
	REFUSED(shy_hkdf_extract(buf, NULL, 0, key, 32), 32);
	REFUSED(shy_hkdf_expand(buf, 48, key, NULL, 0), 48);
	REFUSED(shy_hkdf(buf, 48, NULL, 0, key, 32, NULL, 0), 48);
	REFUSED(shy_scrypt(buf, 48, NULL, 0, NULL, 0, 16, 1, 1), 48);
	REFUSED(shy_aead_seal(buf, key, nonce, NULL, 0, in, 48), 64);
	REFUSED(shy_aead_open(buf, key, nonce, NULL, 0, in, 48), 32);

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
