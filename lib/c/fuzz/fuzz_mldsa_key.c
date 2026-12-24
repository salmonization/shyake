#include "fuzz.h"

/* FIPS 204: s1 and s2 follow rho, K, and tr, with 3 bits a coefficient. */
#define S_OFFSET 128
#define S_LEN	 (15 * 96)

static bool in_range(const u8 *s, usize len)
{
	usize i;
	u32   bits;

	for (i = 0; i < len; i += 3)
		for (bits = s[i] | (u32)s[i + 1] << 8 | (u32)s[i + 2] << 16;
		     bits != 0; bits >>= 3)
			if ((bits & 7) > 4)
				return false;
	return true;
}

/* Input: sk || pk. */
int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	static const u8 msg[] = "fuzz", ctx[] = "shyake/v1/envelope";
	const u8       *sk = data;
	const u8       *pk = data + SHY_MLDSA_SK_LEN;
	u8		sig[SHY_MLDSA_SIG_LEN];
	enum shy_err	err;

	if (len < SHY_MLDSA_SK_LEN + SHY_MLDSA_PK_LEN)
		return 0;
	err = shy_mldsa_check_pair(sk, pk);
	REQUIRE(err == SHY_OK || err == SHY_ERR_KEY || err == SHY_ERR_KEY_PAIR);
	if (err != SHY_ERR_KEY)
		REQUIRE(in_range(sk + S_OFFSET, S_LEN));
	if (err)
		return 0;
	REQUIRE(shy_mldsa_sign(sig, sk, ctx, sizeof(ctx) - 1, msg,
			       sizeof(msg)) == SHY_OK);
	REQUIRE(shy_mldsa_verify(sig, pk, ctx, sizeof(ctx) - 1, msg,
				 sizeof(msg)) == SHY_OK);
	return 0;
}
