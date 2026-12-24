#include "fuzz.h"

/* FIPS 203: dk_PKE and ek start with 4 polynomials of ByteEncode12. */
#define VECTOR_LEN 1536

static bool below_q(const u8 *v)
{
	usize i;

	for (i = 0; i < VECTOR_LEN; i += 3)
		if ((v[i] | (v[i + 1] & 0xf) << 8) >= 3329 ||
		    (v[i + 1] >> 4 | v[i + 2] << 4) >= 3329)
			return false;
	return true;
}

/* Input: sk || pk. The bytes of pk are a ciphertext too, of the same length. */
_Static_assert(SHY_MLKEM_PK_LEN == SHY_MLKEM_CT_LEN, "ct");

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const u8    *sk = data;
	const u8    *pk = data + SHY_MLKEM_SK_LEN;
	u8	     ss[SHY_MLKEM_SS_LEN];
	bool	     canonical;
	enum shy_err err;

	if (len < SHY_MLKEM_SK_LEN + SHY_MLKEM_PK_LEN)
		return 0;
	err = shy_mlkem_check_pk(pk);
	REQUIRE(err == (below_q(pk) ? SHY_OK : SHY_ERR_KEY));

	err = shy_mlkem_decaps(ss, pk, sk);
	REQUIRE(err == SHY_OK || err == SHY_ERR_KEY);

	canonical = below_q(sk) && below_q(sk + VECTOR_LEN);
	err = shy_mlkem_check_sk(sk);
	REQUIRE(err == SHY_OK || err == SHY_ERR_KEY);
	REQUIRE(canonical || err == SHY_ERR_KEY);
	if (err) {
		REQUIRE(shy_mlkem_check_pair(sk, pk) == SHY_ERR_KEY);
		return 0;
	}
	err = shy_mlkem_check_pair(sk, pk);
	REQUIRE(err == SHY_OK || err == SHY_ERR_KEY_PAIR);
	if (!shy_equal(sk + VECTOR_LEN, pk, SHY_MLKEM_PK_LEN))
		REQUIRE(err == SHY_ERR_KEY_PAIR);
	return 0;
}
