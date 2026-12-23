#include "deterministic.h"
#include "fuzz.h"

/*
 * Input: the difference between a ciphertext and the valid one for a fixed
 * key. Every ciphertext has an input, and only zero gives the sent secret.
 */
int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	static const u8 seed[64], m[32];
	static u8	pk[SHY_MLKEM_PK_LEN], sk[SHY_MLKEM_SK_LEN];
	static u8	valid[SHY_MLKEM_CT_LEN], sent[SHY_MLKEM_SS_LEN];
	static bool	ready;
	u8		ct[SHY_MLKEM_CT_LEN], ss[SHY_MLKEM_SS_LEN];
	usize		i;

	if (!ready) {
		REQUIRE(det_mlkem_keypair(pk, sk, seed) == SHY_OK);
		REQUIRE(det_mlkem_encaps(valid, sent, pk, m) == SHY_OK);
		ready = true;
	}
	if (len < sizeof(ct))
		return 0;
	for (i = 0; i < sizeof(ct); i++)
		ct[i] = valid[i] ^ data[i];
	REQUIRE(shy_mlkem_decaps(ss, ct, sk) == SHY_OK);
	REQUIRE(shy_equal(ss, sent, sizeof(ss)) ==
		shy_equal(ct, valid, sizeof(ct)));
	return 0;
}
