#include "deterministic.h"
#include "fake_random.h"

static enum shy_err used(enum shy_err err)
{
	if (!err && !fake_random_used())
		return SHY_ERR_INTERNAL;
	return err;
}

enum shy_err det_mlkem_keypair(u8 pk[SHY_MLKEM_PK_LEN], u8 sk[SHY_MLKEM_SK_LEN],
			       const u8 seed[64])
{
	fake_random_set(seed, 64);
	return used(shy_mlkem_keypair(pk, sk));
}

enum shy_err det_mlkem_encaps(u8 ct[SHY_MLKEM_CT_LEN], u8 ss[SHY_MLKEM_SS_LEN],
			      const u8 pk[SHY_MLKEM_PK_LEN], const u8 m[32])
{
	fake_random_set(m, 32);
	return used(shy_mlkem_encaps(ct, ss, pk));
}

enum shy_err det_mldsa_sign(u8	     sig[SHY_MLDSA_SIG_LEN],
			    const u8 sk[SHY_MLDSA_SK_LEN], const u8 *ctx,
			    usize ctx_len, const u8 *msg, usize msg_len)
{
	static const u8 rnd[32];

	fake_random_set(rnd, sizeof(rnd));
	return used(shy_mldsa_sign(sig, sk, ctx, ctx_len, msg, msg_len));
}
