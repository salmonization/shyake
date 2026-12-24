#define MLD_CONFIG_FILE "mldsa_config.h"
#include "../third_party/mldsa-native/mldsa/mldsa_native.c"
#include "../third_party/mldsa-native/mldsa/mldsa_native.h"

#include "crypto.h"

_Static_assert(SHY_MLDSA_PK_LEN == MLDSA87_PUBLICKEYBYTES, "pk");
_Static_assert(SHY_MLDSA_SK_LEN == MLDSA87_SECRETKEYBYTES, "sk");
_Static_assert(SHY_MLDSA_SIG_LEN == MLDSA87_BYTES, "sig");
_Static_assert(SHY_MLDSA_SEED_LEN == MLDSA_SEEDBYTES, "seed");

static enum shy_err map(int ret)
{
	switch (ret) {
	case 0:
		return SHY_OK;
	case MLD_ERR_RNG_FAIL:
		return SHY_ERR_RANDOM;
	case MLD_ERR_INVALID_ARG:
		return SHY_ERR_ARGUMENT;
	case MLD_ERR_INVALID_KEY:
		return SHY_ERR_KEY;
	case MLD_ERR_INVALID_SIGNATURE:
		return SHY_ERR_SIGNATURE;
	case MLD_ERR_OUT_OF_MEMORY:
		return SHY_ERR_MEMORY;
	default:
		return SHY_ERR_INTERNAL;
	}
}

static enum shy_err key_pair(enum shy_err err, u8 pk[SHY_MLDSA_PK_LEN],
			     u8 sk[SHY_MLDSA_SK_LEN])
{
	if (err) {
		shy_wipe(pk, SHY_MLDSA_PK_LEN);
		shy_wipe(sk, SHY_MLDSA_SK_LEN);
	}
	return err;
}

/* SPEC.md §5.3 forbids an empty context, which FIPS 204 allows. */
static bool ctx_ok(usize ctx_len)
{
	return ctx_len >= 1 && ctx_len <= SHY_MLDSA_CTX_MAX;
}

enum shy_err shy_mldsa_keypair(u8 pk[SHY_MLDSA_PK_LEN], u8 sk[SHY_MLDSA_SK_LEN])
{
	return key_pair(map(shy_mldsa87_keypair(pk, sk)), pk, sk);
}

enum shy_err shy_mldsa_keypair_from_seed(u8	  pk[SHY_MLDSA_PK_LEN],
					 u8	  sk[SHY_MLDSA_SK_LEN],
					 const u8 seed[SHY_MLDSA_SEED_LEN])
{
	return key_pair(map(shy_mldsa87_keypair_internal(pk, sk, seed)), pk,
			sk);
}

enum shy_err shy_mldsa_sign(u8	     sig[SHY_MLDSA_SIG_LEN],
			    const u8 sk[SHY_MLDSA_SK_LEN], const u8 *ctx,
			    usize ctx_len, const u8 *msg, usize msg_len)
{
	enum shy_err err;

	if (!ctx_ok(ctx_len))
		return SHY_ERR_ARGUMENT;
	err = map(shy_mldsa87_signature(sig, msg, msg_len, ctx, ctx_len, sk));
	if (err)
		shy_wipe(sig, SHY_MLDSA_SIG_LEN);
	return err;
}

enum shy_err shy_mldsa_verify(const u8 sig[SHY_MLDSA_SIG_LEN],
			      const u8 pk[SHY_MLDSA_PK_LEN], const u8 *ctx,
			      usize ctx_len, const u8 *msg, usize msg_len)
{
	if (!ctx_ok(ctx_len))
		return SHY_ERR_ARGUMENT;
	return map(shy_mldsa87_verify(sig, msg, msg_len, ctx, ctx_len, pk));
}

enum shy_err shy_mldsa_check_pair(const u8 sk[SHY_MLDSA_SK_LEN],
				  const u8 pk[SHY_MLDSA_PK_LEN])
{
	u8	     derived[SHY_MLDSA_PK_LEN];
	enum shy_err err;

	/*
	 * pk_from_sk checks the ranges of s1 and s2 and recomputes t0 and tr.
	 * Only s1 and s2 have encodings that FIPS 204 decodes to a value and
	 * does not encode again, so sk is canonical (SPEC.md §14.3 step 2).
	 */
	err = map(shy_mldsa87_pk_from_sk(derived, sk));
	if (err)
		return err;
	return shy_equal(derived, pk, sizeof(derived)) ? SHY_OK :
							 SHY_ERR_KEY_PAIR;
}
