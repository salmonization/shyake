#define MLK_CONFIG_FILE "mlkem_config.h"
#include "../third_party/mlkem-native/mlkem/mlkem_native.c"
#include "../third_party/mlkem-native/mlkem/mlkem_native.h"

#include "crypto.h"

_Static_assert(SHY_MLKEM_PK_LEN == MLKEM1024_PUBLICKEYBYTES, "pk");
_Static_assert(SHY_MLKEM_SK_LEN == MLKEM1024_SECRETKEYBYTES, "sk");
_Static_assert(SHY_MLKEM_CT_LEN == MLKEM1024_CIPHERTEXTBYTES, "ct");
_Static_assert(SHY_MLKEM_SS_LEN == MLKEM_BYTES, "ss");

/* FIPS 203: dk = dk_PKE || ek || H(ek) || z, and dk_PKE has 384 * k bytes. */
#define EK_OFFSET (384 * 4)

static enum shy_err map(int ret)
{
	switch (ret) {
	case 0:
		return SHY_OK;
	case MLK_ERR_RNG_FAIL:
		return SHY_ERR_RANDOM;
	case MLK_ERR_INVALID_PK:
	case MLK_ERR_INVALID_SK:
		return SHY_ERR_KEY;
	case MLK_ERR_OUT_OF_MEMORY:
		return SHY_ERR_MEMORY;
	default:
		return SHY_ERR_INTERNAL;
	}
}

enum shy_err shy_mlkem_keypair(u8 pk[SHY_MLKEM_PK_LEN], u8 sk[SHY_MLKEM_SK_LEN])
{
	enum shy_err err = map(shy_mlkem1024_keypair(pk, sk));

	if (err) {
		shy_wipe(pk, SHY_MLKEM_PK_LEN);
		shy_wipe(sk, SHY_MLKEM_SK_LEN);
	}
	return err;
}

enum shy_err shy_mlkem_encaps(u8 ct[SHY_MLKEM_CT_LEN], u8 ss[SHY_MLKEM_SS_LEN],
			      const u8 pk[SHY_MLKEM_PK_LEN])
{
	enum shy_err err = map(shy_mlkem1024_enc(ct, ss, pk));

	if (err) {
		shy_wipe(ct, SHY_MLKEM_CT_LEN);
		shy_wipe(ss, SHY_MLKEM_SS_LEN);
	}
	return err;
}

enum shy_err shy_mlkem_decaps(u8       ss[SHY_MLKEM_SS_LEN],
			      const u8 ct[SHY_MLKEM_CT_LEN],
			      const u8 sk[SHY_MLKEM_SK_LEN])
{
	enum shy_err err = map(shy_mlkem1024_dec(ss, ct, sk));

	if (err)
		shy_wipe(ss, SHY_MLKEM_SS_LEN);
	return err;
}

enum shy_err shy_mlkem_check_pk(const u8 pk[SHY_MLKEM_PK_LEN])
{
	return map(shy_mlkem1024_check_pk(pk));
}

enum shy_err shy_mlkem_check_sk(const u8 sk[SHY_MLKEM_SK_LEN])
{
	int ret;

	/*
	 * dk_PKE and the t of ek have one encoding, ByteEncode12 of k
	 * polynomials (FIPS 203, Algorithms 13 and 14), and check_pk reads
	 * only those bytes. So it checks dk_PKE too, in constant time.
	 */
	ret = shy_mlkem1024_check_pk(sk);
	if (ret == 0)
		ret = shy_mlkem1024_check_pk(sk + EK_OFFSET);
	if (ret == 0)
		ret = shy_mlkem1024_check_sk(sk);
	return map(ret);
}

enum shy_err shy_mlkem_check_pair(const u8 sk[SHY_MLKEM_SK_LEN],
				  const u8 pk[SHY_MLKEM_PK_LEN])
{
	u8	     ct[SHY_MLKEM_CT_LEN];
	u8	     sent[SHY_MLKEM_SS_LEN];
	u8	     received[SHY_MLKEM_SS_LEN];
	enum shy_err err;

	err = shy_mlkem_check_sk(sk);
	if (err)
		return err;
	if (!shy_equal(sk + EK_OFFSET, pk, SHY_MLKEM_PK_LEN))
		return SHY_ERR_KEY_PAIR;

	err = shy_mlkem_encaps(ct, sent, pk);
	if (err)
		return err;
	err = shy_mlkem_decaps(received, ct, sk);
	if (!err && !shy_equal(sent, received, sizeof(sent)))
		err = SHY_ERR_KEY_PAIR;
	shy_wipe(sent, sizeof(sent));
	shy_wipe(received, sizeof(received));
	return err;
}
