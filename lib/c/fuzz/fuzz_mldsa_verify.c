#include "fuzz.h"

/* Input: pk || sig || ctx_len || ctx || msg. */
int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const u8    *pk = data;
	const u8    *sig = pk + SHY_MLDSA_PK_LEN;
	const u8    *ctx = sig + SHY_MLDSA_SIG_LEN + 1;
	const usize  fixed = SHY_MLDSA_PK_LEN + SHY_MLDSA_SIG_LEN + 1;
	usize	     ctx_len;
	enum shy_err err;

	if (len < fixed)
		return 0;
	ctx_len = ctx[-1];
	if (len - fixed < ctx_len)
		return 0;
	err = shy_mldsa_verify(sig, pk, ctx, ctx_len, ctx + ctx_len,
			       len - fixed - ctx_len);
	if (ctx_len == 0)
		REQUIRE(err == SHY_ERR_ARGUMENT);
	else
		REQUIRE(err == SHY_OK || err == SHY_ERR_SIGNATURE);
	return 0;
}
