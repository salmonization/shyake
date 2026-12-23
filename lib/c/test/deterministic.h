#ifndef TEST_DETERMINISTIC_H
#define TEST_DETERMINISTIC_H

#include "crypto.h"

/*
 * The deterministic operations that the vectors need (SPEC.md §19.1). Each
 * one runs the production function on random bytes from fake_random.h.
 */

/* ML-KEM-1024.KeyGen_internal(d, z), with seed = d || z. */
enum shy_err det_mlkem_keypair(u8 pk[SHY_MLKEM_PK_LEN], u8 sk[SHY_MLKEM_SK_LEN],
			       const u8 seed[64]);

/* ML-KEM-1024.Encaps_internal(pk, m). */
enum shy_err det_mlkem_encaps(u8 ct[SHY_MLKEM_CT_LEN], u8 ss[SHY_MLKEM_SS_LEN],
			      const u8 pk[SHY_MLKEM_PK_LEN], const u8 m[32]);

/* ML-DSA-87.Sign with rnd set to 32 zero bytes. */
enum shy_err det_mldsa_sign(u8	     sig[SHY_MLDSA_SIG_LEN],
			    const u8 sk[SHY_MLDSA_SK_LEN], const u8 *ctx,
			    usize ctx_len, const u8 *msg, usize msg_len);

#endif
