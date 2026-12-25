#ifndef SHY_CRYPTO_H
#define SHY_CRYPTO_H

#include <stdbool.h>

#include "error.h"
#include "types.h"

/*
 * The algorithms of SPEC.md §3.5. A buffer without a length parameter has
 * the size that the constant in its type names. Buffers of one call do not
 * overlap, except pt and ct of the AEAD, which may be the same. A pointer may
 * be NULL when its length is 0. SHY_ERR_ARGUMENT leaves the outputs as they
 * were, because the lengths may be wrong. After any other error they are zero.
 */

#define SHY_MLKEM_PK_LEN 1568
#define SHY_MLKEM_SK_LEN 3168
#define SHY_MLKEM_CT_LEN 1568
#define SHY_MLKEM_SS_LEN 32

#define SHY_MLDSA_PK_LEN   2592
#define SHY_MLDSA_SK_LEN   4896
#define SHY_MLDSA_SIG_LEN  4627
#define SHY_MLDSA_SEED_LEN 32
#define SHY_MLDSA_CTX_MAX  255

#define SHY_AEAD_KEY_LEN   32
#define SHY_AEAD_NONCE_LEN 12
#define SHY_AEAD_TAG_LEN   16

#define SHY_SHA256_LEN 32
#define SHY_HKDF_MAX   (255 * SHY_SHA256_LEN)

/*
 * Starts libsodium, for which it takes one random byte. Every function that
 * needs libsodium calls it. Once it has succeeded it does nothing, and takes
 * no lock.
 */
enum shy_err shy_init(void);

/* ML-KEM-1024.KeyGen with random d and z (FIPS 203, SPEC.md §5.1). */
enum shy_err shy_mlkem_keypair(u8 pk[SHY_MLKEM_PK_LEN],
			       u8 sk[SHY_MLKEM_SK_LEN]);

/* ML-KEM-1024.Encaps with a random m, after shy_mlkem_check_pk (§5.4). */
enum shy_err shy_mlkem_encaps(u8 ct[SHY_MLKEM_CT_LEN], u8 ss[SHY_MLKEM_SS_LEN],
			      const u8 pk[SHY_MLKEM_PK_LEN]);

/*
 * ML-KEM-1024.Decaps, after the FIPS 203 hash check (§5.4). A ciphertext made
 * for another key gives SHY_OK and an unrelated secret.
 */
enum shy_err shy_mlkem_decaps(u8       ss[SHY_MLKEM_SS_LEN],
			      const u8 ct[SHY_MLKEM_CT_LEN],
			      const u8 sk[SHY_MLKEM_SK_LEN]);

/* The modulus check of FIPS 203, Section 7.2 (SPEC.md §6.4). */
enum shy_err shy_mlkem_check_pk(const u8 pk[SHY_MLKEM_PK_LEN]);

/*
 * The hash check of FIPS 203, Section 7.3, and the canonical encoding that
 * SPEC.md §14.3 step 2 asks for.
 */
enum shy_err shy_mlkem_check_sk(const u8 sk[SHY_MLKEM_SK_LEN]);

/* shy_mlkem_check_sk, and that sk belongs to pk (SPEC.md §14.3 step 2). */
enum shy_err shy_mlkem_check_pair(const u8 sk[SHY_MLKEM_SK_LEN],
				  const u8 pk[SHY_MLKEM_PK_LEN]);

/* ML-DSA-87.KeyGen with a random seed (FIPS 204, SPEC.md §5.1). */
enum shy_err shy_mldsa_keypair(u8 pk[SHY_MLDSA_PK_LEN],
			       u8 sk[SHY_MLDSA_SK_LEN]);

/* ML-DSA-87.KeyGen_internal(seed), for the recovery key (SPEC.md §5.8). */
enum shy_err shy_mldsa_keypair_from_seed(u8	  pk[SHY_MLDSA_PK_LEN],
					 u8	  sk[SHY_MLDSA_SK_LEN],
					 const u8 seed[SHY_MLDSA_SEED_LEN]);

/*
 * Hedged ML-DSA-87.Sign in pure mode (SPEC.md §5.2, §5.6). The context has 1
 * to SHY_MLDSA_CTX_MAX bytes: §5.3 forbids an empty one.
 */
enum shy_err shy_mldsa_sign(u8	     sig[SHY_MLDSA_SIG_LEN],
			    const u8 sk[SHY_MLDSA_SK_LEN], const u8 *ctx,
			    usize ctx_len, const u8 *msg, usize msg_len);

/* ML-DSA-87.Verify in pure mode, with a context as for signing (§5.6). */
enum shy_err shy_mldsa_verify(const u8 sig[SHY_MLDSA_SIG_LEN],
			      const u8 pk[SHY_MLDSA_PK_LEN], const u8 *ctx,
			      usize ctx_len, const u8 *msg, usize msg_len);

/* That sk is canonical and belongs to pk (SPEC.md §14.3 step 2). */
enum shy_err shy_mldsa_check_pair(const u8 sk[SHY_MLDSA_SK_LEN],
				  const u8 pk[SHY_MLDSA_PK_LEN]);

/*
 * ChaCha20-Poly1305 of RFC 8439. ct has pt_len + SHY_AEAD_TAG_LEN bytes, the
 * tag last (SPEC.md §5.5).
 */
enum shy_err shy_aead_seal(u8 *ct, const u8 key[SHY_AEAD_KEY_LEN],
			   const u8 nonce[SHY_AEAD_NONCE_LEN], const u8 *aad,
			   usize aad_len, const u8 *pt, usize pt_len);

/*
 * The inverse of shy_aead_seal. pt has ct_len - SHY_AEAD_TAG_LEN bytes, and a
 * ct shorter than the tag gives SHY_ERR_DECRYPT.
 */
enum shy_err shy_aead_open(u8 *pt, const u8 key[SHY_AEAD_KEY_LEN],
			   const u8 nonce[SHY_AEAD_NONCE_LEN], const u8 *aad,
			   usize aad_len, const u8 *ct, usize ct_len);

/* SHA-256 of FIPS 180-4 (SPEC.md §5.7). */
enum shy_err shy_sha256(u8 hash[SHY_SHA256_LEN], const u8 *data, usize len);

/* HMAC-SHA-256 of RFC 2104. */
enum shy_err shy_hmac_sha256(u8 mac[SHY_SHA256_LEN], const u8 *key,
			     usize key_len, const u8 *data, usize len);

/* HKDF-Extract of RFC 5869. */
enum shy_err shy_hkdf_extract(u8 prk[SHY_SHA256_LEN], const u8 *salt,
			      usize salt_len, const u8 *ikm, usize ikm_len);

/* HKDF-Expand of RFC 5869. okm_len is at most SHY_HKDF_MAX. */
enum shy_err shy_hkdf_expand(u8 *okm, usize okm_len,
			     const u8 prk[SHY_SHA256_LEN], const u8 *info,
			     usize info_len);

/* HKDF-SHA-256 (SPEC.md §5.4): extract, then expand. */
enum shy_err shy_hkdf(u8 *okm, usize okm_len, const u8 *salt, usize salt_len,
		      const u8 *ikm, usize ikm_len, const u8 *info,
		      usize info_len);

/*
 * scrypt of RFC 7914 (SPEC.md §14.1). It takes 128 * r * (n + p) bytes of
 * memory, so the caller bounds parameters that it read from a file.
 */
enum shy_err shy_scrypt(u8 *out, usize out_len, const u8 *pass, usize pass_len,
			const u8 *salt, usize salt_len, u64 n, u32 r, u32 p);

/* Compares in a time that depends only on len. */
bool shy_equal(const u8 *a, const u8 *b, usize len);

/* Overwrites a secret in a way that the compiler does not remove. */
void shy_wipe(void *buf, usize len);

#endif
