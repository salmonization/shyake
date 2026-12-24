#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <sodium.h>
#include <string.h>

#include "crypto.h"
#include "random.h"

_Static_assert(SHY_AEAD_KEY_LEN == crypto_aead_chacha20poly1305_ietf_KEYBYTES,
	       "key");
_Static_assert(SHY_AEAD_NONCE_LEN ==
		       crypto_aead_chacha20poly1305_ietf_NPUBBYTES,
	       "nonce");
_Static_assert(SHY_AEAD_TAG_LEN == crypto_aead_chacha20poly1305_ietf_ABYTES,
	       "tag");
_Static_assert(SHY_SHA256_LEN == crypto_auth_hmacsha256_BYTES, "hash");

static enum shy_err init_once(void)
{
	static bool	    done;
	static enum shy_err result;
	u8		    probe[1];
	enum shy_err	    err;

	if (done)
		return result;
	/*
	 * sodium_init() takes random bytes, and libsodium 1.0.18 aborts when
	 * the system has none (randombytes_sysrandom_init). So ask first.
	 */
	err = shy_random(probe, sizeof(probe));
	sodium_memzero(probe, sizeof(probe));
	if (err)
		return err;
	result = sodium_init() < 0 ? SHY_ERR_INTERNAL : SHY_OK;
	done = true;
	return result;
}

static enum shy_err init(void)
{
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	enum shy_err	       err;

	if (pthread_mutex_lock(&lock) != 0)
		return SHY_ERR_INTERNAL;
	err = init_once();
	if (pthread_mutex_unlock(&lock) != 0)
		return SHY_ERR_INTERNAL;
	return err;
}

/*
 * libsodium 1.0.18 declares the HMAC key and the scrypt passphrase and salt
 * nonnull, also when they are empty.
 */
static const u8 *not_null(const u8 *buf)
{
	static const u8 empty[1];

	return buf ? buf : empty;
}

enum shy_err shy_aead_seal(u8 *ct, const u8 key[SHY_AEAD_KEY_LEN],
			   const u8 nonce[SHY_AEAD_NONCE_LEN], const u8 *aad,
			   usize aad_len, const u8 *pt, usize pt_len)
{
	enum shy_err err;

	/* libsodium aborts on a longer message. */
	if (pt_len > crypto_aead_chacha20poly1305_ietf_MESSAGEBYTES_MAX)
		return SHY_ERR_ARGUMENT;
	err = init();
	if (!err &&
	    crypto_aead_chacha20poly1305_ietf_encrypt(
		    ct, NULL, pt, pt_len, aad, aad_len, NULL, nonce, key) != 0)
		err = SHY_ERR_INTERNAL;
	if (err)
		sodium_memzero(ct, pt_len + SHY_AEAD_TAG_LEN);
	return err;
}

enum shy_err shy_aead_open(u8 *pt, const u8 key[SHY_AEAD_KEY_LEN],
			   const u8 nonce[SHY_AEAD_NONCE_LEN], const u8 *aad,
			   usize aad_len, const u8 *ct, usize ct_len)
{
	enum shy_err err;
	usize	     pt_len;

	if (ct_len < SHY_AEAD_TAG_LEN)
		return SHY_ERR_DECRYPT;
	pt_len = ct_len - SHY_AEAD_TAG_LEN;
	/* libsodium aborts on a longer message. */
	if (pt_len > crypto_aead_chacha20poly1305_ietf_MESSAGEBYTES_MAX)
		return SHY_ERR_ARGUMENT;
	err = init();
	if (!err &&
	    crypto_aead_chacha20poly1305_ietf_decrypt(
		    pt, NULL, NULL, ct, ct_len, aad, aad_len, nonce, key) != 0)
		err = SHY_ERR_DECRYPT;
	if (err)
		sodium_memzero(pt, pt_len);
	return err;
}

enum shy_err shy_sha256(u8 hash[SHY_SHA256_LEN], const u8 *data, usize len)
{
	enum shy_err err = init();

	if (!err && crypto_hash_sha256(hash, data, len) != 0)
		err = SHY_ERR_INTERNAL;
	if (err)
		sodium_memzero(hash, SHY_SHA256_LEN);
	return err;
}

enum shy_err shy_hmac_sha256(u8 mac[SHY_SHA256_LEN], const u8 *key,
			     usize key_len, const u8 *data, usize len)
{
	crypto_auth_hmacsha256_state state;
	enum shy_err		     err = init();

	if (!err &&
	    (crypto_auth_hmacsha256_init(&state, not_null(key), key_len) != 0 ||
	     crypto_auth_hmacsha256_update(&state, data, len) != 0 ||
	     crypto_auth_hmacsha256_final(&state, mac) != 0))
		err = SHY_ERR_INTERNAL;
	sodium_memzero(&state, sizeof(state));
	if (err)
		sodium_memzero(mac, SHY_SHA256_LEN);
	return err;
}

enum shy_err shy_hkdf_extract(u8 prk[SHY_SHA256_LEN], const u8 *salt,
			      usize salt_len, const u8 *ikm, usize ikm_len)
{
	return shy_hmac_sha256(prk, salt, salt_len, ikm, ikm_len);
}

enum shy_err shy_hkdf_expand(u8 *okm, usize okm_len,
			     const u8 prk[SHY_SHA256_LEN], const u8 *info,
			     usize info_len)
{
	crypto_auth_hmacsha256_state state;
	u8			     t[SHY_SHA256_LEN];
	usize			     t_len = 0;
	usize			     done = 0;
	usize			     n;
	u8			     i = 0;
	enum shy_err		     err;

	if (okm_len > SHY_HKDF_MAX)
		return SHY_ERR_ARGUMENT;
	err = init();
	while (!err && done < okm_len) {
		i++;
		if (crypto_auth_hmacsha256_init(&state, prk, SHY_SHA256_LEN) ||
		    crypto_auth_hmacsha256_update(&state, t, t_len) ||
		    crypto_auth_hmacsha256_update(&state, info, info_len) ||
		    crypto_auth_hmacsha256_update(&state, &i, 1) ||
		    crypto_auth_hmacsha256_final(&state, t)) {
			err = SHY_ERR_INTERNAL;
			break;
		}
		t_len = sizeof(t);
		n = okm_len - done < t_len ? okm_len - done : t_len;
		memcpy(okm + done, t, n);
		done += n;
	}
	sodium_memzero(&state, sizeof(state));
	sodium_memzero(t, sizeof(t));
	if (err)
		sodium_memzero(okm, okm_len);
	return err;
}

enum shy_err shy_hkdf(u8 *okm, usize okm_len, const u8 *salt, usize salt_len,
		      const u8 *ikm, usize ikm_len, const u8 *info,
		      usize info_len)
{
	u8	     prk[SHY_SHA256_LEN];
	enum shy_err err;

	if (okm_len > SHY_HKDF_MAX)
		return SHY_ERR_ARGUMENT;
	err = shy_hkdf_extract(prk, salt, salt_len, ikm, ikm_len);
	if (!err)
		err = shy_hkdf_expand(okm, okm_len, prk, info, info_len);
	sodium_memzero(prk, sizeof(prk));
	if (err)
		sodium_memzero(okm, okm_len);
	return err;
}

enum shy_err shy_scrypt(u8 *out, usize out_len, const u8 *pass, usize pass_len,
			const u8 *salt, usize salt_len, u64 n, u32 r, u32 p)
{
	enum shy_err err;

	/* RFC 7914, Section 2. libsodium takes n only up to 2^32 - 1. */
	if (n < 2 || (n & (n - 1)) != 0 || n > UINT32_MAX || r == 0 || p == 0 ||
	    (u64)r * p >= (u64)1 << 30 || (r == 1 && n >> 16 != 0) ||
	    out_len == 0 || (u64)out_len > (u64)UINT32_MAX * 32)
		return SHY_ERR_ARGUMENT;
	err = init();
	/* With valid parameters it fails only when it gets no memory. */
	if (!err && crypto_pwhash_scryptsalsa208sha256_ll(
			    not_null(pass), pass_len, not_null(salt), salt_len,
			    n, r, p, out, out_len) != 0)
		err = SHY_ERR_MEMORY;
	if (err)
		sodium_memzero(out, out_len);
	return err;
}

bool shy_equal(const u8 *a, const u8 *b, usize len)
{
	return sodium_memcmp(a, b, len) == 0;
}

void shy_wipe(void *buf, usize len)
{
	sodium_memzero(buf, len);
}
