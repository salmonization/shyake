#ifndef SHYAKE_H
#define SHYAKE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#if defined(__GNUC__)
#define SHYAKE_API   __attribute__((visibility("default")))
#define SHYAKE_CHECK __attribute__((visibility("default"), warn_unused_result))
#else
#define SHYAKE_API
#define SHYAKE_CHECK
#endif

#ifdef __cplusplus
extern "C" {
#endif

/*
 * libshyake, the object layer of SPEC.md. README.md has an example and the
 * rules for versions.
 *
 * - A function that makes an object stores it at out, and stores NULL there
 *   on every error. Free it with the function of its type, which wipes it
 *   first and does nothing with NULL.
 * - Any other output is unchanged after SHYAKE_ERR_ARGUMENT, and zero after
 *   every other error.
 * - Pointers are not NULL, except an input with length 0. A function that
 *   returns a status checks this. The others do not.
 * - A pointer that an accessor returns is valid until its object is freed.
 * - An object does not change, so threads may share it.
 */

#define SHYAKE_VERSION "0.1.0"

#define SHYAKE_ADDRESS_MAX	255
#define SHYAKE_KEM_KEY_LEN	1568
#define SHYAKE_KEM_KEY_ID_LEN	8
#define SHYAKE_PUBLIC_KEY_LEN	2592
#define SHYAKE_MAIL_ID_LEN	32
#define SHYAKE_FINGERPRINT_LEN	32
#define SHYAKE_RANDOMART_WIDTH	17
#define SHYAKE_RANDOMART_HEIGHT 9

/* Sizes of text outputs, with the NUL at the end. */
#define SHYAKE_BASE64URL_SIZE(len) \
	((len) / 3 * 4 + ((len) % 3 ? (len) % 3 + 1 : 0) + 1)
#define SHYAKE_HEX_SIZE(len) ((len) * 2 + 1)
#define SHYAKE_PHRASE_SIZE   216
#define SHYAKE_DISPLAY_SIZE  36
#define SHYAKE_URI_SIZE	     331

/*
 * The result of every function that can fail. A number keeps its meaning in
 * every later version, and later versions add numbers.
 */
enum shyake_status {
	SHYAKE_OK = 0,
	/* A NULL pointer or a buffer that is too small. */
	SHYAKE_ERR_ARGUMENT = 1,
	/* The operating system gave no random bytes (SPEC.md §5.2). */
	SHYAKE_ERR_RANDOM = 2,
	SHYAKE_ERR_MEMORY = 3,
	/* A dependency failed in a way that its documents rule out. */
	SHYAKE_ERR_INTERNAL = 4,
	/* A base64url or hex text (SPEC.md §6.2), or a verification URI (§8.6),
	 * is not in its one valid form. */
	SHYAKE_ERR_TEXT_FORM = 5,

	/* The reasons of conformance/README.md. */
	SHYAKE_ERR_TRAILING_BYTES = 100,
	SHYAKE_ERR_TRUNCATED = 101,
	SHYAKE_ERR_BAD_MAGIC = 102,
	SHYAKE_ERR_BAD_VERSION = 103,
	SHYAKE_ERR_NONCANONICAL_ADDRESS = 104,
	SHYAKE_ERR_NOT_PRINTABLE_ASCII = 105,
	SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE = 106,
	SHYAKE_ERR_KEM_KEY_CHECK = 107,
	SHYAKE_ERR_LENGTH = 108,
	SHYAKE_ERR_UNKNOWN_WORD = 109,
	SHYAKE_ERR_BAD_CHECKSUM = 110,
	SHYAKE_ERR_WORD_COUNT = 111,
	SHYAKE_ERR_SIGNATURE_INVALID = 112,
	SHYAKE_ERR_VALIDITY_TOO_LONG = 113
};

/* A canonical address (SPEC.md §4.1.1). */
struct shyake_address;
/* A canonical host, with its port when that is not 443 (SPEC.md §4.1.1). */
struct shyake_host;
/* An ML-DSA-87 public key: an identity or a recovery key (SPEC.md §4.1.2). */
struct shyake_public_key;
/* The key pair of an identity key (SPEC.md §4.1.2). */
struct shyake_identity_secret;
/* The key pair of a recovery key, with its seed (SPEC.md §5.8). */
struct shyake_recovery_secret;
/* A Key Endorsement that decodes. Nothing says yet who made it (§6.4). */
struct shyake_endorsement;
/* A Key Endorsement whose signature and period are right (SPEC.md §6.4). */
struct shyake_verified_endorsement;
/* A Burn Statement that decodes (SPEC.md §6.7). */
struct shyake_burn;
/* An Identity Replacement Statement that decodes (SPEC.md §6.8). */
struct shyake_replacement;

/*
 * Starts the library. Every other function does this when it needs to, so
 * only a program that gives up its source of random bytes has to call it.
 */
SHYAKE_CHECK enum shyake_status shyake_init(void);

/* SHYAKE_VERSION of the library that runs. */
SHYAKE_API const char *shyake_version(void);

/*
 * The reason code of conformance/README.md for a status, such as
 * "bad_magic", or NULL when that table has none for it.
 */
SHYAKE_API const char *shyake_reason(enum shyake_status status);

/* Overwrites a secret, such as a recovery phrase (SPEC.md §7.1). */
SHYAKE_API void shyake_wipe(void *buf, size_t len);

/* Takes an address only in its canonical form (SPEC.md §4.1.1). */
SHYAKE_CHECK enum shyake_status
shyake_address_parse(struct shyake_address **out, const char *text, size_t len);

/* Takes an address as a user types it: any case, and port 443 (§4.2). */
SHYAKE_CHECK enum shyake_status
shyake_address_canonicalize(struct shyake_address **out, const char *text,
			    size_t len);

/* The canonical text, which ends with a NUL (SPEC.md §4.1.1). */
SHYAKE_API const char *
shyake_address_text(const struct shyake_address *address);

/* The host of the address, which ends with a NUL (SPEC.md §4.1.1). */
SHYAKE_API const char *
shyake_address_host(const struct shyake_address *address);

SHYAKE_API void shyake_address_free(struct shyake_address *address);

/* Takes a host only in its canonical form (SPEC.md §4.1.1). */
SHYAKE_CHECK enum shyake_status shyake_host_parse(struct shyake_host **out,
						  const char *text, size_t len);

/* Takes a host as a user types it: any case, and port 443 (§4.2). */
SHYAKE_CHECK enum shyake_status
shyake_host_canonicalize(struct shyake_host **out, const char *text,
			 size_t len);

/* The canonical text, which ends with a NUL (SPEC.md §4.1.1). */
SHYAKE_API const char *shyake_host_text(const struct shyake_host *host);

SHYAKE_API void shyake_host_free(struct shyake_host *host);

/*
 * Writes base64url without padding (SPEC.md §6.2). size is at least
 * SHYAKE_BASE64URL_SIZE(len).
 */
SHYAKE_CHECK enum shyake_status shyake_base64url_encode(char *out, size_t size,
							const uint8_t *bytes,
							size_t	       len);

/*
 * Decodes strictly (SPEC.md §6.2). A size of len / 4 * 3 + 2 is always
 * enough, and out_len gets the number of bytes.
 */
SHYAKE_CHECK enum shyake_status
shyake_base64url_decode(uint8_t *out, size_t size, size_t *out_len,
			const char *text, size_t len);

/* Writes lowercase hex (SPEC.md §6.2). size is at least SHYAKE_HEX_SIZE(len). */
SHYAKE_CHECK enum shyake_status
shyake_hex_encode(char *out, size_t size, const uint8_t *bytes, size_t len);

/* Decodes lowercase hex of exactly out_len bytes (SPEC.md §6.2). */
SHYAKE_CHECK enum shyake_status shyake_hex_decode(uint8_t *out, size_t out_len,
						  const char *text, size_t len);

/* Takes a public key of SHYAKE_PUBLIC_KEY_LEN bytes (SPEC.md §5.6). */
SHYAKE_CHECK enum shyake_status
shyake_public_key_decode(struct shyake_public_key **out, const uint8_t *bytes,
			 size_t len);

/* The SHYAKE_PUBLIC_KEY_LEN bytes of the key (SPEC.md §4.1.2). */
SHYAKE_API const uint8_t *
shyake_public_key_bytes(const struct shyake_public_key *key);

SHYAKE_API void shyake_public_key_free(struct shyake_public_key *key);

/* Makes a new identity key pair (SPEC.md §7.1). */
SHYAKE_CHECK enum shyake_status
shyake_identity_secret_generate(struct shyake_identity_secret **out);

/* The identity key (SPEC.md §4.1.2). */
SHYAKE_API const struct shyake_public_key *
shyake_identity_secret_public_key(const struct shyake_identity_secret *secret);

SHYAKE_API void
shyake_identity_secret_free(struct shyake_identity_secret *secret);

/* Makes a new recovery seed and its key pair (SPEC.md §5.8, §7.1). */
SHYAKE_CHECK enum shyake_status
shyake_recovery_secret_generate(struct shyake_recovery_secret **out);

/*
 * Derives the recovery key from its phrase (SPEC.md §5.8, §6.9): 24 words in
 * lowercase, with one space between two words.
 */
SHYAKE_CHECK enum shyake_status
shyake_recovery_secret_from_phrase(struct shyake_recovery_secret **out,
				   const char *phrase, size_t len);

/* The same, and a word may be cut to its first four letters (§6.9). */
SHYAKE_CHECK enum shyake_status
shyake_recovery_secret_from_short_phrase(struct shyake_recovery_secret **out,
					 const char *phrase, size_t len);

/*
 * Writes the recovery phrase, which ends with a NUL (SPEC.md §6.9). The
 * caller shows it once and wipes it (§7.1).
 */
SHYAKE_CHECK enum shyake_status
shyake_recovery_secret_phrase(char *out, size_t size,
			      const struct shyake_recovery_secret *secret);

/* The recovery key (SPEC.md §4.1.2). */
SHYAKE_API const struct shyake_public_key *
shyake_recovery_secret_public_key(const struct shyake_recovery_secret *secret);

SHYAKE_API void
shyake_recovery_secret_free(struct shyake_recovery_secret *secret);

/* Decodes a Key Endorsement strictly (SPEC.md §6.4). */
SHYAKE_CHECK enum shyake_status
shyake_endorsement_decode(struct shyake_endorsement **out, const uint8_t *bytes,
			  size_t len);

/*
 * Checks that the period is at most max_validity (SPEC.md §7.2) and that
 * identity_key signed the endorsement. out does not depend on endorsement.
 */
SHYAKE_CHECK enum shyake_status
shyake_endorsement_verify(struct shyake_verified_endorsement **out,
			  const struct shyake_endorsement     *endorsement,
			  const struct shyake_public_key      *identity_key);

/* Endorses an ML-KEM-1024 key (SPEC.md §6.4). A verifier takes the result. */
SHYAKE_CHECK enum shyake_status
shyake_endorsement_sign(struct shyake_verified_endorsement **out,
			const struct shyake_identity_secret *identity,
			const uint8_t kem_key[SHYAKE_KEM_KEY_LEN],
			uint64_t not_before, uint64_t not_after);

/* The encoding (SPEC.md §6.4). */
SHYAKE_API const uint8_t *
shyake_endorsement_bytes(const struct shyake_endorsement *endorsement,
			 size_t				 *len);

/* The SHYAKE_KEM_KEY_LEN bytes of the encryption key (SPEC.md §4.1.3). */
SHYAKE_API const uint8_t *
shyake_endorsement_kem_key(const struct shyake_endorsement *endorsement);

/* The SHYAKE_KEM_KEY_ID_LEN bytes of the key ID (SPEC.md §5.7). */
SHYAKE_API const uint8_t *
shyake_endorsement_kem_key_id(const struct shyake_endorsement *endorsement);

/* When the key becomes valid (SPEC.md §4.1.3). */
SHYAKE_API uint64_t
shyake_endorsement_not_before(const struct shyake_endorsement *endorsement);

/* After this time nobody encrypts to the key (SPEC.md §4.1.3). */
SHYAKE_API uint64_t
shyake_endorsement_not_after(const struct shyake_endorsement *endorsement);

SHYAKE_API void shyake_endorsement_free(struct shyake_endorsement *endorsement);

/* The endorsement, which lives as long as verified does (SPEC.md §6.4). */
SHYAKE_API const struct shyake_endorsement *shyake_verified_endorsement_get(
	const struct shyake_verified_endorsement *verified);

/*
 * Whether a sender may encrypt to the key at now, with a clock difference of
 * 300 seconds (SPEC.md §7.2).
 */
SHYAKE_API bool shyake_verified_endorsement_valid_at(
	const struct shyake_verified_endorsement *verified, uint64_t now);

SHYAKE_API void
shyake_verified_endorsement_free(struct shyake_verified_endorsement *verified);

/* Decodes a Burn Statement strictly (SPEC.md §6.7). */
SHYAKE_CHECK enum shyake_status
shyake_burn_decode(struct shyake_burn **out, const uint8_t *bytes, size_t len);

/* Checks the signature with the actor's identity key (SPEC.md §6.7). */
SHYAKE_CHECK enum shyake_status
shyake_burn_verify(const struct shyake_burn	  *burn,
		   const struct shyake_public_key *identity_key);

/* Signs a Burn Statement with the actor's identity key (SPEC.md §6.7). */
SHYAKE_CHECK enum shyake_status
shyake_burn_sign(struct shyake_burn		    **out,
		 const struct shyake_identity_secret *identity,
		 const uint8_t		      mail_id[SHYAKE_MAIL_ID_LEN],
		 const struct shyake_address *actor, uint64_t issued_at);

/* The encoding (SPEC.md §6.7). */
SHYAKE_API const uint8_t *shyake_burn_bytes(const struct shyake_burn *burn,
					    size_t		     *len);

/* The SHYAKE_MAIL_ID_LEN bytes of the Mail ID (SPEC.md §6.7). */
SHYAKE_API const uint8_t *shyake_burn_mail_id(const struct shyake_burn *burn);

/* The sender or the recipient of the mail (SPEC.md §6.7). */
SHYAKE_API const struct shyake_address *
shyake_burn_actor(const struct shyake_burn *burn);

/* When the actor signed (SPEC.md §6.7). */
SHYAKE_API uint64_t shyake_burn_issued_at(const struct shyake_burn *burn);

SHYAKE_API void shyake_burn_free(struct shyake_burn *burn);

/* Decodes an Identity Replacement Statement strictly (SPEC.md §6.8). */
SHYAKE_CHECK enum shyake_status
shyake_replacement_decode(struct shyake_replacement **out, const uint8_t *bytes,
			  size_t len);

/* Checks the signature with the old recovery key (SPEC.md §6.8). */
SHYAKE_CHECK enum shyake_status
shyake_replacement_verify(const struct shyake_replacement *replacement,
			  const struct shyake_public_key  *old_recovery_key);

/*
 * Signs an Identity Replacement Statement with the old recovery key (SPEC.md
 * §6.8, §7.5). old_fingerprint is the identity being replaced.
 */
SHYAKE_CHECK enum shyake_status
shyake_replacement_sign(struct shyake_replacement	   **out,
			const struct shyake_recovery_secret *old_recovery,
			const struct shyake_address	    *address,
			const uint8_t old_fingerprint[SHYAKE_FINGERPRINT_LEN],
			const struct shyake_public_key *new_identity_key,
			const struct shyake_public_key *new_recovery_key,
			uint64_t			issued_at);

/* The encoding (SPEC.md §6.8). */
SHYAKE_API const uint8_t *
shyake_replacement_bytes(const struct shyake_replacement *replacement,
			 size_t				 *len);

/* The account (SPEC.md §6.8). */
SHYAKE_API const struct shyake_address *
shyake_replacement_address(const struct shyake_replacement *replacement);

/* The SHYAKE_FINGERPRINT_LEN bytes of the replaced identity (§6.8). */
SHYAKE_API const uint8_t *shyake_replacement_old_fingerprint(
	const struct shyake_replacement *replacement);

/* The SHYAKE_FINGERPRINT_LEN bytes of the new identity (SPEC.md §5.7). */
SHYAKE_API const uint8_t *shyake_replacement_new_fingerprint(
	const struct shyake_replacement *replacement);

/* The new identity key (SPEC.md §6.8). */
SHYAKE_API const struct shyake_public_key *shyake_replacement_new_identity_key(
	const struct shyake_replacement *replacement);

/* The new recovery key, which may be the old one (SPEC.md §6.8). */
SHYAKE_API const struct shyake_public_key *shyake_replacement_new_recovery_key(
	const struct shyake_replacement *replacement);

/* When the statement was signed (SPEC.md §6.8). */
SHYAKE_API uint64_t
shyake_replacement_issued_at(const struct shyake_replacement *replacement);

SHYAKE_API void shyake_replacement_free(struct shyake_replacement *replacement);

/* Computes the fingerprint of an identity (SPEC.md §5.7). */
SHYAKE_CHECK enum shyake_status
shyake_fingerprint(uint8_t			   out[SHYAKE_FINGERPRINT_LEN],
		   const struct shyake_public_key *identity_key,
		   const struct shyake_public_key *recovery_key);

/* Writes the 30 digits that users compare (SPEC.md §8.5). */
SHYAKE_API void
shyake_fingerprint_display(char		 out[SHYAKE_DISPLAY_SIZE],
			   const uint8_t fingerprint[SHYAKE_FINGERPRINT_LEN]);

/* Writes the rows of the randomart, without a frame (SPEC.md Appendix A). */
SHYAKE_API void shyake_fingerprint_randomart(
	char	      out[SHYAKE_RANDOMART_HEIGHT][SHYAKE_RANDOMART_WIDTH + 1],
	const uint8_t fingerprint[SHYAKE_FINGERPRINT_LEN]);

/* Writes the verification URI of an identity (SPEC.md §8.6). */
SHYAKE_API void shyake_verification_uri_encode(
	char out[SHYAKE_URI_SIZE], const struct shyake_address *address,
	const uint8_t fingerprint[SHYAKE_FINGERPRINT_LEN]);

/* Decodes a verification URI strictly (SPEC.md §8.6). */
SHYAKE_CHECK enum shyake_status
shyake_verification_uri_decode(struct shyake_address **address,
			       uint8_t	   fingerprint[SHYAKE_FINGERPRINT_LEN],
			       const char *text, size_t len);

#ifdef __cplusplus
}
#endif

#endif
