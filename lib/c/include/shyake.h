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
 * - Pointers are not NULL, except an input with length 0 and where a comment
 *   allows it. A function that returns a status checks this. The others do not.
 * - A list is an array of pointers and its length. The function copies what it
 *   needs from every input.
 * - An accessor with an index returns NULL for an index past the end. A text
 *   that comes with a length has no NUL at the end.
 * - cause may be NULL. When the status is a code of SPEC.md §17.1, it gets the
 *   rule that broke, or SHYAKE_OK when the code says it all.
 * - A pointer that an accessor returns is valid until its object is freed.
 * - An object does not change, so threads may share it.
 */

#define SHYAKE_VERSION "0.2.0"

#define SHYAKE_ADDRESS_MAX	255
#define SHYAKE_HOST_MAX		250
#define SHYAKE_KEM_KEY_LEN	1568
#define SHYAKE_KEM_KEY_ID_LEN	8
#define SHYAKE_PUBLIC_KEY_LEN	2592
#define SHYAKE_MAIL_ID_LEN	32
#define SHYAKE_FINGERPRINT_LEN	32
#define SHYAKE_MESSAGE_ID_LEN	16
#define SHYAKE_FILE_ID_LEN	16
#define SHYAKE_FILE_HASH_LEN	32
#define SHYAKE_RANDOMART_WIDTH	17
#define SHYAKE_RANDOMART_HEIGHT 9

/* The limits of SPEC.md §4.1.6, §6.6, §8.4, and §14.2. */
#define SHYAKE_SUBJECT_MAX	 256
#define SHYAKE_RECIPIENTS_MAX	 64
#define SHYAKE_ATTACHMENTS_MAX	 64
#define SHYAKE_REPLACED_KEYS_MAX 64
#define SHYAKE_STATEMENTS_MAX	 64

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
	/* A NULL pointer, a buffer that is too small, or a value out of range. */
	SHYAKE_ERR_ARGUMENT = 1,
	/* The operating system gave no random bytes (SPEC.md §5.2). */
	SHYAKE_ERR_RANDOM = 2,
	SHYAKE_ERR_MEMORY = 3,
	/* A dependency failed in a way that its documents rule out. */
	SHYAKE_ERR_INTERNAL = 4,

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
	SHYAKE_ERR_VALIDITY_TOO_LONG = 113,
	SHYAKE_ERR_TEXT_FORM = 114,
	SHYAKE_ERR_VERIFICATION_URI = 115,
	SHYAKE_ERR_BAD_OPTIONAL_TAG = 116,
	SHYAKE_ERR_INVALID_UTF8 = 117,
	SHYAKE_ERR_NUL_BYTE = 118,
	SHYAKE_ERR_CONTENT_TYPE = 119,
	SHYAKE_ERR_SUBJECT_CONTROL_CHARACTER = 120,
	SHYAKE_ERR_SUBJECT_TOO_LONG = 121,
	SHYAKE_ERR_PADDING_NOT_ZERO = 122,
	SHYAKE_ERR_PADDING_LENGTH = 123,
	SHYAKE_ERR_SEALED_CONTENT_LENGTH = 124,
	SHYAKE_ERR_LIST_TOO_LONG = 125,
	SHYAKE_ERR_RECIPIENT_REPEATED = 126,
	SHYAKE_ERR_REPLACED_KEY_REPEATED = 127,
	SHYAKE_ERR_ATTACHMENT_NAME = 128,
	SHYAKE_ERR_MEDIA_TYPE = 129,
	SHYAKE_ERR_ATTACHMENT_PART = 130,
	SHYAKE_ERR_SLOT_UNOPENABLE = 131,
	SHYAKE_ERR_CONTENT_MALFORMED = 132,
	SHYAKE_ERR_KEY_MISMATCH = 133,
	SHYAKE_ERR_CHAIN_INVALID = 134,
	SHYAKE_ERR_PART_MISSING = 135,
	SHYAKE_ERR_PARTS_DISAGREE = 136,
	SHYAKE_ERR_FILE_SIZE = 137,
	SHYAKE_ERR_FILE_HASH = 138,

	/*
	 * The codes of SPEC.md §17.1 that conformance/README.md does not list as
	 * reasons.
	 */
	SHYAKE_ERR_ENVELOPE_MALFORMED = 139,
	SHYAKE_ERR_MAIL_ID_MISMATCH = 140,
	SHYAKE_ERR_NOT_ADDRESSED_TO_ME = 141,
	SHYAKE_ERR_IDENTITY_CHANGED = 142,
	SHYAKE_ERR_SIGNED_BY_REPLACED_KEY = 143,
	SHYAKE_ERR_ENDORSEMENT_INVALID = 144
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
/* The key pair of an encryption key, with its key ID (SPEC.md §4.1.3). */
struct shyake_kem_secret;
/* A Key Endorsement that decodes. Nothing says yet who made it (§6.4). */
struct shyake_endorsement;
/* A Key Endorsement whose signature and period are right (SPEC.md §6.4). */
struct shyake_verified_endorsement;
/* A Burn Statement that decodes (SPEC.md §6.7). */
struct shyake_burn;
/* An Identity Replacement Statement that decodes (SPEC.md §6.8). */
struct shyake_replacement;
/* The pinned identity of another user (SPEC.md §4.1.9). */
struct shyake_contact;
/* A file, or one part of a file (SPEC.md §6.6). */
struct shyake_attachment;
/* Which part of which file an attachment carries (SPEC.md §6.6). */
struct shyake_part;
/* The attachments that carry one file (SPEC.md §6.6). */
struct shyake_parts;
/* What a mail says, padding included (SPEC.md §4.1.6, §6.6). */
struct shyake_content;
/* The recipients of an answer to everyone (SPEC.md §6.6). */
struct shyake_reply;
/* The header of an envelope, and its Mail ID (SPEC.md §6.5, §5.7). */
struct shyake_header;
/* An envelope that this client sealed and signed (SPEC.md §6.5). */
struct shyake_envelope;
/* A mail after step 3 of SPEC.md §8.2. Nothing says yet who signed it. */
struct shyake_sealed_mail;
/* A mail that passed every step of SPEC.md §8.2. */
struct shyake_mail;

/* SPEC.md §4.1.6. */
enum shyake_content_type {
	/* text/plain */
	SHYAKE_CONTENT_TEXT = 1,
	/* application/json */
	SHYAKE_CONTENT_JSON = 2
};

/* SPEC.md §4.1.9. */
enum shyake_contact_state {
	SHYAKE_CONTACT_TOFU = 1,
	SHYAKE_CONTACT_VERIFIED = 2
};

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

/* Makes a new encryption key pair (SPEC.md §7.1, §7.2). */
SHYAKE_CHECK enum shyake_status
shyake_kem_secret_generate(struct shyake_kem_secret **out);

/* The SHYAKE_KEM_KEY_LEN bytes of the encryption key (SPEC.md §4.1.3). */
SHYAKE_API const uint8_t *
shyake_kem_secret_public_key(const struct shyake_kem_secret *secret);

/* The SHYAKE_KEM_KEY_ID_LEN bytes of the key ID (SPEC.md §5.7). */
SHYAKE_API const uint8_t *
shyake_kem_secret_key_id(const struct shyake_kem_secret *secret);

SHYAKE_API void shyake_kem_secret_free(struct shyake_kem_secret *secret);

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

/* Endorses the public key of kem (SPEC.md §6.4). A verifier takes the result. */
SHYAKE_CHECK enum shyake_status
shyake_endorsement_sign(struct shyake_verified_endorsement **out,
			const struct shyake_identity_secret *identity,
			const struct shyake_kem_secret	    *kem,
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

/* The identity key that signed the endorsement (SPEC.md §6.4). */
SHYAKE_API const struct shyake_public_key *
shyake_verified_endorsement_identity_key(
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

/*
 * Makes a contact. A new one has the state SHYAKE_CONTACT_TOFU and no replaced
 * keys (SPEC.md §8.1), and a stored one has its replaced keys oldest first.
 */
SHYAKE_CHECK enum shyake_status
shyake_contact_new(struct shyake_contact	 **out,
		   const struct shyake_address	  *address,
		   const struct shyake_public_key *identity_key,
		   const struct shyake_public_key *recovery_key,
		   enum shyake_contact_state state, uint64_t first_seen,
		   const struct shyake_public_key *const *replaced_keys,
		   size_t				  replaced_key_count);

/* The same contact in another state, as after a comparison (SPEC.md §8.6). */
SHYAKE_CHECK enum shyake_status
shyake_contact_with_state(struct shyake_contact	     **out,
			  const struct shyake_contact *contact,
			  enum shyake_contact_state    state);

/*
 * Follows an identity that the client fetched for the contact, with its
 * statements oldest first (SPEC.md §8.4). More replaced keys than before mean
 * a proven replacement, and SHYAKE_ERR_IDENTITY_CHANGED one without a proof.
 */
SHYAKE_CHECK enum shyake_status
shyake_contact_follow(struct shyake_contact **out, enum shyake_status *cause,
		      const struct shyake_contact	     *contact,
		      const struct shyake_public_key	     *identity_key,
		      const struct shyake_public_key	     *recovery_key,
		      const struct shyake_replacement *const *replacements,
		      size_t				      count);

/*
 * Checks an endorsement that the client fetched for the contact, before it
 * sends (SPEC.md §8.3). The failure is SHYAKE_ERR_ENDORSEMENT_INVALID.
 */
SHYAKE_CHECK enum shyake_status shyake_contact_check_endorsement(
	struct shyake_verified_endorsement **out, enum shyake_status *cause,
	const struct shyake_contact *contact, const uint8_t *endorsement,
	size_t len, uint64_t now);

/* The address (SPEC.md §4.1.9). */
SHYAKE_API const struct shyake_address *
shyake_contact_address(const struct shyake_contact *contact);

/* The pinned identity key (SPEC.md §4.1.9). */
SHYAKE_API const struct shyake_public_key *
shyake_contact_identity_key(const struct shyake_contact *contact);

/* The pinned recovery key (SPEC.md §4.1.9). */
SHYAKE_API const struct shyake_public_key *
shyake_contact_recovery_key(const struct shyake_contact *contact);

/* Whether the user compared the fingerprint (SPEC.md §4.1.9). */
SHYAKE_API enum shyake_contact_state
shyake_contact_state(const struct shyake_contact *contact);

/* When the client pinned the contact (SPEC.md §4.1.9). */
SHYAKE_API uint64_t
shyake_contact_first_seen(const struct shyake_contact *contact);

/* How many earlier identity keys the contact has (SPEC.md §4.1.9). */
SHYAKE_API size_t
shyake_contact_replaced_key_count(const struct shyake_contact *contact);

/* An earlier identity key, oldest first (SPEC.md §4.1.9). */
SHYAKE_API const struct shyake_public_key *
shyake_contact_replaced_key(const struct shyake_contact *contact, size_t index);

SHYAKE_API void shyake_contact_free(struct shyake_contact *contact);

/* Makes an attachment of a whole file (SPEC.md §6.6). */
SHYAKE_CHECK enum shyake_status
shyake_attachment_new(struct shyake_attachment **out, const char *name,
		      size_t name_len, const char *media_type,
		      size_t media_type_len, const uint8_t *data, size_t len);

/*
 * Joins the parts of one sender and one file ID, in any order, into the whole
 * file (SPEC.md §6.6). An attachment without a part is a wrong argument.
 */
SHYAKE_CHECK enum shyake_status
shyake_attachment_join(struct shyake_attachment		    **out,
		       const struct shyake_attachment *const *parts,
		       size_t				      count);

/* The file name (SPEC.md §6.6). */
SHYAKE_API const char *
shyake_attachment_name(const struct shyake_attachment *attachment, size_t *len);

/* The media type (SPEC.md §6.6). */
SHYAKE_API const char *
shyake_attachment_media_type(const struct shyake_attachment *attachment,
			     size_t			    *len);

/* The file, or this part of it (SPEC.md §6.6). */
SHYAKE_API const uint8_t *
shyake_attachment_data(const struct shyake_attachment *attachment, size_t *len);

/* The part that this is, or NULL for a whole file (SPEC.md §6.6). */
SHYAKE_API const struct shyake_part *
shyake_attachment_part(const struct shyake_attachment *attachment);

/* Frees an attachment that the caller made, and not one of a content. */
SHYAKE_API void shyake_attachment_free(struct shyake_attachment *attachment);

/* The SHYAKE_FILE_ID_LEN bytes that every part of a file has (SPEC.md §6.6). */
SHYAKE_API const uint8_t *shyake_part_file_id(const struct shyake_part *part);

/* The place of the part, from 0 (SPEC.md §6.6). */
SHYAKE_API uint16_t shyake_part_index(const struct shyake_part *part);

/* How many parts the file has (SPEC.md §6.6). */
SHYAKE_API uint16_t shyake_part_count(const struct shyake_part *part);

/* The length of the whole file (SPEC.md §6.6). */
SHYAKE_API uint64_t shyake_part_file_size(const struct shyake_part *part);

/* The SHYAKE_FILE_HASH_LEN bytes of the SHA-256 of the file (SPEC.md §6.6). */
SHYAKE_API const uint8_t *shyake_part_file_hash(const struct shyake_part *part);

/*
 * Splits a file into at most 65535 parts of at most part_size bytes, with a
 * new file ID (SPEC.md §6.6). A file that fits in one is not a part.
 */
SHYAKE_CHECK enum shyake_status
shyake_parts_split(struct shyake_parts **out, const char *name, size_t name_len,
		   const char *media_type, size_t media_type_len,
		   const uint8_t *data, size_t len, size_t part_size);

/* How many attachments carry the file (SPEC.md §6.6). */
SHYAKE_API size_t shyake_parts_count(const struct shyake_parts *parts);

/* An attachment, which lives as long as parts does (SPEC.md §6.6). */
SHYAKE_API const struct shyake_attachment *
shyake_parts_get(const struct shyake_parts *parts, size_t index);

SHYAKE_API void shyake_parts_free(struct shyake_parts *parts);

/*
 * Makes the content of a message, with a new message ID (SPEC.md §6.6). Seal
 * one content for every recipient, blind copies included, and do not name
 * those here. in_reply_to is NULL for a message that starts a thread.
 */
SHYAKE_CHECK enum shyake_status
shyake_content_new(struct shyake_content **out, enum shyake_content_type type,
		   const struct shyake_address *const *to, size_t to_count,
		   const struct shyake_address *const *cc, size_t cc_count,
		   const char *subject, size_t subject_len,
		   const uint8_t *in_reply_to, const char *body,
		   size_t				  body_len,
		   const struct shyake_attachment *const *attachments,
		   size_t				  attachment_count);

/* Decodes a plaintext strictly, as one that the client stored (§6.6, §7.4). */
SHYAKE_CHECK enum shyake_status
shyake_content_decode(struct shyake_content **out, const uint8_t *bytes,
		      size_t len);

/* The plaintext, padding included (SPEC.md §6.6). */
SHYAKE_API const uint8_t *
shyake_content_bytes(const struct shyake_content *content, size_t *len);

/* The type of the body (SPEC.md §4.1.6). */
SHYAKE_API enum shyake_content_type
shyake_content_type(const struct shyake_content *content);

/* The SHYAKE_MESSAGE_ID_LEN bytes of the message ID (SPEC.md §4.1.6). */
SHYAKE_API const uint8_t *
shyake_content_message_id(const struct shyake_content *content);

/* How many addresses the sender names in to (SPEC.md §4.1.6). */
SHYAKE_API size_t shyake_content_to_count(const struct shyake_content *content);

/* An address of to (SPEC.md §4.1.6). */
SHYAKE_API const struct shyake_address *
shyake_content_to(const struct shyake_content *content, size_t index);

/* How many addresses the sender names in cc (SPEC.md §4.1.6). */
SHYAKE_API size_t shyake_content_cc_count(const struct shyake_content *content);

/* An address of cc (SPEC.md §4.1.6). */
SHYAKE_API const struct shyake_address *
shyake_content_cc(const struct shyake_content *content, size_t index);

/* The subject, in UTF-8 (SPEC.md §4.1.6). */
SHYAKE_API const char *
shyake_content_subject(const struct shyake_content *content, size_t *len);

/* The message ID of the answered message, or NULL (SPEC.md §4.1.6). */
SHYAKE_API const uint8_t *
shyake_content_in_reply_to(const struct shyake_content *content);

/* The body, in UTF-8 (SPEC.md §4.1.6). */
SHYAKE_API const char *shyake_content_body(const struct shyake_content *content,
					   size_t		       *len);

/* How many attachments the mail has (SPEC.md §4.1.6). */
SHYAKE_API size_t
shyake_content_attachment_count(const struct shyake_content *content);

/* An attachment, which lives as long as content does (SPEC.md §4.1.6). */
SHYAKE_API const struct shyake_attachment *
shyake_content_attachment(const struct shyake_content *content, size_t index);

SHYAKE_API void shyake_content_free(struct shyake_content *content);

/*
 * Names the recipients of an answer to everyone, for a content that sender
 * sent and self received (SPEC.md §6.6). There can be one more than
 * SHYAKE_RECIPIENTS_MAX, and then the user chooses whom to leave out.
 */
SHYAKE_CHECK enum shyake_status shyake_reply_all(
	struct shyake_reply **out, const struct shyake_content *content,
	const struct shyake_address *sender, const struct shyake_address *self);

/* How many addresses go in to (SPEC.md §6.6). */
SHYAKE_API size_t shyake_reply_to_count(const struct shyake_reply *reply);

/* An address for to (SPEC.md §6.6). */
SHYAKE_API const struct shyake_address *
shyake_reply_to(const struct shyake_reply *reply, size_t index);

/* How many addresses go in cc (SPEC.md §6.6). */
SHYAKE_API size_t shyake_reply_cc_count(const struct shyake_reply *reply);

/* An address for cc (SPEC.md §6.6). */
SHYAKE_API const struct shyake_address *
shyake_reply_cc(const struct shyake_reply *reply, size_t index);

SHYAKE_API void shyake_reply_free(struct shyake_reply *reply);

/*
 * Seals a content for one recipient, and signs the envelope (SPEC.md §5.4,
 * §5.5, §6.5). own is the sender's current endorsement, and endorsement comes
 * from shyake_contact_check_endorsement. An endorsement that another identity
 * key signed gives SHYAKE_ERR_KEY_MISMATCH, and one that is not valid at
 * created_at SHYAKE_ERR_ENDORSEMENT_INVALID.
 */
SHYAKE_CHECK enum shyake_status
shyake_envelope_seal(struct shyake_envelope		     **out,
		     const struct shyake_content	      *content,
		     const struct shyake_identity_secret      *identity,
		     const struct shyake_address	      *sender,
		     const struct shyake_verified_endorsement *own,
		     const struct shyake_contact	      *recipient,
		     const struct shyake_verified_endorsement *endorsement,
		     uint64_t				       created_at);

/* The encoding (SPEC.md §6.5). */
SHYAKE_API const uint8_t *
shyake_envelope_bytes(const struct shyake_envelope *envelope, size_t *len);

/* The header (SPEC.md §6.5). */
SHYAKE_API const struct shyake_header *
shyake_envelope_header(const struct shyake_envelope *envelope);

SHYAKE_API void shyake_envelope_free(struct shyake_envelope *envelope);

/* The address that sent the mail (SPEC.md §4.1.4). */
SHYAKE_API const struct shyake_address *
shyake_header_sender(const struct shyake_header *header);

/* The address that the envelope is for (SPEC.md §4.1.4). */
SHYAKE_API const struct shyake_address *
shyake_header_recipient(const struct shyake_header *header);

/* When the sender's client made the envelope (SPEC.md §4.1.4). */
SHYAKE_API uint64_t shyake_header_created_at(const struct shyake_header *header);

/* The SHYAKE_MAIL_ID_LEN bytes of the Mail ID (SPEC.md §5.7). */
SHYAKE_API const uint8_t *
shyake_header_mail_id(const struct shyake_header *header);

/*
 * Steps 1 to 3 of SPEC.md §8.2 for the bytes of an envelope. mail_id is the
 * Mail ID that the client asked for, or NULL, and own is its address.
 */
SHYAKE_CHECK enum shyake_status
shyake_mail_receive(struct shyake_sealed_mail **out, enum shyake_status *cause,
		    const uint8_t *bytes, size_t len, const uint8_t *mail_id,
		    const struct shyake_address *own);

/* The header. Nobody has checked the signature yet (SPEC.md §6.5). */
SHYAKE_API const struct shyake_header *
shyake_sealed_mail_header(const struct shyake_sealed_mail *mail);

/*
 * Whether the client is the sender (SPEC.md §8.2 step 3). A mail to oneself
 * counts as received.
 */
SHYAKE_API bool shyake_sealed_mail_sent(const struct shyake_sealed_mail *mail);

SHYAKE_API void shyake_sealed_mail_free(struct shyake_sealed_mail *mail);

/*
 * Steps 5 to 7 of SPEC.md §8.2. sender is the contact for the sender of the
 * header, after shyake_contact_follow when the client fetched the identity
 * (step 4). For sent mail it is made of the client's own identity. keys are
 * the client's encryption keys, retired ones included.
 */
SHYAKE_CHECK enum shyake_status
shyake_mail_open(struct shyake_mail **out, enum shyake_status *cause,
		 const struct shyake_sealed_mail       *sealed,
		 const struct shyake_contact	       *sender,
		 const struct shyake_kem_secret *const *keys, size_t key_count);

/*
 * Opens a mail for which shyake_mail_open gave
 * SHYAKE_ERR_SIGNED_BY_REPLACED_KEY. The client shows it only with that mark
 * (SPEC.md §8.4). Any other mail is a wrong argument.
 */
SHYAKE_CHECK enum shyake_status shyake_mail_open_signed_by_replaced_key(
	struct shyake_mail **out, enum shyake_status *cause,
	const struct shyake_sealed_mail	      *sealed,
	const struct shyake_contact	      *sender,
	const struct shyake_kem_secret *const *keys, size_t key_count);

/* The header, which the sender signed (SPEC.md §6.5). */
SHYAKE_API const struct shyake_header *
shyake_mail_header(const struct shyake_mail *mail);

/* The content, which lives as long as mail does (SPEC.md §6.6). */
SHYAKE_API const struct shyake_content *
shyake_mail_content(const struct shyake_mail *mail);

/* Whether the client is the sender (SPEC.md §8.2 step 3). */
SHYAKE_API bool shyake_mail_sent(const struct shyake_mail *mail);

/* Whether the mail needs the mark signed_by_replaced_key (SPEC.md §8.4). */
SHYAKE_API bool
shyake_mail_is_signed_by_replaced_key(const struct shyake_mail *mail);

SHYAKE_API void shyake_mail_free(struct shyake_mail *mail);

#ifdef __cplusplus
}
#endif

#endif
