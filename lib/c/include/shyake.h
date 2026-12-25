#ifndef SHYAKE_H
#define SHYAKE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#ifndef SHYAKE_API
#if defined(__GNUC__) || defined(__clang__)
#define SHYAKE_API __attribute__((visibility("default")))
#else
#define SHYAKE_API
#endif
#endif

/* Library version triple (MAJOR.MINOR.PATCH). */
#define SHYAKE_VERSION_MAJOR 0
#define SHYAKE_VERSION_MINOR 1
#define SHYAKE_VERSION_PATCH 0

/* Maximum canonical address or host length, in bytes (SPEC.md §4.1.1). */
#define SHYAKE_ADDRESS_MAX 255U

/* Cryptographic object sizes, in bytes (SPEC.md §5.1, §5.7, §5.8). */
#define SHYAKE_DSA_PUBLIC_KEY_LEN 2592U
#define SHYAKE_KEM_PUBLIC_KEY_LEN 1568U
#define SHYAKE_SIGNATURE_LEN	  4627U
#define SHYAKE_SEED_LEN		  32U
#define SHYAKE_MAIL_ID_LEN	  32U
#define SHYAKE_KEY_ID_LEN	  8U
#define SHYAKE_FINGERPRINT_LEN	  32U

/* Text and display lengths, excluding NUL (SPEC.md §6.2, §6.9, §8.5, §8.6). */
#define SHYAKE_FINGERPRINT_HEX_LEN     64U
#define SHYAKE_FINGERPRINT_DISPLAY_LEN 35U
#define SHYAKE_VERIFICATION_URI_MAX    (7U + SHYAKE_ADDRESS_MAX + 4U + 64U)
#define SHYAKE_PHRASE_WORDS	       24U
#define SHYAKE_PHRASE_MAX	       (24U * 8U + 23U)

/* Randomart dimensions and text lengths, excluding NUL (SPEC.md Appendix A). */
#define SHYAKE_RANDOMART_WIDTH	    17U
#define SHYAKE_RANDOMART_HEIGHT	    9U
#define SHYAKE_RANDOMART_LEN	    (9U * 18U)
#define SHYAKE_RANDOMART_FRAMED_LEN (11U * 20U)

/* Wire sizes and time limits (SPEC.md §6.4, §6.7, §6.8, §7.2). */
#define SHYAKE_ENDORSEMENT_LEN		6216U
#define SHYAKE_ENDORSEMENT_MAX_VALIDITY (90ULL * 24ULL * 60ULL * 60ULL)
#define SHYAKE_CLOCK_SKEW		300ULL
#define SHYAKE_BURN_MAX_LEN                                            \
	(4U + 1U + SHYAKE_MAIL_ID_LEN + 1U + SHYAKE_ADDRESS_MAX + 8U + \
	 SHYAKE_SIGNATURE_LEN)
#define SHYAKE_REPLACEMENT_MAX_LEN                                    \
	(4U + 1U + 1U + SHYAKE_ADDRESS_MAX + SHYAKE_FINGERPRINT_LEN + \
	 SHYAKE_DSA_PUBLIC_KEY_LEN + SHYAKE_DSA_PUBLIC_KEY_LEN + 8U + \
	 SHYAKE_SIGNATURE_LEN)

/*
 * Status and conformance failure reason codes returned by public functions
 * (SPEC.md §6.1, §19.1; conformance/README.md).
 */
typedef enum shyake_err {
	SHYAKE_OK = 0,
	SHYAKE_ERR_ARGUMENT = 1,
	SHYAKE_ERR_BUFFER = 2,
	SHYAKE_ERR_MEMORY = 3,
	SHYAKE_ERR_RANDOM = 4,
	SHYAKE_ERR_INTERNAL = 5,
	SHYAKE_ERR_MALFORMED = 6,

	SHYAKE_ERR_TRAILING_BYTES = 100,
	SHYAKE_ERR_TRUNCATED = 101,
	SHYAKE_ERR_BAD_MAGIC = 102,
	SHYAKE_ERR_BAD_VERSION = 103,
	SHYAKE_ERR_NONCANONICAL_ADDRESS = 104,
	SHYAKE_ERR_NOT_PRINTABLE_ASCII = 105,
	SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE = 106,
	SHYAKE_ERR_KEM_KEY_CHECK = 107,
	SHYAKE_ERR_UNKNOWN_WORD = 108,
	SHYAKE_ERR_BAD_CHECKSUM = 109,
	SHYAKE_ERR_WORD_COUNT = 110,
	SHYAKE_ERR_LENGTH = 111,
	SHYAKE_ERR_SIGNATURE_INVALID = 112,
	SHYAKE_ERR_VALIDITY_TOO_LONG = 113,
	SHYAKE_ERR_KEY_MISMATCH = 114
} shyake_err;

/* Opaque handle for a canonical account address (SPEC.md §4.1.1). */
typedef struct shyake_address shyake_address;

/* Opaque handle for a canonical instance host (SPEC.md §4.1.1). */
typedef struct shyake_host shyake_host;

/* Opaque handle for an ML-DSA-87 public key (SPEC.md §4.1.2, §5.1). */
typedef struct shyake_dsa_public_key shyake_dsa_public_key;

/* Opaque handle for a validated ML-KEM-1024 public key (SPEC.md §4.1.3, §6.4). */
typedef struct shyake_kem_public_key shyake_kem_public_key;

/* Opaque handle for an ML-DSA-87 identity key pair (SPEC.md §4.1.2, §5.6). */
typedef struct shyake_identity_key shyake_identity_key;

/* Opaque handle for an ML-DSA-87 recovery key pair (SPEC.md §4.1.2, §5.8). */
typedef struct shyake_recovery_key shyake_recovery_key;

/* Opaque handle for an ML-KEM-1024 encryption key pair (SPEC.md §5.1, §7.2). */
typedef struct shyake_kem_key shyake_kem_key;

/* Opaque handle for a 32-byte identity fingerprint (SPEC.md §5.7, §8.5). */
typedef struct shyake_fingerprint shyake_fingerprint;

/* Opaque handle for a decoded, unverified Key Endorsement (SPEC.md §6.4). */
typedef struct shyake_endorsement shyake_endorsement;

/* Opaque handle for a verified Key Endorsement (SPEC.md §6.4, §7.2). */
typedef struct shyake_verified_endorsement shyake_verified_endorsement;

/* Opaque handle for a decoded or signed Burn Statement (SPEC.md §6.7). */
typedef struct shyake_burn shyake_burn;

/*
 * Opaque handle for a decoded or signed Identity Replacement Statement
 * (SPEC.md §6.8).
 */
typedef struct shyake_replacement shyake_replacement;

/*
 * Initializes the cryptographic backend once, safely across threads. Call this
 * before entering a sandbox that denies OS randomness (SPEC.md §3.5, §5.2).
 */
SHYAKE_API shyake_err shyake_init(void);

/*
 * Returns the conformance failure reason string from conformance/README.md for
 * err, or NULL when err is SHYAKE_OK or not a conformance reason code.
 */
SHYAKE_API const char *shyake_err_reason(shyake_err err);

/*
 * Overwrites len bytes at buf in a way the compiler cannot remove, for erasing
 * caller-held secrets such as recovery phrases (SPEC.md §7.1).
 */
SHYAKE_API void shyake_wipe(void *buf, size_t len);

/* Returns the base64url encoded length without padding or NUL (SPEC.md §6.2). */
SHYAKE_API size_t shyake_base64url_encoded_len(size_t bin_len);

/*
 * Encodes in as unpadded base64url plus a NUL terminator into out, writing the
 * string length excluding NUL to out_len when non-NULL (SPEC.md §6.2).
 */
SHYAKE_API shyake_err shyake_base64url_encode(char *out, size_t out_cap,
					      size_t	    *out_len,
					      const uint8_t *in, size_t in_len);

/*
 * Strictly decodes unpadded base64url, rejecting padding, foreign characters,
 * and non-zero unused trailing bits (SPEC.md §6.2).
 */
SHYAKE_API shyake_err shyake_base64url_decode(uint8_t *out, size_t out_cap,
					      size_t *out_len, const char *in,
					      size_t in_len);

/* Returns the lowercase hex encoded length excluding NUL (SPEC.md §6.2). */
SHYAKE_API size_t shyake_hex_encoded_len(size_t bin_len);

/*
 * Encodes in as lowercase hex plus a NUL terminator into out, writing the
 * string length excluding NUL to out_len when non-NULL (SPEC.md §6.2).
 */
SHYAKE_API shyake_err shyake_hex_encode(char *out, size_t out_cap,
					size_t *out_len, const uint8_t *in,
					size_t in_len);

/*
 * Strictly decodes lowercase hex of exactly expected_len bytes into out,
 * rejecting uppercase digits, non-hex characters, and wrong lengths (SPEC.md §6.2).
 */
SHYAKE_API shyake_err shyake_hex_decode(uint8_t *out, size_t out_cap,
					const char *in, size_t in_len,
					size_t expected_len);

/*
 * Parses an address strictly in canonical form and allocates a handle
 * (SPEC.md §4.1.1).
 */
SHYAKE_API shyake_err shyake_address_parse(shyake_address **out, const char *s,
					   size_t len);

/*
 * Lowercases ASCII letters, drops port 443, validates canonical address syntax,
 * and allocates a handle (SPEC.md §4.1.1, §4.2).
 */
SHYAKE_API shyake_err shyake_address_canonicalize(shyake_address **out,
						  const char *s, size_t len);

/* Returns the canonical NUL-terminated address string (SPEC.md §4.1.1). */
SHYAKE_API const char *shyake_address_str(const shyake_address *addr);

/* Returns the byte length of the canonical address string (SPEC.md §4.1.1). */
SHYAKE_API size_t shyake_address_len(const shyake_address *addr);

/* Returns the NUL-terminated local part of a canonical address (SPEC.md §4.1.1). */
SHYAKE_API const char *shyake_address_local(const shyake_address *addr);

/* Returns the NUL-terminated host part of a canonical address (SPEC.md §4.1.1). */
SHYAKE_API const char *shyake_address_host(const shyake_address *addr);

/* Returns 1 when two canonical addresses are equal, 0 otherwise (SPEC.md §4.2). */
SHYAKE_API int shyake_address_equal(const shyake_address *a,
				    const shyake_address *b);

/* Frees an address handle; does nothing on NULL. */
SHYAKE_API void shyake_address_free(shyake_address *addr);

/*
 * Parses a bare host strictly in canonical form and allocates a handle
 * (SPEC.md §4.1.1).
 */
SHYAKE_API shyake_err shyake_host_parse(shyake_host **out, const char *s,
					size_t len);

/*
 * Lowercases ASCII letters, drops port 443, validates canonical host syntax,
 * and allocates a handle (SPEC.md §4.1.1, §4.2).
 */
SHYAKE_API shyake_err shyake_host_canonicalize(shyake_host **out, const char *s,
					       size_t len);

/* Returns the canonical NUL-terminated host string (SPEC.md §4.1.1). */
SHYAKE_API const char *shyake_host_str(const shyake_host *host);

/* Returns the byte length of the canonical host string (SPEC.md §4.1.1). */
SHYAKE_API size_t shyake_host_len(const shyake_host *host);

/* Frees a host handle; does nothing on NULL. */
SHYAKE_API void shyake_host_free(shyake_host *host);

/*
 * Parses a 2592-byte ML-DSA-87 public key into an opaque handle
 * (SPEC.md §4.1.2, §5.1).
 */
SHYAKE_API shyake_err shyake_dsa_public_key_parse(shyake_dsa_public_key **out,
						  const uint8_t		 *buf,
						  size_t		  len);

/* Returns the 2592-byte encoding of an ML-DSA-87 public key (SPEC.md §5.1). */
SHYAKE_API const uint8_t *
shyake_dsa_public_key_bytes(const shyake_dsa_public_key *pk);

/* Returns 1 when two ML-DSA-87 public keys are equal, 0 otherwise. */
SHYAKE_API int shyake_dsa_public_key_equal(const shyake_dsa_public_key *a,
					   const shyake_dsa_public_key *b);

/* Frees an ML-DSA-87 public key handle; does nothing on NULL. */
SHYAKE_API void shyake_dsa_public_key_free(shyake_dsa_public_key *pk);

/*
 * Parses a 1568-byte ML-KEM-1024 public key and runs the FIPS 203 Section 7.2
 * encapsulation key check (SPEC.md §4.1.3, §6.4).
 */
SHYAKE_API shyake_err shyake_kem_public_key_parse(shyake_kem_public_key **out,
						  const uint8_t		 *buf,
						  size_t		  len);

/* Returns the 1568-byte encoding of an ML-KEM-1024 public key (SPEC.md §5.1). */
SHYAKE_API const uint8_t *
shyake_kem_public_key_bytes(const shyake_kem_public_key *pk);

/*
 * Computes the 8-byte key ID (first 8 bytes of SHA-256(kem_key))
 * (SPEC.md §4.1.3, §5.7).
 */
SHYAKE_API shyake_err shyake_kem_public_key_id(
	uint8_t id_out[SHYAKE_KEY_ID_LEN], const shyake_kem_public_key *pk);

/* Returns 1 when two ML-KEM-1024 public keys are equal, 0 otherwise. */
SHYAKE_API int shyake_kem_public_key_equal(const shyake_kem_public_key *a,
					   const shyake_kem_public_key *b);

/* Frees an ML-KEM-1024 public key handle; does nothing on NULL. */
SHYAKE_API void shyake_kem_public_key_free(shyake_kem_public_key *pk);

/*
 * Generates a fresh ML-DSA-87 identity key pair from the OS CSPRNG
 * (SPEC.md §5.1, §5.2, §7.1).
 */
SHYAKE_API shyake_err shyake_identity_key_generate(shyake_identity_key **out);

/*
 * Returns a borrowed pointer to the public key of an identity key pair, valid
 * until key is freed (SPEC.md §4.1.2).
 */
SHYAKE_API const shyake_dsa_public_key *
shyake_identity_key_public(const shyake_identity_key *key);

/* Wipes the secret key material and frees an identity key pair; no-op on NULL. */
SHYAKE_API void shyake_identity_key_free(shyake_identity_key *key);

/*
 * Generates a fresh 32-byte recovery seed from the OS CSPRNG, derives the
 * recovery key pair, writes the 24-word recovery phrase into phrase_out, and
 * erases the seed (SPEC.md §5.8, §6.9, §7.1).
 */
SHYAKE_API shyake_err shyake_recovery_key_generate(shyake_recovery_key **out,
						   char	  *phrase_out,
						   size_t  phrase_cap,
						   size_t *phrase_len);

/*
 * Derives an ML-DSA-87 recovery key pair from a 32-byte seed using
 * ML-DSA-87.KeyGen_internal (SPEC.md §5.8).
 */
SHYAKE_API shyake_err shyake_recovery_key_from_seed(shyake_recovery_key **out,
						    const uint8_t	 *seed,
						    size_t seed_len);

/*
 * Decodes a 24-word recovery phrase (optionally allowing 4-letter prefixes when
 * allow_abbreviated is non-zero), derives the recovery key pair, and erases the
 * intermediate seed (SPEC.md §5.8, §6.9).
 */
SHYAKE_API shyake_err shyake_recovery_key_from_phrase(shyake_recovery_key **out,
						      const char *phrase,
						      size_t	  phrase_len,
						      int allow_abbreviated);

/*
 * Returns a borrowed pointer to the public key of a recovery key pair, valid
 * until key is freed (SPEC.md §4.1.2).
 */
SHYAKE_API const shyake_dsa_public_key *
shyake_recovery_key_public(const shyake_recovery_key *key);

/* Wipes the secret key material and frees a recovery key pair; no-op on NULL. */
SHYAKE_API void shyake_recovery_key_free(shyake_recovery_key *key);

/*
 * Generates a fresh ML-KEM-1024 encryption key pair from the OS CSPRNG
 * (SPEC.md §5.1, §5.2, §7.2).
 */
SHYAKE_API shyake_err shyake_kem_key_generate(shyake_kem_key **out);

/*
 * Returns a borrowed pointer to the public key of an encryption key pair, valid
 * until key is freed (SPEC.md §4.1.3).
 */
SHYAKE_API const shyake_kem_public_key *
shyake_kem_key_public(const shyake_kem_key *key);

/* Wipes the secret key material and frees an encryption key pair; no-op on NULL. */
SHYAKE_API void shyake_kem_key_free(shyake_kem_key *key);

/*
 * Encodes a 32-byte recovery seed into its 24-word BIP-39 English phrase plus a
 * NUL terminator (SPEC.md §6.9).
 */
SHYAKE_API shyake_err shyake_phrase_encode(char *out, size_t out_cap,
					   size_t *out_len, const uint8_t *seed,
					   size_t seed_len);

/*
 * Strictly decodes a 24-word recovery phrase into its 32-byte seed, rejecting
 * wrong word counts, unknown words, and bad checksums (SPEC.md §6.9).
 */
SHYAKE_API shyake_err shyake_phrase_decode(uint8_t *seed_out, size_t seed_cap,
					   const char *phrase,
					   size_t      phrase_len);

/*
 * Decodes a 24-word recovery phrase into its 32-byte seed, also accepting the
 * unique first four letters of any word longer than four letters (SPEC.md §6.9).
 */
SHYAKE_API shyake_err shyake_phrase_decode_abbreviated(uint8_t	  *seed_out,
						       size_t	   seed_cap,
						       const char *phrase,
						       size_t	   phrase_len);

/*
 * Computes the identity fingerprint SHA-256("shyake/v1/fingerprint" ||
 * identity_pk || recovery_pk) (SPEC.md §5.7, §8.5).
 */
SHYAKE_API shyake_err shyake_fingerprint_compute(
	shyake_fingerprint **out, const shyake_dsa_public_key *identity_pk,
	const shyake_dsa_public_key *recovery_pk);

/* Parses a 32-byte raw fingerprint into a handle (SPEC.md §5.7). */
SHYAKE_API shyake_err shyake_fingerprint_from_bytes(shyake_fingerprint **out,
						    const uint8_t	*buf,
						    size_t		 len);

/* Parses a 64-character lowercase hex fingerprint into a handle (SPEC.md §6.2). */
SHYAKE_API shyake_err shyake_fingerprint_from_hex(shyake_fingerprint **out,
						  const char *hex, size_t len);

/* Returns the 32 raw bytes of a fingerprint (SPEC.md §5.7). */
SHYAKE_API const uint8_t *
shyake_fingerprint_bytes(const shyake_fingerprint *fp);

/* Returns 1 when two fingerprints are equal, 0 otherwise (SPEC.md §4.2, §8.5). */
SHYAKE_API int shyake_fingerprint_equal(const shyake_fingerprint *a,
					const shyake_fingerprint *b);

/*
 * Formats a fingerprint as 64 lowercase hex characters plus NUL
 * (SPEC.md §4.2, §6.2).
 */
SHYAKE_API shyake_err shyake_fingerprint_hex(char *out, size_t out_cap,
					     size_t		      *out_len,
					     const shyake_fingerprint *fp);

/*
 * Formats a fingerprint in the 30-digit display form (6 groups of 5 digits)
 * plus NUL (SPEC.md §8.5).
 */
SHYAKE_API shyake_err shyake_fingerprint_display(char *out, size_t out_cap,
						 size_t *out_len,
						 const shyake_fingerprint *fp);

/*
 * Draws the 9 rows of 17 randomart cells, each terminated by '\n', plus NUL
 * (SPEC.md Appendix A).
 */
SHYAKE_API shyake_err shyake_fingerprint_randomart(char *out, size_t out_cap,
						   size_t *out_len,
						   const shyake_fingerprint *fp);

/*
 * Draws the randomart with the recommended [ML-DSA-87] / [SHA256] frame plus
 * NUL (SPEC.md Appendix A).
 */
SHYAKE_API shyake_err
shyake_fingerprint_randomart_framed(char *out, size_t out_cap, size_t *out_len,
				    const shyake_fingerprint *fp);

/* Frees a fingerprint handle; does nothing on NULL. */
SHYAKE_API void shyake_fingerprint_free(shyake_fingerprint *fp);

/*
 * Formats a verification URI "shyake:<address>?fp=<hex>" plus NUL
 * (SPEC.md §8.6).
 */
SHYAKE_API shyake_err shyake_verification_uri_encode(
	char *out, size_t out_cap, size_t *out_len, const shyake_address *addr,
	const shyake_fingerprint *fp);

/*
 * Strictly parses a verification URI into its canonical address and 32-byte
 * fingerprint handles (SPEC.md §8.6).
 */
SHYAKE_API shyake_err shyake_verification_uri_parse(shyake_address **addr_out,
						    shyake_fingerprint **fp_out,
						    const char		*uri,
						    size_t		 len);

/*
 * Strictly decodes a 6216-byte Key Endorsement, checking magic, version,
 * not_after > not_before, and the FIPS 203 kem_key check (SPEC.md §6.1, §6.4).
 */
SHYAKE_API shyake_err shyake_endorsement_decode(shyake_endorsement **out,
						const uint8_t *buf, size_t len);

/* Encodes a Key Endorsement into its 6216-byte wire form (SPEC.md §6.4). */
SHYAKE_API shyake_err shyake_endorsement_encode(uint8_t *out, size_t out_cap,
						size_t *out_len,
						const shyake_endorsement *end);

/*
 * Returns a borrowed pointer to the endorsed ML-KEM-1024 public key
 * (SPEC.md §6.4).
 */
SHYAKE_API const shyake_kem_public_key *
shyake_endorsement_kem_key(const shyake_endorsement *end);

/* Computes the 8-byte kem_key_id of an endorsement (SPEC.md §4.1.3, §5.7). */
SHYAKE_API shyake_err shyake_endorsement_key_id(
	uint8_t id_out[SHYAKE_KEY_ID_LEN], const shyake_endorsement *end);

/* Returns not_before in Unix seconds (SPEC.md §6.4). */
SHYAKE_API uint64_t shyake_endorsement_not_before(const shyake_endorsement *end);

/* Returns not_after in Unix seconds (SPEC.md §6.4). */
SHYAKE_API uint64_t shyake_endorsement_not_after(const shyake_endorsement *end);

/*
 * Verifies a decoded Key Endorsement against identity_pk and max_validity
 * (90 days), producing a verified handle on success (SPEC.md §6.4, §7.2).
 */
SHYAKE_API shyake_err shyake_endorsement_verify(
	shyake_verified_endorsement **out, const shyake_endorsement *end,
	const shyake_dsa_public_key *identity_pk);

/* Frees an unverified Key Endorsement handle; does nothing on NULL. */
SHYAKE_API void shyake_endorsement_free(shyake_endorsement *end);

/*
 * Constructs and signs a Key Endorsement with an identity key using context
 * "shyake/v1/endorsement" (SPEC.md §5.3, §6.4, §7.2).
 */
SHYAKE_API shyake_err shyake_endorsement_sign(
	shyake_verified_endorsement **out, const shyake_identity_key *identity,
	const shyake_kem_public_key *kem_key, uint64_t not_before,
	uint64_t not_after);

/* Encodes a verified Key Endorsement into its 6216-byte wire form (SPEC.md §6.4). */
SHYAKE_API shyake_err shyake_verified_endorsement_encode(
	uint8_t *out, size_t out_cap, size_t *out_len,
	const shyake_verified_endorsement *ve);

/*
 * Returns a borrowed pointer to the endorsed ML-KEM-1024 public key
 * (SPEC.md §6.4).
 */
SHYAKE_API const shyake_kem_public_key *
shyake_verified_endorsement_kem_key(const shyake_verified_endorsement *ve);

/* Computes the 8-byte kem_key_id of a verified endorsement (SPEC.md §5.7). */
SHYAKE_API shyake_err
shyake_verified_endorsement_key_id(uint8_t id_out[SHYAKE_KEY_ID_LEN],
				   const shyake_verified_endorsement *ve);

/* Returns not_before in Unix seconds (SPEC.md §6.4). */
SHYAKE_API uint64_t
shyake_verified_endorsement_not_before(const shyake_verified_endorsement *ve);

/* Returns not_after in Unix seconds (SPEC.md §6.4). */
SHYAKE_API uint64_t
shyake_verified_endorsement_not_after(const shyake_verified_endorsement *ve);

/*
 * Returns 1 when a sender may encrypt to this key at Unix time now, allowing
 * 300 seconds of clock skew on both ends, or 0 otherwise (SPEC.md §7.2).
 */
SHYAKE_API int
shyake_verified_endorsement_valid_at(const shyake_verified_endorsement *ve,
				     uint64_t				now);

/* Frees a verified Key Endorsement handle; does nothing on NULL. */
SHYAKE_API void
shyake_verified_endorsement_free(shyake_verified_endorsement *ve);

/* Strictly decodes a Burn Statement (SPEC.md §6.1, §6.7). */
SHYAKE_API shyake_err shyake_burn_decode(shyake_burn **out, const uint8_t *buf,
					 size_t len);

/*
 * Constructs and signs a Burn Statement with the actor's identity key using
 * context "shyake/v1/burn" (SPEC.md §5.3, §6.7).
 */
SHYAKE_API shyake_err shyake_burn_sign(shyake_burn		**out,
				       const shyake_identity_key *identity,
				       const uint8_t		 *mail_id,
				       size_t			  mail_id_len,
				       const shyake_address	 *actor,
				       uint64_t			  issued_at);

/* Encodes a Burn Statement into its wire form (SPEC.md §6.7). */
SHYAKE_API shyake_err shyake_burn_encode(uint8_t *out, size_t out_cap,
					 size_t		   *out_len,
					 const shyake_burn *burn);

/*
 * Verifies a Burn Statement signature against the actor's identity public key
 * using context "shyake/v1/burn" (SPEC.md §5.3, §6.7).
 */
SHYAKE_API shyake_err shyake_burn_verify(
	const shyake_burn *burn, const shyake_dsa_public_key *identity_pk);

/* Returns the 32-byte mail_id of a Burn Statement (SPEC.md §6.7). */
SHYAKE_API const uint8_t *shyake_burn_mail_id(const shyake_burn *burn);

/* Returns a borrowed pointer to the canonical actor address (SPEC.md §6.7). */
SHYAKE_API const shyake_address *shyake_burn_actor(const shyake_burn *burn);

/* Returns issued_at in Unix seconds (SPEC.md §6.7). */
SHYAKE_API uint64_t shyake_burn_issued_at(const shyake_burn *burn);

/* Frees a Burn Statement handle; does nothing on NULL. */
SHYAKE_API void shyake_burn_free(shyake_burn *burn);

/* Strictly decodes an Identity Replacement Statement (SPEC.md §6.1, §6.8). */
SHYAKE_API shyake_err shyake_replacement_decode(shyake_replacement **out,
						const uint8_t *buf, size_t len);

/*
 * Constructs and signs an Identity Replacement Statement with the old recovery
 * key using context "shyake/v1/replace" (SPEC.md §5.3, §6.8, §7.5).
 */
SHYAKE_API shyake_err shyake_replacement_sign(
	shyake_replacement **out, const shyake_recovery_key *old_recovery,
	const shyake_address	    *address,
	const shyake_fingerprint    *old_fingerprint,
	const shyake_dsa_public_key *new_identity_key,
	const shyake_dsa_public_key *new_recovery_key, uint64_t issued_at);

/* Encodes an Identity Replacement Statement into its wire form (SPEC.md §6.8). */
SHYAKE_API shyake_err shyake_replacement_encode(uint8_t *out, size_t out_cap,
						size_t *out_len,
						const shyake_replacement *rep);

/*
 * Verifies an Identity Replacement Statement signature against the old recovery
 * public key using context "shyake/v1/replace" (SPEC.md §5.3, §6.8).
 */
SHYAKE_API shyake_err
shyake_replacement_verify(const shyake_replacement    *rep,
			  const shyake_dsa_public_key *old_recovery_pk);

/* Returns a borrowed pointer to the canonical account address (SPEC.md §6.8). */
SHYAKE_API const shyake_address *
shyake_replacement_address(const shyake_replacement *rep);

/* Returns a borrowed pointer to old_fingerprint (SPEC.md §6.8). */
SHYAKE_API const shyake_fingerprint *
shyake_replacement_old_fingerprint(const shyake_replacement *rep);

/* Returns a borrowed pointer to new_identity_key (SPEC.md §6.8). */
SHYAKE_API const shyake_dsa_public_key *
shyake_replacement_new_identity_key(const shyake_replacement *rep);

/* Returns a borrowed pointer to new_recovery_key (SPEC.md §6.8). */
SHYAKE_API const shyake_dsa_public_key *
shyake_replacement_new_recovery_key(const shyake_replacement *rep);

/* Returns issued_at in Unix seconds (SPEC.md §6.8). */
SHYAKE_API uint64_t shyake_replacement_issued_at(const shyake_replacement *rep);

/*
 * Computes the fingerprint of the new identity introduced by rep
 * (SPEC.md §5.7, §6.8).
 */
SHYAKE_API shyake_err shyake_replacement_new_fingerprint(
	shyake_fingerprint **out, const shyake_replacement *rep);

/* Frees an Identity Replacement Statement handle; does nothing on NULL. */
SHYAKE_API void shyake_replacement_free(shyake_replacement *rep);

#ifdef __cplusplus
}
#endif

#endif
