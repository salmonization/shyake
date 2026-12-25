#ifndef SHY_INTERNAL_H
#define SHY_INTERNAL_H

#include <stdbool.h>

#include "crypto.h"
#include "shyake.h"
#include "types.h"

/* Domain separation labels (SPEC.md §5.3). */
#define SHY_LABEL_ENDORSEMENT "shyake/v1/endorsement"
#define SHY_LABEL_BURN	      "shyake/v1/burn"
#define SHY_LABEL_REPLACE     "shyake/v1/replace"
#define SHY_LABEL_FINGERPRINT "shyake/v1/fingerprint"

struct shyake_address {
	char  text[SHYAKE_ADDRESS_MAX + 1];
	char  local[33];
	usize len;
	usize local_len;
};

struct shyake_host {
	char  text[SHYAKE_ADDRESS_MAX + 1];
	usize len;
};

struct shyake_dsa_public_key {
	u8 bytes[SHY_MLDSA_PK_LEN];
};

struct shyake_kem_public_key {
	u8 bytes[SHY_MLKEM_PK_LEN];
};

struct shyake_identity_key {
	struct shyake_dsa_public_key pub;
	u8			     sk[SHY_MLDSA_SK_LEN];
};

struct shyake_recovery_key {
	struct shyake_dsa_public_key pub;
	u8			     sk[SHY_MLDSA_SK_LEN];
};

struct shyake_kem_key {
	struct shyake_kem_public_key pub;
	u8			     sk[SHY_MLKEM_SK_LEN];
};

struct shyake_fingerprint {
	u8 bytes[SHY_SHA256_LEN];
};

struct shyake_endorsement {
	struct shyake_kem_public_key kem_key;
	u64			     not_before;
	u64			     not_after;
	u8			     sig[SHY_MLDSA_SIG_LEN];
};

struct shyake_verified_endorsement {
	struct shyake_endorsement e;
};

struct shyake_burn {
	u8		      mail_id[SHYAKE_MAIL_ID_LEN];
	struct shyake_address actor;
	u64		      issued_at;
	u8		      sig[SHY_MLDSA_SIG_LEN];
};

struct shyake_replacement {
	struct shyake_address	     address;
	struct shyake_fingerprint    old_fingerprint;
	struct shyake_dsa_public_key new_identity_key;
	struct shyake_dsa_public_key new_recovery_key;
	u64			     issued_at;
	u8			     sig[SHY_MLDSA_SIG_LEN];
};

/* Maps an internal crypto-layer error to the public error code. */
shyake_err shy_map_err(enum shy_err err);

/* Strict canonical address and host validation into caller-owned structs. */
shyake_err shy_address_init_strict(struct shyake_address *dst, const char *s,
				   usize len);
shyake_err shy_address_init_canon(struct shyake_address *dst, const char *s,
				  usize len);
shyake_err shy_host_init_strict(struct shyake_host *dst, const char *s,
				usize len);
shyake_err shy_host_init_canon(struct shyake_host *dst, const char *s,
			       usize len);

/* Computes SHA-256("shyake/v1/fingerprint" || id_pk || rec_pk) (§5.7). */
shyake_err shy_fingerprint_raw(u8	out[SHY_SHA256_LEN],
			       const u8 id_pk[SHY_MLDSA_PK_LEN],
			       const u8 rec_pk[SHY_MLDSA_PK_LEN]);

/* Computes the first 8 bytes of SHA-256(kem_pk) (§5.7). */
shyake_err shy_kem_key_id_raw(u8       id_out[SHYAKE_KEY_ID_LEN],
			      const u8 kem_pk[SHY_MLKEM_PK_LEN]);

/* Wire reader and writer (SPEC.md §6.1). The first error sticks. */
struct shy_reader {
	const u8  *buf;
	usize	   len;
	usize	   pos;
	shyake_err err;
};

struct shy_writer {
	u8	  *buf;
	usize	   cap;
	usize	   pos;
	shyake_err err;
};

void	   shy_r_init(struct shy_reader *r, const u8 *buf, usize len);
const u8  *shy_r_next(struct shy_reader *r, usize n);
void	   shy_r_fixed(struct shy_reader *r, u8 *dst, usize n);
u8	   shy_r_u8(struct shy_reader *r);
u64	   shy_r_u64(struct shy_reader *r);
void	   shy_r_magic(struct shy_reader *r, const char magic[4]);
void	   shy_r_version(struct shy_reader *r);
void	   shy_r_address(struct shy_reader *r, struct shyake_address *out);
shyake_err shy_r_end(struct shy_reader *r);

void shy_w_init(struct shy_writer *w, u8 *buf, usize cap);
void shy_w_raw(struct shy_writer *w, const u8 *src, usize n);
void shy_w_u8(struct shy_writer *w, u8 v);
void shy_w_u64(struct shy_writer *w, u64 v);
void shy_w_header(struct shy_writer *w, const char magic[4]);
void shy_w_address(struct shy_writer *w, const struct shyake_address *addr);

#endif
