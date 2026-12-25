#ifndef SHY_KEY_H
#define SHY_KEY_H

#include "crypto.h"
#include "shyake.h"

/* The labels of SPEC.md §5.3. */
#define SHY_LABEL_ENDORSEMENT "shyake/v1/endorsement"
#define SHY_LABEL_BURN	      "shyake/v1/burn"
#define SHY_LABEL_REPLACE     "shyake/v1/replace"
#define SHY_LABEL_FINGERPRINT "shyake/v1/fingerprint"

struct shyake_public_key {
	u8 bytes[SHY_MLDSA_PK_LEN];
};

struct shyake_identity_secret {
	struct shyake_public_key public_key;
	u8			 secret_key[SHY_MLDSA_SK_LEN];
};

struct shyake_recovery_secret {
	struct shyake_public_key public_key;
	u8			 secret_key[SHY_MLDSA_SK_LEN];
	u8			 seed[SHY_MLDSA_SEED_LEN];
};

/*
 * Every signed object of SPEC.md §6 ends with a signature over the bytes
 * before it. These two make and check it, for an object of len bytes.
 */
enum shyake_status shy_sign_object(u8 *object, usize len, const char *label,
				   const u8 secret_key[SHY_MLDSA_SK_LEN]);
enum shyake_status shy_verify_object(const u8 *object, usize len,
				     const char			    *label,
				     const struct shyake_public_key *key);

#endif
