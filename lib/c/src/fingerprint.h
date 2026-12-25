#ifndef SHY_FINGERPRINT_H
#define SHY_FINGERPRINT_H

#include "shyake.h"
#include "types.h"

/* The fingerprint of two keys (SPEC.md §5.7). After an error out is zero. */
enum shyake_status
shy_fingerprint(u8				out[SHYAKE_FINGERPRINT_LEN],
		const struct shyake_public_key *identity_key,
		const struct shyake_public_key *recovery_key);

#endif
