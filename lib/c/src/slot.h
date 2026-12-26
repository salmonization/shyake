#ifndef SHY_SLOT_H
#define SHY_SLOT_H

#include "crypto.h"
#include "key.h"
#include "wire.h"

/* SPEC.md §5.5. */
#define SHY_CONTENT_KEY_LEN SHY_AEAD_KEY_LEN

/* SPEC.md §6.5. */
#define SHY_WRAPPED_KEY_LEN (SHY_CONTENT_KEY_LEN + SHY_AEAD_TAG_LEN)
#define SHY_SLOT_LEN \
	(SHYAKE_KEM_KEY_ID_LEN + SHY_MLKEM_CT_LEN + SHY_WRAPPED_KEY_LEN)

/* SPEC.md §5.4. */
enum shy_role {
	SHY_RECIPIENT_SLOT = 1,
	SHY_SENDER_SLOT = 2,
};

/* SPEC.md §5.4. */
enum shyake_status shy_slot_seal(u8 slot[SHY_SLOT_LEN], enum shy_role role,
				 const struct shyake_endorsement *endorsement,
				 const struct shy_span		 *header,
				 const u8 content_key[SHY_CONTENT_KEY_LEN]);

/* SPEC.md §5.4. After an error content_key is zero. */
enum shyake_status shy_slot_open(u8	       content_key[SHY_CONTENT_KEY_LEN],
				 const u8      slot[SHY_SLOT_LEN],
				 enum shy_role role,
				 const struct shyake_kem_secret *secret,
				 const struct shy_span		*header);

#endif
