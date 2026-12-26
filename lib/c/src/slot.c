#include <string.h>

#include "slot.h"
#include "status.h"

#define LABEL	  "shyake/v1/key-slot"
#define LABEL_LEN (sizeof(LABEL) - 1)

/* SPEC.md §6.5. */
#define CT_OFFSET      SHYAKE_KEM_KEY_ID_LEN
#define WRAPPED_OFFSET (CT_OFFSET + SHY_MLKEM_CT_LEN)

/* SPEC.md §5.4, §5.5. */
static const u8 zero_nonce[SHY_AEAD_NONCE_LEN];

static enum shy_err wrapping_key(u8	       key[SHY_AEAD_KEY_LEN],
				 const u8      ss[SHY_MLKEM_SS_LEN],
				 enum shy_role role, const u8 *slot)
{
	u8  info[LABEL_LEN + 1 + WRAPPED_OFFSET];
	u8 *end;

	end = shy_write_bytes(info, (const u8 *)LABEL, LABEL_LEN);
	*end++ = (u8)role;
	shy_write_bytes(end, slot, WRAPPED_OFFSET);
	return shy_hkdf(key, SHY_AEAD_KEY_LEN, NULL, 0, ss, SHY_MLKEM_SS_LEN,
			info, sizeof(info));
}

enum shyake_status shy_slot_seal(u8 slot[SHY_SLOT_LEN], enum shy_role role,
				 const struct shyake_endorsement *endorsement,
				 const struct shy_span		 *header,
				 const u8 content_key[SHY_CONTENT_KEY_LEN])
{
	u8	     ss[SHY_MLKEM_SS_LEN];
	u8	     key[SHY_AEAD_KEY_LEN];
	enum shy_err err;

	memcpy(slot, shyake_endorsement_kem_key_id(endorsement),
	       SHYAKE_KEM_KEY_ID_LEN);
	err = shy_mlkem_encaps(slot + CT_OFFSET, ss,
			       shyake_endorsement_kem_key(endorsement));
	if (!err)
		err = wrapping_key(key, ss, role, slot);
	if (!err)
		err = shy_aead_seal(slot + WRAPPED_OFFSET, key, zero_nonce,
				    header->bytes, header->len, content_key,
				    SHY_CONTENT_KEY_LEN);
	shy_wipe(ss, sizeof(ss));
	shy_wipe(key, sizeof(key));
	return shy_status(err);
}

enum shyake_status shy_slot_open(u8	       content_key[SHY_CONTENT_KEY_LEN],
				 const u8      slot[SHY_SLOT_LEN],
				 enum shy_role role,
				 const struct shyake_kem_secret *secret,
				 const struct shy_span		*header)
{
	u8	     ss[SHY_MLKEM_SS_LEN];
	u8	     key[SHY_AEAD_KEY_LEN];
	enum shy_err err;

	memset(content_key, 0, SHY_CONTENT_KEY_LEN);
	if (memcmp(slot, secret->key_id, SHYAKE_KEM_KEY_ID_LEN) != 0)
		return SHYAKE_ERR_SLOT_UNOPENABLE;
	err = shy_mlkem_decaps(ss, slot + CT_OFFSET, secret->secret_key);
	if (!err)
		err = wrapping_key(key, ss, role, slot);
	if (!err)
		err = shy_aead_open(content_key, key, zero_nonce, header->bytes,
				    header->len, slot + WRAPPED_OFFSET,
				    SHY_WRAPPED_KEY_LEN);
	shy_wipe(ss, sizeof(ss));
	shy_wipe(key, sizeof(key));
	return err == SHY_ERR_DECRYPT ? SHYAKE_ERR_SLOT_UNOPENABLE :
					shy_status(err);
}
