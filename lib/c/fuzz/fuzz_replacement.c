#include "object.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	struct shyake_replacement *st;
	enum shyake_status status = shyake_replacement_decode(&st, data, len);
	struct object	   o = { .len = 0 };
	const struct shyake_public_key *identity_key, *recovery_key;
	u8				fp[SHYAKE_FINGERPRINT_LEN];
	const u8		       *kept;
	usize				kept_len;

	if (status) {
		REQUIRE(!st);
		REQUIRE(is_decode_error(status) || is_address_error(status));
		return 0;
	}
	identity_key = shyake_replacement_new_identity_key(st);
	recovery_key = shyake_replacement_new_recovery_key(st);
	add(&o, "SHYR\1", 5);
	add_address(&o, shyake_replacement_address(st));
	add(&o, shyake_replacement_old_fingerprint(st), SHYAKE_FINGERPRINT_LEN);
	add(&o, shyake_public_key_bytes(identity_key), SHYAKE_PUBLIC_KEY_LEN);
	add(&o, shyake_public_key_bytes(recovery_key), SHYAKE_PUBLIC_KEY_LEN);
	add_u64(&o, shyake_replacement_issued_at(st));
	kept = shyake_replacement_bytes(st, &kept_len);
	require_same(&o, kept, kept_len, data, len);
	REQUIRE(shyake_fingerprint(fp, identity_key, recovery_key) ==
		SHYAKE_OK);
	REQUIRE(memcmp(fp, shyake_replacement_new_fingerprint(st),
		       sizeof(fp)) == 0);
	REQUIRE(shyake_replacement_verify(st, any_key()) ==
		SHYAKE_ERR_SIGNATURE_INVALID);
	shyake_replacement_free(st);
	return 0;
}
