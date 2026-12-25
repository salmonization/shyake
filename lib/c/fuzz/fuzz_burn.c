#include "object.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	struct shyake_burn *burn;
	enum shyake_status  status = shyake_burn_decode(&burn, data, len);
	struct object	    o = { .len = 0 };
	const u8	   *kept;
	usize		    kept_len;

	if (status) {
		REQUIRE(!burn);
		REQUIRE(is_decode_error(status) || is_address_error(status));
		return 0;
	}
	add(&o, "SHYB\1", 5);
	add(&o, shyake_burn_mail_id(burn), SHYAKE_MAIL_ID_LEN);
	add_address(&o, shyake_burn_actor(burn));
	add_u64(&o, shyake_burn_issued_at(burn));
	kept = shyake_burn_bytes(burn, &kept_len);
	require_same(&o, kept, kept_len, data, len);
	REQUIRE(shyake_burn_verify(burn, any_key()) ==
		SHYAKE_ERR_SIGNATURE_INVALID);
	shyake_burn_free(burn);
	return 0;
}
