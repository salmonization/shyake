#include "object.h"

static bool below_q(const u8 *v)
{
	usize i;

	for (i = 0; i < 1536; i += 3)
		if ((v[i] | (v[i + 1] & 0xf) << 8) >= 3329 ||
		    (v[i + 1] >> 4 | v[i + 2] << 4) >= 3329)
			return false;
	return true;
}

/* SPEC.md §6.4, written again. Times compare as their big-endian bytes. */
static bool is_endorsement(const u8 *data, usize len)
{
	return len == 6216 && memcmp(data, "SHYN\1", 5) == 0 &&
	       below_q(data + 5) && memcmp(data + 1581, data + 1573, 8) > 0;
}

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	struct shyake_verified_endorsement *verified;
	struct shyake_endorsement	   *e;
	enum shyake_status		    status;
	struct object			    o = { .len = 0 };
	u8				    hash[SHY_SHA256_LEN];
	const u8			   *kept;
	usize				    kept_len;
	u64				    period;

	status = shyake_endorsement_decode(&e, data, len);
	REQUIRE((status == SHYAKE_OK) == is_endorsement(data, len));
	if (status) {
		REQUIRE(!e);
		REQUIRE(is_decode_error(status) ||
			status == SHYAKE_ERR_KEM_KEY_CHECK ||
			status == SHYAKE_ERR_NOT_AFTER_BEFORE_NOT_BEFORE);
		return 0;
	}
	add(&o, "SHYN\1", 5);
	add(&o, shyake_endorsement_kem_key(e), SHYAKE_KEM_KEY_LEN);
	add_u64(&o, shyake_endorsement_not_before(e));
	add_u64(&o, shyake_endorsement_not_after(e));
	kept = shyake_endorsement_bytes(e, &kept_len);
	require_same(&o, kept, kept_len, data, len);
	REQUIRE(shy_sha256(hash, data + 5, SHYAKE_KEM_KEY_LEN) == SHY_OK);
	REQUIRE(memcmp(hash, shyake_endorsement_kem_key_id(e),
		       SHYAKE_KEM_KEY_ID_LEN) == 0);

	period = shyake_endorsement_not_after(e) -
		 shyake_endorsement_not_before(e);
	status = shyake_endorsement_verify(&verified, e, any_key());
	REQUIRE(status == (period > 90 * 86400 ? SHYAKE_ERR_VALIDITY_TOO_LONG :
						 SHYAKE_ERR_SIGNATURE_INVALID));
	REQUIRE(!verified);
	shyake_endorsement_free(e);
	return 0;
}
