#include <string.h>

#include "fuzz.h"
#include "shyake.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	shyake_endorsement *end = NULL;
	shyake_err	    err;

	err = shyake_endorsement_decode(&end, data, len);
	if (err != SHYAKE_OK) {
		REQUIRE(end == NULL);
		REQUIRE(shyake_err_reason(err) != NULL);
		return 0;
	}
	REQUIRE(len == SHYAKE_ENDORSEMENT_LEN);
	REQUIRE(shyake_endorsement_not_after(end) >
		shyake_endorsement_not_before(end));
	{
		u8    re[SHYAKE_ENDORSEMENT_LEN];
		u8    kid[SHYAKE_KEY_ID_LEN];
		usize re_len = 0;

		REQUIRE(shyake_endorsement_encode(re, sizeof(re), &re_len,
						  end) == SHYAKE_OK);
		REQUIRE(re_len == len && memcmp(re, data, len) == 0);
		REQUIRE(shyake_endorsement_key_id(kid, end) == SHYAKE_OK);
	}
	shyake_endorsement_free(end);
	return 0;
}
