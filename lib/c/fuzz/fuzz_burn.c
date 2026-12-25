#include <string.h>

#include "fuzz.h"
#include "shyake.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	shyake_burn *burn = NULL;
	shyake_err   err;

	err = shyake_burn_decode(&burn, data, len);
	if (err != SHYAKE_OK) {
		REQUIRE(burn == NULL);
		REQUIRE(shyake_err_reason(err) != NULL);
		return 0;
	}
	{
		u8		re[SHYAKE_BURN_MAX_LEN];
		usize		re_len = 0;
		shyake_address *a = NULL;

		REQUIRE(shyake_burn_encode(re, sizeof(re), &re_len, burn) ==
			SHYAKE_OK);
		REQUIRE(re_len == len && memcmp(re, data, len) == 0);
		REQUIRE(shyake_address_parse(
				&a, shyake_address_str(shyake_burn_actor(burn)),
				shyake_address_len(shyake_burn_actor(burn))) ==
			SHYAKE_OK);
		shyake_address_free(a);
	}
	shyake_burn_free(burn);
	return 0;
}
