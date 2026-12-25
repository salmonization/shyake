#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "shyake.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	shyake_replacement *rep = NULL;
	shyake_err	    err;

	err = shyake_replacement_decode(&rep, data, len);
	if (err != SHYAKE_OK) {
		REQUIRE(rep == NULL);
		REQUIRE(shyake_err_reason(err) != NULL);
		return 0;
	}
	{
		u8		   *re = malloc(SHYAKE_REPLACEMENT_MAX_LEN);
		usize		    re_len = 0;
		shyake_fingerprint *fp = NULL;

		REQUIRE(re != NULL);
		REQUIRE(shyake_replacement_encode(re,
						  SHYAKE_REPLACEMENT_MAX_LEN,
						  &re_len, rep) == SHYAKE_OK);
		REQUIRE(re_len == len && memcmp(re, data, len) == 0);
		REQUIRE(shyake_replacement_new_fingerprint(&fp, rep) ==
			SHYAKE_OK);
		shyake_fingerprint_free(fp);
		free(re);
	}
	shyake_replacement_free(rep);
	return 0;
}
