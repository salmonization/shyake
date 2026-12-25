#include <string.h>

#include "fuzz.h"
#include "shyake.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const char *s = (const char *)data;
	u8	    seed[SHYAKE_SEED_LEN], seed2[SHYAKE_SEED_LEN];
	char	    re[SHYAKE_PHRASE_MAX + 1];
	usize	    re_len = 0;
	shyake_err  err;

	err = shyake_phrase_decode(seed, sizeof(seed), s, len);
	if (err == SHYAKE_OK) {
		REQUIRE(shyake_phrase_encode(re, sizeof(re), &re_len, seed,
					     sizeof(seed)) == SHYAKE_OK);
		REQUIRE(re_len == len && memcmp(re, s, len) == 0);
		REQUIRE(shyake_phrase_decode_abbreviated(seed2, sizeof(seed2),
							 s, len) == SHYAKE_OK);
		REQUIRE(memcmp(seed, seed2, sizeof(seed)) == 0);
	} else {
		REQUIRE(shyake_err_reason(err) != NULL);
	}

	err = shyake_phrase_decode_abbreviated(seed, sizeof(seed), s, len);
	if (err == SHYAKE_OK) {
		REQUIRE(shyake_phrase_encode(re, sizeof(re), &re_len, seed,
					     sizeof(seed)) == SHYAKE_OK);
		REQUIRE(shyake_phrase_decode(seed2, sizeof(seed2), re,
					     re_len) == SHYAKE_OK);
		REQUIRE(memcmp(seed, seed2, sizeof(seed)) == 0);
	} else {
		REQUIRE(shyake_err_reason(err) != NULL);
	}
	return 0;
}
