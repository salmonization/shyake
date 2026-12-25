#include <string.h>

#include "fuzz.h"
#include "shyake.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const char	   *s = (const char *)data;
	shyake_address	   *addr = NULL;
	shyake_fingerprint *fp = NULL;
	char		    re[SHYAKE_VERIFICATION_URI_MAX + 1];
	char		    disp[SHYAKE_FINGERPRINT_DISPLAY_LEN + 1];
	char		    art[SHYAKE_RANDOMART_LEN + 1];
	usize		    re_len = 0;

	if (shyake_verification_uri_parse(&addr, &fp, s, len) != SHYAKE_OK) {
		REQUIRE(addr == NULL && fp == NULL);
		return 0;
	}
	REQUIRE(shyake_verification_uri_encode(re, sizeof(re), &re_len, addr,
					       fp) == SHYAKE_OK);
	REQUIRE(re_len == len && memcmp(re, s, len) == 0);
	REQUIRE(shyake_fingerprint_display(disp, sizeof(disp), NULL, fp) ==
		SHYAKE_OK);
	REQUIRE(shyake_fingerprint_randomart(art, sizeof(art), NULL, fp) ==
		SHYAKE_OK);
	shyake_address_free(addr);
	shyake_fingerprint_free(fp);
	return 0;
}
