#include <string.h>

#include "fuzz.h"
#include "shyake.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const char     *s = (const char *)data;
	shyake_address *a = NULL, *b = NULL;
	shyake_host    *h = NULL, *h2 = NULL;

	if (shyake_address_parse(&a, s, len) == SHYAKE_OK) {
		REQUIRE(shyake_address_len(a) == len);
		REQUIRE(memcmp(shyake_address_str(a), s, len) == 0);
		REQUIRE(shyake_address_canonicalize(&b, s, len) == SHYAKE_OK);
		REQUIRE(shyake_address_equal(a, b) == 1);
		REQUIRE(shyake_host_parse(&h, shyake_address_host(a),
					  strlen(shyake_address_host(a))) ==
			SHYAKE_OK);
		shyake_host_free(h);
		shyake_address_free(b);
		shyake_address_free(a);
		a = NULL;
		b = NULL;
		h = NULL;
	}
	if (shyake_address_canonicalize(&a, s, len) == SHYAKE_OK) {
		REQUIRE(shyake_address_parse(&b, shyake_address_str(a),
					     shyake_address_len(a)) ==
			SHYAKE_OK);
		REQUIRE(shyake_address_equal(a, b) == 1);
		shyake_address_free(b);
		shyake_address_free(a);
	}
	if (shyake_host_parse(&h, s, len) == SHYAKE_OK) {
		REQUIRE(shyake_host_len(h) == len);
		REQUIRE(memcmp(shyake_host_str(h), s, len) == 0);
		REQUIRE(shyake_host_canonicalize(&h2, s, len) == SHYAKE_OK);
		REQUIRE(strcmp(shyake_host_str(h), shyake_host_str(h2)) == 0);
		shyake_host_free(h2);
		shyake_host_free(h);
		h = NULL;
		h2 = NULL;
	}
	if (shyake_host_canonicalize(&h, s, len) == SHYAKE_OK) {
		REQUIRE(shyake_host_parse(&h2, shyake_host_str(h),
					  shyake_host_len(h)) == SHYAKE_OK);
		REQUIRE(strcmp(shyake_host_str(h), shyake_host_str(h2)) == 0);
		shyake_host_free(h2);
		shyake_host_free(h);
	}
	return 0;
}
