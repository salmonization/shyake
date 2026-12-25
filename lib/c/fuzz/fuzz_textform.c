#include <stdlib.h>
#include <string.h>

#include "fuzz.h"
#include "shyake.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const char *s = (const char *)data;
	usize	    dec_len = 0, enc_len = 0;

	if (len > 4096)
		return 0;
	if (shyake_base64url_decode(NULL, 0, &dec_len, s, len) !=
	    SHYAKE_ERR_MALFORMED) {
		u8   *bin = dec_len > 0 ? malloc(dec_len) : NULL;
		char *re = malloc(len + 1);

		REQUIRE(re != NULL && (dec_len == 0 || bin != NULL));
		REQUIRE(shyake_base64url_decode(bin, dec_len, &dec_len, s,
						len) == SHYAKE_OK);
		REQUIRE(shyake_base64url_encode(re, len + 1, &enc_len, bin,
						dec_len) == SHYAKE_OK);
		REQUIRE(enc_len == len);
		if (len > 0)
			REQUIRE(memcmp(re, s, len) == 0);
		free(bin);
		free(re);
	}
	if ((len & 1U) == 0) {
		usize hex_bytes = len / 2;
		u8   *bin = hex_bytes > 0 ? malloc(hex_bytes) : NULL;

		REQUIRE(hex_bytes == 0 || bin != NULL);
		if (shyake_hex_decode(bin, hex_bytes, s, len, hex_bytes) ==
		    SHYAKE_OK) {
			char *re = malloc(len + 1);

			REQUIRE(re != NULL);
			REQUIRE(shyake_hex_encode(re, len + 1, &enc_len, bin,
						  hex_bytes) == SHYAKE_OK);
			REQUIRE(enc_len == len);
			if (len > 0)
				REQUIRE(memcmp(re, s, len) == 0);
			free(re);
		}
		free(bin);
	}
	return 0;
}
