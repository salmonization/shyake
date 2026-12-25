#include "object.h"

/* Base64url, hex, and a public key, each from the same input. */
int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	static u8		  bytes[12288];
	static char		  text[24580];
	struct shyake_public_key *key;
	enum shyake_status	  status;
	usize			  n;

	if (len > sizeof(bytes))
		return 0;
	status = shyake_base64url_decode(bytes, sizeof(bytes), &n,
					 (const char *)data, len);
	REQUIRE(status == SHYAKE_OK || status == SHYAKE_ERR_TEXT_FORM);
	if (!status) {
		REQUIRE(shyake_base64url_encode(text, SHYAKE_BASE64URL_SIZE(n),
						bytes, n) == SHYAKE_OK);
		REQUIRE(strlen(text) == len && memcmp(text, data, len) == 0);
	}
	REQUIRE(shyake_base64url_encode(text, sizeof(text), data, len) ==
		SHYAKE_OK);
	REQUIRE(shyake_base64url_decode(bytes, sizeof(bytes), &n, text,
					strlen(text)) == SHYAKE_OK);
	REQUIRE(n == len && memcmp(bytes, data, len) == 0);

	status = shyake_hex_decode(bytes, len / 2, (const char *)data, len);
	REQUIRE(len % 2 == 0 || status == SHYAKE_ERR_LENGTH);
	if (len % 2 == 0)
		REQUIRE(status == SHYAKE_OK || status == SHYAKE_ERR_TEXT_FORM);
	if (!status) {
		REQUIRE(shyake_hex_encode(text, sizeof(text), bytes, len / 2) ==
			SHYAKE_OK);
		REQUIRE(strlen(text) == len && memcmp(text, data, len) == 0);
	}

	status = shyake_public_key_decode(&key, data, len);
	REQUIRE(status ==
		(len == SHYAKE_PUBLIC_KEY_LEN ? SHYAKE_OK : SHYAKE_ERR_LENGTH));
	if (key)
		REQUIRE(memcmp(shyake_public_key_bytes(key), data, len) == 0);
	shyake_public_key_free(key);
	return 0;
}
