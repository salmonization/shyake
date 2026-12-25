#include "object.h"

static enum shyake_status expected(const char *text, usize len)
{
	struct shyake_address *address;
	u8		       fp[SHYAKE_FINGERPRINT_LEN];
	usize		       at;

	if (len < 7 || memcmp(text, "shyake:", 7) != 0)
		return SHYAKE_ERR_VERIFICATION_URI;
	for (at = 7; at + 4 <= len; at++)
		if (memcmp(text + at, "?fp=", 4) == 0)
			break;
	if (at + 4 > len)
		return SHYAKE_ERR_VERIFICATION_URI;
	if (shyake_address_parse(&address, text + 7, at - 7) != SHYAKE_OK)
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	shyake_address_free(address);
	return shyake_hex_decode(fp, sizeof(fp), text + at + 4, len - at - 4);
}

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const char	      *text = (const char *)data;
	struct shyake_address *address;
	u8		       fp[SHYAKE_FINGERPRINT_LEN];
	char		       uri[SHYAKE_URI_SIZE];
	enum shyake_status     status;

	status = shyake_verification_uri_decode(&address, fp, text, len);
	REQUIRE(status == expected(text, len));
	if (status) {
		REQUIRE(!address);
		return 0;
	}
	shyake_verification_uri_encode(uri, address, fp);
	REQUIRE(strlen(uri) == len && memcmp(uri, text, len) == 0);
	shyake_address_free(address);
	return 0;
}
