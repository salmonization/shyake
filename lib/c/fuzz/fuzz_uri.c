#include "object.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	struct shyake_address *address;
	u8		       fp[SHYAKE_FINGERPRINT_LEN];
	char		       uri[SHYAKE_URI_SIZE];
	enum shyake_status     status;

	status = shyake_verification_uri_decode(&address, fp,
						(const char *)data, len);
	if (status) {
		REQUIRE(!address);
		REQUIRE(status == SHYAKE_ERR_TEXT_FORM ||
			status == SHYAKE_ERR_LENGTH ||
			status == SHYAKE_ERR_NONCANONICAL_ADDRESS);
		return 0;
	}
	shyake_verification_uri_encode(uri, address, fp);
	REQUIRE(strlen(uri) == len && memcmp(uri, data, len) == 0);
	shyake_address_free(address);
	return 0;
}
