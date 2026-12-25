#include "object.h"

static bool is_lower_of(const char *lower, const char *text, usize len)
{
	usize i;
	char  c;

	for (i = 0; i < len; i++) {
		c = text[i];
		if (c >= 'A' && c <= 'Z')
			c = (char)(c + 32);
		if (c != lower[i])
			return false;
	}
	return lower[len] == '\0';
}

/*
 * What holds for every address and every host: the strict parser takes a text
 * exactly when it is its own canonical form, and canonicalizing changes only
 * the case and port 443.
 */
static void check(const char *text, usize len, enum shyake_status parsed,
		  enum shyake_status canonicalized, const char *canonical,
		  usize longest)
{
	usize canonical_len;

	REQUIRE(parsed == SHYAKE_OK ||
		parsed == SHYAKE_ERR_NONCANONICAL_ADDRESS);
	if (canonicalized) {
		REQUIRE(canonicalized == SHYAKE_ERR_NONCANONICAL_ADDRESS);
		REQUIRE(parsed);
		return;
	}
	canonical_len = strlen(canonical);
	REQUIRE(canonical_len >= 1 && canonical_len <= longest);
	REQUIRE(is_lower_of(canonical, text, canonical_len));
	if (canonical_len != len)
		REQUIRE(len == canonical_len + 4 &&
			memcmp(text + canonical_len, ":443", 4) == 0);
	REQUIRE((parsed == SHYAKE_OK) ==
		(canonical_len == len && memcmp(canonical, text, len) == 0));
}

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const char	      *text = (const char *)data;
	struct shyake_address *a, *canonical, *again;
	struct shyake_host    *h, *canonical_host;
	enum shyake_status     parsed, canonicalized;

	parsed = shyake_address_parse(&a, text, len);
	canonicalized = shyake_address_canonicalize(&canonical, text, len);
	check(text, len, parsed, canonicalized,
	      canonical ? shyake_address_text(canonical) : NULL, 255);
	if (canonical) {
		text = shyake_address_text(canonical);
		REQUIRE(shyake_address_parse(&again, text, strlen(text)) ==
			SHYAKE_OK);
		shyake_address_free(again);
		text = shyake_address_host(canonical);
		REQUIRE(shyake_host_parse(&h, text, strlen(text)) == SHYAKE_OK);
		shyake_host_free(h);
	}
	shyake_address_free(a);
	shyake_address_free(canonical);

	text = (const char *)data;
	parsed = shyake_host_parse(&h, text, len);
	canonicalized = shyake_host_canonicalize(&canonical_host, text, len);
	check(text, len, parsed, canonicalized,
	      canonical_host ? shyake_host_text(canonical_host) : NULL, 250);
	shyake_host_free(h);
	shyake_host_free(canonical_host);
	return 0;
}
