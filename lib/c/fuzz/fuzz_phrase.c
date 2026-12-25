#include "object.h"
#include "phrase.h"

static bool is_phrase_error(enum shyake_status status)
{
	return status == SHYAKE_ERR_WORD_COUNT ||
	       status == SHYAKE_ERR_UNKNOWN_WORD ||
	       status == SHYAKE_ERR_BAD_CHECKSUM;
}

/* That text is phrase with some words cut to four letters. */
static bool is_short_form(const char *text, usize len, const char *phrase)
{
	usize i = 0;
	usize letters = 0;

	for (; *phrase; phrase++) {
		if (i < len && text[i] == *phrase) {
			letters = *phrase == ' ' ? 0 : letters + 1;
			i++;
		} else if (letters != 4) {
			return false;
		}
	}
	return i == len;
}

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const char	  *text = (const char *)data;
	u8		   seed[32], again[32];
	char		   phrase[SHYAKE_PHRASE_SIZE];
	enum shyake_status full, cut;

	full = shy_phrase_decode(seed, text, len, false);
	cut = shy_phrase_decode(again, text, len, true);
	REQUIRE(full == SHYAKE_OK || is_phrase_error(full));
	REQUIRE(cut == SHYAKE_OK || is_phrase_error(cut));
	if (!full) {
		REQUIRE(!cut && memcmp(seed, again, sizeof(seed)) == 0);
		REQUIRE(shy_phrase_encode(phrase, seed) == SHYAKE_OK);
		REQUIRE(strlen(phrase) == len &&
			memcmp(phrase, text, len) == 0);
	}
	if (!cut) {
		REQUIRE(shy_phrase_encode(phrase, again) == SHYAKE_OK);
		REQUIRE(is_short_form(text, len, phrase));
	}
	return 0;
}
