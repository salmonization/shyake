#include <string.h>

#include "phrase.h"
#include "status.h"
#include "words.h"

#define PHRASE_WORDS 24
#define WORD_BITS    11
#define SHORT_WORD   4

/* seed || checksum (SPEC.md §6.9). */
#define BITS_LEN (SHY_MLDSA_SEED_LEN + 1)

_Static_assert(PHRASE_WORDS *WORD_BITS == BITS_LEN * 8, "bits");
_Static_assert(SHYAKE_PHRASE_SIZE == PHRASE_WORDS * (SHY_WORD_MAX + 1), "size");

static enum shyake_status checksum(u8 *out, const u8 seed[SHY_MLDSA_SEED_LEN])
{
	u8		   hash[SHY_SHA256_LEN];
	enum shyake_status status;

	status = shy_status(shy_sha256(hash, seed, SHY_MLDSA_SEED_LEN));
	*out = hash[0];
	shy_wipe(hash, sizeof(hash));
	return status;
}

enum shyake_status shy_phrase_encode(char     out[SHYAKE_PHRASE_SIZE],
				     const u8 seed[SHY_MLDSA_SEED_LEN])
{
	u8		   bits[BITS_LEN];
	usize		   bit, index, len;
	enum shyake_status status;
	char		  *end = out;

	memset(out, 0, SHYAKE_PHRASE_SIZE);
	memcpy(bits, seed, SHY_MLDSA_SEED_LEN);
	status = checksum(&bits[SHY_MLDSA_SEED_LEN], seed);
	index = 0;
	for (bit = 0; !status && bit < BITS_LEN * 8; bit++) {
		index = index << 1 | (bits[bit / 8] >> (7 - bit % 8) & 1);
		if (bit % WORD_BITS != WORD_BITS - 1)
			continue;
		len = strlen(shy_words[index]);
		if (end != out)
			*end++ = ' ';
		memcpy(end, shy_words[index], len);
		end += len;
		index = 0;
	}
	shy_wipe(bits, sizeof(bits));
	return status;
}

static bool is_word(const char *word, const char *s, usize len,
		    bool short_words)
{
	usize word_len = strlen(word);

	if (short_words && len == SHORT_WORD && word_len > SHORT_WORD)
		word_len = SHORT_WORD;
	return len == word_len && memcmp(word, s, len) == 0;
}

/* The number of the word, or SHY_WORDS. */
static usize find(const char *s, usize len, bool short_words)
{
	usize i;

	for (i = 0; i < SHY_WORDS; i++)
		if (is_word(shy_words[i], s, len, short_words))
			break;
	return i;
}

static bool has_word_count(const char *phrase, usize len)
{
	usize words = 1;
	usize i;

	for (i = 0; i < len; i++)
		words += phrase[i] == ' ';
	return words == PHRASE_WORDS;
}

/* phrase has PHRASE_WORDS - 1 spaces. */
static enum shyake_status read_words(u8 bits[BITS_LEN], const char *phrase,
				     usize len, bool short_words)
{
	const char *end = phrase + len;
	const char *space;
	usize	    word, index, i, bit;

	for (word = 0; word < PHRASE_WORDS; word++) {
		space = memchr(phrase, ' ', (usize)(end - phrase));
		if (!space)
			space = end;
		index = find(phrase, (usize)(space - phrase), short_words);
		if (index == SHY_WORDS)
			return SHYAKE_ERR_UNKNOWN_WORD;
		for (i = 0; i < WORD_BITS; i++) {
			bit = word * WORD_BITS + i;
			bits[bit / 8] |= (u8)((index >> (WORD_BITS - 1 - i) & 1)
					      << (7 - bit % 8));
		}
		phrase = space + (space < end);
	}
	return SHYAKE_OK;
}

enum shyake_status shy_phrase_decode(u8		 seed[SHY_MLDSA_SEED_LEN],
				     const char *phrase, usize len,
				     bool short_words)
{
	u8		   bits[BITS_LEN] = { 0 };
	u8		   want = 0;
	enum shyake_status status;

	if (!has_word_count(phrase, len))
		return SHYAKE_ERR_WORD_COUNT;
	status = read_words(bits, phrase, len, short_words);
	if (!status)
		status = checksum(&want, bits);
	if (!status && want != bits[SHY_MLDSA_SEED_LEN])
		status = SHYAKE_ERR_BAD_CHECKSUM;
	if (!status)
		memcpy(seed, bits, SHY_MLDSA_SEED_LEN);
	else
		shy_wipe(seed, SHY_MLDSA_SEED_LEN);
	shy_wipe(bits, sizeof(bits));
	return status;
}
