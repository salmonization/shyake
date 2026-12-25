#include <string.h>

#include "bip39_words.h"
#include "internal.h"

static u32 read_bits11(const u8 bits[33], usize bit_off)
{
	u32   v = 0;
	usize i;

	for (i = 0; i < 11; i++) {
		usize p = bit_off + i;

		v = (v << 1) | ((u32)(bits[p / 8] >> (7 - (p % 8))) & 1U);
	}
	return v;
}

static void write_bits11(u8 bits[33], usize bit_off, u32 v)
{
	usize i;

	for (i = 0; i < 11; i++) {
		if (((v >> (10 - i)) & 1U) != 0) {
			usize p = bit_off + i;

			bits[p / 8] |= (u8)(1U << (7 - (p % 8)));
		}
	}
}

static int cmp_word(const char *tok, usize tok_len, const char *word)
{
	usize wlen = strlen(word);
	usize n = tok_len < wlen ? tok_len : wlen;
	int   c = memcmp(tok, word, n);

	if (c != 0)
		return c;
	if (tok_len < wlen)
		return -1;
	if (tok_len > wlen)
		return 1;
	return 0;
}

static int lookup_word(const char *tok, usize tok_len, bool abbreviated)
{
	usize lo = 0, hi = 2048;

	if (tok_len < 3 || tok_len > 8)
		return -1;
	while (lo < hi) {
		usize mid = lo + (hi - lo) / 2;
		int   c = cmp_word(tok, tok_len, shy_bip39_words[mid]);

		if (c == 0)
			return (int)mid;
		if (c < 0)
			hi = mid;
		else
			lo = mid + 1;
	}
	if (abbreviated && tok_len == 4 && lo < 2048) {
		const char *cand = shy_bip39_words[lo];

		if (strlen(cand) > 4 && memcmp(cand, tok, 4) == 0)
			return (int)lo;
	}
	return -1;
}

shyake_err shyake_phrase_encode(char *out, size_t out_cap, size_t *out_len,
				const uint8_t *seed, size_t seed_len)
{
	u8	     bits[33];
	u8	     hash[SHY_SHA256_LEN];
	u32	     idx[SHYAKE_PHRASE_WORDS];
	enum shy_err cerr;
	usize	     need = SHYAKE_PHRASE_WORDS - 1;
	usize	     i, pos = 0;

	if (!seed && seed_len > 0)
		return SHYAKE_ERR_ARGUMENT;
	if (seed_len != SHYAKE_SEED_LEN)
		return SHYAKE_ERR_LENGTH;
	cerr = shy_sha256(hash, seed, SHYAKE_SEED_LEN);
	if (cerr) {
		shy_wipe(hash, sizeof(hash));
		return shy_map_err(cerr);
	}
	memcpy(bits, seed, SHYAKE_SEED_LEN);
	bits[32] = hash[0];
	shy_wipe(hash, sizeof(hash));

	for (i = 0; i < SHYAKE_PHRASE_WORDS; i++) {
		idx[i] = read_bits11(bits, 11 * i);
		need += strlen(shy_bip39_words[idx[i]]);
	}
	shy_wipe(bits, sizeof(bits));

	if (out_len)
		*out_len = need;
	if (!out || out_cap < need + 1) {
		shy_wipe(idx, sizeof(idx));
		return SHYAKE_ERR_BUFFER;
	}
	for (i = 0; i < SHYAKE_PHRASE_WORDS; i++) {
		const char *w = shy_bip39_words[idx[i]];
		usize	    wlen = strlen(w);

		if (i > 0)
			out[pos++] = ' ';
		memcpy(out + pos, w, wlen);
		pos += wlen;
	}
	out[pos] = '\0';
	shy_wipe(idx, sizeof(idx));
	return SHYAKE_OK;
}

static shyake_err decode_phrase(uint8_t *seed_out, size_t seed_cap,
				const char *phrase, size_t phrase_len,
				bool abbreviated)
{
	u8	     bits[33] = { 0 };
	u8	     hash[SHY_SHA256_LEN];
	const char  *toks[SHYAKE_PHRASE_WORDS];
	usize	     tok_lens[SHYAKE_PHRASE_WORDS];
	usize	     count = 0;
	usize	     pos = 0;
	usize	     i;
	enum shy_err cerr;

	if (!phrase && phrase_len > 0)
		return SHYAKE_ERR_ARGUMENT;
	if (phrase_len == 0)
		return SHYAKE_ERR_WORD_COUNT;

	for (;;) {
		usize start = pos;

		while (pos < phrase_len && phrase[pos] != ' ')
			pos++;
		if (count == SHYAKE_PHRASE_WORDS)
			return SHYAKE_ERR_WORD_COUNT;
		toks[count] = phrase + start;
		tok_lens[count] = pos - start;
		count++;
		if (pos == phrase_len)
			break;
		pos++;
	}
	if (count != SHYAKE_PHRASE_WORDS)
		return SHYAKE_ERR_WORD_COUNT;

	for (i = 0; i < SHYAKE_PHRASE_WORDS; i++) {
		int idx = lookup_word(toks[i], tok_lens[i], abbreviated);

		if (idx < 0) {
			shy_wipe(bits, sizeof(bits));
			return SHYAKE_ERR_UNKNOWN_WORD;
		}
		write_bits11(bits, 11 * i, (u32)idx);
	}

	cerr = shy_sha256(hash, bits, SHYAKE_SEED_LEN);
	if (cerr) {
		shy_wipe(bits, sizeof(bits));
		shy_wipe(hash, sizeof(hash));
		return shy_map_err(cerr);
	}
	if (hash[0] != bits[32]) {
		shy_wipe(bits, sizeof(bits));
		shy_wipe(hash, sizeof(hash));
		return SHYAKE_ERR_BAD_CHECKSUM;
	}
	shy_wipe(hash, sizeof(hash));

	if (!seed_out || seed_cap < SHYAKE_SEED_LEN) {
		shy_wipe(bits, sizeof(bits));
		return SHYAKE_ERR_BUFFER;
	}
	memcpy(seed_out, bits, SHYAKE_SEED_LEN);
	shy_wipe(bits, sizeof(bits));
	return SHYAKE_OK;
}

shyake_err shyake_phrase_decode(uint8_t *seed_out, size_t seed_cap,
				const char *phrase, size_t phrase_len)
{
	return decode_phrase(seed_out, seed_cap, phrase, phrase_len, false);
}

shyake_err shyake_phrase_decode_abbreviated(uint8_t *seed_out, size_t seed_cap,
					    const char *phrase,
					    size_t	phrase_len)
{
	return decode_phrase(seed_out, seed_cap, phrase, phrase_len, true);
}
