#ifndef SHY_PHRASE_H
#define SHY_PHRASE_H

#include "crypto.h"
#include "shyake.h"

/* The recovery phrase of a seed (SPEC.md §6.9). */
enum shyake_status shy_phrase_encode(char     out[SHYAKE_PHRASE_SIZE],
				     const u8 seed[SHY_MLDSA_SEED_LEN]);

/*
 * The seed of a recovery phrase, which is zero after an error (SPEC.md §6.9).
 * With short_words, a word may be cut to its first four letters.
 */
enum shyake_status shy_phrase_decode(u8		 seed[SHY_MLDSA_SEED_LEN],
				     const char *phrase, usize len,
				     bool short_words);

#endif
