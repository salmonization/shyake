#ifndef SHY_PHRASE_H
#define SHY_PHRASE_H

#include "crypto.h"
#include "shyake.h"

/* SPEC.md §6.9. */
enum shyake_status shy_phrase_encode(char     out[SHYAKE_PHRASE_SIZE],
				     const u8 seed[SHY_MLDSA_SEED_LEN]);

/* SPEC.md §6.9. After an error seed is zero. */
enum shyake_status shy_phrase_decode(u8		 seed[SHY_MLDSA_SEED_LEN],
				     const char *phrase, usize len,
				     bool short_words);

#endif
