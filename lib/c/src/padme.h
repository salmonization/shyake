#ifndef SHY_PADME_H
#define SHY_PADME_H

#include <stdbool.h>

#include "types.h"

/* SPEC.md §6.6. len is at least 2, and at most 2^63. */
u64 shy_padme(u64 len);

/* SPEC.md §6.6. */
u64 shy_padded_len(u64 len);

/* SPEC.md §6.5. */
bool shy_is_padded_len(u64 len);

#endif
