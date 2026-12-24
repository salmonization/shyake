#ifndef SHY_RANDOM_H
#define SHY_RANDOM_H

#include "error.h"
#include "types.h"

/*
 * Fills buf from the CSPRNG of the operating system (SPEC.md §5.2). On an
 * error buf is all zero.
 */
enum shy_err shy_random(u8 *buf, usize len);

#endif
