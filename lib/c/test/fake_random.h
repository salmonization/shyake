#ifndef TEST_FAKE_RANDOM_H
#define TEST_FAKE_RANDOM_H

#include <stdbool.h>

#include "types.h"

/*
 * A shy_random() for tests. A program that links fake_random.o before
 * libshyake.a gets it in place of src/random.c. It hands out the bytes that
 * the test gave it, and fails when it has too few.
 */
void fake_random_set(const u8 *bytes, usize len);

bool fake_random_used(void);

#endif
