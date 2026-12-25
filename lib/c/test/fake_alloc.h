#ifndef TEST_FAKE_ALLOC_H
#define TEST_FAKE_ALLOC_H

#include <stdbool.h>

/*
 * A shy_alloc() and a shy_free() for tests. A program that links fake_alloc.o
 * before libshyake.a gets them in place of src/alloc.c.
 */

/* The next allocation fails, and the ones after it do not. */
void fake_alloc_fail(void);

/* Whether every handle was freed with the size that it was made with. */
bool fake_alloc_balanced(void);

#endif
