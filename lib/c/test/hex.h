#ifndef TEST_HEX_H
#define TEST_HEX_H

#include "types.h"

/* Decodes hex from a test's own source, and gives the number of bytes. */
usize hex(u8 *buf, usize len, const char *text);

#endif
