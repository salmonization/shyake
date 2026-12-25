#ifndef SHY_LOCK_H
#define SHY_LOCK_H

#include "error.h"

/*
 * What shy_init() runs until it succeeds once, in one thread at a time. A
 * program defines it once: src/sodium.c, or a test.
 */
enum shy_err shy_start(void);

#endif
