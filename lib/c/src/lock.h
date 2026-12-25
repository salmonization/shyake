#ifndef SHY_LOCK_H
#define SHY_LOCK_H

#include "error.h"

/*
 * Runs start until it succeeds once in this process, in one thread at a time.
 * After that it returns SHY_OK without a lock. Every call gives the same start.
 */
enum shy_err shy_start_once(enum shy_err (*start)(void));

#endif
