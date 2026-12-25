#ifndef SHY_LOCK_H
#define SHY_LOCK_H

#include "error.h"

/*
 * Calls fn at most once successfully across all threads. A transient
 * SHY_ERR_RANDOM is not cached so a later call may retry; any other result is
 * cached for subsequent calls.
 */
enum shy_err shy_init_once(enum shy_err (*fn)(void));

#endif
