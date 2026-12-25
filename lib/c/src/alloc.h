#ifndef SHY_ALLOC_H
#define SHY_ALLOC_H

#include "types.h"

/* Zeroed memory for a handle, or NULL. */
void *shy_alloc(usize size);

/* Wipes a handle of size bytes and frees it. It does nothing with NULL. */
void shy_free(void *p, usize size);

#endif
