#ifndef SHY_ALLOC_H
#define SHY_ALLOC_H

#include "types.h"

/* Zeroed. */
void *shy_alloc(usize size);

/* Wipes p first. It does nothing with NULL. */
void shy_free(void *p, usize size);

#endif
