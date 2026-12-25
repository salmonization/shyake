#include <stdlib.h>

#include "alloc.h"
#include "crypto.h"

void *shy_alloc(usize size)
{
	return calloc(1, size);
}

void shy_free(void *p, usize size)
{
	if (!p)
		return;
	shy_wipe(p, size);
	free(p);
}
