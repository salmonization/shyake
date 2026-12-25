#include <stdlib.h>

#include "alloc.h"
#include "fake_alloc.h"

#define HANDLES 16

static struct {
	void *p;
	usize size;
} live[HANDLES];
static bool failing;
static bool wrong;

void fake_alloc_fail(void)
{
	failing = true;
}

bool fake_alloc_balanced(void)
{
	int i;

	for (i = 0; i < HANDLES; i++)
		if (live[i].p)
			return false;
	return !failing && !wrong;
}

void *shy_alloc(usize size)
{
	int i;

	if (failing) {
		failing = false;
		return NULL;
	}
	for (i = 0; i < HANDLES && live[i].p; i++)
		;
	if (i == HANDLES)
		return NULL;
	live[i].p = calloc(1, size);
	live[i].size = size;
	return live[i].p;
}

void shy_free(void *p, usize size)
{
	int i;

	if (!p)
		return;
	for (i = 0; i < HANDLES && live[i].p != p; i++)
		;
	if (i == HANDLES || live[i].size != size) {
		wrong = true;
		return;
	}
	live[i].p = NULL;
	free(p);
}
