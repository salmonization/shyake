#include <stdlib.h>

#include "alloc.h"
#include "fake_alloc.h"

#define HANDLES 128

static struct {
	void *p;
	usize size;
} live[HANDLES];
static usize countdown;
static bool  wrong;

void fake_alloc_fail(usize nth)
{
	countdown = nth;
}

bool fake_alloc_failed(void)
{
	bool failed = countdown == 0;

	countdown = 0;
	return failed;
}

bool fake_alloc_balanced(void)
{
	int i;

	for (i = 0; i < HANDLES; i++)
		if (live[i].p)
			return false;
	return !wrong;
}

void *shy_alloc(usize size)
{
	int i;

	if (countdown && --countdown == 0)
		return NULL;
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
