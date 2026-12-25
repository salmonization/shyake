#include <stdlib.h>
#include <string.h>

#include "check.h"

#define SIZE 100

static int  freed;
static bool was_wiped;

static void fake_free(void *p)
{
	const u8 *bytes = p;
	usize	  i;

	freed++;
	was_wiped = true;
	for (i = 0; i < SIZE; i++)
		if (bytes[i] != 0)
			was_wiped = false;
	free(p);
}

#define free	  fake_free
#define shy_alloc test_alloc
#define shy_free  test_free
#include "../src/alloc.c"
#undef free

int main(void)
{
	static const u8 zero[SIZE];
	u8	       *p;

	check_case("a handle starts as zero and is wiped before free");
	p = test_alloc(SIZE);
	CHECK(p != NULL);
	if (!p)
		return check_done("test_alloc");
	CHECK_MEM(p, zero, SIZE);
	memset(p, 0xa5, SIZE);
	test_free(p, SIZE);
	CHECK(freed == 1 && was_wiped);

	check_case("free of NULL");
	test_free(NULL, SIZE);
	CHECK(freed == 1);
	return check_done("test_alloc");
}
