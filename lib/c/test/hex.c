#include <stdio.h>
#include <string.h>

#include "check.h"
#include "hex.h"

usize hex(u8 *buf, usize len, const char *text)
{
	usize	     n = strlen(text) / 2;
	usize	     i;
	unsigned int byte;

	CHECK(n <= len);
	for (i = 0; i < n && i < len; i++) {
		CHECK(sscanf(text + 2 * i, "%2x", &byte) == 1);
		buf[i] = (u8)byte;
	}
	return n;
}
