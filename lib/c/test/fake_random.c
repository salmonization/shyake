#include <string.h>

#include "fake_random.h"
#include "random.h"

static const u8 *next;
static usize	 left;
static bool	 refused;

void fake_random_set(const u8 *bytes, usize len)
{
	next = bytes;
	left = len;
	refused = false;
}

bool fake_random_used(void)
{
	return left == 0 && !refused;
}

enum shy_err shy_random(u8 *buf, usize len)
{
	if (len > left) {
		refused = true;
		memset(buf, 0, len);
		return SHY_ERR_RANDOM;
	}
	memcpy(buf, next, len);
	next += len;
	left -= len;
	return SHY_OK;
}
