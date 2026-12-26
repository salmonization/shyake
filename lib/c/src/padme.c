#include "padme.h"

#define MIN_LEN 1024

static u32 floor_log2(u64 value)
{
	u32 log = 0;

	while (value >>= 1)
		log++;
	return log;
}

u64 shy_padme(u64 len)
{
	u32 e = floor_log2(len);
	u32 s = floor_log2(e) + 1;
	u64 mask = ((u64)1 << (e - s)) - 1;

	return (len + mask) & ~mask;
}

u64 shy_padded_len(u64 len)
{
	return shy_padme(len < MIN_LEN ? MIN_LEN : len);
}

bool shy_is_padded_len(u64 len)
{
	return len >= MIN_LEN && shy_padme(len) == len;
}
