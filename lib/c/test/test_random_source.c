#define _DEFAULT_SOURCE
#include <errno.h>
#include <stdbool.h>
#include <string.h>
#include <unistd.h>
#if defined(__linux__)
#include <sys/syscall.h>
#elif defined(__APPLE__)
#include <sys/random.h>
#endif

#include <sodium.h>

#include "check.h"
#include "types.h"

/* What the next calls of the fake system functions give. 0 ends the list. */
static const int *plan;
static int	  calls;
static usize	  largest;

static int fake_fill(void *buf, usize len)
{
	int n = *plan;

	calls++;
	if (len > largest)
		largest = len;
	if (n == 0)
		return 0;
	plan++;
	if (n < 0) {
		errno = -n;
		return -1;
	}
	memset(buf, calls, (usize)n < len ? (usize)n : len);
	return n;
}

static int fake_getentropy(void *buf, usize len)
{
	return fake_fill(buf, len) >= (int)len ? 0 : -1;
}

#if defined(__linux__)
static long fake_syscall(long number, u8 *buf, usize len, unsigned flags)
{
	CHECK(number == SYS_getrandom && flags == 0);
	return fake_fill(buf, len);
}

#undef _DEFAULT_SOURCE
#define syscall	   fake_syscall
#define shy_random random_getrandom
#define fill	   fill_getrandom
#include "../src/random.c"
#undef syscall
#undef shy_random
#undef fill
#undef SHY_RANDOM_H
#undef __linux__
#define __OpenBSD__ 1
#endif
#define getentropy fake_getentropy
#define shy_random random_getentropy
#include "../src/random.c"

static bool is_zero(const u8 *buf, usize len)
{
	while (len > 0)
		if (buf[--len] != 0)
			return false;
	return true;
}

static void start(const int *list, u8 *buf, usize len)
{
	memset(buf, 0xff, len);
	plan = list;
	calls = 0;
	largest = 0;
}

#if defined(SYS_getrandom)
static void getrandom_source(void)
{
	static const int whole[] = { 300, 0 };
	static const int retry[] = { -EINTR, 100, -EINTR, -EINTR, 200, 0 };
	static const int broken[] = { 100, -EIO, 0 };
	static const int missing[] = { -ENOSYS, 0 };
	static const int nothing[] = { 100, 0 };
	static const int too_many[] = { 301, 0 };
	u8		 buf[300];

	check_case("getrandom");
	start(whole, buf, sizeof(buf));
	CHECK_OK(random_getrandom(buf, sizeof(buf)));
	CHECK(calls == 1);

	check_case("getrandom, interrupted and short");
	start(retry, buf, sizeof(buf));
	CHECK_OK(random_getrandom(buf, sizeof(buf)));
	CHECK(calls == 5);
	CHECK(buf[0] == 2 && buf[99] == 2 && buf[100] == 5 && buf[299] == 5);

	check_case("getrandom, failures");
	start(broken, buf, sizeof(buf));
	CHECK_ERR(random_getrandom(buf, sizeof(buf)), SHY_ERR_RANDOM);
	CHECK(is_zero(buf, sizeof(buf)));
	start(missing, buf, sizeof(buf));
	CHECK_ERR(random_getrandom(buf, sizeof(buf)), SHY_ERR_RANDOM);
	CHECK(calls == 1 && is_zero(buf, sizeof(buf)));
	start(nothing, buf, sizeof(buf));
	CHECK_ERR(random_getrandom(buf, sizeof(buf)), SHY_ERR_RANDOM);
	CHECK(is_zero(buf, sizeof(buf)));
	start(too_many, buf, sizeof(buf));
	CHECK_ERR(random_getrandom(buf, sizeof(buf)), SHY_ERR_RANDOM);
	CHECK(calls == 1 && is_zero(buf, sizeof(buf)));
}
#endif

static void getentropy_source(void)
{
	static const int whole[] = { 256, 256, 256, 0 };
	static const int broken[] = { 256, -EIO, 0 };
	u8		 buf[600];

	check_case("getentropy");
	start(whole, buf, sizeof(buf));
	CHECK_OK(random_getentropy(buf, sizeof(buf)));
	CHECK(calls == 3 && largest == 256);
	CHECK(buf[255] == 1 && buf[256] == 2 && buf[511] == 2);
	CHECK(buf[512] == 3 && buf[599] == 3);

	check_case("getentropy, failure");
	start(broken, buf, sizeof(buf));
	CHECK_ERR(random_getentropy(buf, sizeof(buf)), SHY_ERR_RANDOM);
	CHECK(calls == 2 && is_zero(buf, sizeof(buf)));
}

int main(void)
{
#if defined(SYS_getrandom)
	getrandom_source();
#endif
	getentropy_source();
	return check_done("test_random_source");
}
