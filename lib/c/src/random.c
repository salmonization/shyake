#if defined(__linux__)
#define _DEFAULT_SOURCE
#include <errno.h>
#include <sys/syscall.h>
#include <unistd.h>
#elif defined(__APPLE__)
#include <sys/random.h>
#elif defined(__FreeBSD__) || defined(__OpenBSD__) || defined(__NetBSD__) || \
	defined(__DragonFly__)
/*
 * <unistd.h> declares getentropy() for __BSD_VISIBLE on FreeBSD, DragonFly,
 * and OpenBSD, where _BSD_SOURCE sets it, and for _NETBSD_SOURCE on NetBSD.
 */
#if defined(__NetBSD__)
#define _NETBSD_SOURCE 1
#elif defined(__OpenBSD__)
#define _BSD_SOURCE 1
#else
#define __BSD_VISIBLE 1
#endif
#include <unistd.h>
#else
#error "No random source for this platform."
#endif

#include <sodium.h>

#include "random.h"

#if defined(__linux__)

/*
 * The system call, because bionic declares getrandom() only from Android API
 * level 28 on.
 */
static enum shy_err fill(u8 *buf, usize len)
{
	long n;

	while (len > 0) {
		n = syscall(SYS_getrandom, buf, len, 0);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0 || (usize)n > len)
			return SHY_ERR_RANDOM;
		buf += n;
		len -= (usize)n;
	}
	return SHY_OK;
}

#else

/* getentropy(2) refuses more than 256 bytes in one call. */
#define GETENTROPY_LEN 256

static enum shy_err fill(u8 *buf, usize len)
{
	usize n;

	while (len > 0) {
		n = len < GETENTROPY_LEN ? len : GETENTROPY_LEN;
		if (getentropy(buf, n) != 0)
			return SHY_ERR_RANDOM;
		buf += n;
		len -= n;
	}
	return SHY_OK;
}

#endif

enum shy_err shy_random(u8 *buf, usize len)
{
	enum shy_err err = fill(buf, len);

	if (err)
		sodium_memzero(buf, len);
	return err;
}
