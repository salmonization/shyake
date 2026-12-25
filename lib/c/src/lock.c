#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdatomic.h>
#include <stdbool.h>

#include "lock.h"

enum shy_err shy_start_once(enum shy_err (*start)(void))
{
	static atomic_bool     started;
	static pthread_mutex_t lock = PTHREAD_MUTEX_INITIALIZER;
	enum shy_err	       err = SHY_OK;

	if (atomic_load_explicit(&started, memory_order_acquire))
		return SHY_OK;
	if (pthread_mutex_lock(&lock) != 0)
		return SHY_ERR_INTERNAL;
	if (!atomic_load_explicit(&started, memory_order_relaxed)) {
		err = start();
		if (!err)
			atomic_store_explicit(&started, true,
					      memory_order_release);
	}
	if (pthread_mutex_unlock(&lock) != 0)
		return SHY_ERR_INTERNAL;
	return err;
}
