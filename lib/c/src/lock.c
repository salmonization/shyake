#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdatomic.h>

#include "lock.h"

enum {
	INIT_PENDING = 0,
	INIT_DONE = 1,
	INIT_FAILED = 2,
};

static atomic_int      init_state;
static pthread_mutex_t init_lock = PTHREAD_MUTEX_INITIALIZER;

enum shy_err shy_init_once(enum shy_err (*fn)(void))
{
	int state = atomic_load_explicit(&init_state, memory_order_acquire);
	enum shy_err err;

	if (state == INIT_DONE)
		return SHY_OK;
	if (state == INIT_FAILED)
		return SHY_ERR_INTERNAL;
	if (pthread_mutex_lock(&init_lock) != 0)
		return SHY_ERR_INTERNAL;
	state = atomic_load_explicit(&init_state, memory_order_relaxed);
	if (state == INIT_DONE) {
		err = SHY_OK;
	} else if (state == INIT_FAILED) {
		err = SHY_ERR_INTERNAL;
	} else {
		err = fn();
		if (err == SHY_OK)
			atomic_store_explicit(&init_state, INIT_DONE,
					      memory_order_release);
		else if (err != SHY_ERR_RANDOM)
			atomic_store_explicit(&init_state, INIT_FAILED,
					      memory_order_release);
	}
	if (pthread_mutex_unlock(&init_lock) != 0)
		return SHY_ERR_INTERNAL;
	return err;
}
