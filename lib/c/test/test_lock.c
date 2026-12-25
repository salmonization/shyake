#define _POSIX_C_SOURCE 200809L
#include <pthread.h>
#include <stdbool.h>
#include <time.h>

#include "check.h"
#include "lock.h"

#define THREADS 16
#define ROUNDS	100

static int calls;
static int value;

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;

static enum shy_err start(void)
{
	const struct timespec until_all_wait = { .tv_nsec = 20000000 };

	calls++;
	if (calls <= 2)
		return SHY_ERR_RANDOM;
	nanosleep(&until_all_wait, NULL);
	value = 42;
	return SHY_OK;
}

struct thread {
	pthread_t id;
	bool	  late;
	int	  wrong;
};

/*
 * ThreadSanitizer keeps the last four accesses to an address. More readers
 * would push out the write of start().
 */
static void *run(void *arg)
{
	const struct timespec until_started = { .tv_nsec = 100000000 };
	struct thread	     *t = arg;
	int		      i;

	pthread_mutex_lock(&gate);
	pthread_mutex_unlock(&gate);
	if (t->late)
		nanosleep(&until_started, NULL);
	for (i = 0; i < ROUNDS; i++)
		if (shy_start_once(start) == SHY_OK && t->late && value != 42)
			t->wrong++;
	return NULL;
}

int main(void)
{
	struct thread threads[THREADS] = { 0 };
	int	      i;

	check_case("a start that fails runs again");
	CHECK_ERR(shy_start_once(start), SHY_ERR_RANDOM);
	CHECK(calls == 1);

	check_case("one start for all threads");
	pthread_mutex_lock(&gate);
	for (i = 0; i < THREADS; i++) {
		threads[i].late = i % 2;
		CHECK(pthread_create(&threads[i].id, NULL, run, &threads[i]) ==
		      0);
	}
	pthread_mutex_unlock(&gate);
	for (i = 0; i < THREADS; i++) {
		CHECK(pthread_join(threads[i].id, NULL) == 0);
		CHECK(threads[i].wrong == 0);
	}
	CHECK(calls == 3);
	CHECK_OK(shy_start_once(start));
	CHECK(calls == 3);
	return check_done("test_lock");
}
