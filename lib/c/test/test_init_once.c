#define _POSIX_C_SOURCE 200809L
#include <pthread.h>

#include "check.h"
#include "fake_random.h"
#include "shyake.h"

#define THREADS 16

struct job {
	pthread_t  thread;
	shyake_err err;
};

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;
static pthread_cond_t  ready_cond = PTHREAD_COND_INITIALIZER;
static pthread_cond_t  go_cond = PTHREAD_COND_INITIALIZER;
static int	       ready_count;
static int	       go_flag;

static void *run(void *arg)
{
	struct job *job = arg;

	pthread_mutex_lock(&gate);
	ready_count++;
	if (ready_count == THREADS)
		pthread_cond_signal(&ready_cond);
	while (!go_flag)
		pthread_cond_wait(&go_cond, &gate);
	pthread_mutex_unlock(&gate);
	job->err = shyake_init();
	return NULL;
}

static void run_wave(void)
{
	struct job jobs[THREADS];
	int	   i;

	pthread_mutex_lock(&gate);
	ready_count = 0;
	go_flag = 0;
	pthread_mutex_unlock(&gate);
	for (i = 0; i < THREADS; i++)
		CHECK(pthread_create(&jobs[i].thread, NULL, run, &jobs[i]) ==
		      0);
	pthread_mutex_lock(&gate);
	while (ready_count < THREADS)
		pthread_cond_wait(&ready_cond, &gate);
	go_flag = 1;
	pthread_cond_broadcast(&go_cond);
	pthread_mutex_unlock(&gate);
	for (i = 0; i < THREADS; i++) {
		CHECK(pthread_join(jobs[i].thread, NULL) == 0);
		CHECK(jobs[i].err == SHYAKE_OK);
	}
}

int main(void)
{
	static const u8 one[1] = { 1 };

	check_case("shyake_init retries after random failure");
	fake_random_set(NULL, 0);
	CHECK(shyake_init() == SHYAKE_ERR_RANDOM);

	check_case("shyake_init runs backend init once across threads");
	fake_random_set(one, sizeof(one));
	run_wave();
	CHECK(fake_random_used());

	check_case("shyake_init fast path across threads");
	run_wave();
	CHECK(fake_random_used());
	return check_done("test_init_once");
}
