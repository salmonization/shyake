#define _POSIX_C_SOURCE 200809L
#include <pthread.h>

#include "check.h"
#include "crypto.h"
#include "shyake.h"

#define THREADS 16

struct job {
	pthread_t    thread;
	enum shy_err err;
	shyake_err   init_err;
	u8	     hash[SHY_SHA256_LEN];
};

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;

static void *run(void *arg)
{
	struct job *job = arg;

	pthread_mutex_lock(&gate);
	pthread_mutex_unlock(&gate);
	job->init_err = shyake_init();
	job->err = shy_sha256(job->hash, NULL, 0);
	return NULL;
}

int main(void)
{
	struct job jobs[THREADS];
	int	   i;

	check_case("first use of libsodium from many threads");
	pthread_mutex_lock(&gate);
	for (i = 0; i < THREADS; i++)
		CHECK(pthread_create(&jobs[i].thread, NULL, run, &jobs[i]) ==
		      0);
	pthread_mutex_unlock(&gate);
	for (i = 0; i < THREADS; i++) {
		CHECK(pthread_join(jobs[i].thread, NULL) == 0);
		CHECK(jobs[i].init_err == SHYAKE_OK);
		CHECK_OK(jobs[i].err);
		CHECK_MEM(jobs[i].hash, jobs[0].hash, SHY_SHA256_LEN);
	}
	return check_done("test_threads");
}
