#define _POSIX_C_SOURCE 200809L
#include <pthread.h>

#include "check.h"
#include "crypto.h"

#define THREADS 16

struct job {
	pthread_t	   thread;
	bool		   explicit_init;
	enum shyake_status status;
	enum shy_err	   err;
	u8		   hash[SHY_SHA256_LEN];
};

static pthread_mutex_t gate = PTHREAD_MUTEX_INITIALIZER;

static void *run(void *arg)
{
	struct job *job = arg;

	pthread_mutex_lock(&gate);
	pthread_mutex_unlock(&gate);
	job->status = SHYAKE_OK;
	if (job->explicit_init)
		job->status = shyake_init();
	job->err = shy_sha256(job->hash, NULL, 0);
	return NULL;
}

int main(void)
{
	struct job jobs[THREADS];
	int	   i;

	check_case("first use of libsodium from many threads");
	pthread_mutex_lock(&gate);
	for (i = 0; i < THREADS; i++) {
		jobs[i].explicit_init = i % 2;
		CHECK(pthread_create(&jobs[i].thread, NULL, run, &jobs[i]) ==
		      0);
	}
	pthread_mutex_unlock(&gate);
	for (i = 0; i < THREADS; i++) {
		CHECK(pthread_join(jobs[i].thread, NULL) == 0);
		CHECK_STATUS(jobs[i].status, SHYAKE_OK);
		CHECK_OK(jobs[i].err);
		CHECK_MEM(jobs[i].hash, jobs[0].hash, SHY_SHA256_LEN);
	}
	return check_done("test_threads");
}
