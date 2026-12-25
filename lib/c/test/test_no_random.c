#include <stdio.h>

#if defined(__linux__)

#include <errno.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <stddef.h>
#include <sys/prctl.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <unistd.h>

#include "check.h"
#include "crypto.h"
#include "random.h"
#include "shyake.h"

#define DENY(number)                                         \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (number), 0, 1), \
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

/* From here on the kernel refuses getrandom(2) and opening /dev/urandom. */
static int deny_random(void)
{
	struct sock_filter filter[] = {
		BPF_STMT(BPF_LD | BPF_W | BPF_ABS,
			 offsetof(struct seccomp_data, nr)),
		DENY(SYS_getrandom),
		DENY(SYS_openat),
#if defined(SYS_open)
		DENY(SYS_open),
#endif
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ALLOW),
	};
	struct sock_fprog prog = {
		.len = sizeof(filter) / sizeof(filter[0]),
		.filter = filter,
	};

	if (prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0)
		return -1;
	return prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER, &prog);
}

static void check_init_before_sandbox(void)
{
	pid_t pid;
	int   wstatus = 0;

	check_case(
		"shyake_init before sandbox keeps deterministic ops working");
	fflush(stdout);
	pid = fork();
	CHECK(pid >= 0);
	if (pid == 0) {
		static const u8	     seed[SHYAKE_SEED_LEN] = { 0 };
		char		     phrase[SHYAKE_PHRASE_MAX + 1];
		u8		     got[SHYAKE_SEED_LEN];
		usize		     plen = 0;
		shyake_recovery_key *rk = NULL;
		shyake_identity_key *ik = NULL;
		shyake_fingerprint  *fp = NULL;
		int		     ok = 1;

		if (shyake_init() != SHYAKE_OK)
			ok = 0;
		if (deny_random() != 0)
			ok = 0;
		if (shyake_phrase_encode(phrase, sizeof(phrase), &plen, seed,
					 sizeof(seed)) != SHYAKE_OK)
			ok = 0;
		if (shyake_phrase_decode(got, sizeof(got), phrase, plen) !=
		    SHYAKE_OK)
			ok = 0;
		if (shyake_recovery_key_from_phrase(&rk, phrase, plen, 0) !=
		    SHYAKE_OK)
			ok = 0;
		if (rk && shyake_fingerprint_compute(
				  &fp, shyake_recovery_key_public(rk),
				  shyake_recovery_key_public(rk)) != SHYAKE_OK)
			ok = 0;
		if (shyake_identity_key_generate(&ik) != SHYAKE_ERR_RANDOM)
			ok = 0;
		shyake_fingerprint_free(fp);
		shyake_recovery_key_free(rk);
		shyake_identity_key_free(ik);
		_exit(ok ? 0 : 1);
	}
	if (pid > 0) {
		CHECK(waitpid(pid, &wstatus, 0) == pid);
		CHECK(WIFEXITED(wstatus) && WEXITSTATUS(wstatus) == 0);
	}
}

int main(void)
{
	static const u8 seed[SHY_MLDSA_SEED_LEN], ctx[] = "shyake/v1/request";
	static u8	kem_pk[SHY_MLKEM_PK_LEN], kem_sk[SHY_MLKEM_SK_LEN];
	static u8	dsa_pk[SHY_MLDSA_PK_LEN], dsa_sk[SHY_MLDSA_SK_LEN];
	static u8	ct[SHY_MLKEM_CT_LEN], sig[SHY_MLDSA_SIG_LEN];
	u8		buf[32];
	int		status;

	check_init_before_sandbox();

	check_case("no random bytes from the kernel");
	CHECK_OK(shy_mlkem_keypair(kem_pk, kem_sk));
	CHECK_OK(shy_mldsa_keypair_from_seed(dsa_pk, dsa_sk, seed));
	CHECK(deny_random() == 0);

	CHECK_ERR(shy_random(buf, sizeof(buf)), SHY_ERR_RANDOM);
	CHECK_ERR(shy_mlkem_encaps(ct, buf, kem_pk), SHY_ERR_RANDOM);
	CHECK_ERR(shy_mlkem_check_pair(kem_sk, kem_pk), SHY_ERR_RANDOM);
	CHECK_ERR(shy_mlkem_keypair(kem_pk, kem_sk), SHY_ERR_RANDOM);
	CHECK_ERR(shy_mldsa_sign(sig, dsa_sk, ctx, sizeof(ctx) - 1, NULL, 0),
		  SHY_ERR_RANDOM);
	CHECK_ERR(shy_mldsa_keypair(dsa_pk, dsa_sk), SHY_ERR_RANDOM);
	CHECK_ERR(shy_sha256(buf, NULL, 0), SHY_ERR_RANDOM);
	CHECK(shyake_init() == SHYAKE_ERR_RANDOM);

	status = check_done("test_no_random");
	fflush(stdout);
	/* LeakSanitizer opens files at a normal exit. */
	_exit(status);
}

#else

int main(void)
{
	puts("test_no_random: skipped, it needs seccomp");
	return 0;
}

#endif
