#define _DEFAULT_SOURCE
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
#include "user.h"

#define DENY(number)                                         \
	BPF_JUMP(BPF_JMP | BPF_JEQ | BPF_K, (number), 0, 1), \
		BPF_STMT(BPF_RET | BPF_K, SECCOMP_RET_ERRNO | EPERM)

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

static void without_start(void)
{
	static const u8 seed[SHY_MLDSA_SEED_LEN], ctx[] = "shyake/v1/request";
	static u8	kem_pk[SHY_MLKEM_PK_LEN], kem_sk[SHY_MLKEM_SK_LEN];
	static u8	dsa_pk[SHY_MLDSA_PK_LEN], dsa_sk[SHY_MLDSA_SK_LEN];
	static u8	ct[SHY_MLKEM_CT_LEN], sig[SHY_MLDSA_SIG_LEN];
	u8		buf[32];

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
	CHECK_STATUS(shyake_init(), SHYAKE_ERR_RANDOM);
}

#define NO_RANDOM(out, call)                           \
	do {                                           \
		CHECK_STATUS(call, SHYAKE_ERR_RANDOM); \
		CHECK(!(out));                         \
	} while (0)

struct mail {
	struct user		salmon, flat_white;
	struct shyake_contact  *sender;
	struct shyake_content  *content;
	struct shyake_envelope *envelope;
};

static void read_mail(const struct mail *m)
{
	const struct shyake_kem_secret *const keys[] = { m->flat_white.kem };
	const struct shyake_public_key	     *key;
	struct shyake_verified_endorsement   *verified;
	struct shyake_contact		     *contact;
	struct shyake_sealed_mail	     *sealed;
	struct shyake_mail		     *opened;
	struct shyake_parts		     *parts;
	const u8			     *bytes;
	usize				      len;

	key = shyake_contact_identity_key(m->sender);
	CHECK_STATUS(shyake_contact_follow(&contact, NULL, m->sender, key, key,
					   NULL, 0),
		     SHYAKE_OK);
	bytes = shyake_endorsement_bytes(
		shyake_verified_endorsement_get(m->salmon.endorsement), &len);
	CHECK_STATUS(shyake_contact_check_endorsement(&verified, NULL, contact,
						      bytes, len, 1),
		     SHYAKE_OK);
	bytes = shyake_envelope_bytes(m->envelope, &len);
	CHECK_STATUS(shyake_mail_receive(&sealed, NULL, bytes, len, NULL,
					 m->flat_white.address),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_mail_open(&opened, NULL, sealed, contact, keys, 1),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_parts_split(&parts, "a", 1, "a/b", 3, bytes, 2, 2),
		     SHYAKE_OK);
	shyake_parts_free(parts);
	shyake_mail_free(opened);
	shyake_sealed_mail_free(sealed);
	shyake_verified_endorsement_free(verified);
	shyake_contact_free(contact);
}

static void make_nothing(const struct mail *m)
{
	const struct shyake_public_key	   *key;
	struct shyake_identity_secret	   *identity;
	struct shyake_recovery_secret	   *recovery;
	struct shyake_kem_secret	   *kem;
	struct shyake_verified_endorsement *endorsement;
	struct shyake_burn		   *burn;
	struct shyake_content		   *content;
	struct shyake_envelope		   *envelope;
	struct shyake_parts		   *parts;
	const u8			   *bytes;
	usize				    len;

	key = shyake_contact_identity_key(m->sender);
	bytes = shyake_public_key_bytes(key);
	len = SHYAKE_PUBLIC_KEY_LEN;
	NO_RANDOM(identity, shyake_identity_secret_generate(&identity));
	NO_RANDOM(recovery, shyake_recovery_secret_generate(&recovery));
	NO_RANDOM(kem, shyake_kem_secret_generate(&kem));
	NO_RANDOM(endorsement,
		  shyake_endorsement_sign(&endorsement, m->salmon.identity,
					  m->salmon.kem, 1, 2));
	NO_RANDOM(burn, shyake_burn_sign(&burn, m->salmon.identity, bytes,
					 m->salmon.address, 1));
	NO_RANDOM(content,
		  shyake_content_new(&content, SHYAKE_CONTENT_TEXT, NULL, 0,
				     NULL, 0, NULL, 0, NULL, NULL, 0, NULL, 0));
	NO_RANDOM(parts, shyake_parts_split(&parts, "a", 1, "a/b", 3, bytes,
					    len, 1000));
	NO_RANDOM(envelope, user_seal(&envelope, m->content, &m->salmon,
				      &m->flat_white, 1));
}

static void with_start(void)
{
	const struct shyake_public_key	   *key;
	struct shyake_verified_endorsement *verified;
	struct shyake_endorsement	   *e;
	struct mail			    m;
	const u8			   *bytes;
	u8				    fp[SHYAKE_FINGERPRINT_LEN];
	usize				    len;

	check_case("no random bytes after shyake_init");
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	user_make(&m.salmon, "salmon@eee.coffee", 1);
	user_make(&m.flat_white, "flat_white@shyake-latte.workers.dev", 1);
	m.sender = user_contact(&m.salmon);
	m.content = user_content(&m.flat_white, "x");
	CHECK_STATUS(user_seal(&m.envelope, m.content, &m.salmon, &m.flat_white,
			       1),
		     SHYAKE_OK);
	key = shyake_contact_identity_key(m.sender);
	bytes = shyake_endorsement_bytes(
		shyake_verified_endorsement_get(m.salmon.endorsement), &len);
	CHECK(deny_random() == 0);

	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	CHECK_STATUS(shyake_endorsement_decode(&e, bytes, len), SHYAKE_OK);
	CHECK_STATUS(shyake_endorsement_verify(&verified, e, key), SHYAKE_OK);
	CHECK_STATUS(shyake_fingerprint(fp, key, key), SHYAKE_OK);
	shyake_verified_endorsement_free(verified);
	shyake_endorsement_free(e);
	read_mail(&m);
	make_nothing(&m);
	shyake_envelope_free(m.envelope);
	shyake_content_free(m.content);
	shyake_contact_free(m.sender);
	user_free(&m.salmon);
	user_free(&m.flat_white);
}

/* seccomp(2): a filter stays for the life of a process. */
static int run(const char *name, void (*test)(void))
{
	int   status;
	pid_t child = fork();

	if (child == 0) {
		test();
		status = check_done(name);
		fflush(stdout);
		/* LeakSanitizer opens files at a normal exit. */
		_exit(status);
	}
	if (child < 0 || waitpid(child, &status, 0) != child)
		return 1;
	return WIFEXITED(status) ? WEXITSTATUS(status) : 1;
}

int main(void)
{
	int first = run("test_no_random, not started", without_start);
	int second = run("test_no_random, started", with_start);

	return first || second;
}

#else

int main(void)
{
	puts("test_no_random: skipped, it needs seccomp");
	return 0;
}

#endif
