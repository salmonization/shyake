#define _DEFAULT_SOURCE
#include <pthread.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "check.h"
#include "envelope.h"
#include "fake_random.h"
#include "key.h"
#include "phrase.h"
#include "random.h"
#include "status.h"
#include "shyake.h"
#include "user.h"

#define NOW	   1764213600
#define STACK_SIZE (1024 * 1024)
#define PIECE	   8

static const char marker[] = "flat white, no sugar, at three";
static const char hidden[] = "ristretto@eee.coffee";

static u8	   random_bytes[1024];
static struct user salmon, flat_white;
static u8	  *stack;

struct secret {
	const char *name;
	const u8   *bytes;
	usize	    len;
};

static void fill_random(void)
{
	usize i;

	CHECK_STATUS(shyake_init(), SHYAKE_ERR_RANDOM);
	fake_random_set(random_bytes, 1);
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	for (i = 0; i < sizeof(random_bytes); i += SHY_SHA256_LEN)
		CHECK_OK(shy_sha256(random_bytes + i, (const u8 *)&i,
				    sizeof(i)));
}

static void use_random(usize offset)
{
	fake_random_set(random_bytes + offset, sizeof(random_bytes) - offset);
}

static bool is_on_stack(const struct secret *secret)
{
	const u8 *end = stack + STACK_SIZE - PIECE;
	const u8 *at;
	usize	  i;

	for (i = 0; i + PIECE <= secret->len; i += PIECE)
		for (at = stack; at <= end; at++)
			if (*at == secret->bytes[i] &&
			    memcmp(at, secret->bytes + i, PIECE) == 0)
				return true;
	return false;
}

struct call {
	enum shyake_status (*run)(void *arg);
	void		  *arg;
	enum shyake_status status;
};

static void *start(void *arg)
{
	struct call *call = arg;
	u8	     unused[16384];

	shy_wipe(unused, sizeof(unused));
	call->status = call->run(call->arg);
	return NULL;
}

static void run_on_stack(enum shyake_status (*run)(void *), void *arg)
{
	struct call    call = { run, arg, SHYAKE_ERR_INTERNAL };
	pthread_attr_t attr;
	pthread_t      thread;

	memset(stack, 0, STACK_SIZE);
	CHECK(pthread_attr_init(&attr) == 0);
	CHECK(pthread_attr_setstack(&attr, stack, STACK_SIZE) == 0);
	CHECK(pthread_create(&thread, &attr, start, &call) == 0);
	CHECK(pthread_join(thread, NULL) == 0);
	pthread_attr_destroy(&attr);
	CHECK_STATUS(call.status, SHYAKE_OK);
}

static void check_wiped(const struct secret *secrets, usize count)
{
	usize i;

	for (i = 0; i < count; i++) {
		check_case(secrets[i].name);
		CHECK(!is_on_stack(&secrets[i]));
	}
}

#if defined(__SANITIZE_ADDRESS__)
#define HAS_ASAN 1
#elif defined(__has_feature)
#if __has_feature(address_sanitizer)
#define HAS_ASAN 1
#endif
#endif

static enum shyake_status leave_a_copy(void *arg)
{
	u8 copy[32];

	(void)arg;
	return shy_status(shy_random(copy, sizeof(copy)));
}

static enum shyake_status generate(void *arg)
{
	return shyake_kem_secret_generate(arg);
}

static void key_pair(void)
{
	struct shyake_kem_secret *kem = NULL;

	use_random(512);
	run_on_stack(generate, &kem);
	check_wiped(
		(const struct secret[]){
			{ "the seed of an ML-KEM key", random_bytes + 512, 64 },
			{ "an ML-KEM secret key", kem->secret_key, 1536 },
		},
		2);
	shyake_kem_secret_free(kem);
}

struct phrase {
	char			       text[SHYAKE_PHRASE_SIZE];
	u8			       seed[SHY_MLDSA_SEED_LEN];
	struct shyake_recovery_secret *secret;
};

static enum shyake_status read_phrase(void *arg)
{
	struct phrase *phrase = arg;

	return shyake_recovery_secret_from_phrase(&phrase->secret, phrase->text,
						  strlen(phrase->text));
}

static enum shyake_status write_phrase(void *arg)
{
	struct phrase *phrase = arg;

	return shyake_recovery_secret_phrase(phrase->text, sizeof(phrase->text),
					     phrase->secret);
}

static enum shyake_status decode_phrase(void *arg)
{
	struct phrase *phrase = arg;

	return shy_phrase_decode(phrase->seed, phrase->text,
				 strlen(phrase->text), false);
}

static void recovery_phrase(void)
{
	static struct phrase phrase;
	const struct secret  secrets[] = {
		 { "the seed of a recovery key", random_bytes + 512, 32 },
	};

	use_random(512);
	CHECK_STATUS(shyake_recovery_secret_generate(&phrase.secret),
		     SHYAKE_OK);
	run_on_stack(write_phrase, &phrase);
	check_wiped(secrets, 1);
	shyake_recovery_secret_free(phrase.secret);
	run_on_stack(decode_phrase, &phrase);
	check_wiped(secrets, 1);
	run_on_stack(read_phrase, &phrase);
	check_wiped(secrets, 1);
	shyake_recovery_secret_free(phrase.secret);
}

struct job {
	struct shyake_address	  *cc;
	struct shyake_content	  *content;
	struct shyake_content	  *decoded;
	struct shyake_contact	  *sender, *recipient;
	struct shyake_envelope	  *envelope;
	struct shyake_sealed_mail *sealed;
	struct shyake_mail	  *mail;
};

static enum shyake_status encode(void *arg)
{
	struct job			  *job = arg;
	const struct shyake_address *const cc[] = { job->cc };

	return shyake_content_new(&job->content, SHYAKE_CONTENT_TEXT, NULL, 0,
				  cc, 1, marker, strlen(marker), NULL, marker,
				  strlen(marker), NULL, 0);
}

static enum shyake_status decode(void *arg)
{
	struct job *job = arg;
	usize	    len;
	const u8   *bytes = shyake_content_bytes(job->content, &len);

	return shyake_content_decode(&job->decoded, bytes, len);
}

static enum shyake_status seal(void *arg)
{
	struct job *job = arg;

	return shyake_envelope_seal(&job->envelope, job->content,
				    salmon.identity, salmon.address,
				    salmon.endorsement, job->recipient,
				    flat_white.endorsement, NOW);
}

static enum shyake_status open_mail(void *arg)
{
	struct job			     *job = arg;
	const struct shyake_kem_secret *const keys[] = { flat_white.kem };

	return shyake_mail_open(&job->mail, NULL, job->sealed, job->sender,
				keys, 1);
}

struct slot_secrets {
	u8 shared_secret[SHY_MLKEM_SS_LEN];
	u8 wrapping_key[SHY_AEAD_KEY_LEN];
};

static void slot_secrets(struct slot_secrets *out, const u8 *slot,
			 enum shy_role role, const struct user *user)
{
	static const char label[] = "shyake/v1/key-slot";
	u8		  info[sizeof(label) + 8 + SHY_MLKEM_CT_LEN];

	memcpy(info, label, sizeof(label) - 1);
	info[sizeof(label) - 1] = (u8)role;
	memcpy(info + sizeof(label), slot, 8 + SHY_MLKEM_CT_LEN);
	CHECK_OK(shy_mlkem_decaps(out->shared_secret, slot + 8,
				  user->kem->secret_key));
	CHECK_OK(shy_hkdf(out->wrapping_key, SHY_AEAD_KEY_LEN, NULL, 0,
			  out->shared_secret, SHY_MLKEM_SS_LEN, info,
			  sizeof(info)));
}

struct slot_job {
	u8 slot[SHY_SLOT_LEN];
	u8 content_key[SHY_CONTENT_KEY_LEN];
};

static const struct shy_span header = { (const u8 *)hidden, sizeof(hidden) };

static enum shyake_status seal_slot(void *arg)
{
	struct slot_job *job = arg;

	return shy_slot_seal(
		job->slot, SHY_RECIPIENT_SLOT,
		shyake_verified_endorsement_get(flat_white.endorsement),
		&header, job->content_key);
}

static enum shyake_status open_slot(void *arg)
{
	struct slot_job *job = arg;

	return shy_slot_open(job->content_key, job->slot, SHY_RECIPIENT_SLOT,
			     flat_white.kem, &header);
}

static void key_slot(void)
{
	struct slot_job	    job;
	struct slot_secrets keys;
	const struct secret secrets[] = {
		{ "the shared secret of a slot", keys.shared_secret,
		  SHY_MLKEM_SS_LEN },
		{ "the wrapping key of a slot", keys.wrapping_key,
		  SHY_AEAD_KEY_LEN },
		{ "the content key of a slot", job.content_key,
		  SHY_CONTENT_KEY_LEN },
	};

	memcpy(job.content_key, random_bytes, sizeof(job.content_key));
	use_random(512);
	run_on_stack(seal_slot, &job);
	slot_secrets(&keys, job.slot, SHY_RECIPIENT_SLOT, &flat_white);
	check_wiped(secrets, 3);
	run_on_stack(open_slot, &job);
	check_wiped(secrets, 3);
}

static void mail(void)
{
	struct job	    job = { 0 };
	struct slot_secrets recipient, sender;
	usize		    len;
	const u8	   *bytes;
	const struct secret secrets[] = {
		{ "the plaintext", (const u8 *)marker, strlen(marker) },
		{ "a recipient", (const u8 *)hidden, strlen(hidden) },
		{ "the content key", random_bytes + 512, 32 },
		{ "the shared secret of the recipient", recipient.shared_secret,
		  SHY_MLKEM_SS_LEN },
		{ "the wrapping key of the recipient", recipient.wrapping_key,
		  SHY_AEAD_KEY_LEN },
		{ "the randomness of the recipient slot", random_bytes + 544,
		  32 },
		{ "the randomness of the sender slot", random_bytes + 576, 32 },
		{ "the shared secret of the sender", sender.shared_secret,
		  SHY_MLKEM_SS_LEN },
		{ "the wrapping key of the sender", sender.wrapping_key,
		  SHY_AEAD_KEY_LEN },
		{ "the seed of the sender's signing key",
		  salmon.identity->secret_key + 32, 32 },
		{ "the ML-KEM secret key", flat_white.kem->secret_key, 1536 },
	};

	job.sender = user_contact(&salmon);
	job.recipient = user_contact(&flat_white);
	CHECK_STATUS(shyake_address_parse(&job.cc, hidden, strlen(hidden)),
		     SHYAKE_OK);
	use_random(512);
	run_on_stack(encode, &job);
	check_wiped(secrets, 2);
	run_on_stack(decode, &job);
	check_wiped(secrets, 2);
	use_random(512);
	run_on_stack(seal, &job);
	slot_secrets(&recipient,
		     shy_envelope_slot(job.envelope, SHY_RECIPIENT_SLOT),
		     SHY_RECIPIENT_SLOT, &flat_white);
	slot_secrets(&sender, shy_envelope_slot(job.envelope, SHY_SENDER_SLOT),
		     SHY_SENDER_SLOT, &salmon);
	check_wiped(secrets, sizeof(secrets) / sizeof(secrets[0]));

	bytes = shyake_envelope_bytes(job.envelope, &len);
	CHECK_STATUS(shyake_mail_receive(&job.sealed, NULL, bytes, len, NULL,
					 flat_white.address),
		     SHYAKE_OK);
	run_on_stack(open_mail, &job);
	check_wiped(secrets, sizeof(secrets) / sizeof(secrets[0]));

	shyake_mail_free(job.mail);
	shyake_sealed_mail_free(job.sealed);
	shyake_envelope_free(job.envelope);
	shyake_content_free(job.decoded);
	shyake_content_free(job.content);
	shyake_address_free(job.cc);
	shyake_contact_free(job.recipient);
	shyake_contact_free(job.sender);
}

int main(void)
{
#if defined(HAS_ASAN)
	puts("test_wipe: skipped, AddressSanitizer moves the stack");
	return 0;
#endif
	stack = mmap(NULL, STACK_SIZE, PROT_READ | PROT_WRITE,
		     MAP_PRIVATE | MAP_ANON, -1, 0);
	if (stack == MAP_FAILED)
		return 2;
	fill_random();
	use_random(0);
	user_make(&salmon, "salmon@eee.coffee", NOW);
	user_make(&flat_white, "flat_white@shyake-latte.workers.dev", NOW);

	check_case("a copy that stays on the stack");
	use_random(0);
	run_on_stack(leave_a_copy, NULL);
	CHECK(is_on_stack(&(struct secret){ "", random_bytes, 32 }));

	key_pair();
	recovery_phrase();
	key_slot();
	mail();
	user_free(&salmon);
	user_free(&flat_white);
	return check_done("test_wipe");
}
