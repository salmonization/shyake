#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "fake_random.h"
#include "named.h"

static struct json	 *keys;
static const struct json *extra_keys;

const struct json *find_key(const char *list, const char *name)
{
	const struct json *k;

	for (k = json_get(keys, list)->first; k; k = k->next)
		if (strcmp(json_text(k, "name"), name) == 0)
			return k;
	for (k = extra_keys ? extra_keys->first : NULL; k; k = k->next)
		if (strcmp(json_text(k, "name"), name) == 0)
			return k;
	fprintf(stderr, "no key %s\n", name);
	exit(2);
}

struct shyake_public_key *named_key(const char *name)
{
	struct shyake_public_key *key;
	u8			  bytes[SHYAKE_PUBLIC_KEY_LEN];

	json_bytes(find_key("ml_dsa_87", name), "public_key", bytes,
		   sizeof(bytes));
	CHECK_STATUS(shyake_public_key_decode(&key, bytes, sizeof(bytes)),
		     SHYAKE_OK);
	return key;
}

struct shyake_public_key *public_key(const struct json *v, const char *member)
{
	return named_key(json_text(v, member));
}

struct shyake_identity_secret *named_identity(const char *name)
{
	struct shyake_identity_secret *secret;
	const struct json	      *k = find_key("ml_dsa_87", name);
	u8			       seed[32], want[SHYAKE_PUBLIC_KEY_LEN];

	json_bytes(k, "seed", seed, sizeof(seed));
	json_bytes(k, "public_key", want, sizeof(want));
	fake_random_set(seed, sizeof(seed));
	CHECK_STATUS(shyake_identity_secret_generate(&secret), SHYAKE_OK);
	CHECK(fake_random_used());
	CHECK_MEM(shyake_public_key_bytes(
			  shyake_identity_secret_public_key(secret)),
		  want, sizeof(want));
	return secret;
}

struct shyake_identity_secret *identity(const struct json *v,
					const char	  *member)
{
	return named_identity(json_text(v, member));
}

struct shyake_recovery_secret *recovery(const struct json *v,
					const char	  *member)
{
	struct shyake_recovery_secret *secret;
	const struct json *k = find_key("ml_dsa_87", json_text(v, member));
	u8		   seed[32], want[SHYAKE_PUBLIC_KEY_LEN];

	json_bytes(k, "seed", seed, sizeof(seed));
	json_bytes(k, "public_key", want, sizeof(want));
	fake_random_set(seed, sizeof(seed));
	CHECK_STATUS(shyake_recovery_secret_generate(&secret), SHYAKE_OK);
	CHECK(fake_random_used());
	CHECK_MEM(shyake_public_key_bytes(
			  shyake_recovery_secret_public_key(secret)),
		  want, sizeof(want));
	return secret;
}

struct shyake_kem_secret *named_kem(const char *name)
{
	struct shyake_kem_secret *secret;
	const struct json	 *k = find_key("ml_kem_1024", name);
	u8			  seed[64], want[SHYAKE_KEM_KEY_LEN];
	u8			  id[SHYAKE_KEM_KEY_ID_LEN];

	json_bytes(k, "seed", seed, sizeof(seed));
	json_bytes(k, "public_key", want, sizeof(want));
	json_bytes(k, "key_id", id, sizeof(id));
	fake_random_set(seed, sizeof(seed));
	CHECK_STATUS(shyake_kem_secret_generate(&secret), SHYAKE_OK);
	CHECK(fake_random_used());
	CHECK_MEM(shyake_kem_secret_public_key(secret), want, sizeof(want));
	CHECK_MEM(shyake_kem_secret_key_id(secret), id, sizeof(id));
	return secret;
}

struct shyake_kem_secret *kem_secret(const struct json *v, const char *member)
{
	return named_kem(json_text(v, member));
}

struct shyake_address *parse_address(const char *text)
{
	struct shyake_address *a;

	CHECK_STATUS(shyake_address_parse(&a, text, strlen(text)), SHYAKE_OK);
	return a;
}

struct shyake_address *address(const struct json *v, const char *member)
{
	return parse_address(json_text(v, member));
}

void check_reason(const struct json *v, enum shyake_status status)
{
	const char	  *reason = shyake_reason(status);
	const struct json *m;

	CHECK(reason != NULL);
	for (m = v->first; m; m = m->next)
		if (strcmp(m->key, "reason") == 0)
			CHECK(reason && strcmp(reason, m->text) == 0);
}

u64 number(const struct json *v, const char *member)
{
	return strtoull(json_get(v, member)->text, NULL, 10);
}

static void check_lists(const struct json *file, const char *name,
			const struct vector_list *lists, usize count)
{
	const struct json *m;
	usize		   i;

	extra_keys = NULL;
	for (m = file->first; m; m = m->next) {
		if (m->type != JSON_ARRAY)
			continue;
		if (strcmp(m->key, "extra_keys") == 0) {
			extra_keys = m;
			continue;
		}
		check_case(m->key);
		for (i = 0; i < count; i++)
			if (strcmp(lists[i].file, name) == 0 &&
			    strcmp(lists[i].list, m->key) == 0)
				break;
		CHECK(i < count);
	}
}

int run_lists(const char *program, int argc, char **argv,
	      const struct vector_list *lists, usize count)
{
	static const u8	   zero[1];
	struct json	  *file = NULL;
	const struct json *v;
	usize		   i;
	int		   n;

	if (argc != 2) {
		fprintf(stderr, "usage: %s <vector directory>\n", argv[0]);
		return 2;
	}
	fake_random_set(zero, sizeof(zero));
	CHECK_STATUS(shyake_init(), SHYAKE_OK);
	keys = json_load(argv[1], "keys.json");
	for (i = 0; i < count; i++) {
		if (i == 0 || strcmp(lists[i].file, lists[i - 1].file) != 0) {
			json_free(file);
			file = json_load(argv[1], lists[i].file);
			check_lists(file, lists[i].file, lists, count);
		}
		n = 0;
		for (v = json_get(file, lists[i].list)->first; v; v = v->next) {
			check_case(json_text(v, "name"));
			lists[i].run(v);
			n++;
		}
		CHECK(n > 0);
		printf("%s %s: %d vectors\n", lists[i].file, lists[i].list, n);
	}
	json_free(file);
	json_free(keys);
	return check_done(program);
}
