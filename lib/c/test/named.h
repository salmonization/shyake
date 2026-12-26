#ifndef TEST_NAMED_H
#define TEST_NAMED_H

#include "json.h"
#include "shyake.h"
#include "types.h"

const struct json *find_key(const char *list, const char *name);

struct shyake_public_key *named_key(const char *name);
struct shyake_public_key *public_key(const struct json *v, const char *member);
struct shyake_identity_secret *named_identity(const char *name);
struct shyake_identity_secret *identity(const struct json *v,
					const char	  *member);
struct shyake_recovery_secret *recovery(const struct json *v,
					const char	  *member);
struct shyake_kem_secret      *named_kem(const char *name);
struct shyake_kem_secret *kem_secret(const struct json *v, const char *member);
struct shyake_address	 *parse_address(const char *text);
struct shyake_address	 *address(const struct json *v, const char *member);

void check_reason(const struct json *v, enum shyake_status status);

u64 number(const struct json *v, const char *member);

struct vector_list {
	const char *file;
	const char *list;
	void (*run)(const struct json *);
};

int run_lists(const char *program, int argc, char **argv,
	      const struct vector_list *lists, usize count);

#endif
