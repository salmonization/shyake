#ifndef TEST_USER_H
#define TEST_USER_H

#include "shyake.h"
#include "types.h"

#define USER_RANDOM 128

struct user {
	struct shyake_address		   *address;
	struct shyake_identity_secret	   *identity;
	struct shyake_kem_secret	   *kem;
	struct shyake_verified_endorsement *endorsement;
};

void user_make(struct user *user, const char *address, u64 not_before);
void user_free(struct user *user);

struct shyake_contact *user_contact(const struct user *user);

struct shyake_content *user_content(const struct user *to, const char *body);

enum shyake_status user_seal(struct shyake_envelope	**out,
			     const struct shyake_content *content,
			     const struct user *from, const struct user *to,
			     u64 created_at);

#endif
