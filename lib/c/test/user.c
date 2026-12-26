#include <string.h>

#include "check.h"
#include "user.h"

void user_make(struct user *user, const char *address, u64 not_before)
{
	CHECK_STATUS(shyake_address_parse(&user->address, address,
					  strlen(address)),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_identity_secret_generate(&user->identity),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_kem_secret_generate(&user->kem), SHYAKE_OK);
	CHECK_STATUS(shyake_endorsement_sign(&user->endorsement, user->identity,
					     user->kem, not_before,
					     not_before + 86400),
		     SHYAKE_OK);
}

void user_free(struct user *user)
{
	shyake_verified_endorsement_free(user->endorsement);
	shyake_kem_secret_free(user->kem);
	shyake_identity_secret_free(user->identity);
	shyake_address_free(user->address);
}

struct shyake_contact *user_contact(const struct user *user)
{
	const struct shyake_public_key *key =
		shyake_identity_secret_public_key(user->identity);
	struct shyake_contact *contact;

	CHECK_STATUS(shyake_contact_new(&contact, user->address, key, key,
					SHYAKE_CONTACT_TOFU, 1, NULL, 0),
		     SHYAKE_OK);
	return contact;
}

struct shyake_content *user_content(const struct user *to, const char *body)
{
	const struct shyake_address *const list[] = { to->address };
	struct shyake_content		  *content;

	CHECK_STATUS(shyake_content_new(&content, SHYAKE_CONTENT_TEXT, list, 1,
					NULL, 0, "Coffee?", 7, NULL, body,
					strlen(body), NULL, 0),
		     SHYAKE_OK);
	return content;
}

enum shyake_status user_seal(struct shyake_envelope	**out,
			     const struct shyake_content *content,
			     const struct user *from, const struct user *to,
			     u64 created_at)
{
	struct shyake_contact *contact = user_contact(to);
	enum shyake_status     status;

	status = shyake_envelope_seal(out, content, from->identity,
				      from->address, from->endorsement, contact,
				      to->endorsement, created_at);
	shyake_contact_free(contact);
	return status;
}
