#include <string.h>

#include "address.h"
#include "alloc.h"
#include "fingerprint.h"
#include "key.h"
#include "status.h"

struct shyake_contact {
	struct shyake_address	  address;
	struct shyake_public_key  identity_key;
	struct shyake_public_key  recovery_key;
	enum shyake_contact_state state;
	u64			  first_seen;
	usize			  replaced_count;
	struct shyake_public_key  replaced[];
};

static usize contact_size(usize replaced_count)
{
	return sizeof(struct shyake_contact) +
	       replaced_count * sizeof(struct shyake_public_key);
}

static struct shyake_contact *copy(const struct shyake_contact *from,
				   usize			replaced_count)
{
	struct shyake_contact *contact =
		shy_alloc(contact_size(replaced_count));

	if (!contact)
		return NULL;
	memcpy(contact, from, contact_size(from->replaced_count));
	contact->replaced_count = replaced_count;
	return contact;
}

static bool is_state(enum shyake_contact_state state)
{
	return state == SHYAKE_CONTACT_TOFU || state == SHYAKE_CONTACT_VERIFIED;
}

/* SPEC.md §14.2. */
static enum shyake_status
check_replaced(const struct shyake_public_key *const *keys, usize count)
{
	usize i, j;

	if (!keys && count)
		return SHYAKE_ERR_ARGUMENT;
	if (count > SHYAKE_REPLACED_KEYS_MAX)
		return SHYAKE_ERR_LIST_TOO_LONG;
	for (i = 0; i < count; i++)
		if (!keys[i])
			return SHYAKE_ERR_ARGUMENT;
	for (i = 1; i < count; i++)
		for (j = 0; j < i; j++)
			if (shy_same_key(keys[i], keys[j]))
				return SHYAKE_ERR_REPLACED_KEY_REPEATED;
	return SHYAKE_OK;
}

enum shyake_status
shyake_contact_new(struct shyake_contact	 **out,
		   const struct shyake_address	  *address,
		   const struct shyake_public_key *identity_key,
		   const struct shyake_public_key *recovery_key,
		   enum shyake_contact_state state, uint64_t first_seen,
		   const struct shyake_public_key *const *replaced_keys,
		   size_t				  replaced_key_count)
{
	struct shyake_contact *contact;
	enum shyake_status     status;
	usize		       i;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!address || !identity_key || !recovery_key || !is_state(state))
		return SHYAKE_ERR_ARGUMENT;
	status = check_replaced(replaced_keys, replaced_key_count);
	if (status)
		return status;
	contact = shy_alloc(contact_size(replaced_key_count));
	if (!contact)
		return SHYAKE_ERR_MEMORY;
	contact->address = *address;
	contact->identity_key = *identity_key;
	contact->recovery_key = *recovery_key;
	contact->state = state;
	contact->first_seen = first_seen;
	contact->replaced_count = replaced_key_count;
	for (i = 0; i < replaced_key_count; i++)
		contact->replaced[i] = *replaced_keys[i];
	*out = contact;
	return SHYAKE_OK;
}

enum shyake_status
shyake_contact_with_state(struct shyake_contact	     **out,
			  const struct shyake_contact *contact,
			  enum shyake_contact_state    state)
{
	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!contact || !is_state(state))
		return SHYAKE_ERR_ARGUMENT;
	*out = copy(contact, contact->replaced_count);
	if (!*out)
		return SHYAKE_ERR_MEMORY;
	(*out)->state = state;
	return SHYAKE_OK;
}

static bool same_fingerprint(const u8 *a, const u8 *b)
{
	return memcmp(a, b, SHYAKE_FINGERPRINT_LEN) == 0;
}

/* SPEC.md §8.4. */
struct chain {
	const struct shyake_replacement *const *list;
	usize					count;
};

static enum shyake_status find_start(struct chain *chain, const u8 *pinned)
{
	const struct shyake_replacement *const *start = NULL;
	usize					i;

	for (i = 0; i < chain->count; i++) {
		if (!same_fingerprint(
			    shyake_replacement_old_fingerprint(chain->list[i]),
			    pinned))
			continue;
		if (start)
			return SHYAKE_ERR_CHAIN_INVALID;
		start = &chain->list[i];
	}
	if (!start)
		return SHYAKE_ERR_CHAIN_INVALID;
	chain->count -= (usize)(start - chain->list);
	chain->list = start;
	return SHYAKE_OK;
}

/* SPEC.md §8.4 rule 4. */
static bool is_known(const struct shyake_contact *contact,
		     const struct chain *chain, usize before,
		     const struct shyake_public_key *key)
{
	usize i;

	if (shy_same_key(key, &contact->identity_key))
		return true;
	for (i = 0; i < contact->replaced_count; i++)
		if (shy_same_key(key, &contact->replaced[i]))
			return true;
	for (i = 0; i < before; i++)
		if (shy_same_key(key, shyake_replacement_new_identity_key(
					      chain->list[i])))
			return true;
	return false;
}

/* SPEC.md §8.4 rules 1 to 6. */
static enum shyake_status check_chain(const struct shyake_contact *contact,
				      const struct chain	  *chain,
				      const u8			  *fetched)
{
	const struct shyake_public_key	*signer = &contact->recovery_key;
	const struct shyake_replacement *st;
	const u8			*introduced = NULL;
	enum shyake_status		 status;
	usize				 i;

	if (contact->replaced_count + chain->count > SHYAKE_REPLACED_KEYS_MAX)
		return SHYAKE_ERR_CHAIN_INVALID;
	for (i = 0; i < contact->replaced_count; i++)
		if (shy_same_key(&contact->replaced[i], &contact->identity_key))
			return SHYAKE_ERR_CHAIN_INVALID;
	for (i = 0; i < chain->count; i++) {
		st = chain->list[i];
		if (strcmp(shyake_replacement_address(st)->text,
			   contact->address.text) != 0)
			return SHYAKE_ERR_CHAIN_INVALID;
		if (introduced &&
		    !same_fingerprint(shyake_replacement_old_fingerprint(st),
				      introduced))
			return SHYAKE_ERR_CHAIN_INVALID;
		status = shyake_replacement_verify(st, signer);
		if (status)
			return status;
		if (is_known(contact, chain, i,
			     shyake_replacement_new_identity_key(st)))
			return SHYAKE_ERR_CHAIN_INVALID;
		signer = shyake_replacement_new_recovery_key(st);
		introduced = shyake_replacement_new_fingerprint(st);
	}
	return same_fingerprint(introduced, fetched) ? SHYAKE_OK :
						       SHYAKE_ERR_CHAIN_INVALID;
}

static struct shyake_contact *replace(const struct shyake_contact *contact,
				      const struct chain	  *chain)
{
	const struct shyake_public_key *old = &contact->identity_key;
	const struct shyake_public_key *recovery = &contact->recovery_key;
	struct shyake_contact	       *next;
	usize				i;

	next = copy(contact, contact->replaced_count + chain->count);
	if (!next)
		return NULL;
	for (i = 0; i < chain->count; i++) {
		next->replaced[contact->replaced_count + i] = *old;
		old = shyake_replacement_new_identity_key(chain->list[i]);
		recovery = shyake_replacement_new_recovery_key(chain->list[i]);
	}
	next->identity_key = *old;
	next->recovery_key = *recovery;
	return next;
}

enum shyake_status
shyake_contact_follow(struct shyake_contact **out, enum shyake_status *cause,
		      const struct shyake_contact	     *contact,
		      const struct shyake_public_key	     *identity_key,
		      const struct shyake_public_key	     *recovery_key,
		      const struct shyake_replacement *const *replacements,
		      size_t				      count)
{
	struct chain	   chain = { replacements, count };
	u8		   pinned[SHYAKE_FINGERPRINT_LEN];
	u8		   fetched[SHYAKE_FINGERPRINT_LEN];
	enum shyake_status status;
	usize		   i;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!contact || !identity_key || !recovery_key ||
	    (!replacements && count))
		return SHYAKE_ERR_ARGUMENT;
	for (i = 0; i < count; i++)
		if (!replacements[i])
			return SHYAKE_ERR_ARGUMENT;
	if (cause)
		*cause = SHYAKE_OK;
	status = shy_fingerprint(pinned, &contact->identity_key,
				 &contact->recovery_key);
	if (!status)
		status = shy_fingerprint(fetched, identity_key, recovery_key);
	if (status)
		return status;
	if (same_fingerprint(pinned, fetched)) {
		*out = copy(contact, contact->replaced_count);
		return *out ? SHYAKE_OK : SHYAKE_ERR_MEMORY;
	}
	if (count > SHYAKE_STATEMENTS_MAX)
		status = SHYAKE_ERR_LIST_TOO_LONG;
	if (!status)
		status = find_start(&chain, pinned);
	if (!status)
		status = check_chain(contact, &chain, fetched);
	if (status)
		return shy_failure(status, SHYAKE_ERR_IDENTITY_CHANGED, cause);
	*out = replace(contact, &chain);
	return *out ? SHYAKE_OK : SHYAKE_ERR_MEMORY;
}

enum shyake_status shyake_contact_check_endorsement(
	struct shyake_verified_endorsement **out, enum shyake_status *cause,
	const struct shyake_contact *contact, const uint8_t *endorsement,
	size_t len, uint64_t now)
{
	struct shyake_verified_endorsement *verified = NULL;
	struct shyake_endorsement	   *decoded;
	enum shyake_status		    status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!contact || (!endorsement && len))
		return SHYAKE_ERR_ARGUMENT;
	if (cause)
		*cause = SHYAKE_OK;
	status = shyake_endorsement_decode(&decoded, endorsement, len);
	if (!status)
		status = shyake_endorsement_verify(&verified, decoded,
						   &contact->identity_key);
	shyake_endorsement_free(decoded);
	if (status)
		return shy_failure(status, SHYAKE_ERR_ENDORSEMENT_INVALID,
				   cause);
	if (!shyake_verified_endorsement_valid_at(verified, now)) {
		shyake_verified_endorsement_free(verified);
		return SHYAKE_ERR_ENDORSEMENT_INVALID;
	}
	*out = verified;
	return SHYAKE_OK;
}

const struct shyake_address *
shyake_contact_address(const struct shyake_contact *contact)
{
	return &contact->address;
}

const struct shyake_public_key *
shyake_contact_identity_key(const struct shyake_contact *contact)
{
	return &contact->identity_key;
}

const struct shyake_public_key *
shyake_contact_recovery_key(const struct shyake_contact *contact)
{
	return &contact->recovery_key;
}

enum shyake_contact_state
shyake_contact_state(const struct shyake_contact *contact)
{
	return contact->state;
}

uint64_t shyake_contact_first_seen(const struct shyake_contact *contact)
{
	return contact->first_seen;
}

size_t shyake_contact_replaced_key_count(const struct shyake_contact *contact)
{
	return contact->replaced_count;
}

const struct shyake_public_key *
shyake_contact_replaced_key(const struct shyake_contact *contact, size_t index)
{
	return index < contact->replaced_count ? &contact->replaced[index] :
						 NULL;
}

void shyake_contact_free(struct shyake_contact *contact)
{
	if (contact)
		shy_free(contact, contact_size(contact->replaced_count));
}
