#include <string.h>

#include "address.h"
#include "alloc.h"

/* SPEC.md §6.6. */
#define REPLY_MAX (1 + SHYAKE_RECIPIENTS_MAX)

struct shyake_reply {
	usize		      to_count;
	usize		      count;
	struct shyake_address list[REPLY_MAX];
};

static void add(struct shyake_reply *reply, const struct shyake_address *self,
		const struct shyake_address *address)
{
	usize i;

	if (strcmp(address->text, self->text) == 0)
		return;
	for (i = 0; i < reply->count; i++)
		if (strcmp(address->text, reply->list[i].text) == 0)
			return;
	reply->list[reply->count++] = *address;
}

enum shyake_status shyake_reply_all(struct shyake_reply	       **out,
				    const struct shyake_content *content,
				    const struct shyake_address *sender,
				    const struct shyake_address *self)
{
	struct shyake_reply *reply;
	usize		     i;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!content || !sender || !self)
		return SHYAKE_ERR_ARGUMENT;
	reply = shy_alloc(sizeof(*reply));
	if (!reply)
		return SHYAKE_ERR_MEMORY;
	add(reply, self, sender);
	for (i = 0; i < shyake_content_to_count(content); i++)
		add(reply, self, shyake_content_to(content, i));
	reply->to_count = reply->count;
	for (i = 0; i < shyake_content_cc_count(content); i++)
		add(reply, self, shyake_content_cc(content, i));
	*out = reply;
	return SHYAKE_OK;
}

size_t shyake_reply_to_count(const struct shyake_reply *reply)
{
	return reply->to_count;
}

const struct shyake_address *shyake_reply_to(const struct shyake_reply *reply,
					     size_t			index)
{
	return index < reply->to_count ? &reply->list[index] : NULL;
}

size_t shyake_reply_cc_count(const struct shyake_reply *reply)
{
	return reply->count - reply->to_count;
}

const struct shyake_address *shyake_reply_cc(const struct shyake_reply *reply,
					     size_t			index)
{
	return index < reply->count - reply->to_count ?
		       &reply->list[reply->to_count + index] :
		       NULL;
}

void shyake_reply_free(struct shyake_reply *reply)
{
	shy_free(reply, sizeof(*reply));
}
