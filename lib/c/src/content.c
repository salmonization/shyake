#include <string.h>

#include "alloc.h"
#include "attachment.h"
#include "content.h"
#include "padme.h"
#include "random.h"
#include "status.h"
#include "text.h"

/* SPEC.md §6.5, §6.6. */
#define PLAINTEXT_MAX (UINT32_MAX - SHY_AEAD_TAG_LEN)

/* SPEC.md §6.6. */
struct fields {
	enum shyake_content_type type;
	const u8		*message_id;
	usize			 to_count;
	usize			 cc_count;
	struct shyake_address	 recipients[SHYAKE_RECIPIENTS_MAX];
	struct shy_span		 subject;
	const u8		*in_reply_to;
	struct shy_span		 body;
	usize			 attachment_count;
	struct shyake_attachment attachments[SHYAKE_ATTACHMENTS_MAX];
};

struct shyake_content {
	struct fields fields;
	usize	      len;
	u8	      bytes[];
};

static const struct {
	enum shyake_content_type type;
	const char		*name;
} types[] = {
	{ SHYAKE_CONTENT_TEXT, "text/plain" },
	{ SHYAKE_CONTENT_JSON, "application/json" },
};

#define TYPES (sizeof(types) / sizeof(types[0]))

static void read_type(struct shy_reader *r, enum shyake_content_type *type)
{
	struct shy_span name = shy_read_ascii(r);
	usize		i;

	for (i = 0; i < TYPES; i++) {
		if (name.len == strlen(types[i].name) &&
		    memcmp(name.bytes, types[i].name, name.len) == 0) {
			*type = types[i].type;
			return;
		}
	}
	shy_read_fail(r, SHYAKE_ERR_CONTENT_TYPE);
}

static usize read_count(struct shy_reader *r, usize max)
{
	usize count = (usize)shy_read_uint(r, 2);

	if (count <= max)
		return count;
	shy_read_fail(r, SHYAKE_ERR_LIST_TOO_LONG);
	return 0;
}

static void read_recipients(struct shy_reader *r, struct fields *f)
{
	usize count, i, j;

	f->to_count = read_count(r, SHYAKE_RECIPIENTS_MAX);
	for (i = 0; i < f->to_count; i++)
		shy_read_address(r, &f->recipients[i]);
	f->cc_count = read_count(r, SHYAKE_RECIPIENTS_MAX - f->to_count);
	count = f->to_count + f->cc_count;
	for (; i < count; i++)
		shy_read_address(r, &f->recipients[i]);
	for (i = 1; i < count; i++)
		for (j = 0; j < i; j++)
			if (strcmp(f->recipients[i].text,
				   f->recipients[j].text) == 0)
				shy_read_fail(r, SHYAKE_ERR_RECIPIENT_REPEATED);
}

static enum shyake_status check_subject(struct shy_span subject)
{
	enum shyake_status status = shy_check_text(subject.bytes, subject.len);

	if (status)
		return status;
	if (subject.len > SHYAKE_SUBJECT_MAX)
		return SHYAKE_ERR_SUBJECT_TOO_LONG;
	return shy_has_control(subject.bytes, subject.len) ?
		       SHYAKE_ERR_SUBJECT_CONTROL_CHARACTER :
		       SHYAKE_OK;
}

static enum shyake_status check_padding(const struct shy_reader *r, usize len)
{
	usize i;

	if (len != shy_padded_len(len - r->left))
		return SHYAKE_ERR_PADDING_LENGTH;
	for (i = 0; i < r->left; i++)
		if (r->next[i] != 0)
			return SHYAKE_ERR_PADDING_NOT_ZERO;
	return SHYAKE_OK;
}

/* SPEC.md §6.6. */
static enum shyake_status read(struct fields *f, const u8 *bytes, usize len)
{
	struct shy_reader r = { .next = bytes, .left = len };
	usize		  i;

	shy_read_version(&r);
	read_type(&r, &f->type);
	f->message_id = shy_read_bytes(&r, SHYAKE_MESSAGE_ID_LEN);
	read_recipients(&r, f);
	f->subject = shy_read_var(&r, 2);
	shy_read_fail(&r, check_subject(f->subject));
	if (shy_read_optional(&r))
		f->in_reply_to = shy_read_bytes(&r, SHYAKE_MESSAGE_ID_LEN);
	f->body = shy_read_var(&r, 4);
	shy_read_fail(&r, shy_check_text(f->body.bytes, f->body.len));
	f->attachment_count = read_count(&r, SHYAKE_ATTACHMENTS_MAX);
	for (i = 0; i < f->attachment_count; i++)
		shy_read_attachment(&r, &f->attachments[i]);
	return r.status ? r.status : check_padding(&r, len);
}

static struct shyake_content *alloc_content(usize len)
{
	struct shyake_content *content = NULL;

	if (len <= PLAINTEXT_MAX && len <= SIZE_MAX - sizeof(*content))
		content = shy_alloc(sizeof(*content) + len);
	if (content)
		content->len = len;
	return content;
}

static void move(struct fields *f, const u8 *from, const u8 *to)
{
	struct shyake_attachment *a;
	usize			  i;

	f->message_id = to + (f->message_id - from);
	f->subject = shy_span_moved(f->subject, from, to);
	if (f->in_reply_to)
		f->in_reply_to = to + (f->in_reply_to - from);
	f->body = shy_span_moved(f->body, from, to);
	for (i = 0; i < f->attachment_count; i++) {
		a = &f->attachments[i];
		a->name = shy_span_moved(a->name, from, to);
		a->media_type = shy_span_moved(a->media_type, from, to);
		a->data = shy_span_moved(a->data, from, to);
	}
}

enum shyake_status shyake_content_decode(struct shyake_content **out,
					 const uint8_t *bytes, size_t len)
{
	struct fields	       fields = { 0 };
	struct shyake_content *content = NULL;
	enum shyake_status     status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!bytes && len)
		return SHYAKE_ERR_ARGUMENT;
	status = read(&fields, bytes, len);
	if (!status) {
		content = alloc_content(len);
		if (!content)
			status = SHYAKE_ERR_MEMORY;
	}
	if (!status) {
		memcpy(content->bytes, bytes, len);
		move(&fields, bytes, content->bytes);
		content->fields = fields;
		*out = content;
	}
	shy_wipe(&fields, sizeof(fields));
	return status;
}

struct input {
	const char			      *type;
	const struct shyake_address *const    *lists[2];
	usize				       counts[2];
	struct shy_span			       subject;
	const u8			      *in_reply_to;
	struct shy_span			       body;
	const struct shyake_attachment *const *attachments;
	usize				       attachment_count;
};

static enum shyake_status check_input(const struct input *in)
{
	usize list, i;

	if (!in->type || (!in->subject.bytes && in->subject.len) ||
	    (!in->body.bytes && in->body.len) ||
	    (!in->attachments && in->attachment_count))
		return SHYAKE_ERR_ARGUMENT;
	for (list = 0; list < 2; list++) {
		if (!in->lists[list] && in->counts[list])
			return SHYAKE_ERR_ARGUMENT;
		if (in->counts[list] > SHYAKE_RECIPIENTS_MAX)
			return SHYAKE_ERR_LIST_TOO_LONG;
		for (i = 0; i < in->counts[list]; i++)
			if (!in->lists[list][i])
				return SHYAKE_ERR_ARGUMENT;
	}
	if (in->attachment_count > SHYAKE_ATTACHMENTS_MAX)
		return SHYAKE_ERR_LIST_TOO_LONG;
	for (i = 0; i < in->attachment_count; i++)
		if (!in->attachments[i])
			return SHYAKE_ERR_ARGUMENT;
	return check_subject(in->subject);
}

static u64 input_len(const struct input *in)
{
	u64 len = 1 + 1 + strlen(in->type) + SHYAKE_MESSAGE_ID_LEN + 2 + 2 + 2 +
		  in->subject.len + 1 +
		  (in->in_reply_to ? SHYAKE_MESSAGE_ID_LEN : 0) + 4 + 2;
	usize list, i;

	for (list = 0; list < 2; list++)
		for (i = 0; i < in->counts[list]; i++)
			len += 1 + strlen(in->lists[list][i]->text);
	if (in->body.len > PLAINTEXT_MAX)
		return PLAINTEXT_MAX + (u64)1;
	len += in->body.len;
	for (i = 0; i < in->attachment_count; i++) {
		if (in->attachments[i]->data.len > PLAINTEXT_MAX)
			return PLAINTEXT_MAX + (u64)1;
		len += shy_attachment_len(in->attachments[i]);
	}
	return len > PLAINTEXT_MAX ? PLAINTEXT_MAX + (u64)1 : len;
}

/* SPEC.md §6.6. */
static enum shyake_status write(u8 *out, const struct input *in)
{
	enum shyake_status status;
	usize		   list, i;

	*out++ = 1;
	out = shy_write_var(out, (const u8 *)in->type, strlen(in->type), 1);
	status = shy_status(shy_random(out, SHYAKE_MESSAGE_ID_LEN));
	if (status)
		return status;
	out += SHYAKE_MESSAGE_ID_LEN;
	for (list = 0; list < 2; list++) {
		out = shy_write_uint(out, in->counts[list], 2);
		for (i = 0; i < in->counts[list]; i++)
			out = shy_write_address(out, in->lists[list][i]);
	}
	out = shy_write_var(out, in->subject.bytes, in->subject.len, 2);
	*out++ = in->in_reply_to != NULL;
	if (in->in_reply_to)
		out = shy_write_bytes(out, in->in_reply_to,
				      SHYAKE_MESSAGE_ID_LEN);
	out = shy_write_var(out, in->body.bytes, in->body.len, 4);
	out = shy_write_uint(out, in->attachment_count, 2);
	for (i = 0; i < in->attachment_count; i++)
		out = shy_write_attachment(out, in->attachments[i]);
	return SHYAKE_OK;
}

static const char *type_name(enum shyake_content_type type)
{
	usize i;

	for (i = 0; i < TYPES; i++)
		if (types[i].type == type)
			return types[i].name;
	return NULL;
}

enum shyake_status
shyake_content_new(struct shyake_content **out, enum shyake_content_type type,
		   const struct shyake_address *const *to, size_t to_count,
		   const struct shyake_address *const *cc, size_t cc_count,
		   const char *subject, size_t subject_len,
		   const uint8_t *in_reply_to, const char *body,
		   size_t				  body_len,
		   const struct shyake_attachment *const *attachments,
		   size_t				  attachment_count)
{
	const struct input in = {
		.type = type_name(type),
		.lists = { to, cc },
		.counts = { to_count, cc_count },
		.subject = { (const u8 *)subject, subject_len },
		.in_reply_to = in_reply_to,
		.body = { (const u8 *)body, body_len },
		.attachments = attachments,
		.attachment_count = attachment_count,
	};
	struct shyake_content *content;
	enum shyake_status     status;
	u64		       len;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	status = check_input(&in);
	if (status)
		return status;
	len = shy_padded_len(input_len(&in));
	if (len > PLAINTEXT_MAX)
		return SHYAKE_ERR_ARGUMENT;
	content = alloc_content((usize)len);
	if (!content)
		return SHYAKE_ERR_MEMORY;
	status = write(content->bytes, &in);
	if (!status)
		status = read(&content->fields, content->bytes, content->len);
	if (status) {
		shyake_content_free(content);
		return status;
	}
	*out = content;
	return SHYAKE_OK;
}

const uint8_t *shyake_content_bytes(const struct shyake_content *content,
				    size_t			*len)
{
	*len = content->len;
	return content->bytes;
}

enum shyake_content_type
shyake_content_type(const struct shyake_content *content)
{
	return content->fields.type;
}

const uint8_t *shyake_content_message_id(const struct shyake_content *content)
{
	return content->fields.message_id;
}

size_t shyake_content_to_count(const struct shyake_content *content)
{
	return content->fields.to_count;
}

const struct shyake_address *
shyake_content_to(const struct shyake_content *content, size_t index)
{
	return index < content->fields.to_count ?
		       &content->fields.recipients[index] :
		       NULL;
}

size_t shyake_content_cc_count(const struct shyake_content *content)
{
	return content->fields.cc_count;
}

const struct shyake_address *
shyake_content_cc(const struct shyake_content *content, size_t index)
{
	return index < content->fields.cc_count ?
		       &content->fields
				.recipients[content->fields.to_count + index] :
		       NULL;
}

const char *shyake_content_subject(const struct shyake_content *content,
				   size_t		       *len)
{
	*len = content->fields.subject.len;
	return (const char *)content->fields.subject.bytes;
}

const uint8_t *shyake_content_in_reply_to(const struct shyake_content *content)
{
	return content->fields.in_reply_to;
}

const char *shyake_content_body(const struct shyake_content *content,
				size_t			    *len)
{
	*len = content->fields.body.len;
	return (const char *)content->fields.body.bytes;
}

size_t shyake_content_attachment_count(const struct shyake_content *content)
{
	return content->fields.attachment_count;
}

const struct shyake_attachment *
shyake_content_attachment(const struct shyake_content *content, size_t index)
{
	return index < content->fields.attachment_count ?
		       &content->fields.attachments[index] :
		       NULL;
}

void shyake_content_free(struct shyake_content *content)
{
	if (content)
		shy_free(content, sizeof(*content) + content->len);
}

/* SPEC.md §5.5. */
static const u8 zero_nonce[SHY_AEAD_NONCE_LEN];

enum shyake_status shy_content_seal(u8				*sealed,
				    const struct shyake_content *content,
				    const u8 key[SHY_CONTENT_KEY_LEN],
				    const struct shy_span *header)
{
	return shy_status(shy_aead_seal(sealed, key, zero_nonce, header->bytes,
					header->len, content->bytes,
					content->len));
}

enum shyake_status shy_content_open(struct shyake_content **out,
				    struct shy_span	    sealed,
				    const u8 key[SHY_CONTENT_KEY_LEN],
				    const struct shy_span *header)
{
	struct shyake_content *content;
	enum shyake_status     status;
	enum shy_err	       err;

	*out = NULL;
	content = alloc_content(sealed.len - SHY_AEAD_TAG_LEN);
	if (!content)
		return SHYAKE_ERR_MEMORY;
	err = shy_aead_open(content->bytes, key, zero_nonce, header->bytes,
			    header->len, sealed.bytes, sealed.len);
	status = err == SHY_ERR_DECRYPT ? SHYAKE_ERR_CONTENT_MALFORMED :
					  shy_status(err);
	if (!status)
		status = read(&content->fields, content->bytes, content->len);
	if (status) {
		shyake_content_free(content);
		return status;
	}
	*out = content;
	return SHYAKE_OK;
}
