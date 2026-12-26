#include <string.h>

#include "alloc.h"
#include "attachment.h"
#include "crypto.h"
#include "random.h"
#include "status.h"
#include "text.h"

/* SPEC.md §6.6. */
#define NAME_MAX_LEN	   255
#define MEDIA_NAME_MAX_LEN 127
#define PART_LEN	   (SHYAKE_FILE_ID_LEN + 2 + 2 + 8 + SHYAKE_FILE_HASH_LEN)

struct shyake_parts {
	usize			 count;
	usize			 bytes_len;
	struct shyake_attachment list[];
};

static enum shyake_status check_name(struct shy_span name)
{
	enum shyake_status status = shy_check_text(name.bytes, name.len);

	if (status)
		return status;
	if (name.len == 0 || name.len > NAME_MAX_LEN ||
	    (name.len == 1 && name.bytes[0] == '.') ||
	    (name.len == 2 && memcmp(name.bytes, "..", 2) == 0) ||
	    shy_has_control(name.bytes, name.len) ||
	    memchr(name.bytes, '/', name.len) ||
	    memchr(name.bytes, '\\', name.len))
		return SHYAKE_ERR_ATTACHMENT_NAME;
	return SHYAKE_OK;
}

static bool is_media_first(u8 c)
{
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9');
}

static bool is_media_name(const u8 *s, usize len)
{
	usize i;

	if (len == 0 || len > MEDIA_NAME_MAX_LEN || !is_media_first(s[0]))
		return false;
	for (i = 1; i < len; i++)
		if (!is_media_first(s[i]) && !memchr("!#$&-^_.+", s[i], 9))
			return false;
	return true;
}

static enum shyake_status check_media_type(struct shy_span type)
{
	const u8 *slash = NULL;
	usize	  first;

	if (!shy_is_printable(type.bytes, type.len))
		return SHYAKE_ERR_NOT_PRINTABLE_ASCII;
	if (type.len)
		slash = memchr(type.bytes, '/', type.len);
	if (!slash)
		return SHYAKE_ERR_MEDIA_TYPE;
	first = (usize)(slash - type.bytes);
	if (!is_media_name(type.bytes, first) ||
	    !is_media_name(slash + 1, type.len - first - 1))
		return SHYAKE_ERR_MEDIA_TYPE;
	return SHYAKE_OK;
}

static void read_part(struct shy_reader *r, struct shyake_part *part)
{
	memcpy(part->file_id, shy_read_bytes(r, SHYAKE_FILE_ID_LEN),
	       SHYAKE_FILE_ID_LEN);
	part->index = (u16)shy_read_uint(r, 2);
	part->count = (u16)shy_read_uint(r, 2);
	part->file_size = shy_read_u64(r);
	memcpy(part->file_hash, shy_read_bytes(r, SHYAKE_FILE_HASH_LEN),
	       SHYAKE_FILE_HASH_LEN);
	if (part->count < 2 || part->index >= part->count)
		shy_read_fail(r, SHYAKE_ERR_ATTACHMENT_PART);
}

void shy_read_attachment(struct shy_reader *r, struct shyake_attachment *a)
{
	a->name = shy_read_var(r, 2);
	shy_read_fail(r, check_name(a->name));
	a->media_type = shy_read_ascii(r);
	shy_read_fail(r, check_media_type(a->media_type));
	a->has_part = shy_read_optional(r);
	if (a->has_part)
		read_part(r, &a->part);
	a->data = shy_read_var(r, 4);
}

u64 shy_attachment_len(const struct shyake_attachment *a)
{
	return (u64)2 + a->name.len + 1 + a->media_type.len + 1 +
	       (a->has_part ? PART_LEN : 0) + 4 + a->data.len;
}

u8 *shy_write_attachment(u8 *out, const struct shyake_attachment *a)
{
	out = shy_write_var(out, a->name.bytes, a->name.len, 2);
	out = shy_write_var(out, a->media_type.bytes, a->media_type.len, 1);
	*out++ = a->has_part;
	if (a->has_part) {
		out = shy_write_bytes(out, a->part.file_id, SHYAKE_FILE_ID_LEN);
		out = shy_write_uint(out, a->part.index, 2);
		out = shy_write_uint(out, a->part.count, 2);
		out = shy_write_u64(out, a->part.file_size);
		out = shy_write_bytes(out, a->part.file_hash,
				      SHYAKE_FILE_HASH_LEN);
	}
	return shy_write_var(out, a->data.bytes, a->data.len, 4);
}

struct shy_span shy_span_moved(struct shy_span span, const u8 *from,
			       const u8 *to)
{
	span.bytes = to + (span.bytes - from);
	return span;
}

static struct shy_span copy_span(u8 **at, struct shy_span span)
{
	struct shy_span copy = { .bytes = *at, .len = span.len };

	if (span.len)
		*at = shy_write_bytes(*at, span.bytes, span.len);
	return copy;
}

static usize owned_size(const struct shyake_attachment *a)
{
	return sizeof(*a) + a->name.len + a->media_type.len + a->data.len;
}

static struct shyake_attachment *make_attachment(struct shy_span name,
						 struct shy_span media_type,
						 struct shy_span data,
						 usize		 data_len)
{
	struct shyake_attachment *a;
	u8			 *at;

	a = shy_alloc(sizeof(*a) + name.len + media_type.len + data_len);
	if (!a)
		return NULL;
	at = (u8 *)(a + 1);
	a->name = copy_span(&at, name);
	a->media_type = copy_span(&at, media_type);
	a->data = copy_span(&at, data);
	a->data.len = data_len;
	return a;
}

static enum shyake_status check_file(struct shy_span name,
				     struct shy_span media_type,
				     struct shy_span data)
{
	enum shyake_status status;

	if ((!name.bytes && name.len) ||
	    (!media_type.bytes && media_type.len) ||
	    (!data.bytes && data.len) || data.len > SIZE_MAX / 2)
		return SHYAKE_ERR_ARGUMENT;
	status = check_name(name);
	return status ? status : check_media_type(media_type);
}

enum shyake_status shyake_attachment_new(struct shyake_attachment **out,
					 const char *name, size_t name_len,
					 const char    *media_type,
					 size_t		media_type_len,
					 const uint8_t *data, size_t len)
{
	struct shy_span name_span = { (const u8 *)name, name_len };
	struct shy_span type_span = { (const u8 *)media_type, media_type_len };
	struct shy_span data_span = { data, len };
	enum shyake_status status;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	status = check_file(name_span, type_span, data_span);
	if (status)
		return status;
	*out = make_attachment(name_span, type_span, data_span, len);
	return *out ? SHYAKE_OK : SHYAKE_ERR_MEMORY;
}

const char *shyake_attachment_name(const struct shyake_attachment *attachment,
				   size_t			  *len)
{
	*len = attachment->name.len;
	return (const char *)attachment->name.bytes;
}

const char *
shyake_attachment_media_type(const struct shyake_attachment *attachment,
			     size_t			    *len)
{
	*len = attachment->media_type.len;
	return (const char *)attachment->media_type.bytes;
}

const uint8_t *
shyake_attachment_data(const struct shyake_attachment *attachment, size_t *len)
{
	*len = attachment->data.len;
	return attachment->data.bytes;
}

const struct shyake_part *
shyake_attachment_part(const struct shyake_attachment *attachment)
{
	return attachment->has_part ? &attachment->part : NULL;
}

void shyake_attachment_free(struct shyake_attachment *attachment)
{
	if (attachment)
		shy_free(attachment, owned_size(attachment));
}

const uint8_t *shyake_part_file_id(const struct shyake_part *part)
{
	return part->file_id;
}

uint16_t shyake_part_index(const struct shyake_part *part)
{
	return part->index;
}

uint16_t shyake_part_count(const struct shyake_part *part)
{
	return part->count;
}

uint64_t shyake_part_file_size(const struct shyake_part *part)
{
	return part->file_size;
}

const uint8_t *shyake_part_file_hash(const struct shyake_part *part)
{
	return part->file_hash;
}

static usize parts_size(const struct shyake_parts *parts)
{
	return sizeof(*parts) + parts->count * sizeof(parts->list[0]) +
	       parts->bytes_len;
}

/* SPEC.md §6.6. */
static enum shyake_status fill_parts(struct shyake_parts	    *parts,
				     const struct shyake_attachment *first,
				     usize			     part_size)
{
	struct shyake_attachment a = *first;
	enum shy_err		 err = SHY_OK;
	usize			 i, left;

	a.has_part = parts->count > 1;
	if (a.has_part) {
		a.part.count = (u16)parts->count;
		a.part.file_size = first->data.len;
		err = shy_random(a.part.file_id, SHYAKE_FILE_ID_LEN);
		if (!err)
			err = shy_sha256(a.part.file_hash, first->data.bytes,
					 first->data.len);
	}
	left = first->data.len;
	for (i = 0; !err && i < parts->count; i++) {
		a.part.index = (u16)i;
		a.data.len = left < part_size ? left : part_size;
		parts->list[i] = a;
		a.data.bytes += a.data.len;
		left -= a.data.len;
	}
	return shy_status(err);
}

enum shyake_status
shyake_parts_split(struct shyake_parts **out, const char *name, size_t name_len,
		   const char *media_type, size_t media_type_len,
		   const uint8_t *data, size_t len, size_t part_size)
{
	struct shyake_attachment first = {
		.name = { (const u8 *)name, name_len },
		.media_type = { (const u8 *)media_type, media_type_len },
		.data = { data, len },
	};
	struct shyake_parts  wanted = { .count = 1 };
	struct shyake_parts *parts;
	enum shyake_status   status;
	u8		    *at;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (part_size == 0)
		return SHYAKE_ERR_ARGUMENT;
	status = check_file(first.name, first.media_type, first.data);
	if (status)
		return status;
	if (len > part_size)
		wanted.count = len / part_size + (len % part_size != 0);
	if (wanted.count > UINT16_MAX)
		return SHYAKE_ERR_ARGUMENT;
	wanted.bytes_len = name_len + media_type_len + len;
	parts = shy_alloc(parts_size(&wanted));
	if (!parts)
		return SHYAKE_ERR_MEMORY;
	parts->count = wanted.count;
	parts->bytes_len = wanted.bytes_len;
	at = (u8 *)&parts->list[parts->count];
	first.name = copy_span(&at, first.name);
	first.media_type = copy_span(&at, first.media_type);
	first.data = copy_span(&at, first.data);
	status = fill_parts(parts, &first, part_size);
	if (status) {
		shyake_parts_free(parts);
		return status;
	}
	*out = parts;
	return SHYAKE_OK;
}

size_t shyake_parts_count(const struct shyake_parts *parts)
{
	return parts->count;
}

const struct shyake_attachment *
shyake_parts_get(const struct shyake_parts *parts, size_t index)
{
	return index < parts->count ? &parts->list[index] : NULL;
}

void shyake_parts_free(struct shyake_parts *parts)
{
	if (parts)
		shy_free(parts, parts_size(parts));
}

static bool same_span(struct shy_span a, struct shy_span b)
{
	return a.len == b.len &&
	       (a.len == 0 || memcmp(a.bytes, b.bytes, a.len) == 0);
}

static bool same_file(const struct shyake_attachment *a,
		      const struct shyake_attachment *b)
{
	return same_span(a->name, b->name) &&
	       same_span(a->media_type, b->media_type) &&
	       memcmp(a->part.file_id, b->part.file_id, SHYAKE_FILE_ID_LEN) ==
		       0 &&
	       a->part.count == b->part.count &&
	       a->part.file_size == b->part.file_size &&
	       memcmp(a->part.file_hash, b->part.file_hash,
		      SHYAKE_FILE_HASH_LEN) == 0;
}

/* SPEC.md §6.6. */
static enum shyake_status
sort_parts(const struct shyake_attachment	**by_index,
	   const struct shyake_attachment *const *parts, usize count, u64 *len)
{
	const struct shyake_attachment *a, *first = parts[0];
	usize				i;
	usize				found = 0;

	*len = 0;
	for (i = 0; i < count; i++) {
		a = parts[i];
		if (!a || !a->has_part)
			return SHYAKE_ERR_ARGUMENT;
		if (!same_file(a, first))
			return SHYAKE_ERR_PARTS_DISAGREE;
		if (by_index[a->part.index]) {
			if (!same_span(by_index[a->part.index]->data, a->data))
				return SHYAKE_ERR_PARTS_DISAGREE;
			continue;
		}
		by_index[a->part.index] = a;
		found++;
		*len += a->data.len;
	}
	if (found != first->part.count)
		return SHYAKE_ERR_PART_MISSING;
	if (*len != first->part.file_size)
		return SHYAKE_ERR_FILE_SIZE;
	return SHYAKE_OK;
}

static enum shyake_status join(struct shyake_attachment		    **out,
			       const struct shyake_attachment *const *by_index,
			       usize				      len)
{
	static const struct shy_span	none;
	const struct shyake_attachment *first = by_index[0];
	struct shyake_attachment       *a;
	u8				hash[SHY_SHA256_LEN];
	enum shyake_status		status;
	u8			       *at;
	usize				i;

	a = make_attachment(first->name, first->media_type, none, len);
	if (!a)
		return SHYAKE_ERR_MEMORY;
	at = (u8 *)(a + 1) + a->name.len + a->media_type.len;
	for (i = 0; i < first->part.count; i++)
		copy_span(&at, by_index[i]->data);
	status = shy_status(shy_sha256(hash, a->data.bytes, len));
	if (!status &&
	    memcmp(hash, first->part.file_hash, SHYAKE_FILE_HASH_LEN) != 0)
		status = SHYAKE_ERR_FILE_HASH;
	if (status) {
		shyake_attachment_free(a);
		return status;
	}
	*out = a;
	return SHYAKE_OK;
}

enum shyake_status
shyake_attachment_join(struct shyake_attachment		    **out,
		       const struct shyake_attachment *const *parts,
		       size_t				      count)
{
	const struct shyake_attachment **by_index;
	enum shyake_status		 status;
	usize				 size;
	u64				 len;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!parts || !count || !parts[0] || !parts[0]->has_part)
		return SHYAKE_ERR_ARGUMENT;
	size = parts[0]->part.count * sizeof(*by_index);
	by_index = shy_alloc(size);
	if (!by_index)
		return SHYAKE_ERR_MEMORY;
	status = sort_parts(by_index, parts, count, &len);
	if (!status)
		status = join(out, by_index, (usize)len);
	shy_free(by_index, size);
	return status;
}
