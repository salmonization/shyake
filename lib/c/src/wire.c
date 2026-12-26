#include <string.h>

#include "text.h"
#include "wire.h"

#define MAGIC_LEN 4
#define VERSION	  1

void shy_read_fail(struct shy_reader *r, enum shyake_status status)
{
	if (!r->status)
		r->status = status;
}

const u8 *shy_read_bytes(struct shy_reader *r, usize len)
{
	static const u8 zero[SHY_FIELD_MAX];
	const u8       *bytes = r->next;

	if (len > r->left)
		shy_read_fail(r, SHYAKE_ERR_TRUNCATED);
	if (r->status)
		return zero;
	r->next += len;
	r->left -= len;
	return bytes;
}

void shy_read_version(struct shy_reader *r)
{
	if (*shy_read_bytes(r, 1) != VERSION)
		shy_read_fail(r, SHYAKE_ERR_BAD_VERSION);
}

void shy_read_header(struct shy_reader *r, const char *magic)
{
	if (memcmp(shy_read_bytes(r, MAGIC_LEN), magic, MAGIC_LEN) != 0)
		shy_read_fail(r, SHYAKE_ERR_BAD_MAGIC);
	shy_read_version(r);
}

u64 shy_read_uint(struct shy_reader *r, usize width)
{
	const u8 *bytes = shy_read_bytes(r, width);
	u64	  value = 0;
	usize	  i;

	for (i = 0; i < width; i++)
		value = value << 8 | bytes[i];
	return value;
}

u64 shy_read_u64(struct shy_reader *r)
{
	return shy_read_uint(r, 8);
}

struct shy_span shy_read_var(struct shy_reader *r, usize width)
{
	struct shy_span span;

	span.len = (usize)shy_read_uint(r, width);
	span.bytes = shy_read_bytes(r, span.len);
	if (r->status)
		span.len = 0;
	return span;
}

struct shy_span shy_read_ascii(struct shy_reader *r)
{
	struct shy_span span = shy_read_var(r, 1);

	if (!shy_is_printable(span.bytes, span.len)) {
		shy_read_fail(r, SHYAKE_ERR_NOT_PRINTABLE_ASCII);
		span.len = 0;
	}
	return span;
}

bool shy_read_optional(struct shy_reader *r)
{
	u8 tag = *shy_read_bytes(r, 1);

	if (tag > 1)
		shy_read_fail(r, SHYAKE_ERR_BAD_OPTIONAL_TAG);
	return tag == 1;
}

void shy_read_address(struct shy_reader *r, struct shyake_address *address)
{
	struct shy_span text = shy_read_ascii(r);

	if (!r->status)
		r->status = shy_address_read(address, text.bytes, text.len);
}

enum shyake_status shy_read_end(struct shy_reader *r)
{
	if (r->left != 0)
		shy_read_fail(r, SHYAKE_ERR_TRAILING_BYTES);
	return r->status;
}

u8 *shy_write_header(u8 *out, const char *magic)
{
	memcpy(out, magic, MAGIC_LEN);
	out[MAGIC_LEN] = VERSION;
	return out + SHY_HEADER_LEN;
}

u8 *shy_write_bytes(u8 *out, const u8 *bytes, usize len)
{
	memcpy(out, bytes, len);
	return out + len;
}

u8 *shy_write_uint(u8 *out, u64 value, usize width)
{
	usize i;

	for (i = width; i > 0; i--) {
		out[i - 1] = (u8)value;
		value >>= 8;
	}
	return out + width;
}

u8 *shy_write_u64(u8 *out, u64 value)
{
	return shy_write_uint(out, value, 8);
}

u8 *shy_write_var(u8 *out, const u8 *bytes, usize len, usize width)
{
	out = shy_write_uint(out, len, width);
	return len ? shy_write_bytes(out, bytes, len) : out;
}

u8 *shy_write_address(u8 *out, const struct shyake_address *address)
{
	return shy_write_var(out, (const u8 *)address->text,
			     strlen(address->text), 1);
}
