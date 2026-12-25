#include <string.h>

#include "wire.h"

#define MAGIC_LEN 4
#define VERSION	  1

static void fail(struct shy_reader *r, enum shyake_status status)
{
	if (!r->status)
		r->status = status;
}

const u8 *shy_read_bytes(struct shy_reader *r, usize len)
{
	static const u8 zero[SHY_FIELD_MAX];
	const u8       *bytes = r->next;

	if (len > r->left)
		fail(r, SHYAKE_ERR_TRUNCATED);
	if (r->status)
		return zero;
	r->next += len;
	r->left -= len;
	return bytes;
}

void shy_read_header(struct shy_reader *r, const char *magic)
{
	if (memcmp(shy_read_bytes(r, MAGIC_LEN), magic, MAGIC_LEN) != 0)
		fail(r, SHYAKE_ERR_BAD_MAGIC);
	if (*shy_read_bytes(r, 1) != VERSION)
		fail(r, SHYAKE_ERR_BAD_VERSION);
}

u64 shy_read_u64(struct shy_reader *r)
{
	const u8 *bytes = shy_read_bytes(r, 8);
	u64	  value = 0;
	int	  i;

	for (i = 0; i < 8; i++)
		value = value << 8 | bytes[i];
	return value;
}

void shy_read_address(struct shy_reader *r, struct shyake_address *address)
{
	usize	  len = *shy_read_bytes(r, 1);
	const u8 *text = shy_read_bytes(r, len);
	usize	  i;

	if (r->status)
		return;
	for (i = 0; i < len; i++) {
		if (text[i] < 0x21 || text[i] > 0x7e) {
			fail(r, SHYAKE_ERR_NOT_PRINTABLE_ASCII);
			return;
		}
	}
	r->status = shy_address_read(address, text, len);
}

enum shyake_status shy_read_end(struct shy_reader *r)
{
	if (r->left != 0)
		fail(r, SHYAKE_ERR_TRAILING_BYTES);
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

u8 *shy_write_u64(u8 *out, u64 value)
{
	int i;

	for (i = 0; i < 8; i++)
		out[i] = (u8)(value >> (56 - 8 * i));
	return out + 8;
}

u8 *shy_write_address(u8 *out, const struct shyake_address *address)
{
	usize len = strlen(address->text);

	*out = (u8)len;
	return shy_write_bytes(out + 1, (const u8 *)address->text, len);
}
