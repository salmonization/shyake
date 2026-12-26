#include <string.h>

#include "text.h"

static const char base64url[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
				"abcdefghijklmnopqrstuvwxyz0123456789-_";
static const char hex[] = "0123456789abcdef";

static int digit(const char *alphabet, usize n, char c)
{
	const char *at = memchr(alphabet, c, n);

	return at ? (int)(at - alphabet) : -1;
}

enum shyake_status shyake_base64url_encode(char *out, size_t size,
					   const uint8_t *bytes, size_t len)
{
	u32   group = 0;
	usize i;
	int   bits = 0;

	if (!out || (!bytes && len) || len > SIZE_MAX / 2 ||
	    size < SHYAKE_BASE64URL_SIZE(len))
		return SHYAKE_ERR_ARGUMENT;
	for (i = 0; i < len; i++) {
		group = (group << 8 | bytes[i]) & 0xfff;
		for (bits += 8; bits >= 6; bits -= 6)
			*out++ = base64url[group >> (bits - 6) & 0x3f];
	}
	if (bits > 0)
		*out++ = base64url[group << (6 - bits) & 0x3f];
	*out = '\0';
	return SHYAKE_OK;
}

enum shyake_status shyake_base64url_decode(uint8_t *out, size_t size,
					   size_t *out_len, const char *text,
					   size_t len)
{
	usize need = len / 4 * 3 + (len % 4 ? len % 4 - 1 : 0);
	u32   group = 0;
	usize i;
	int   bits = 0;
	int   value;
	u8   *next = out;

	if (!out_len || (!text && len) || (!out && size) || size < need)
		return SHYAKE_ERR_ARGUMENT;
	*out_len = 0;
	if (len % 4 == 1)
		goto invalid;
	for (i = 0; i < len; i++) {
		value = digit(base64url, 64, text[i]);
		if (value < 0)
			goto invalid;
		group = (group << 6 | (u32)value) & 0xfff;
		bits += 6;
		if (bits >= 8) {
			bits -= 8;
			*next++ = (u8)(group >> bits);
		}
	}
	/* RFC 4648, Section 3.5: the bits left over are zero. */
	if ((group & ((1U << bits) - 1)) != 0)
		goto invalid;
	*out_len = need;
	return SHYAKE_OK;
invalid:
	if (size)
		memset(out, 0, size);
	return SHYAKE_ERR_TEXT_FORM;
}

void shy_hex_write(char *out, const u8 *bytes, usize len)
{
	usize i;

	for (i = 0; i < len; i++) {
		out[2 * i] = hex[bytes[i] >> 4];
		out[2 * i + 1] = hex[bytes[i] & 0xf];
	}
}

enum shyake_status shyake_hex_encode(char *out, size_t size,
				     const uint8_t *bytes, size_t len)
{
	if (!out || (!bytes && len) || len > (SIZE_MAX - 1) / 2 ||
	    size < SHYAKE_HEX_SIZE(len))
		return SHYAKE_ERR_ARGUMENT;
	shy_hex_write(out, bytes, len);
	out[2 * len] = '\0';
	return SHYAKE_OK;
}

enum shyake_status shy_hex_read(u8 *out, usize out_len, const char *text,
				usize len)
{
	usize i;
	int   high, low;

	if (out_len)
		memset(out, 0, out_len);
	if (len % 2 != 0 || len / 2 != out_len)
		return SHYAKE_ERR_TEXT_FORM;
	for (i = 0; i < out_len; i++) {
		high = digit(hex, 16, text[2 * i]);
		low = digit(hex, 16, text[2 * i + 1]);
		if (high < 0 || low < 0) {
			memset(out, 0, out_len);
			return SHYAKE_ERR_TEXT_FORM;
		}
		out[i] = (u8)(high << 4 | low);
	}
	return SHYAKE_OK;
}

enum shyake_status shyake_hex_decode(uint8_t *out, size_t out_len,
				     const char *text, size_t len)
{
	if ((!out && out_len) || (!text && len))
		return SHYAKE_ERR_ARGUMENT;
	return shy_hex_read(out, out_len, text, len);
}

static bool in_range(u8 c, u8 low, u8 high)
{
	return c >= low && c <= high;
}

/* RFC 3629, Section 4. The result is 0 for bytes that are no character. */
static usize utf8_length(const u8 *s, usize left)
{
	u8    low = 0x80;
	u8    high = 0xbf;
	usize len, i;

	if (s[0] < 0x80)
		return 1;
	if (in_range(s[0], 0xc2, 0xdf))
		len = 2;
	else if (in_range(s[0], 0xe0, 0xef))
		len = 3;
	else if (in_range(s[0], 0xf0, 0xf4))
		len = 4;
	else
		return 0;
	if (s[0] == 0xe0)
		low = 0xa0;
	if (s[0] == 0xed)
		high = 0x9f;
	if (s[0] == 0xf0)
		low = 0x90;
	if (s[0] == 0xf4)
		high = 0x8f;
	if (len > left || !in_range(s[1], low, high))
		return 0;
	for (i = 2; i < len; i++)
		if (!in_range(s[i], 0x80, 0xbf))
			return 0;
	return len;
}

enum shyake_status shy_check_text(const u8 *text, usize len)
{
	usize at, n;

	for (at = 0; at < len; at += n) {
		n = utf8_length(text + at, len - at);
		if (n == 0)
			return SHYAKE_ERR_INVALID_UTF8;
	}
	if (len && memchr(text, 0, len))
		return SHYAKE_ERR_NUL_BYTE;
	return SHYAKE_OK;
}

bool shy_is_printable(const u8 *text, usize len)
{
	usize i;

	for (i = 0; i < len; i++)
		if (!in_range(text[i], 0x21, 0x7e))
			return false;
	return true;
}

bool shy_has_control(const u8 *text, usize len)
{
	usize i;

	for (i = 0; i < len; i++)
		if (text[i] < 0x20 || text[i] == 0x7f)
			return true;
	return false;
}
