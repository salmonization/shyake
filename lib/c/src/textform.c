#include <stdint.h>

#include "internal.h"

static const char b64_enc[65] =
	"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

static const char hex_enc[17] = "0123456789abcdef";

static int b64_val(u8 c)
{
	if (c >= 'A' && c <= 'Z')
		return (int)(c - 'A');
	if (c >= 'a' && c <= 'z')
		return (int)(c - 'a' + 26);
	if (c >= '0' && c <= '9')
		return (int)(c - '0' + 52);
	if (c == '-')
		return 62;
	if (c == '_')
		return 63;
	return -1;
}

static int hex_val(u8 c)
{
	if (c >= '0' && c <= '9')
		return (int)(c - '0');
	if (c >= 'a' && c <= 'f')
		return (int)(c - 'a' + 10);
	return -1;
}

size_t shyake_base64url_encoded_len(size_t bin_len)
{
	usize full = bin_len / 3;
	usize rem = bin_len % 3;

	return full * 4 + (rem == 0 ? 0 : rem + 1);
}

shyake_err shyake_base64url_encode(char *out, size_t out_cap, size_t *out_len,
				   const uint8_t *in, size_t in_len)
{
	usize need, i = 0, j = 0;

	if (!in && in_len > 0)
		return SHYAKE_ERR_ARGUMENT;
	if (in_len > ((SIZE_MAX - 1) / 4) * 3)
		return SHYAKE_ERR_BUFFER;
	need = shyake_base64url_encoded_len(in_len);
	if (out_len)
		*out_len = need;
	if (!out || out_cap < need + 1)
		return SHYAKE_ERR_BUFFER;

	while (i + 3 <= in_len) {
		u32 v = ((u32)in[i] << 16) | ((u32)in[i + 1] << 8) | in[i + 2];

		out[j++] = b64_enc[(v >> 18) & 0x3f];
		out[j++] = b64_enc[(v >> 12) & 0x3f];
		out[j++] = b64_enc[(v >> 6) & 0x3f];
		out[j++] = b64_enc[v & 0x3f];
		i += 3;
	}
	if (in_len - i == 1) {
		u32 v = (u32)in[i] << 16;

		out[j++] = b64_enc[(v >> 18) & 0x3f];
		out[j++] = b64_enc[(v >> 12) & 0x3f];
	} else if (in_len - i == 2) {
		u32 v = ((u32)in[i] << 16) | ((u32)in[i + 1] << 8);

		out[j++] = b64_enc[(v >> 18) & 0x3f];
		out[j++] = b64_enc[(v >> 12) & 0x3f];
		out[j++] = b64_enc[(v >> 6) & 0x3f];
	}
	out[j] = '\0';
	return SHYAKE_OK;
}

shyake_err shyake_base64url_decode(uint8_t *out, size_t out_cap,
				   size_t *out_len, const char *in,
				   size_t in_len)
{
	usize rem, dec_len, i, j = 0;

	if (!in && in_len > 0)
		return SHYAKE_ERR_ARGUMENT;
	rem = in_len % 4;
	if (rem == 1)
		return SHYAKE_ERR_MALFORMED;
	for (i = 0; i < in_len; i++) {
		if (b64_val((u8)in[i]) < 0)
			return SHYAKE_ERR_MALFORMED;
	}
	/* SPEC.md §6.2: unused trailing bits in the last character must be zero. */
	if (rem == 2 && (b64_val((u8)in[in_len - 1]) & 0x0f) != 0)
		return SHYAKE_ERR_MALFORMED;
	if (rem == 3 && (b64_val((u8)in[in_len - 1]) & 0x03) != 0)
		return SHYAKE_ERR_MALFORMED;

	dec_len = (in_len / 4) * 3 + (rem == 0 ? 0 : rem - 1);
	if (out_len)
		*out_len = dec_len;
	if (dec_len == 0)
		return SHYAKE_OK;
	if (!out || out_cap < dec_len)
		return SHYAKE_ERR_BUFFER;

	i = 0;
	while (i + 4 <= in_len) {
		u32 v = ((u32)b64_val((u8)in[i]) << 18) |
			((u32)b64_val((u8)in[i + 1]) << 12) |
			((u32)b64_val((u8)in[i + 2]) << 6) |
			(u32)b64_val((u8)in[i + 3]);

		out[j++] = (u8)(v >> 16);
		out[j++] = (u8)(v >> 8);
		out[j++] = (u8)v;
		i += 4;
	}
	if (rem == 2) {
		u32 v = ((u32)b64_val((u8)in[i]) << 18) |
			((u32)b64_val((u8)in[i + 1]) << 12);

		out[j++] = (u8)(v >> 16);
	} else if (rem == 3) {
		u32 v = ((u32)b64_val((u8)in[i]) << 18) |
			((u32)b64_val((u8)in[i + 1]) << 12) |
			((u32)b64_val((u8)in[i + 2]) << 6);

		out[j++] = (u8)(v >> 16);
		out[j++] = (u8)(v >> 8);
	}
	return SHYAKE_OK;
}

size_t shyake_hex_encoded_len(size_t bin_len)
{
	return bin_len * 2;
}

shyake_err shyake_hex_encode(char *out, size_t out_cap, size_t *out_len,
			     const uint8_t *in, size_t in_len)
{
	usize need, i;

	if (!in && in_len > 0)
		return SHYAKE_ERR_ARGUMENT;
	if (in_len > (SIZE_MAX - 1) / 2)
		return SHYAKE_ERR_BUFFER;
	need = in_len * 2;
	if (out_len)
		*out_len = need;
	if (!out || out_cap < need + 1)
		return SHYAKE_ERR_BUFFER;
	for (i = 0; i < in_len; i++) {
		out[2 * i] = hex_enc[in[i] >> 4];
		out[2 * i + 1] = hex_enc[in[i] & 0x0f];
	}
	out[need] = '\0';
	return SHYAKE_OK;
}

shyake_err shyake_hex_decode(uint8_t *out, size_t out_cap, const char *in,
			     size_t in_len, size_t expected_len)
{
	usize i;

	if (!in && in_len > 0)
		return SHYAKE_ERR_ARGUMENT;
	for (i = 0; i < in_len; i++) {
		if (hex_val((u8)in[i]) < 0)
			return SHYAKE_ERR_MALFORMED;
	}
	if ((in_len & 1U) != 0 || in_len / 2 != expected_len)
		return SHYAKE_ERR_LENGTH;
	if (expected_len == 0)
		return SHYAKE_OK;
	if (!out || out_cap < expected_len)
		return SHYAKE_ERR_BUFFER;
	for (i = 0; i < expected_len; i++) {
		int hi = hex_val((u8)in[2 * i]);
		int lo = hex_val((u8)in[2 * i + 1]);

		out[i] = (u8)((hi << 4) | lo);
	}
	return SHYAKE_OK;
}
