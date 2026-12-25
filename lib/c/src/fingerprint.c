#include <stdlib.h>
#include <string.h>

#include "internal.h"

shyake_err shy_fingerprint_raw(u8	out[SHY_SHA256_LEN],
			       const u8 id_pk[SHY_MLDSA_PK_LEN],
			       const u8 rec_pk[SHY_MLDSA_PK_LEN])
{
	const usize label_len = sizeof(SHY_LABEL_FINGERPRINT) - 1;
	u8 buf[sizeof(SHY_LABEL_FINGERPRINT) - 1 + 2 * SHY_MLDSA_PK_LEN];
	enum shy_err err;

	memcpy(buf, SHY_LABEL_FINGERPRINT, label_len);
	memcpy(buf + label_len, id_pk, SHY_MLDSA_PK_LEN);
	memcpy(buf + label_len + SHY_MLDSA_PK_LEN, rec_pk, SHY_MLDSA_PK_LEN);
	err = shy_sha256(out, buf, sizeof(buf));
	return shy_map_err(err);
}

shyake_err shyake_fingerprint_compute(shyake_fingerprint	 **out,
				      const shyake_dsa_public_key *identity_pk,
				      const shyake_dsa_public_key *recovery_pk)
{
	struct shyake_fingerprint *fp;
	shyake_err		   err;

	if (!out || !identity_pk || !recovery_pk)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	fp = calloc(1, sizeof(*fp));
	if (!fp)
		return SHYAKE_ERR_MEMORY;
	err = shy_fingerprint_raw(fp->bytes, identity_pk->bytes,
				  recovery_pk->bytes);
	if (err != SHYAKE_OK) {
		free(fp);
		return err;
	}
	*out = fp;
	return SHYAKE_OK;
}

shyake_err shyake_fingerprint_from_bytes(shyake_fingerprint **out,
					 const uint8_t *buf, size_t len)
{
	struct shyake_fingerprint *fp;

	if (!out || (!buf && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (len != SHYAKE_FINGERPRINT_LEN)
		return SHYAKE_ERR_LENGTH;
	fp = calloc(1, sizeof(*fp));
	if (!fp)
		return SHYAKE_ERR_MEMORY;
	memcpy(fp->bytes, buf, SHYAKE_FINGERPRINT_LEN);
	*out = fp;
	return SHYAKE_OK;
}

shyake_err shyake_fingerprint_from_hex(shyake_fingerprint **out,
				       const char *hex, size_t len)
{
	struct shyake_fingerprint *fp;
	shyake_err		   err;

	if (!out || (!hex && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	fp = calloc(1, sizeof(*fp));
	if (!fp)
		return SHYAKE_ERR_MEMORY;
	err = shyake_hex_decode(fp->bytes, sizeof(fp->bytes), hex, len,
				SHYAKE_FINGERPRINT_LEN);
	if (err != SHYAKE_OK) {
		free(fp);
		return err;
	}
	*out = fp;
	return SHYAKE_OK;
}

const uint8_t *shyake_fingerprint_bytes(const shyake_fingerprint *fp)
{
	return fp ? fp->bytes : NULL;
}

int shyake_fingerprint_equal(const shyake_fingerprint *a,
			     const shyake_fingerprint *b)
{
	if (!a || !b)
		return 0;
	return shy_equal(a->bytes, b->bytes, sizeof(a->bytes)) ? 1 : 0;
}

shyake_err shyake_fingerprint_hex(char *out, size_t out_cap, size_t *out_len,
				  const shyake_fingerprint *fp)
{
	if (!fp)
		return SHYAKE_ERR_ARGUMENT;
	return shyake_hex_encode(out, out_cap, out_len, fp->bytes,
				 sizeof(fp->bytes));
}

shyake_err shyake_fingerprint_display(char *out, size_t out_cap,
				      size_t		       *out_len,
				      const shyake_fingerprint *fp)
{
	usize i, pos = 0;

	if (!fp)
		return SHYAKE_ERR_ARGUMENT;
	if (out_len)
		*out_len = SHYAKE_FINGERPRINT_DISPLAY_LEN;
	if (!out || out_cap < SHYAKE_FINGERPRINT_DISPLAY_LEN + 1)
		return SHYAKE_ERR_BUFFER;

	for (i = 0; i < 6; i++) {
		u64   n = 0;
		u32   g;
		usize j;

		for (j = 0; j < 5; j++)
			n = (n << 8) | fp->bytes[5 * i + j];
		g = (u32)(n % 100000ULL);
		if (i > 0)
			out[pos++] = ' ';
		out[pos + 4] = (char)('0' + (g % 10));
		g /= 10;
		out[pos + 3] = (char)('0' + (g % 10));
		g /= 10;
		out[pos + 2] = (char)('0' + (g % 10));
		g /= 10;
		out[pos + 1] = (char)('0' + (g % 10));
		g /= 10;
		out[pos] = (char)('0' + (g % 10));
		pos += 5;
	}
	out[pos] = '\0';
	return SHYAKE_OK;
}

static void
randomart_cells(char	 cells[SHYAKE_RANDOMART_HEIGHT][SHYAKE_RANDOMART_WIDTH],
		const u8 fp[SHYAKE_FINGERPRINT_LEN])
{
	static const char symbols[16] = " .o+=*BOX@%&#/^";
	u8    count[SHYAKE_RANDOMART_WIDTH][SHYAKE_RANDOMART_HEIGHT];
	int   x = SHYAKE_RANDOMART_WIDTH / 2;
	int   y = SHYAKE_RANDOMART_HEIGHT / 2;
	usize i;

	memset(count, 0, sizeof(count));
	for (i = 0; i < SHYAKE_FINGERPRINT_LEN; i++) {
		u8  b = fp[i];
		int step;

		for (step = 0; step < 4; step++) {
			x += (b & 1) ? 1 : -1;
			y += (b & 2) ? 1 : -1;
			if (x < 0)
				x = 0;
			else if (x >= (int)SHYAKE_RANDOMART_WIDTH)
				x = (int)SHYAKE_RANDOMART_WIDTH - 1;
			if (y < 0)
				y = 0;
			else if (y >= (int)SHYAKE_RANDOMART_HEIGHT)
				y = (int)SHYAKE_RANDOMART_HEIGHT - 1;
			if (count[x][y] < 14)
				count[x][y]++;
			b >>= 2;
		}
	}
	for (i = 0; i < SHYAKE_RANDOMART_HEIGHT; i++) {
		usize j;

		for (j = 0; j < SHYAKE_RANDOMART_WIDTH; j++)
			cells[i][j] = symbols[count[j][i]];
	}
	cells[SHYAKE_RANDOMART_HEIGHT / 2][SHYAKE_RANDOMART_WIDTH / 2] = 'S';
	cells[y][x] = 'E';
}

shyake_err shyake_fingerprint_randomart(char *out, size_t out_cap,
					size_t			 *out_len,
					const shyake_fingerprint *fp)
{
	char  cells[SHYAKE_RANDOMART_HEIGHT][SHYAKE_RANDOMART_WIDTH];
	usize r, pos = 0;

	if (!fp)
		return SHYAKE_ERR_ARGUMENT;
	if (out_len)
		*out_len = SHYAKE_RANDOMART_LEN;
	if (!out || out_cap < SHYAKE_RANDOMART_LEN + 1)
		return SHYAKE_ERR_BUFFER;

	randomart_cells(cells, fp->bytes);
	for (r = 0; r < SHYAKE_RANDOMART_HEIGHT; r++) {
		memcpy(out + pos, cells[r], SHYAKE_RANDOMART_WIDTH);
		pos += SHYAKE_RANDOMART_WIDTH;
		out[pos++] = '\n';
	}
	out[pos] = '\0';
	return SHYAKE_OK;
}

static usize write_border(char *dst, const char *label)
{
	usize llen = strlen(label);
	usize pad = SHYAKE_RANDOMART_WIDTH - llen;
	usize left = pad / 2;
	usize right = pad - left;
	usize pos = 0;

	dst[pos++] = '+';
	memset(dst + pos, '-', left);
	pos += left;
	memcpy(dst + pos, label, llen);
	pos += llen;
	memset(dst + pos, '-', right);
	pos += right;
	dst[pos++] = '+';
	dst[pos++] = '\n';
	return pos;
}

shyake_err shyake_fingerprint_randomart_framed(char *out, size_t out_cap,
					       size_t *out_len,
					       const shyake_fingerprint *fp)
{
	char  cells[SHYAKE_RANDOMART_HEIGHT][SHYAKE_RANDOMART_WIDTH];
	usize r, pos = 0;

	if (!fp)
		return SHYAKE_ERR_ARGUMENT;
	if (out_len)
		*out_len = SHYAKE_RANDOMART_FRAMED_LEN;
	if (!out || out_cap < SHYAKE_RANDOMART_FRAMED_LEN + 1)
		return SHYAKE_ERR_BUFFER;

	randomart_cells(cells, fp->bytes);
	pos += write_border(out + pos, "[ML-DSA-87]");
	for (r = 0; r < SHYAKE_RANDOMART_HEIGHT; r++) {
		out[pos++] = '|';
		memcpy(out + pos, cells[r], SHYAKE_RANDOMART_WIDTH);
		pos += SHYAKE_RANDOMART_WIDTH;
		out[pos++] = '|';
		out[pos++] = '\n';
	}
	pos += write_border(out + pos, "[SHA256]");
	out[pos] = '\0';
	return SHYAKE_OK;
}

void shyake_fingerprint_free(shyake_fingerprint *fp)
{
	free(fp);
}

shyake_err shyake_verification_uri_encode(char *out, size_t out_cap,
					  size_t		   *out_len,
					  const shyake_address	   *addr,
					  const shyake_fingerprint *fp)
{
	usize need;
	usize pos = 0;

	if (!addr || !fp)
		return SHYAKE_ERR_ARGUMENT;
	need = 7 + addr->len + 4 + SHYAKE_FINGERPRINT_HEX_LEN;
	if (out_len)
		*out_len = need;
	if (!out || out_cap < need + 1)
		return SHYAKE_ERR_BUFFER;

	memcpy(out + pos, "shyake:", 7);
	pos += 7;
	memcpy(out + pos, addr->text, addr->len);
	pos += addr->len;
	memcpy(out + pos, "?fp=", 4);
	pos += 4;
	return shyake_hex_encode(out + pos, out_cap - pos, NULL, fp->bytes,
				 sizeof(fp->bytes));
}

shyake_err shyake_verification_uri_parse(shyake_address	    **addr_out,
					 shyake_fingerprint **fp_out,
					 const char *uri, size_t len)
{
	const char		  *rest, *q;
	usize			   rest_len, addr_len, fp_len;
	struct shyake_address	  *addr = NULL;
	struct shyake_fingerprint *fp = NULL;
	shyake_err		   err;

	if (!addr_out || !fp_out || (!uri && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*addr_out = NULL;
	*fp_out = NULL;

	if (len < 7 || memcmp(uri, "shyake:", 7) != 0)
		return SHYAKE_ERR_MALFORMED;
	rest = uri + 7;
	rest_len = len - 7;
	q = memchr(rest, '?', rest_len);
	if (!q)
		return SHYAKE_ERR_MALFORMED;
	addr_len = (usize)(q - rest);
	if (rest_len - addr_len < 4 || memcmp(q, "?fp=", 4) != 0)
		return SHYAKE_ERR_MALFORMED;
	fp_len = rest_len - addr_len - 4;

	err = shyake_address_parse(&addr, rest, addr_len);
	if (err != SHYAKE_OK)
		return err;
	err = shyake_fingerprint_from_hex(&fp, q + 4, fp_len);
	if (err != SHYAKE_OK) {
		shyake_address_free(addr);
		return err;
	}
	*addr_out = addr;
	*fp_out = fp;
	return SHYAKE_OK;
}
