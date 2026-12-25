#include <string.h>

#include "internal.h"

static void r_fail(struct shy_reader *r, shyake_err err)
{
	if (r->err == SHYAKE_OK)
		r->err = err;
}

void shy_r_init(struct shy_reader *r, const u8 *buf, usize len)
{
	r->buf = buf;
	r->len = len;
	r->pos = 0;
	r->err = SHYAKE_OK;
}

const u8 *shy_r_next(struct shy_reader *r, usize n)
{
	const u8 *p;

	if (r->err != SHYAKE_OK)
		return NULL;
	if (n > r->len - r->pos) {
		r_fail(r, SHYAKE_ERR_TRUNCATED);
		return NULL;
	}
	p = r->buf + r->pos;
	r->pos += n;
	return p;
}

void shy_r_fixed(struct shy_reader *r, u8 *dst, usize n)
{
	const u8 *p = shy_r_next(r, n);

	if (p && n > 0)
		memcpy(dst, p, n);
}

u8 shy_r_u8(struct shy_reader *r)
{
	const u8 *p = shy_r_next(r, 1);

	return p ? p[0] : 0;
}

u64 shy_r_u64(struct shy_reader *r)
{
	const u8 *p = shy_r_next(r, 8);
	u64	  v = 0;
	usize	  i;

	if (!p)
		return 0;
	for (i = 0; i < 8; i++)
		v = (v << 8) | p[i];
	return v;
}

void shy_r_magic(struct shy_reader *r, const char magic[4])
{
	const u8 *p = shy_r_next(r, 4);

	if (p && memcmp(p, magic, 4) != 0)
		r_fail(r, SHYAKE_ERR_BAD_MAGIC);
}

void shy_r_version(struct shy_reader *r)
{
	u8 v = shy_r_u8(r);

	if (r->err == SHYAKE_OK && v != 1)
		r_fail(r, SHYAKE_ERR_BAD_VERSION);
}

void shy_r_address(struct shy_reader *r, struct shyake_address *out)
{
	u8	  n = shy_r_u8(r);
	const u8 *p = shy_r_next(r, n);
	usize	  i;

	if (!p)
		return;
	/* SPEC.md §6.1: address is an ascii8 (0x21 to 0x7E) holding a canonical address. */
	for (i = 0; i < n; i++) {
		if (p[i] < 0x21 || p[i] > 0x7e) {
			r_fail(r, SHYAKE_ERR_NOT_PRINTABLE_ASCII);
			return;
		}
	}
	if (shy_address_init_strict(out, (const char *)p, n) != SHYAKE_OK)
		r_fail(r, SHYAKE_ERR_NONCANONICAL_ADDRESS);
}

shyake_err shy_r_end(struct shy_reader *r)
{
	if (r->err == SHYAKE_OK && r->pos != r->len)
		r_fail(r, SHYAKE_ERR_TRAILING_BYTES);
	return r->err;
}

void shy_w_init(struct shy_writer *w, u8 *buf, usize cap)
{
	w->buf = buf;
	w->cap = cap;
	w->pos = 0;
	w->err = SHYAKE_OK;
}

void shy_w_raw(struct shy_writer *w, const u8 *src, usize n)
{
	if (w->err != SHYAKE_OK)
		return;
	if (n > w->cap - w->pos) {
		w->err = SHYAKE_ERR_BUFFER;
		return;
	}
	if (n > 0)
		memcpy(w->buf + w->pos, src, n);
	w->pos += n;
}

void shy_w_u8(struct shy_writer *w, u8 v)
{
	shy_w_raw(w, &v, 1);
}

void shy_w_u64(struct shy_writer *w, u64 v)
{
	u8    b[8];
	usize i;

	for (i = 0; i < 8; i++)
		b[7 - i] = (u8)(v >> (8 * i));
	shy_w_raw(w, b, sizeof(b));
}

void shy_w_header(struct shy_writer *w, const char magic[4])
{
	shy_w_raw(w, (const u8 *)magic, 4);
	shy_w_u8(w, 1);
}

void shy_w_address(struct shy_writer *w, const struct shyake_address *addr)
{
	if (addr->len == 0 || addr->len > UINT8_MAX) {
		if (w->err == SHYAKE_OK)
			w->err = SHYAKE_ERR_ARGUMENT;
		return;
	}
	shy_w_u8(w, (u8)addr->len);
	shy_w_raw(w, (const u8 *)addr->text, addr->len);
}
