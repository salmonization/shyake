#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"

struct reader {
	const char *name;
	const char *p;
};

static struct json *read_value(struct reader *r);

static _Noreturn void fail(const char *name, const char *what)
{
	fprintf(stderr, "%s: %s\n", name, what);
	exit(2);
}

static void *allocate(usize len)
{
	void *p = calloc(1, len);

	if (!p)
		fail("json", "no memory");
	return p;
}

static char skip_space(struct reader *r)
{
	r->p += strspn(r->p, " \t\r\n");
	return *r->p;
}

static void expect(struct reader *r, const char *token)
{
	usize len = strlen(token);

	skip_space(r);
	if (strncmp(r->p, token, len) != 0)
		fail(r->name, "unexpected token");
	r->p += len;
}

static u32 read_hex4(struct reader *r)
{
	char digits[5] = { 0 };

	if (strspn(r->p, "0123456789abcdefABCDEF") < 4)
		fail(r->name, "bad \\u escape");
	memcpy(digits, r->p, 4);
	r->p += 4;
	return (u32)strtoul(digits, NULL, 16);
}

static usize put_utf8(char *out, u32 c)
{
	if (c < 0x80) {
		out[0] = (char)c;
		return 1;
	}
	if (c < 0x800) {
		out[0] = (char)(0xc0 | c >> 6);
		out[1] = (char)(0x80 | (c & 0x3f));
		return 2;
	}
	if (c < 0x10000) {
		out[0] = (char)(0xe0 | c >> 12);
		out[1] = (char)(0x80 | (c >> 6 & 0x3f));
		out[2] = (char)(0x80 | (c & 0x3f));
		return 3;
	}
	out[0] = (char)(0xf0 | c >> 18);
	out[1] = (char)(0x80 | (c >> 12 & 0x3f));
	out[2] = (char)(0x80 | (c >> 6 & 0x3f));
	out[3] = (char)(0x80 | (c & 0x3f));
	return 4;
}

static usize read_escape(struct reader *r, char *out)
{
	static const char from[] = "\"\\/bfnrt";
	static const char to[] = "\"\\/\b\f\n\r\t";
	const char	 *at;
	char		  c = *r->p++;
	u32		  code;

	if (c == 'u') {
		code = read_hex4(r);
		if (code >= 0xd800 && code < 0xdc00) {
			if (strncmp(r->p, "\\u", 2) != 0)
				fail(r->name, "lone surrogate");
			r->p += 2;
			code = 0x10000 + ((code - 0xd800) << 10) +
			       (read_hex4(r) - 0xdc00);
		}
		return put_utf8(out, code);
	}
	at = c ? strchr(from, c) : NULL;
	if (!at)
		fail(r->name, "bad escape");
	*out = to[at - from];
	return 1;
}

static char *read_string(struct reader *r)
{
	const char *end;
	char	   *text;
	usize	    n = 0;

	expect(r, "\"");
	for (end = r->p; *end && *end != '"'; end++)
		if (*end == '\\' && end[1])
			end++;
	if (*end != '"')
		fail(r->name, "string without an end");
	text = allocate((usize)(end - r->p) + 1);
	while (r->p < end) {
		if (*r->p != '\\') {
			text[n++] = *r->p++;
			continue;
		}
		r->p++;
		n += read_escape(r, text + n);
	}
	r->p = end + 1;
	return text;
}

static struct json *read_word(struct reader *r, const char *word,
			      enum json_type type)
{
	struct json *v = allocate(sizeof(*v));

	expect(r, word);
	v->type = type;
	return v;
}

static struct json *read_number(struct reader *r)
{
	usize	     len = strspn(r->p, "+-.0123456789Ee");
	struct json *v = allocate(sizeof(*v));

	if (len == 0)
		fail(r->name, "unexpected token");
	v->type = JSON_NUMBER;
	v->text = allocate(len + 1);
	memcpy(v->text, r->p, len);
	r->p += len;
	return v;
}

static struct json *read_list(struct reader *r, enum json_type type)
{
	const char    close = type == JSON_OBJECT ? '}' : ']';
	struct json  *v = allocate(sizeof(*v));
	struct json **tail = &v->first;
	char	     *key = NULL;

	v->type = type;
	r->p++;
	if (skip_space(r) == close) {
		r->p++;
		return v;
	}
	for (;;) {
		if (type == JSON_OBJECT) {
			key = read_string(r);
			expect(r, ":");
		}
		*tail = read_value(r);
		(*tail)->key = key;
		tail = &(*tail)->next;
		if (skip_space(r) == close) {
			r->p++;
			return v;
		}
		expect(r, ",");
	}
}

static struct json *read_value(struct reader *r)
{
	struct json *v;

	switch (skip_space(r)) {
	case '{':
		return read_list(r, JSON_OBJECT);
	case '[':
		return read_list(r, JSON_ARRAY);
	case '"':
		v = allocate(sizeof(*v));
		v->type = JSON_STRING;
		v->text = read_string(r);
		return v;
	case 't':
		return read_word(r, "true", JSON_TRUE);
	case 'f':
		return read_word(r, "false", JSON_FALSE);
	case 'n':
		return read_word(r, "null", JSON_NULL);
	default:
		return read_number(r);
	}
}

struct json *json_load(const char *dir, const char *file)
{
	char	      path[4096];
	struct reader r = { .name = file };
	struct json  *v;
	char	     *text;
	usize	      len;
	long	      size;
	FILE	     *f;

	snprintf(path, sizeof(path), "%s/%s", dir, file);
	f = fopen(path, "rb");
	if (!f || fseek(f, 0, SEEK_END) != 0)
		fail(path, "cannot open");
	size = ftell(f);
	if (size < 0 || fseek(f, 0, SEEK_SET) != 0)
		fail(path, "cannot read");
	text = allocate((usize)size + 1);
	len = fread(text, 1, (usize)size, f);
	fclose(f);
	if (len != (usize)size)
		fail(path, "cannot read");

	r.p = text;
	v = read_value(&r);
	if (skip_space(&r) != '\0')
		fail(path, "bytes after the value");
	free(text);
	return v;
}

void json_free(struct json *v)
{
	struct json *next;

	for (; v; v = next) {
		next = v->next;
		json_free(v->first);
		free(v->key);
		free(v->text);
		free(v);
	}
}

const struct json *json_get(const struct json *object, const char *key)
{
	const struct json *v;

	for (v = object->first; v; v = v->next)
		if (v->key && strcmp(v->key, key) == 0)
			return v;
	fail(key, "no such member");
}

const char *json_text(const struct json *object, const char *key)
{
	const struct json *v = json_get(object, key);

	if (v->type != JSON_STRING)
		fail(key, "not a string");
	return v->text;
}

static u8 nibble(const char *key, char c)
{
	static const char digits[] = "0123456789abcdef";
	const char	 *at = strchr(digits, c);

	if (!at)
		fail(key, "not lowercase hex");
	return (u8)(at - digits);
}

u8 *json_hex(const struct json *object, const char *key, usize *len)
{
	const char *hex = json_text(object, key);
	usize	    n = strlen(hex);
	usize	    i;
	u8	   *buf;

	if (n % 2 != 0)
		fail(key, "an odd number of hex digits");
	n /= 2;
	buf = allocate(n + 1);
	for (i = 0; i < n; i++)
		buf[i] = (u8)(nibble(key, hex[2 * i]) << 4 |
			      nibble(key, hex[2 * i + 1]));
	*len = n;
	return buf;
}

void json_bytes(const struct json *object, const char *key, u8 *buf, usize len)
{
	usize n;
	u8   *value = json_hex(object, key, &n);

	if (n != len)
		fail(key, "wrong length");
	memcpy(buf, value, len);
	free(value);
}
