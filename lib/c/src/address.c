#include <stdlib.h>
#include <string.h>

#include "internal.h"

static bool is_lower(u8 c)
{
	return c >= 'a' && c <= 'z';
}

static bool is_digit(u8 c)
{
	return c >= '0' && c <= '9';
}

static bool valid_local(const char *s, usize len)
{
	bool  letter = false;
	usize i;

	if (len < 4 || len > 32)
		return false;
	for (i = 0; i < len; i++) {
		u8 c = (u8)s[i];

		if (is_lower(c))
			letter = true;
		else if (!is_digit(c) && c != '_')
			return false;
	}
	return letter;
}

static bool valid_port(const char *s, usize len)
{
	u32   n = 0;
	usize i;

	if (len < 1 || len > 5 || s[0] == '0')
		return false;
	for (i = 0; i < len; i++) {
		if (!is_digit((u8)s[i]))
			return false;
		n = n * 10 + (u32)(s[i] - '0');
	}
	return n <= 65535U && n != 443U;
}

/*
 * SPEC.md §4.1.1: a name whose last label is all digits is an IPv4 address,
 * valid only in 10.0.0.0/8, 127.0.0.0/8, 172.16.0.0/12, or 192.168.0.0/16.
 */
static bool valid_ipv4_host(const char *s, usize len)
{
	u32   octets[4];
	usize count = 0;
	usize pos = 0;

	while (pos < len) {
		usize start = pos;
		u32   val = 0;
		usize dlen;

		if (count == 4)
			return false;
		while (pos < len && s[pos] != '.') {
			if (!is_digit((u8)s[pos]))
				return false;
			val = val * 10 + (u32)(s[pos] - '0');
			if (val > 255)
				return false;
			pos++;
		}
		dlen = pos - start;
		if (dlen == 0 || dlen > 3 || (dlen > 1 && s[start] == '0'))
			return false;
		octets[count++] = val;
		if (pos < len) {
			pos++;
			if (pos == len)
				return false;
		}
	}
	if (count != 4)
		return false;
	if (octets[0] == 10 || octets[0] == 127)
		return true;
	if (octets[0] == 172 && octets[1] >= 16 && octets[1] <= 31)
		return true;
	if (octets[0] == 192 && octets[1] == 168)
		return true;
	return false;
}

static bool valid_name(const char *s, usize len)
{
	usize last_start = 0;
	usize i;
	bool  last_all_digits = true;

	if (len == 0)
		return false;
	for (i = 0; i < len; i++) {
		if (s[i] == '.')
			last_start = i + 1;
	}
	if (last_start == len)
		return false;
	for (i = last_start; i < len; i++) {
		if (!is_digit((u8)s[i])) {
			last_all_digits = false;
			break;
		}
	}
	if (last_all_digits)
		return valid_ipv4_host(s, len);

	i = 0;
	while (i < len) {
		usize start = i;
		usize llen;

		while (i < len && s[i] != '.') {
			u8 c = (u8)s[i];

			if (!is_lower(c) && !is_digit(c) && c != '-')
				return false;
			i++;
		}
		llen = i - start;
		if (llen < 1 || llen > 63 || s[start] == '-' || s[i - 1] == '-')
			return false;
		if (i < len) {
			i++;
			if (i == len)
				return false;
		}
	}
	return true;
}

static bool valid_host(const char *s, usize len)
{
	const char *colon = NULL;
	usize	    name_len;

	if (len == 0 || len > SHYAKE_ADDRESS_MAX)
		return false;
	colon = memchr(s, ':', len);
	if (colon) {
		name_len = (usize)(colon - s);
		if (!valid_port(colon + 1, len - name_len - 1))
			return false;
	} else {
		name_len = len;
	}
	return valid_name(s, name_len);
}

/* SPEC.md §4.1.1 allows ASCII only, so lowercase only A-Z. */
static void lower_ascii(char *dst, const char *src, usize len)
{
	usize i;

	for (i = 0; i < len; i++) {
		u8 c = (u8)src[i];

		dst[i] = (c >= 'A' && c <= 'Z') ? (char)(c + ('a' - 'A')) :
						  (char)c;
	}
}

static usize strip_default_port(const char *host, usize len)
{
	if (len >= 4 && memcmp(host + len - 4, ":443", 4) == 0)
		return len - 4;
	return len;
}

shyake_err shy_address_init_strict(struct shyake_address *dst, const char *s,
				   usize len)
{
	const char *at;
	usize	    local_len, host_len;

	if (len == 0 || len > SHYAKE_ADDRESS_MAX)
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	at = memchr(s, '@', len);
	if (!at)
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	local_len = (usize)(at - s);
	host_len = len - local_len - 1;
	if (!valid_local(s, local_len) || !valid_host(at + 1, host_len))
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	memcpy(dst->text, s, len);
	dst->text[len] = '\0';
	memcpy(dst->local, s, local_len);
	dst->local[local_len] = '\0';
	dst->len = len;
	dst->local_len = local_len;
	return SHYAKE_OK;
}

shyake_err shy_address_init_canon(struct shyake_address *dst, const char *s,
				  usize len)
{
	char	    buf[SHYAKE_ADDRESS_MAX + 4];
	const char *at;
	usize	    local_len, host_len;

	if (len == 0 || len > sizeof(buf))
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	lower_ascii(buf, s, len);
	at = memchr(buf, '@', len);
	if (!at)
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	local_len = (usize)(at - buf);
	host_len = strip_default_port(at + 1, len - local_len - 1);
	return shy_address_init_strict(dst, buf, local_len + 1 + host_len);
}

shyake_err shy_host_init_strict(struct shyake_host *dst, const char *s,
				usize len)
{
	if (!valid_host(s, len))
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	memcpy(dst->text, s, len);
	dst->text[len] = '\0';
	dst->len = len;
	return SHYAKE_OK;
}

shyake_err shy_host_init_canon(struct shyake_host *dst, const char *s,
			       usize len)
{
	char  buf[SHYAKE_ADDRESS_MAX + 4];
	usize new_len;

	if (len == 0 || len > sizeof(buf))
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	lower_ascii(buf, s, len);
	new_len = strip_default_port(buf, len);
	return shy_host_init_strict(dst, buf, new_len);
}

shyake_err shyake_address_parse(shyake_address **out, const char *s, size_t len)
{
	struct shyake_address *a;
	shyake_err	       err;

	if (!out || (!s && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	a = calloc(1, sizeof(*a));
	if (!a)
		return SHYAKE_ERR_MEMORY;
	err = shy_address_init_strict(a, s, len);
	if (err != SHYAKE_OK) {
		free(a);
		return err;
	}
	*out = a;
	return SHYAKE_OK;
}

shyake_err shyake_address_canonicalize(shyake_address **out, const char *s,
				       size_t len)
{
	struct shyake_address *a;
	shyake_err	       err;

	if (!out || (!s && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	a = calloc(1, sizeof(*a));
	if (!a)
		return SHYAKE_ERR_MEMORY;
	err = shy_address_init_canon(a, s, len);
	if (err != SHYAKE_OK) {
		free(a);
		return err;
	}
	*out = a;
	return SHYAKE_OK;
}

const char *shyake_address_str(const shyake_address *addr)
{
	return addr ? addr->text : NULL;
}

size_t shyake_address_len(const shyake_address *addr)
{
	return addr ? addr->len : 0;
}

const char *shyake_address_local(const shyake_address *addr)
{
	return addr ? addr->local : NULL;
}

const char *shyake_address_host(const shyake_address *addr)
{
	return addr ? addr->text + addr->local_len + 1 : NULL;
}

int shyake_address_equal(const shyake_address *a, const shyake_address *b)
{
	if (!a || !b)
		return 0;
	return a->len == b->len && memcmp(a->text, b->text, a->len) == 0;
}

void shyake_address_free(shyake_address *addr)
{
	free(addr);
}

shyake_err shyake_host_parse(shyake_host **out, const char *s, size_t len)
{
	struct shyake_host *h;
	shyake_err	    err;

	if (!out || (!s && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	h = calloc(1, sizeof(*h));
	if (!h)
		return SHYAKE_ERR_MEMORY;
	err = shy_host_init_strict(h, s, len);
	if (err != SHYAKE_OK) {
		free(h);
		return err;
	}
	*out = h;
	return SHYAKE_OK;
}

shyake_err shyake_host_canonicalize(shyake_host **out, const char *s,
				    size_t len)
{
	struct shyake_host *h;
	shyake_err	    err;

	if (!out || (!s && len > 0))
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	h = calloc(1, sizeof(*h));
	if (!h)
		return SHYAKE_ERR_MEMORY;
	err = shy_host_init_canon(h, s, len);
	if (err != SHYAKE_OK) {
		free(h);
		return err;
	}
	*out = h;
	return SHYAKE_OK;
}

const char *shyake_host_str(const shyake_host *host)
{
	return host ? host->text : NULL;
}

size_t shyake_host_len(const shyake_host *host)
{
	return host ? host->len : 0;
}

void shyake_host_free(shyake_host *host)
{
	free(host);
}
