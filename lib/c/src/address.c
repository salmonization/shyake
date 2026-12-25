#include <string.h>

#include "address.h"
#include "alloc.h"

#define LOCAL_MIN 4
#define LOCAL_MAX 32
#define LABEL_MAX 63
#define HOST_MAX  250
#define PORT_MAX  5

#define DEFAULT_PORT	 ":443"
#define DEFAULT_PORT_LEN 4

struct shyake_host {
	char text[HOST_MAX + 1];
};

static bool is_lower(u8 c)
{
	return c >= 'a' && c <= 'z';
}

static bool is_digit(u8 c)
{
	return c >= '0' && c <= '9';
}

/* The number of bytes before the first c, or len. */
static usize until(const u8 *s, usize len, u8 c)
{
	const u8 *at = len ? memchr(s, c, len) : NULL;

	return at ? (usize)(at - s) : len;
}

static bool local_ok(const u8 *s, usize len)
{
	bool  letter = false;
	usize i;

	if (len < LOCAL_MIN || len > LOCAL_MAX)
		return false;
	for (i = 0; i < len; i++) {
		if (is_lower(s[i]))
			letter = true;
		else if (!is_digit(s[i]) && s[i] != '_')
			return false;
	}
	return letter;
}

/* A decimal number of at most max_len digits, without leading zeros. */
static bool number(u32 *value, const u8 *s, usize len, usize max_len)
{
	usize i;

	if (len == 0 || len > max_len || (len > 1 && s[0] == '0'))
		return false;
	*value = 0;
	for (i = 0; i < len; i++) {
		if (!is_digit(s[i]))
			return false;
		*value = *value * 10 + (u32)(s[i] - '0');
	}
	return true;
}

static bool port_ok(const u8 *s, usize len)
{
	u32 port;

	return number(&port, s, len, PORT_MAX) && port >= 1 && port <= 65535 &&
	       port != 443;
}

static bool ipv4_ok(const u8 *s, usize len)
{
	u32   ip = 0;
	u32   part;
	usize n;
	int   i;

	for (i = 0; i < 4; i++) {
		n = until(s, len, '.');
		if (!number(&part, s, n, 3) || part > 255)
			return false;
		ip = ip << 8 | part;
		if ((i < 3) != (n < len))
			return false;
		if (i < 3) {
			s += n + 1;
			len -= n + 1;
		}
	}
	return ip >> 24 == 10 || ip >> 24 == 127 || ip >> 20 == 0xac1 ||
	       ip >> 16 == 0xc0a8;
}

static bool label_ok(const u8 *s, usize len)
{
	usize i;

	if (len < 1 || len > LABEL_MAX || s[0] == '-' || s[len - 1] == '-')
		return false;
	for (i = 0; i < len; i++)
		if (!is_lower(s[i]) && !is_digit(s[i]) && s[i] != '-')
			return false;
	return true;
}

static bool last_label_is_digits(const u8 *s, usize len)
{
	usize i = len;

	while (i > 0 && is_digit(s[i - 1]))
		i--;
	return i < len && (i == 0 || s[i - 1] == '.');
}

static bool name_ok(const u8 *s, usize len)
{
	usize n;

	if (last_label_is_digits(s, len))
		return ipv4_ok(s, len);
	for (;;) {
		n = until(s, len, '.');
		if (!label_ok(s, n))
			return false;
		if (n == len)
			return true;
		s += n + 1;
		len -= n + 1;
	}
}

static bool host_ok(const u8 *s, usize len)
{
	usize n = until(s, len, ':');

	if (len > HOST_MAX)
		return false;
	if (n < len && !port_ok(s + n + 1, len - n - 1))
		return false;
	return name_ok(s, n);
}

static bool address_ok(const u8 *s, usize len)
{
	usize n = until(s, len, '@');

	return len <= SHYAKE_ADDRESS_MAX && n < len && local_ok(s, n) &&
	       host_ok(s + n + 1, len - n - 1);
}

/*
 * Maps A to Z and nothing else to lowercase, and drops port 443 (SPEC.md
 * §4.1.1, §4.2). It gives the length, or 0 when text is too long.
 */
static usize canonicalize(u8 out[SHYAKE_ADDRESS_MAX + DEFAULT_PORT_LEN],
			  const char *text, usize len)
{
	usize i;

	if (len > SHYAKE_ADDRESS_MAX + DEFAULT_PORT_LEN)
		return 0;
	for (i = 0; i < len; i++) {
		out[i] = (u8)text[i];
		if (out[i] >= 'A' && out[i] <= 'Z')
			out[i] = (u8)(out[i] - 'A' + 'a');
	}
	if (len >= DEFAULT_PORT_LEN &&
	    memcmp(out + len - DEFAULT_PORT_LEN, DEFAULT_PORT,
		   DEFAULT_PORT_LEN) == 0)
		len -= DEFAULT_PORT_LEN;
	return len;
}

enum shyake_status shy_address_read(struct shyake_address *address,
				    const u8 *text, usize len)
{
	if (!address_ok(text, len))
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	memcpy(address->text, text, len);
	return SHYAKE_OK;
}

static enum shyake_status make_address(struct shyake_address **out,
				       const u8 *text, usize len)
{
	struct shyake_address *address = shy_alloc(sizeof(*address));
	enum shyake_status     status;

	if (!address)
		return SHYAKE_ERR_MEMORY;
	status = shy_address_read(address, text, len);
	if (status) {
		shyake_address_free(address);
		return status;
	}
	*out = address;
	return SHYAKE_OK;
}

enum shyake_status shyake_address_parse(struct shyake_address **out,
					const char *text, size_t len)
{
	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!text && len)
		return SHYAKE_ERR_ARGUMENT;
	return make_address(out, (const u8 *)text, len);
}

enum shyake_status shyake_address_canonicalize(struct shyake_address **out,
					       const char *text, size_t len)
{
	u8 canonical[SHYAKE_ADDRESS_MAX + DEFAULT_PORT_LEN];

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!text && len)
		return SHYAKE_ERR_ARGUMENT;
	len = canonicalize(canonical, text, len);
	return make_address(out, canonical, len);
}

const char *shyake_address_text(const struct shyake_address *address)
{
	return address->text;
}

const char *shyake_address_host(const struct shyake_address *address)
{
	return strchr(address->text, '@') + 1;
}

void shyake_address_free(struct shyake_address *address)
{
	shy_free(address, sizeof(*address));
}

static enum shyake_status make_host(struct shyake_host **out, const u8 *text,
				    usize len)
{
	struct shyake_host *host;

	if (!host_ok(text, len))
		return SHYAKE_ERR_NONCANONICAL_ADDRESS;
	host = shy_alloc(sizeof(*host));
	if (!host)
		return SHYAKE_ERR_MEMORY;
	memcpy(host->text, text, len);
	*out = host;
	return SHYAKE_OK;
}

enum shyake_status shyake_host_parse(struct shyake_host **out, const char *text,
				     size_t len)
{
	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!text && len)
		return SHYAKE_ERR_ARGUMENT;
	return make_host(out, (const u8 *)text, len);
}

enum shyake_status shyake_host_canonicalize(struct shyake_host **out,
					    const char *text, size_t len)
{
	u8 canonical[SHYAKE_ADDRESS_MAX + DEFAULT_PORT_LEN];

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!text && len)
		return SHYAKE_ERR_ARGUMENT;
	len = canonicalize(canonical, text, len);
	return make_host(out, canonical, len);
}

const char *shyake_host_text(const struct shyake_host *host)
{
	return host->text;
}

void shyake_host_free(struct shyake_host *host)
{
	shy_free(host, sizeof(*host));
}
