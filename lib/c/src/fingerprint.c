#include <string.h>

#include "address.h"
#include "alloc.h"
#include "fingerprint.h"
#include "key.h"
#include "status.h"
#include "text.h"
#include "wire.h"

#define LABEL_LEN (sizeof(SHY_LABEL_FINGERPRINT) - 1)

/* SPEC.md §8.5. */
#define GROUPS	     6
#define GROUP_BYTES  5
#define GROUP_DIGITS 5
#define GROUP_MOD    100000

/* SPEC.md §8.6. */
#define SCHEME	   "shyake:"
#define SCHEME_LEN (sizeof(SCHEME) - 1)
#define QUERY	   "?fp="
#define QUERY_LEN  (sizeof(QUERY) - 1)

/* SPEC.md Appendix A. */
#define MAX_COUNT 14
#define START_X	  8
#define START_Y	  4

_Static_assert(SHYAKE_DISPLAY_SIZE == GROUPS * (GROUP_DIGITS + 1), "display");
_Static_assert(SHYAKE_URI_SIZE == SCHEME_LEN + SHYAKE_ADDRESS_MAX + QUERY_LEN +
					  2 * SHYAKE_FINGERPRINT_LEN + 1,
	       "uri");

enum shyake_status shy_fingerprint(u8 out[SHYAKE_FINGERPRINT_LEN],
				   const struct shyake_public_key *identity_key,
				   const struct shyake_public_key *recovery_key)
{
	u8  buf[LABEL_LEN + 2 * SHYAKE_PUBLIC_KEY_LEN];
	u8 *end;

	end = shy_write_bytes(buf, (const u8 *)SHY_LABEL_FINGERPRINT,
			      LABEL_LEN);
	end = shy_write_bytes(end, identity_key->bytes, SHYAKE_PUBLIC_KEY_LEN);
	shy_write_bytes(end, recovery_key->bytes, SHYAKE_PUBLIC_KEY_LEN);
	return shy_status(shy_sha256(out, buf, sizeof(buf)));
}

enum shyake_status
shyake_fingerprint(uint8_t			   out[SHYAKE_FINGERPRINT_LEN],
		   const struct shyake_public_key *identity_key,
		   const struct shyake_public_key *recovery_key)
{
	if (!out || !identity_key || !recovery_key)
		return SHYAKE_ERR_ARGUMENT;
	return shy_fingerprint(out, identity_key, recovery_key);
}

void shyake_fingerprint_display(
	char	      out[SHYAKE_DISPLAY_SIZE],
	const uint8_t fingerprint[SHYAKE_FINGERPRINT_LEN])
{
	u64 n;
	int i, j;

	for (i = 0; i < GROUPS; i++) {
		n = 0;
		for (j = 0; j < GROUP_BYTES; j++)
			n = n << 8 | *fingerprint++;
		n %= GROUP_MOD;
		for (j = GROUP_DIGITS - 1; j >= 0; j--) {
			out[j] = (char)('0' + n % 10);
			n /= 10;
		}
		out[GROUP_DIGITS] = i < GROUPS - 1 ? ' ' : '\0';
		out += GROUP_DIGITS + 1;
	}
}

static int step(int at, bool forward, int size)
{
	at += forward ? 1 : -1;
	if (at < 0)
		return 0;
	return at < size ? at : size - 1;
}

void shyake_fingerprint_randomart(
	char	      out[SHYAKE_RANDOMART_HEIGHT][SHYAKE_RANDOMART_WIDTH + 1],
	const uint8_t fingerprint[SHYAKE_FINGERPRINT_LEN])
{
	static const char symbols[] = " .o+=*BOX@%&#/^";
	u8  count[SHYAKE_RANDOMART_HEIGHT][SHYAKE_RANDOMART_WIDTH] = { 0 };
	int x = START_X;
	int y = START_Y;
	int i, moves;

	for (i = 0; i < SHYAKE_FINGERPRINT_LEN * 4; i++) {
		moves = fingerprint[i / 4] >> (2 * (i % 4));
		x = step(x, moves & 1, SHYAKE_RANDOMART_WIDTH);
		y = step(y, moves & 2, SHYAKE_RANDOMART_HEIGHT);
		if (count[y][x] < MAX_COUNT)
			count[y][x]++;
	}
	for (i = 0; i < SHYAKE_RANDOMART_HEIGHT * SHYAKE_RANDOMART_WIDTH; i++)
		out[i / SHYAKE_RANDOMART_WIDTH][i % SHYAKE_RANDOMART_WIDTH] =
			symbols[count[i / SHYAKE_RANDOMART_WIDTH]
				     [i % SHYAKE_RANDOMART_WIDTH]];
	for (i = 0; i < SHYAKE_RANDOMART_HEIGHT; i++)
		out[i][SHYAKE_RANDOMART_WIDTH] = '\0';
	out[START_Y][START_X] = 'S';
	out[y][x] = 'E';
}

void shyake_verification_uri_encode(
	char out[SHYAKE_URI_SIZE], const struct shyake_address *address,
	const uint8_t fingerprint[SHYAKE_FINGERPRINT_LEN])
{
	usize len = strlen(address->text);

	memcpy(out, SCHEME, SCHEME_LEN);
	out += SCHEME_LEN;
	memcpy(out, address->text, len);
	out += len;
	memcpy(out, QUERY, QUERY_LEN);
	out += QUERY_LEN;
	shy_hex_write(out, fingerprint, SHYAKE_FINGERPRINT_LEN);
	out[2 * SHYAKE_FINGERPRINT_LEN] = '\0';
}

static const char *find_query(const char *text, usize len)
{
	for (; len >= QUERY_LEN; text++, len--)
		if (memcmp(text, QUERY, QUERY_LEN) == 0)
			return text;
	return NULL;
}

static enum shyake_status read_uri(struct shyake_address *address,
				   u8 *fingerprint, const char *text, usize len)
{
	const char	  *query;
	usize		   address_len;
	enum shyake_status status;

	if (len < SCHEME_LEN || memcmp(text, SCHEME, SCHEME_LEN) != 0)
		return SHYAKE_ERR_VERIFICATION_URI;
	text += SCHEME_LEN;
	len -= SCHEME_LEN;
	query = find_query(text, len);
	if (!query)
		return SHYAKE_ERR_VERIFICATION_URI;
	address_len = (usize)(query - text);
	status = shy_address_read(address, (const u8 *)text, address_len);
	if (status)
		return status;
	return shy_hex_read(fingerprint, SHYAKE_FINGERPRINT_LEN,
			    query + QUERY_LEN, len - address_len - QUERY_LEN);
}

enum shyake_status
shyake_verification_uri_decode(struct shyake_address **address,
			       uint8_t	   fingerprint[SHYAKE_FINGERPRINT_LEN],
			       const char *text, size_t len)
{
	struct shyake_address  parsed = { 0 };
	struct shyake_address *a;
	enum shyake_status     status;

	if (!address)
		return SHYAKE_ERR_ARGUMENT;
	*address = NULL;
	if (!fingerprint || (!text && len))
		return SHYAKE_ERR_ARGUMENT;
	memset(fingerprint, 0, SHYAKE_FINGERPRINT_LEN);
	status = read_uri(&parsed, fingerprint, text, len);
	if (status)
		return status;
	a = shy_alloc(sizeof(*a));
	if (!a) {
		memset(fingerprint, 0, SHYAKE_FINGERPRINT_LEN);
		return SHYAKE_ERR_MEMORY;
	}
	*a = parsed;
	*address = a;
	return SHYAKE_OK;
}
