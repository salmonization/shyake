#ifndef SHY_WIRE_H
#define SHY_WIRE_H

#include <stdbool.h>

#include "address.h"
#include "shyake.h"
#include "types.h"

/*
 * Reads an object strictly (SPEC.md §6.1). The first failure stays in status,
 * and every later read returns zero or a pointer to zero bytes.
 */
struct shy_reader {
	const u8	  *next;
	usize		   left;
	enum shyake_status status;
};

struct shy_span {
	const u8 *bytes;
	usize	  len;
};

#define SHY_HEADER_LEN 5
#define SHY_FIELD_MAX  4627

/* SPEC.md §6.3. */
void shy_read_header(struct shy_reader *r, const char *magic);

/* It keeps the first failure, and does nothing with SHYAKE_OK. */
void shy_read_fail(struct shy_reader *r, enum shyake_status status);

/* SPEC.md §6.3. */
void shy_read_version(struct shy_reader *r);

/* The result points into the input. */
const u8 *shy_read_bytes(struct shy_reader *r, usize len);

u64 shy_read_uint(struct shy_reader *r, usize width);
u64 shy_read_u64(struct shy_reader *r);

/* SPEC.md §6.1. The span is empty after a failure. */
struct shy_span shy_read_var(struct shy_reader *r, usize width);
struct shy_span shy_read_ascii(struct shy_reader *r);
bool		shy_read_optional(struct shy_reader *r);

void shy_read_address(struct shy_reader *r, struct shyake_address *address);

enum shyake_status shy_read_end(struct shy_reader *r);

/* Each writer returns the byte after the ones it wrote. */
u8 *shy_write_header(u8 *out, const char *magic);
u8 *shy_write_bytes(u8 *out, const u8 *bytes, usize len);
u8 *shy_write_uint(u8 *out, u64 value, usize width);
u8 *shy_write_u64(u8 *out, u64 value);
u8 *shy_write_var(u8 *out, const u8 *bytes, usize len, usize width);
u8 *shy_write_address(u8 *out, const struct shyake_address *address);

#endif
