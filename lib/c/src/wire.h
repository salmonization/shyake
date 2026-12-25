#ifndef SHY_WIRE_H
#define SHY_WIRE_H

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

#define SHY_HEADER_LEN 5
/* The longest field that shy_read_bytes() reads. */
#define SHY_FIELD_MAX 4627

/* The magic number and version 1 (SPEC.md §6.3). */
void shy_read_header(struct shy_reader *r, const char *magic);

/* bytes[N]. The result points into the input. */
const u8 *shy_read_bytes(struct shy_reader *r, usize len);

u64 shy_read_u64(struct shy_reader *r);

void shy_read_address(struct shy_reader *r, struct shyake_address *address);

/* That no byte is left. It returns the status of the whole object. */
enum shyake_status shy_read_end(struct shy_reader *r);

/* Each writer returns the byte after the ones it wrote. */
u8 *shy_write_header(u8 *out, const char *magic);
u8 *shy_write_bytes(u8 *out, const u8 *bytes, usize len);
u8 *shy_write_u64(u8 *out, u64 value);
u8 *shy_write_address(u8 *out, const struct shyake_address *address);

#endif
