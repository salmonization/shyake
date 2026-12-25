#ifndef SHY_TEXT_H
#define SHY_TEXT_H

#include "shyake.h"
#include "types.h"

/* Writes 2 * len digits of lowercase hex, and no NUL (SPEC.md §6.2). */
void shy_hex_write(char *out, const u8 *bytes, usize len);

/* Decodes exactly out_len bytes. After an error out is zero. */
enum shyake_status shy_hex_read(u8 *out, usize out_len, const char *text,
				usize len);

#endif
