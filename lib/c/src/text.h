#ifndef SHY_TEXT_H
#define SHY_TEXT_H

#include "shyake.h"
#include "types.h"

/* SPEC.md §6.2. It writes no NUL. */
void shy_hex_write(char *out, const u8 *bytes, usize len);

/* SPEC.md §6.2. After an error out is zero. */
enum shyake_status shy_hex_read(u8 *out, usize out_len, const char *text,
				usize len);

#endif
