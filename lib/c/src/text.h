#ifndef SHY_TEXT_H
#define SHY_TEXT_H

#include <stdbool.h>

#include "shyake.h"
#include "types.h"

/* SPEC.md §6.2. It writes no NUL. */
void shy_hex_write(char *out, const u8 *bytes, usize len);

/* SPEC.md §6.2. After an error out is zero. */
enum shyake_status shy_hex_read(u8 *out, usize out_len, const char *text,
				usize len);

/* The rule of text16 and text32 (SPEC.md §6.1). */
enum shyake_status shy_check_text(const u8 *text, usize len);

/* The rule of ascii8 (SPEC.md §6.1). */
bool shy_is_printable(const u8 *text, usize len);

/* SPEC.md §4.1.6. */
bool shy_has_control(const u8 *text, usize len);

#endif
