#ifndef TEST_JSON_H
#define TEST_JSON_H

#include <stdbool.h>

#include "types.h"

enum json_type {
	JSON_NULL,
	JSON_FALSE,
	JSON_TRUE,
	JSON_NUMBER,
	JSON_STRING,
	JSON_ARRAY,
	JSON_OBJECT,
};

/* text is a string, or a number as written. */
struct json {
	enum json_type type;
	char	      *key;
	char	      *text;
	struct json   *first;
	struct json   *next;
};

/* It ends the test program when the file is not JSON. */
struct json *json_load(const char *dir, const char *file);

void json_free(struct json *v);

/* It ends the test program when there is none. */
const struct json *json_get(const struct json *object, const char *key);

const char *json_text(const struct json *object, const char *key);

/* The caller frees the result. */
u8 *json_hex(const struct json *object, const char *key, usize *len);

void json_bytes(const struct json *object, const char *key, u8 *buf, usize len);

#endif
