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

/* A value of a vector file. text is a string, or a number as written. */
struct json {
	enum json_type type;
	char	      *key;
	char	      *text;
	struct json   *first;
	struct json   *next;
};

/* Reads a whole file. It ends the test program when the file is not JSON. */
struct json *json_load(const char *dir, const char *file);

void json_free(struct json *v);

/* The member of an object. It ends the test program when there is none. */
const struct json *json_get(const struct json *object, const char *key);

const char *json_text(const struct json *object, const char *key);

/* Decodes a member in hex into memory that the caller frees. */
u8 *json_hex(const struct json *object, const char *key, usize *len);

/* Decodes a member in hex that has exactly len bytes. */
void json_bytes(const struct json *object, const char *key, u8 *buf, usize len);

#endif
