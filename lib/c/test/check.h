#ifndef TEST_CHECK_H
#define TEST_CHECK_H

#include "error.h"
#include "shyake.h"
#include "types.h"

/* Names the case that the next checks belong to, for their messages. */
void check_case(const char *name);

/* Prints the number of checks. Its result is the exit status. */
int check_done(const char *program);

void check_true(int ok, const char *expr, const char *file, int line);
void check_err(enum shy_err got, enum shy_err want, const char *expr,
	       const char *file, int line);
void check_status(enum shyake_status got, enum shyake_status want,
		  const char *expr, const char *file, int line);
void check_mem(const void *got, const void *want, usize len, const char *expr,
	       const char *file, int line);

#define CHECK(expr)	      check_true(!!(expr), #expr, __FILE__, __LINE__)
#define CHECK_OK(expr)	      check_err(expr, SHY_OK, #expr, __FILE__, __LINE__)
#define CHECK_ERR(expr, want) check_err(expr, want, #expr, __FILE__, __LINE__)
#define CHECK_STATUS(expr, want) \
	check_status(expr, want, #expr, __FILE__, __LINE__)
#define CHECK_MEM(got, want, len) \
	check_mem(got, want, len, #got " == " #want, __FILE__, __LINE__)

#endif
