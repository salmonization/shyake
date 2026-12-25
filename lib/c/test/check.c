#include <stdio.h>
#include <string.h>

#include "check.h"

static const char *current = "";
static int	   checks;
static int	   failures;

void check_case(const char *name)
{
	current = name;
}

int check_done(const char *program)
{
	printf("%s: %d checks, %d failed\n", program, checks, failures);
	return failures == 0 ? 0 : 1;
}

void check_true(int ok, const char *expr, const char *file, int line)
{
	checks++;
	if (ok)
		return;
	failures++;
	fprintf(stderr, "%s:%d: [%s] failed: %s\n", file, line, current, expr);
}

void check_err(enum shy_err got, enum shy_err want, const char *expr,
	       const char *file, int line)
{
	check_true(got == want, expr, file, line);
	if (got != want)
		fprintf(stderr, "\terror %d, want %d\n", got, want);
}

void check_status(enum shyake_status got, enum shyake_status want,
		  const char *expr, const char *file, int line)
{
	check_true(got == want, expr, file, line);
	if (got != want)
		fprintf(stderr, "\tstatus %d, want %d\n", got, want);
}

void check_mem(const void *got, const void *want, usize len, const char *expr,
	       const char *file, int line)
{
	check_true(memcmp(got, want, len) == 0, expr, file, line);
}
