#ifndef FUZZ_H
#define FUZZ_H

#include <stdlib.h>

#include "crypto.h"

int LLVMFuzzerTestOneInput(const u8 *data, usize len);

#define REQUIRE(expr)            \
	do {                     \
		if (!(expr))     \
			abort(); \
	} while (0)

#endif
