#ifndef SHY_MLKEM_CONFIG_H
#define SHY_MLKEM_CONFIG_H

#include "random.h"

/* The options are documented in mlkem-native's mlkem_native_config.h. */
#define MLK_CONFIG_PARAMETER_SET	  1024
#define MLK_CONFIG_NAMESPACE_PREFIX	  shy_mlkem1024
#define MLK_CONFIG_INTERNAL_API_QUALIFIER static
#define MLK_CONFIG_EXTERNAL_API_QUALIFIER static
#define MLK_CONFIG_CUSTOM_RANDOMBYTES

static inline int mlk_randombytes(uint8_t *out, size_t outlen)
{
	return shy_random(out, outlen) == SHY_OK ? 0 : -1;
}

#endif
