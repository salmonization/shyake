#ifndef SHY_MLDSA_CONFIG_H
#define SHY_MLDSA_CONFIG_H

#include "random.h"

/* The options are documented in mldsa-native's mldsa_native_config.h. */
#define MLD_CONFIG_PARAMETER_SET	  87
#define MLD_CONFIG_NAMESPACE_PREFIX	  shy_mldsa87
#define MLD_CONFIG_INTERNAL_API_QUALIFIER static
#define MLD_CONFIG_EXTERNAL_API_QUALIFIER static __attribute__((unused))
#define MLD_CONFIG_CUSTOM_RANDOMBYTES

static inline int mld_randombytes(uint8_t *out, size_t outlen)
{
	return shy_random(out, outlen) == SHY_OK ? 0 : -1;
}

#endif
