#ifndef SHY_ERROR_H
#define SHY_ERROR_H

/* The result of every function that can fail. */
enum shy_err {
	SHY_OK = 0,
	/* An argument is outside the range that the algorithm defines. */
	SHY_ERR_ARGUMENT,
	/* The operating system gave no random bytes. */
	SHY_ERR_RANDOM,
	SHY_ERR_MEMORY,
	/* A key fails the checks of its FIPS, or is not canonical. */
	SHY_ERR_KEY,
	/* A valid secret key does not belong to the given public key. */
	SHY_ERR_KEY_PAIR,
	SHY_ERR_SIGNATURE,
	/* A ciphertext or its associated data fails authentication. */
	SHY_ERR_DECRYPT,
	/* A dependency failed in a way that its documents rule out. */
	SHY_ERR_INTERNAL,
};

#endif
