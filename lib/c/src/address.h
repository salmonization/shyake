#ifndef SHY_ADDRESS_H
#define SHY_ADDRESS_H

#include "shyake.h"
#include "types.h"

struct shyake_address {
	char text[SHYAKE_ADDRESS_MAX + 1];
};

/* SPEC.md §4.1.1. address is zeroed. */
enum shyake_status shy_address_read(struct shyake_address *address,
				    const u8 *text, usize len);

#endif
