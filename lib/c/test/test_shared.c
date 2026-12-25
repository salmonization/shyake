#include <stdio.h>
#include <string.h>

#include "shyake.h"

int main(void)
{
	static const uint8_t bad_end[8] = { 'B', 'A', 'D', '!', 1, 0, 0, 0 };
	shyake_address	    *addr = NULL;
	shyake_endorsement  *end = NULL;
	shyake_err	     err;
	const char	    *reason;

	if (shyake_init() != SHYAKE_OK)
		return 1;
	if (shyake_address_canonicalize(&addr, "Salmon@EEE.Coffee:443", 21) !=
	    SHYAKE_OK)
		return 2;
	if (strcmp(shyake_address_str(addr), "salmon@eee.coffee") != 0)
		return 3;
	shyake_address_free(addr);

	err = shyake_endorsement_decode(&end, bad_end, sizeof(bad_end));
	if (err != SHYAKE_ERR_BAD_MAGIC || end != NULL)
		return 4;
	reason = shyake_err_reason(err);
	if (!reason || strcmp(reason, "bad_magic") != 0)
		return 5;
	shyake_endorsement_free(NULL);
	puts("test_shared: ok");
	return 0;
}
