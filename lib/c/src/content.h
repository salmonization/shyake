#ifndef SHY_CONTENT_H
#define SHY_CONTENT_H

#include "shyake.h"
#include "slot.h"
#include "types.h"

/* SPEC.md §5.5. */
enum shyake_status shy_content_seal(u8				*sealed,
				    const struct shyake_content *content,
				    const u8 key[SHY_CONTENT_KEY_LEN],
				    const struct shy_span *header);

/* SPEC.md §8.2 step 7. */
enum shyake_status shy_content_open(struct shyake_content **out,
				    struct shy_span	    sealed,
				    const u8 key[SHY_CONTENT_KEY_LEN],
				    const struct shy_span *header);

#endif
