#ifndef SHY_ENVELOPE_H
#define SHY_ENVELOPE_H

#include "address.h"
#include "shyake.h"
#include "slot.h"

struct shyake_header {
	struct shyake_address sender;
	struct shyake_address recipient;
	u64		      created_at;
	u8		      mail_id[SHYAKE_MAIL_ID_LEN];
};

struct shyake_envelope {
	struct shyake_header header;
	usize		     header_len;
	usize		     len;
	u8		     bytes[];
};

/* SPEC.md §8.2 step 1, and the Mail ID of step 2. */
enum shyake_status shy_envelope_decode(struct shyake_envelope **out,
				       const u8 *bytes, usize len);

/* SPEC.md §8.2 step 5. */
enum shyake_status shy_envelope_verify(const struct shyake_envelope   *envelope,
				       const struct shyake_public_key *key);

/* SPEC.md §6.5. */
struct shy_span shy_envelope_header(const struct shyake_envelope *envelope);
const u8       *shy_envelope_slot(const struct shyake_envelope *envelope,
				  enum shy_role			role);
struct shy_span shy_envelope_sealed(const struct shyake_envelope *envelope);

#endif
