#ifndef SHY_ATTACHMENT_H
#define SHY_ATTACHMENT_H

#include "shyake.h"
#include "wire.h"

struct shyake_part {
	u8  file_id[SHYAKE_FILE_ID_LEN];
	u16 index;
	u16 count;
	u64 file_size;
	u8  file_hash[SHYAKE_FILE_HASH_LEN];
};

struct shyake_attachment {
	struct shy_span	   name;
	struct shy_span	   media_type;
	struct shy_span	   data;
	bool		   has_part;
	struct shyake_part part;
};

/* SPEC.md §6.6. */
void shy_read_attachment(struct shy_reader *r, struct shyake_attachment *a);

u64 shy_attachment_len(const struct shyake_attachment *a);

u8 *shy_write_attachment(u8 *out, const struct shyake_attachment *a);

struct shy_span shy_span_moved(struct shy_span span, const u8 *from,
			       const u8 *to);

#endif
