#include "object.h"

#define PARTS_MAX 32

/* SPEC.md §6.6. */
int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	const struct shyake_attachment *chosen[PARTS_MAX];
	struct shyake_attachment       *file;
	struct shyake_parts	       *parts, *other;
	const char		       *name;
	const u8		       *joined;
	enum shyake_status		status;
	bool				foreign = false;
	bool				seen[PARTS_MAX] = { false };
	usize count, chosen_count, part_size, found, got, i, at;

	if (len < 2 + PARTS_MAX)
		return 0;
	chosen_count = 1 + data[0] % PARTS_MAX;
	part_size = 1 + (len - 2 - PARTS_MAX) / (1 + data[1] % (PARTS_MAX - 1));
	REQUIRE(shyake_parts_split(&parts, "beans", 5, "a/b", 3,
				   data + 2 + PARTS_MAX, len - 2 - PARTS_MAX,
				   part_size) == SHYAKE_OK);
	REQUIRE(shyake_parts_split(&other, "beans", 5, "a/b", 3,
				   data + 2 + PARTS_MAX, len - 2 - PARTS_MAX,
				   part_size) == SHYAKE_OK);
	count = shyake_parts_count(parts);
	REQUIRE(count <= PARTS_MAX);
	found = 0;
	for (i = 0; i < chosen_count; i++) {
		at = data[2 + i] % 128 % count;
		found += !seen[at];
		seen[at] = true;
		chosen[i] = shyake_parts_get(parts, at);
		if (data[2 + i] >= 250 && i > 0) {
			chosen[i] = shyake_parts_get(other, at);
			foreign = true;
		}
	}
	status = shyake_attachment_join(&file, chosen, chosen_count);
	if (count == 1)
		REQUIRE(status == SHYAKE_ERR_ARGUMENT);
	else if (foreign)
		REQUIRE(status == SHYAKE_ERR_PARTS_DISAGREE);
	else
		REQUIRE(status ==
			(found == count ? SHYAKE_OK : SHYAKE_ERR_PART_MISSING));
	REQUIRE((file != NULL) == (status == SHYAKE_OK));
	if (file) {
		REQUIRE(!shyake_attachment_part(file));
		name = shyake_attachment_name(file, &got);
		REQUIRE(got == 5 && memcmp(name, "beans", 5) == 0);
		joined = shyake_attachment_data(file, &got);
		REQUIRE(got == len - 2 - PARTS_MAX);
		REQUIRE(memcmp(joined, data + 2 + PARTS_MAX, got) == 0);
	}
	shyake_attachment_free(file);
	shyake_parts_free(parts);
	shyake_parts_free(other);
	return 0;
}
