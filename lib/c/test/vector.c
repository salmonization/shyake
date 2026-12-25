#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "json.h"

/*
 * Writes one member of every vector of a file, each to a file of its own:
 * <output directory>/<list>-<name>. Hex is decoded, and text stays as it is.
 */

static const char *member;
static bool	   is_hex;
static const char *out_dir;

static void write_vector(const char *list, const struct json *vector)
{
	char  path[4096];
	FILE *f;
	usize len;
	u8   *bytes = NULL;

	if (is_hex)
		bytes = json_hex(vector, member, &len);
	else
		len = strlen(json_text(vector, member));
	snprintf(path, sizeof(path), "%s/%s-%s", out_dir, list,
		 json_text(vector, "name"));
	f = fopen(path, "wb");
	if (!f ||
	    fwrite(is_hex ? (const void *)bytes : json_text(vector, member), 1,
		   len, f) != len ||
	    fclose(f) != 0) {
		perror(path);
		exit(1);
	}
	free(bytes);
}

static bool has_member(const struct json *vector)
{
	const struct json *v;

	for (v = vector->first; v; v = v->next)
		if (v->key && strcmp(v->key, member) == 0)
			return true;
	return false;
}

int main(int argc, char **argv)
{
	const struct json *list, *vector;
	struct json	  *file;

	if (argc != 6) {
		fprintf(stderr,
			"usage: %s <vector directory> <file> hex|text "
			"<member> <output directory>\n",
			argv[0]);
		return 2;
	}
	is_hex = strcmp(argv[3], "hex") == 0;
	member = argv[4];
	out_dir = argv[5];
	file = json_load(argv[1], argv[2]);
	for (list = file->first; list; list = list->next)
		for (vector = list->first; vector; vector = vector->next)
			if (has_member(vector))
				write_vector(list->key, vector);
	json_free(file);
	return 0;
}
