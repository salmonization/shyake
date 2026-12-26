#include "object.h"

static bool is_content_error(enum shyake_status status)
{
	switch (status) {
	case SHYAKE_ERR_TRUNCATED:
	case SHYAKE_ERR_BAD_VERSION:
	case SHYAKE_ERR_BAD_OPTIONAL_TAG:
	case SHYAKE_ERR_NOT_PRINTABLE_ASCII:
	case SHYAKE_ERR_NONCANONICAL_ADDRESS:
	case SHYAKE_ERR_INVALID_UTF8:
	case SHYAKE_ERR_NUL_BYTE:
	case SHYAKE_ERR_CONTENT_TYPE:
	case SHYAKE_ERR_SUBJECT_CONTROL_CHARACTER:
	case SHYAKE_ERR_SUBJECT_TOO_LONG:
	case SHYAKE_ERR_PADDING_NOT_ZERO:
	case SHYAKE_ERR_PADDING_LENGTH:
	case SHYAKE_ERR_LIST_TOO_LONG:
	case SHYAKE_ERR_RECIPIENT_REPEATED:
	case SHYAKE_ERR_ATTACHMENT_NAME:
	case SHYAKE_ERR_MEDIA_TYPE:
	case SHYAKE_ERR_ATTACHMENT_PART:
		return true;
	default:
		return false;
	}
}

static void add_attachment(struct object *o, const struct shyake_attachment *a)
{
	const struct shyake_part *part = shyake_attachment_part(a);
	const void		 *bytes;
	usize			  len;

	bytes = shyake_attachment_name(a, &len);
	add_uint(o, len, 2);
	add(o, bytes, len);
	bytes = shyake_attachment_media_type(a, &len);
	add_uint(o, len, 1);
	add(o, bytes, len);
	add_uint(o, part != NULL, 1);
	if (part) {
		REQUIRE(shyake_part_index(part) < shyake_part_count(part));
		add(o, shyake_part_file_id(part), SHYAKE_FILE_ID_LEN);
		add_uint(o, shyake_part_index(part), 2);
		add_uint(o, shyake_part_count(part), 2);
		add_u64(o, shyake_part_file_size(part));
		add(o, shyake_part_file_hash(part), SHYAKE_FILE_HASH_LEN);
	}
	bytes = shyake_attachment_data(a, &len);
	add_uint(o, len, 4);
	add(o, bytes, len);
}

static void add_content(struct object *o, const struct shyake_content *c)
{
	const char *type = shyake_content_type(c) == SHYAKE_CONTENT_TEXT ?
				   "text/plain" :
				   "application/json";
	const void *bytes;
	usize	    len, i;

	add_uint(o, 1, 1);
	add_uint(o, strlen(type), 1);
	add(o, type, strlen(type));
	add(o, shyake_content_message_id(c), SHYAKE_MESSAGE_ID_LEN);
	add_uint(o, shyake_content_to_count(c), 2);
	for (i = 0; i < shyake_content_to_count(c); i++)
		add_address(o, shyake_content_to(c, i));
	add_uint(o, shyake_content_cc_count(c), 2);
	for (i = 0; i < shyake_content_cc_count(c); i++)
		add_address(o, shyake_content_cc(c, i));
	bytes = shyake_content_subject(c, &len);
	add_uint(o, len, 2);
	add(o, bytes, len);
	bytes = shyake_content_in_reply_to(c);
	add_uint(o, bytes != NULL, 1);
	if (bytes)
		add(o, bytes, SHYAKE_MESSAGE_ID_LEN);
	bytes = shyake_content_body(c, &len);
	add_uint(o, len, 4);
	add(o, bytes, len);
	add_uint(o, shyake_content_attachment_count(c), 2);
	for (i = 0; i < shyake_content_attachment_count(c); i++)
		add_attachment(o, shyake_content_attachment(c, i));
}

static void encode_again(const struct shyake_content *c, const u8 *data,
			 usize len)
{
	const struct shyake_attachment *attachments[SHYAKE_ATTACHMENTS_MAX];
	const struct shyake_address    *to[SHYAKE_RECIPIENTS_MAX];
	const struct shyake_address    *cc[SHYAKE_RECIPIENTS_MAX];
	struct shyake_content	       *again;
	const char		       *subject, *body;
	const u8		       *bytes;
	usize				to_count = shyake_content_to_count(c);
	usize				cc_count = shyake_content_cc_count(c);
	usize count = shyake_content_attachment_count(c);
	usize subject_len, body_len, got, i;

	for (i = 0; i < to_count; i++)
		to[i] = shyake_content_to(c, i);
	for (i = 0; i < cc_count; i++)
		cc[i] = shyake_content_cc(c, i);
	for (i = 0; i < count; i++)
		attachments[i] = shyake_content_attachment(c, i);
	subject = shyake_content_subject(c, &subject_len);
	body = shyake_content_body(c, &body_len);
	REQUIRE(shyake_content_new(&again, shyake_content_type(c), to, to_count,
				   cc, cc_count, subject, subject_len,
				   shyake_content_in_reply_to(c), body,
				   body_len, attachments, count) == SHYAKE_OK);
	bytes = shyake_content_bytes(again, &got);
	i = (usize)(shyake_content_message_id(c) -
		    shyake_content_bytes(c, &(usize){ 0 }));
	REQUIRE(got == len);
	REQUIRE(memcmp(bytes, data, i) == 0);
	i += SHYAKE_MESSAGE_ID_LEN;
	REQUIRE(memcmp(bytes + i, data + i, len - i) == 0);
	shyake_content_free(again);
}

int LLVMFuzzerTestOneInput(const u8 *data, usize len)
{
	struct shyake_content *c;
	enum shyake_status     status = shyake_content_decode(&c, data, len);
	static struct object   o;
	const u8	      *kept;
	usize		       kept_len, i;

	if (status) {
		REQUIRE(!c);
		REQUIRE(is_content_error(status));
		return 0;
	}
	kept = shyake_content_bytes(c, &kept_len);
	REQUIRE(kept_len == len && memcmp(kept, data, len) == 0);
	o.len = 0;
	add_content(&o, c);
	REQUIRE(o.len <= len && memcmp(o.buf, data, o.len) == 0);
	for (i = o.len; i < len; i++)
		REQUIRE(data[i] == 0);
	REQUIRE(len >= 1024);
	encode_again(c, data, len);
	shyake_content_free(c);
	return 0;
}
