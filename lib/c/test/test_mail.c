#include <stdlib.h>
#include <string.h>

#include "check.h"
#include "content.h"
#include "envelope.h"
#include "fake_random.h"
#include "json.h"
#include "named.h"
#include "padme.h"
#include "shyake.h"
#include "slot.h"

#define FIRST_SEEN 1764000000

static const u8 zero[32];

static bool is_true(const struct json *v, const char *member)
{
	return json_get(v, member)->type == JSON_TRUE;
}

static usize length(const struct json *list)
{
	const struct json *v;
	usize		   n = 0;

	for (v = list->first; v; v = v->next)
		n++;
	return n;
}

/* C11 6.5.2.2: the arguments of a call are evaluated in no fixed order. */
static bool same_text(const char *got, const usize *len, const char *want)
{
	return *len == strlen(want) && memcmp(got, want, *len) == 0;
}

static struct shyake_verified_endorsement *
endorse(const struct shyake_identity_secret *secret,
	const struct shyake_kem_secret *kem, u64 not_before)
{
	struct shyake_verified_endorsement *e;

	fake_random_set(zero, sizeof(zero));
	CHECK_STATUS(shyake_endorsement_sign(&e, secret, kem, not_before,
					     not_before + 1),
		     SHYAKE_OK);
	return e;
}

static struct shyake_contact *make_contact(const struct shyake_address *who,
					   const char *identity_name)
{
	struct shyake_public_key *key = named_key(identity_name);
	struct shyake_contact	 *contact;

	CHECK_STATUS(shyake_contact_new(&contact, who, key, key,
					SHYAKE_CONTACT_TOFU, FIRST_SEEN, NULL,
					0),
		     SHYAKE_OK);
	shyake_public_key_free(key);
	return contact;
}

static void check_wrapping_key(const struct json *v, const u8 *slot,
			       const u8 *secret_key)
{
	static const char label[] = "shyake/v1/key-slot";
	u8		  info[sizeof(label) + 8 + SHY_MLKEM_CT_LEN];
	u8		  ss[32], want_ss[32], key[32], want_key[32];

	memcpy(info, label, sizeof(label) - 1);
	info[sizeof(label) - 1] = (u8)number(v, "role");
	memcpy(info + sizeof(label), slot, 8 + SHY_MLKEM_CT_LEN);
	json_bytes(v, "shared_secret", want_ss, sizeof(want_ss));
	json_bytes(v, "wrapping_key", want_key, sizeof(want_key));
	CHECK_OK(shy_mlkem_decaps(ss, slot + 8, secret_key));
	CHECK_MEM(ss, want_ss, sizeof(ss));
	CHECK_OK(shy_hkdf(key, sizeof(key), NULL, 0, ss, sizeof(ss), info,
			  sizeof(info)));
	CHECK_MEM(key, want_key, sizeof(key));
}

static void read_slot(const struct json *v, u8 slot[SHY_SLOT_LEN])
{
	json_bytes(v, "kem_key_id", slot, 8);
	json_bytes(v, "kem_ciphertext", slot + 8, SHY_MLKEM_CT_LEN);
	json_bytes(v, "wrapped_key", slot + 8 + SHY_MLKEM_CT_LEN,
		   SHY_WRAPPED_KEY_LEN);
}

static void slot_valid(const struct json *v)
{
	enum shy_role		       role = (enum shy_role)number(v, "role");
	struct shyake_identity_secret *secret;
	struct shyake_kem_secret      *kem = kem_secret(v, "kem_key");
	struct shyake_verified_endorsement *e;
	struct shy_span			    header;
	u8  slot[SHY_SLOT_LEN], want[SHY_SLOT_LEN], m[32];
	u8  key[SHY_CONTENT_KEY_LEN], got[SHY_CONTENT_KEY_LEN];
	u8 *header_bytes = json_hex(v, "header", &header.len);

	header.bytes = header_bytes;
	json_bytes(v, "content_key", key, sizeof(key));
	json_bytes(v, "encaps_m", m, sizeof(m));
	read_slot(v, want);
	secret = named_identity("flat_white_identity");
	e = endorse(secret, kem, 0);
	fake_random_set(m, sizeof(m));
	CHECK_STATUS(shy_slot_seal(slot, role,
				   shyake_verified_endorsement_get(e), &header,
				   key),
		     SHYAKE_OK);
	CHECK(fake_random_used());
	CHECK_MEM(slot, want, sizeof(slot));
	CHECK_STATUS(shy_slot_open(got, slot, role, kem, &header), SHYAKE_OK);
	CHECK_MEM(got, key, sizeof(key));
	check_wrapping_key(v, slot, kem->secret_key);
	shyake_verified_endorsement_free(e);
	shyake_kem_secret_free(kem);
	shyake_identity_secret_free(secret);
	free(header_bytes);
}

static void slot_invalid(const struct json *v)
{
	struct shyake_kem_secret *kem = kem_secret(v, "kem_key");
	struct shy_span		  header;
	u8			  slot[SHY_SLOT_LEN], key[SHY_CONTENT_KEY_LEN];
	u8 *header_bytes = json_hex(v, "header", &header.len);

	header.bytes = header_bytes;
	read_slot(v, slot);
	memset(key, 0xff, sizeof(key));
	check_reason(v,
		     shy_slot_open(key, slot, (enum shy_role)number(v, "role"),
				   kem, &header));
	CHECK_MEM(key, zero, sizeof(key));
	shyake_kem_secret_free(kem);
	free(header_bytes);
}

static struct shyake_content *decode_content(const struct json *v,
					     const char	       *member)
{
	struct shyake_content *content;
	usize		       len, got_len;
	u8		      *bytes = json_hex(v, member, &len);
	const u8	      *got;

	CHECK_STATUS(shyake_content_decode(&content, bytes, len), SHYAKE_OK);
	got = shyake_content_bytes(content, &got_len);
	CHECK(got_len == len);
	CHECK_MEM(got, bytes, len);
	free(bytes);
	return content;
}

static void encryption_valid(const struct json *v)
{
	struct shyake_content *content = decode_content(v, "plaintext");
	struct shyake_content *opened;
	struct shy_span	       header, sealed;
	const u8	      *plain, *got;
	usize		       plain_len, got_len;
	u8		       key[SHY_CONTENT_KEY_LEN];
	u8 *header_bytes = json_hex(v, "header", &header.len);
	u8 *sealed_bytes = json_hex(v, "sealed_content", &sealed.len);
	u8 *out = malloc(sealed.len);

	header.bytes = header_bytes;
	sealed.bytes = sealed_bytes;
	json_bytes(v, "content_key", key, sizeof(key));
	plain = shyake_content_bytes(content, &plain_len);
	CHECK(sealed.len == plain_len + 16);
	CHECK_STATUS(shy_content_seal(out, content, key, &header), SHYAKE_OK);
	CHECK_MEM(out, sealed.bytes, sealed.len);
	CHECK_STATUS(shy_content_open(&opened, sealed, key, &header),
		     SHYAKE_OK);
	got = shyake_content_bytes(opened, &got_len);
	CHECK(got_len == plain_len);
	CHECK_MEM(got, plain, plain_len);
	shyake_content_free(opened);
	shyake_content_free(content);
	free(out);
	free(sealed_bytes);
	free(header_bytes);
}

static void encryption_invalid(const struct json *v)
{
	struct shyake_content *content;
	struct shy_span	       header, sealed;
	u8		       key[SHY_CONTENT_KEY_LEN];
	u8 *header_bytes = json_hex(v, "header", &header.len);
	u8 *sealed_bytes = json_hex(v, "sealed_content", &sealed.len);

	header.bytes = header_bytes;
	sealed.bytes = sealed_bytes;
	json_bytes(v, "content_key", key, sizeof(key));
	check_reason(v, shy_content_open(&content, sealed, key, &header));
	CHECK(!content);
	free(sealed_bytes);
	free(header_bytes);
}

static void padme(const struct json *v)
{
	CHECK(shy_padme(number(v, "length")) == number(v, "padded"));
}

static void padded_length(const struct json *v)
{
	CHECK(shy_padded_len(number(v, "length")) == number(v, "padded"));
}

static void envelope_rule(const struct json *v)
{
	CHECK(shy_is_padded_len(number(v, "p")) == is_true(v, "valid"));
}

static void check_attachment(const struct json		    *v,
			     const struct shyake_attachment *a)
{
	const struct json	 *want = json_get(v, "part");
	const struct shyake_part *part = shyake_attachment_part(a);
	u8	  id[SHYAKE_FILE_ID_LEN], hash[SHYAKE_FILE_HASH_LEN];
	usize	  len, want_len;
	u8	 *want_data = json_hex(v, "data", &want_len);
	const u8 *data;

	CHECK(same_text(shyake_attachment_name(a, &len), &len,
			json_text(v, "name")));
	CHECK(same_text(shyake_attachment_media_type(a, &len), &len,
			json_text(v, "media_type")));
	data = shyake_attachment_data(a, &len);
	CHECK(len == want_len);
	CHECK_MEM(data, want_data, len);
	free(want_data);
	CHECK((part == NULL) == (want->type == JSON_NULL));
	if (!part || want->type == JSON_NULL)
		return;
	json_bytes(want, "file_id", id, sizeof(id));
	json_bytes(want, "file_hash", hash, sizeof(hash));
	CHECK_MEM(shyake_part_file_id(part), id, sizeof(id));
	CHECK(shyake_part_index(part) == number(want, "index"));
	CHECK(shyake_part_count(part) == number(want, "count"));
	CHECK(shyake_part_file_size(part) == number(want, "file_size"));
	CHECK_MEM(shyake_part_file_hash(part), hash, sizeof(hash));
}

typedef const struct shyake_address *(*list_fn)(const struct shyake_content *,
						usize);

static void check_list(const struct json	   *want,
		       const struct shyake_content *content, usize count,
		       list_fn get)
{
	const struct json *v;
	usize		   i = 0;

	CHECK(count == length(want));
	for (v = want->first; v && i < count; v = v->next, i++)
		CHECK(strcmp(shyake_address_text(get(content, i)), v->text) ==
		      0);
	CHECK(!get(content, count));
}

static void check_content(const struct json	      *v,
			  const struct shyake_content *content)
{
	const char	  *type = json_text(v, "content_type");
	const struct json *reply = json_get(v, "in_reply_to");
	const struct json *a;
	u8		   id[SHYAKE_MESSAGE_ID_LEN];
	usize		   len;
	usize		   i = 0;

	CHECK(shyake_content_type(content) == (strcmp(type, "text/plain") == 0 ?
						       SHYAKE_CONTENT_TEXT :
						       SHYAKE_CONTENT_JSON));
	json_bytes(v, "message_id", id, sizeof(id));
	CHECK_MEM(shyake_content_message_id(content), id, sizeof(id));
	check_list(json_get(v, "to"), content, shyake_content_to_count(content),
		   shyake_content_to);
	check_list(json_get(v, "cc"), content, shyake_content_cc_count(content),
		   shyake_content_cc);
	CHECK(same_text(shyake_content_subject(content, &len), &len,
			json_text(v, "subject")));
	CHECK((shyake_content_in_reply_to(content) == NULL) ==
	      (reply->type == JSON_NULL));
	if (reply->type != JSON_NULL) {
		json_bytes(v, "in_reply_to", id, sizeof(id));
		CHECK_MEM(shyake_content_in_reply_to(content), id, sizeof(id));
	}
	CHECK(same_text(shyake_content_body(content, &len), &len,
			json_text(v, "body")));
	CHECK(shyake_content_attachment_count(content) ==
	      length(json_get(v, "attachments")));
	for (a = json_get(v, "attachments")->first; a; a = a->next)
		check_attachment(a, shyake_content_attachment(content, i++));
	CHECK(!shyake_content_attachment(content, i));
}

static usize addresses(const struct json *list, struct shyake_address **out)
{
	const struct json *v;
	usize		   n = 0;

	for (v = list->first; v; v = v->next)
		out[n++] = parse_address(v->text);
	return n;
}

static void free_addresses(struct shyake_address **list, usize count)
{
	while (count)
		shyake_address_free(list[--count]);
}

static struct shyake_content *make_content(const struct json	       *v,
					   const struct shyake_content *decoded)
{
	const struct shyake_attachment *attachments[SHYAKE_ATTACHMENTS_MAX];
	struct shyake_address	       *to[SHYAKE_RECIPIENTS_MAX];
	struct shyake_address	       *cc[SHYAKE_RECIPIENTS_MAX];
	struct shyake_content	       *content;
	const char		       *subject, *body;
	u8				id[SHYAKE_MESSAGE_ID_LEN];
	usize subject_len, body_len, to_count, cc_count, i;

	to_count = addresses(json_get(v, "to"), to);
	cc_count = addresses(json_get(v, "cc"), cc);
	for (i = 0; i < shyake_content_attachment_count(decoded); i++)
		attachments[i] = shyake_content_attachment(decoded, i);
	subject = shyake_content_subject(decoded, &subject_len);
	body = shyake_content_body(decoded, &body_len);
	json_bytes(v, "message_id", id, sizeof(id));
	fake_random_set(id, sizeof(id));
	CHECK_STATUS(shyake_content_new(
			     &content, shyake_content_type(decoded),
			     (const struct shyake_address *const *)to, to_count,
			     (const struct shyake_address *const *)cc, cc_count,
			     subject, subject_len,
			     shyake_content_in_reply_to(decoded), body,
			     body_len, attachments, i),
		     SHYAKE_OK);
	CHECK(fake_random_used());
	free_addresses(to, to_count);
	free_addresses(cc, cc_count);
	return content;
}

static void check_content_bytes(const struct json *v, const char *member,
				const struct shyake_content *content)
{
	usize	  len, want_len;
	u8	 *want = json_hex(v, member, &want_len);
	const u8 *got = shyake_content_bytes(content, &len);

	CHECK(len == want_len);
	CHECK_MEM(got, want, len);
	free(want);
}

static void content_valid(const struct json *v)
{
	const struct json     *want = json_get(v, "content");
	struct shyake_content *decoded = decode_content(v, "encoded");
	struct shyake_content *made = make_content(want, decoded);

	check_content(want, decoded);
	shyake_content_free(decoded);
	check_content(want, made);
	check_content_bytes(v, "encoded", made);
	shyake_content_free(made);
}

static void content_invalid(const struct json *v)
{
	struct shyake_content *content;
	usize		       len;
	u8		      *bytes = json_hex(v, "encoded", &len);

	check_reason(v, shyake_content_decode(&content, bytes, len));
	CHECK(!content);
	free(bytes);
}

static void check_header(const struct json *v, const struct shyake_header *h)
{
	u8 id[SHYAKE_MAIL_ID_LEN];

	json_bytes(v, "mail_id", id, sizeof(id));
	CHECK(strcmp(shyake_address_text(shyake_header_sender(h)),
		     json_text(v, "sender")) == 0);
	CHECK(strcmp(shyake_address_text(shyake_header_recipient(h)),
		     json_text(v, "recipient")) == 0);
	CHECK(shyake_header_created_at(h) == number(v, "created_at"));
	CHECK_MEM(shyake_header_mail_id(h), id, sizeof(id));
}

static void check_opens(const struct json *v, enum shy_role role,
			const char *kem_member)
{
	struct shyake_kem_secret *kem = kem_secret(v, kem_member);
	struct shyake_envelope	 *envelope;
	struct shyake_content	 *content;
	struct shy_span		  header;
	u8			  key[SHY_CONTENT_KEY_LEN];
	u8			  want[SHY_CONTENT_KEY_LEN];
	usize			  len;
	u8			 *bytes = json_hex(v, "envelope", &len);

	json_bytes(v, "content_key", want, sizeof(want));
	CHECK_STATUS(shy_envelope_decode(&envelope, bytes, len), SHYAKE_OK);
	header = shy_envelope_header(envelope);
	CHECK_STATUS(shy_slot_open(key, shy_envelope_slot(envelope, role), role,
				   kem, &header),
		     SHYAKE_OK);
	CHECK_MEM(key, want, sizeof(key));
	CHECK_STATUS(shy_content_open(&content, shy_envelope_sealed(envelope),
				      key, &header),
		     SHYAKE_OK);
	check_content(json_get(v, "content"), content);
	shyake_content_free(content);
	shyake_envelope_free(envelope);
	shyake_kem_secret_free(kem);
	free(bytes);
}

static void check_receives(const struct json *v, const char *own_member,
			   const char *kem_member, bool sent)
{
	struct shyake_kem_secret	     *kem = kem_secret(v, kem_member);
	const struct shyake_kem_secret *const kems[] = { kem };
	struct shyake_address		     *own = address(v, own_member);
	struct shyake_address		     *sender = address(v, "sender");
	struct shyake_contact		     *contact;
	struct shyake_sealed_mail	     *sealed;
	struct shyake_mail		     *mail;
	enum shyake_status		      cause = SHYAKE_ERR_LENGTH;
	u8				      id[SHYAKE_MAIL_ID_LEN];
	usize				      len;
	u8 *bytes = json_hex(v, "envelope", &len);

	json_bytes(v, "mail_id", id, sizeof(id));
	contact = make_contact(sender, json_text(v, "sender_identity"));
	CHECK_STATUS(shyake_mail_receive(&sealed, &cause, bytes, len, id, own),
		     SHYAKE_OK);
	CHECK(cause == SHYAKE_OK);
	free(bytes);
	check_header(v, shyake_sealed_mail_header(sealed));
	CHECK(shyake_sealed_mail_sent(sealed) == sent);
	CHECK_STATUS(shyake_mail_open(&mail, NULL, sealed, contact, kems, 1),
		     SHYAKE_OK);
	shyake_sealed_mail_free(sealed);
	check_header(v, shyake_mail_header(mail));
	CHECK(shyake_mail_sent(mail) == sent);
	CHECK(!shyake_mail_is_signed_by_replaced_key(mail));
	check_content(json_get(v, "content"), shyake_mail_content(mail));
	shyake_mail_free(mail);
	shyake_contact_free(contact);
	shyake_address_free(own);
	shyake_address_free(sender);
	shyake_kem_secret_free(kem);
}

static void envelope_valid(const struct json *v)
{
	u64			       created_at = number(v, "created_at");
	struct shyake_identity_secret *sender = identity(v, "sender_identity");
	struct shyake_identity_secret *other;
	struct shyake_kem_secret      *own_kem, *kem;
	struct shyake_verified_endorsement *own, *endorsement;
	struct shyake_address		   *from = address(v, "sender");
	struct shyake_address		   *to = address(v, "recipient");
	struct shyake_contact		   *contact;
	struct shyake_content		   *decoded, *content;
	struct shyake_envelope		   *envelope;
	u8				    random[128] = { 0 };
	usize				    len, want_len;
	u8	 *want = json_hex(v, "envelope", &want_len);
	const u8 *got;

	other = named_identity("flat_white_identity");
	own_kem = kem_secret(v, "sender_kem_key");
	kem = kem_secret(v, "recipient_kem_key");
	own = endorse(sender, own_kem, created_at);
	endorsement = endorse(other, kem, created_at);
	contact = make_contact(to, "flat_white_identity");
	decoded = decode_content(v, "plaintext");
	content = make_content(json_get(v, "content"), decoded);
	check_content_bytes(v, "plaintext", content);
	json_bytes(v, "content_key", random, 32);
	json_bytes(v, "recipient_encaps_m", random + 32, 32);
	json_bytes(v, "sender_encaps_m", random + 64, 32);
	fake_random_set(random, sizeof(random));
	CHECK_STATUS(shyake_envelope_seal(&envelope, content, sender, from, own,
					  contact, endorsement, created_at),
		     SHYAKE_OK);
	CHECK(fake_random_used());
	got = shyake_envelope_bytes(envelope, &len);
	CHECK(len == want_len);
	CHECK_MEM(got, want, len);
	check_header(v, shyake_envelope_header(envelope));
	free(want);
	shyake_envelope_free(envelope);
	shyake_content_free(content);
	shyake_content_free(decoded);
	shyake_contact_free(contact);
	shyake_verified_endorsement_free(own);
	shyake_verified_endorsement_free(endorsement);
	shyake_kem_secret_free(own_kem);
	shyake_kem_secret_free(kem);
	shyake_identity_secret_free(sender);
	shyake_identity_secret_free(other);

	check_opens(v, SHY_RECIPIENT_SLOT, "recipient_kem_key");
	check_opens(v, SHY_SENDER_SLOT, "sender_kem_key");
	check_receives(v, "recipient", "recipient_kem_key", false);
	if (strcmp(shyake_address_text(from), shyake_address_text(to)) != 0)
		check_receives(v, "sender", "sender_kem_key", true);
	shyake_address_free(from);
	shyake_address_free(to);
}

static void envelope_invalid_decode(const struct json *v)
{
	struct shyake_address	  *own = parse_address("salmon@eee.coffee");
	struct shyake_sealed_mail *sealed;
	enum shyake_status	   cause = SHYAKE_OK;
	usize			   len;
	u8			  *bytes = json_hex(v, "encoded", &len);

	CHECK_STATUS(shyake_mail_receive(&sealed, &cause, bytes, len, NULL,
					 own),
		     SHYAKE_ERR_ENVELOPE_MALFORMED);
	CHECK(!sealed);
	check_reason(v, cause);
	shyake_address_free(own);
	free(bytes);
}

static struct shyake_envelope *decode_envelope(const struct json *v,
					       const char	 *member)
{
	struct shyake_envelope *envelope;
	usize			len;
	u8		       *bytes = json_hex(v, member, &len);

	CHECK_STATUS(shy_envelope_decode(&envelope, bytes, len), SHYAKE_OK);
	free(bytes);
	return envelope;
}

static void envelope_invalid_verify(const struct json *v)
{
	struct shyake_envelope	 *envelope = decode_envelope(v, "encoded");
	struct shyake_public_key *key = public_key(v, "key");

	check_reason(v, shy_envelope_verify(envelope, key));
	shyake_public_key_free(key);
	shyake_envelope_free(envelope);
}

static void envelope_invalid_open(const struct json *v)
{
	struct shyake_envelope	   *envelope = decode_envelope(v, "envelope");
	const struct shyake_header *header = shyake_envelope_header(envelope);
	struct shyake_kem_secret   *kem = kem_secret(v, "kem_key");
	const struct shyake_kem_secret *const kems[] = { kem };
	bool			   sent = number(v, "role") == SHY_SENDER_SLOT;
	struct shyake_contact	  *contact;
	struct shyake_sealed_mail *sealed;
	struct shyake_mail	  *mail;
	const u8		  *bytes;
	usize			   len;

	contact = make_contact(shyake_header_sender(header),
			       json_text(v, "sender_identity"));
	bytes = shyake_envelope_bytes(envelope, &len);
	CHECK_STATUS(
		shyake_mail_receive(&sealed, NULL, bytes, len, NULL,
				    sent ? shyake_header_sender(header) :
					   shyake_header_recipient(header)),
		SHYAKE_OK);
	CHECK(shyake_sealed_mail_sent(sealed) == sent);
	check_reason(v,
		     shyake_mail_open(&mail, NULL, sealed, contact, kems, 1));
	CHECK(!mail);
	shyake_sealed_mail_free(sealed);
	shyake_contact_free(contact);
	shyake_kem_secret_free(kem);
	shyake_envelope_free(envelope);
}

static struct shyake_contact *contact_from(const struct json *v)
{
	struct shyake_public_key *replaced[SHYAKE_REPLACED_KEYS_MAX + 1];
	struct shyake_public_key *id = public_key(v, "identity_key");
	struct shyake_public_key *rec = public_key(v, "recovery_key");
	struct shyake_address	 *who = address(v, "address");
	struct shyake_contact	 *contact;
	const struct json	 *k;
	usize			  n = 0;

	for (k = json_get(v, "replaced_keys")->first; k; k = k->next)
		replaced[n++] = named_key(k->text);
	CHECK_STATUS(shyake_contact_new(
			     &contact, who, id, rec,
			     strcmp(json_text(v, "state"), "verified") == 0 ?
				     SHYAKE_CONTACT_VERIFIED :
				     SHYAKE_CONTACT_TOFU,
			     FIRST_SEEN,
			     (const struct shyake_public_key *const *)replaced,
			     n),
		     SHYAKE_OK);
	while (n)
		shyake_public_key_free(replaced[--n]);
	shyake_public_key_free(id);
	shyake_public_key_free(rec);
	shyake_address_free(who);
	return contact;
}

static void check_same_key(const struct shyake_public_key *a,
			   const struct shyake_public_key *b)
{
	CHECK_MEM(shyake_public_key_bytes(a), shyake_public_key_bytes(b),
		  SHYAKE_PUBLIC_KEY_LEN);
}

static void check_contact(const struct json *v, const struct shyake_contact *c)
{
	struct shyake_contact *want = contact_from(v);
	usize		       n = shyake_contact_replaced_key_count(want);
	usize		       i;

	CHECK(strcmp(shyake_address_text(shyake_contact_address(c)),
		     json_text(v, "address")) == 0);
	check_same_key(shyake_contact_identity_key(c),
		       shyake_contact_identity_key(want));
	check_same_key(shyake_contact_recovery_key(c),
		       shyake_contact_recovery_key(want));
	CHECK(shyake_contact_state(c) == shyake_contact_state(want));
	CHECK(shyake_contact_first_seen(c) == FIRST_SEEN);
	CHECK(shyake_contact_replaced_key_count(c) == n);
	if (shyake_contact_replaced_key_count(c) == n)
		for (i = 0; i < n; i++)
			check_same_key(shyake_contact_replaced_key(c, i),
				       shyake_contact_replaced_key(want, i));
	CHECK(!shyake_contact_replaced_key(c, n));
	shyake_contact_free(want);
}

static enum shyake_status follow(struct shyake_contact	    **out,
				 enum shyake_status	     *cause,
				 const struct shyake_contact *contact,
				 const struct json	     *fetched)
{
	struct shyake_replacement *list[SHYAKE_STATEMENTS_MAX + 1];
	struct shyake_public_key  *id = public_key(fetched, "identity_key");
	struct shyake_public_key  *rec = public_key(fetched, "recovery_key");
	const struct json	  *v;
	struct json		   one;
	enum shyake_status	   status;
	usize			   len;
	usize			   n = 0;
	u8			  *bytes;

	for (v = json_get(fetched, "replacements")->first; v; v = v->next) {
		one = *v;
		one.next = NULL;
		one.key = (char *)"statement";
		bytes = json_hex(&(struct json){ .first = &one }, "statement",
				 &len);
		CHECK_STATUS(shyake_replacement_decode(&list[n++], bytes, len),
			     SHYAKE_OK);
		free(bytes);
	}
	status = shyake_contact_follow(
		out, cause, contact, id, rec,
		(const struct shyake_replacement *const *)list, n);
	while (n)
		shyake_replacement_free(list[--n]);
	shyake_public_key_free(id);
	shyake_public_key_free(rec);
	return status;
}

static void change_valid(const struct json *v)
{
	struct shyake_contact *contact = contact_from(json_get(v, "contact"));
	struct shyake_contact *next;
	enum shyake_status     cause = SHYAKE_ERR_LENGTH;

	CHECK_STATUS(follow(&next, &cause, contact, json_get(v, "fetched")),
		     SHYAKE_OK);
	CHECK(cause == SHYAKE_OK);
	check_contact(json_get(v, "contact"), contact);
	shyake_contact_free(contact);
	check_contact(json_get(v, "contact_after"), next);
	shyake_contact_free(next);
}

static bool is_code(const struct json *v, enum shyake_status status)
{
	const char *code = shyake_reason(status);

	return code && strcmp(code, json_text(v, "code")) == 0;
}

static void change_invalid(const struct json *v)
{
	struct shyake_contact *contact = contact_from(json_get(v, "contact"));
	struct shyake_contact *next;
	enum shyake_status     cause = SHYAKE_OK;

	CHECK(is_code(v,
		      follow(&next, &cause, contact, json_get(v, "fetched"))));
	CHECK(!next);
	check_reason(v, cause);
	shyake_contact_free(contact);
}

struct client {
	struct shyake_contact	  *contact;
	struct shyake_sealed_mail *sealed;
	struct shyake_kem_secret  *kems[8];
	usize			   kem_count;
};

/* Steps 1 to 4 of SPEC.md §8.2. */
static enum shyake_status receive(struct client *c, const struct json *v)
{
	const struct json     *asked = json_get(v, "asked_mail_id");
	const struct json     *fetched = json_get(v, "fetched");
	const struct json     *k;
	struct shyake_address *own = address(v, "own_address");
	struct shyake_contact *next;
	enum shyake_status     status;
	u8		       id[SHYAKE_MAIL_ID_LEN];
	usize		       len;
	u8		      *bytes = json_hex(v, "envelope", &len);

	memset(c, 0, sizeof(*c));
	c->contact = contact_from(json_get(v, "sender_contact"));
	for (k = json_get(v, "own_kem_keys")->first; k; k = k->next)
		c->kems[c->kem_count++] = named_kem(k->text);
	if (asked->type != JSON_NULL)
		json_bytes(v, "asked_mail_id", id, sizeof(id));
	status = shyake_mail_receive(&c->sealed, NULL, bytes, len,
				     asked->type == JSON_NULL ? NULL : id, own);
	shyake_address_free(own);
	free(bytes);
	if (status || fetched->type == JSON_NULL)
		return status;
	status = follow(&next, NULL, c->contact, fetched);
	if (!status) {
		shyake_contact_free(c->contact);
		c->contact = next;
	}
	return status;
}

static void free_client(struct client *c)
{
	while (c->kem_count)
		shyake_kem_secret_free(c->kems[--c->kem_count]);
	shyake_contact_free(c->contact);
	shyake_sealed_mail_free(c->sealed);
}

typedef enum shyake_status (*open_fn)(struct shyake_mail **,
				      enum shyake_status *,
				      const struct shyake_sealed_mail *,
				      const struct shyake_contact *,
				      const struct shyake_kem_secret *const *,
				      usize);

static enum shyake_status open_with(open_fn open, struct shyake_mail **mail,
				    const struct client *c)
{
	return open(mail, NULL, c->sealed, c->contact,
		    (const struct shyake_kem_secret *const *)c->kems,
		    c->kem_count);
}

static void check_mail(const struct json *v, const struct client *c,
		       struct shyake_mail *mail, bool marked)
{
	CHECK(shyake_mail_sent(mail) == is_true(v, "sent"));
	CHECK(shyake_mail_is_signed_by_replaced_key(mail) == marked);
	check_content(json_get(v, "content"), shyake_mail_content(mail));
	check_contact(json_get(v, "contact_after"), c->contact);
	shyake_mail_free(mail);
}

static void mail_valid(const struct json *v)
{
	struct client	    c;
	struct shyake_mail *mail;

	CHECK_STATUS(receive(&c, v), SHYAKE_OK);
	CHECK_STATUS(open_with(shyake_mail_open_signed_by_replaced_key, &mail,
			       &c),
		     SHYAKE_ERR_ARGUMENT);
	CHECK(!mail);
	CHECK_STATUS(open_with(shyake_mail_open, &mail, &c), SHYAKE_OK);
	check_mail(v, &c, mail, false);
	free_client(&c);
}

static void mail_signed_by_replaced_key(const struct json *v)
{
	struct client	    c;
	struct shyake_mail *mail;

	CHECK_STATUS(receive(&c, v), SHYAKE_OK);
	CHECK(is_code(v, open_with(shyake_mail_open, &mail, &c)));
	CHECK(!mail);
	CHECK_STATUS(open_with(shyake_mail_open_signed_by_replaced_key, &mail,
			       &c),
		     SHYAKE_OK);
	check_mail(v, &c, mail, true);
	free_client(&c);
}

static void mail_invalid(const struct json *v)
{
	struct client	    c;
	struct shyake_mail *mail = NULL;
	enum shyake_status  status = receive(&c, v);

	if (!status)
		status = open_with(shyake_mail_open, &mail, &c);
	CHECK(is_code(v, status));
	CHECK(!mail);
	free_client(&c);
}

struct buffer {
	u8    bytes[16384];
	usize len;
};

static void put(struct buffer *b, const void *bytes, usize len)
{
	memcpy(b->bytes + b->len, bytes, len);
	b->len += len;
}

static void put_number(struct buffer *b, u64 value, int width)
{
	u8 byte;

	while (width--) {
		byte = (u8)(value >> (8 * width));
		put(b, &byte, 1);
	}
}

static void put_attachment(struct buffer *b, const struct json *v)
{
	const struct json *part = json_get(v, "part");
	const char	  *name = json_text(v, "name");
	const char	  *type = json_text(v, "media_type");
	u8		   id[SHYAKE_FILE_ID_LEN], hash[SHYAKE_FILE_HASH_LEN];
	usize		   len;
	u8		  *data = json_hex(v, "data", &len);

	put_number(b, strlen(name), 2);
	put(b, name, strlen(name));
	put_number(b, strlen(type), 1);
	put(b, type, strlen(type));
	put_number(b, part->type != JSON_NULL, 1);
	if (part->type != JSON_NULL) {
		json_bytes(part, "file_id", id, sizeof(id));
		json_bytes(part, "file_hash", hash, sizeof(hash));
		put(b, id, sizeof(id));
		put_number(b, number(part, "index"), 2);
		put_number(b, number(part, "count"), 2);
		put_number(b, number(part, "file_size"), 8);
		put(b, hash, sizeof(hash));
	}
	put_number(b, len, 4);
	put(b, data, len);
	free(data);
}

static struct shyake_content *content_of(const struct json *attachments)
{
	static struct buffer   b;
	struct shyake_content *content;
	const struct json     *a;

	memset(&b, 0, sizeof(b));
	put(&b, "\1\12text/plain", 12);
	put(&b, zero, 16 + 2 + 2 + 2 + 1 + 4);
	put_number(&b, length(attachments), 2);
	for (a = attachments->first; a; a = a->next)
		put_attachment(&b, a);
	CHECK_STATUS(shyake_content_decode(&content, b.bytes,
					   (usize)shy_padded_len(b.len)),
		     SHYAKE_OK);
	return content;
}

static void parts_split(const struct json *v)
{
	struct shyake_content	       *whole;
	const struct shyake_attachment *file;
	struct shyake_parts	       *parts;
	const struct json	       *file_json = json_get(v, "file");
	const struct json	       *want = json_get(v, "parts");
	const struct json	       *p;
	const char		       *name, *type;
	const u8		       *data;
	u8				id[SHYAKE_FILE_ID_LEN];
	struct json			list = { .type = JSON_ARRAY };
	struct json			only = *file_json;
	usize				name_len, type_len, len;
	usize				i = 0;

	only.next = NULL;
	list.first = &only;
	whole = content_of(&list);
	file = shyake_content_attachment(whole, 0);
	name = shyake_attachment_name(file, &name_len);
	type = shyake_attachment_media_type(file, &type_len);
	data = shyake_attachment_data(file, &len);
	json_bytes(v, "file_id", id, sizeof(id));
	fake_random_set(id, length(want) > 1 ? sizeof(id) : 0);
	CHECK_STATUS(shyake_parts_split(&parts, name, name_len, type, type_len,
					data, len,
					(usize)number(v, "part_size")),
		     SHYAKE_OK);
	CHECK(fake_random_used());
	shyake_content_free(whole);
	CHECK(shyake_parts_count(parts) == length(want));
	for (p = want->first; p; p = p->next)
		check_attachment(p, shyake_parts_get(parts, i++));
	CHECK(!shyake_parts_get(parts, i));
	shyake_parts_free(parts);
}

static enum shyake_status join(struct shyake_attachment **out,
			       const struct json	 *v)
{
	const struct shyake_attachment *parts[SHYAKE_ATTACHMENTS_MAX];
	struct shyake_content *content = content_of(json_get(v, "parts"));
	enum shyake_status     status;
	usize		       i;

	for (i = 0; i < shyake_content_attachment_count(content); i++)
		parts[i] = shyake_content_attachment(content, i);
	status = shyake_attachment_join(out, parts, i);
	shyake_content_free(content);
	return status;
}

static void join_valid(const struct json *v)
{
	struct shyake_attachment *file;

	CHECK_STATUS(join(&file, v), SHYAKE_OK);
	check_attachment(json_get(v, "file"), file);
	shyake_attachment_free(file);
}

static void join_invalid(const struct json *v)
{
	struct shyake_attachment *file;

	check_reason(v, join(&file, v));
	CHECK(!file);
}

typedef const struct shyake_address *(*reply_fn)(const struct shyake_reply *,
						 usize);

static void check_set(const struct json *want, const struct shyake_reply *reply,
		      usize count, reply_fn get)
{
	const struct json *v;
	usize		   i;

	CHECK(count == length(want));
	CHECK(!get(reply, count));
	for (v = want->first; v; v = v->next) {
		for (i = 0; i < count; i++)
			if (strcmp(shyake_address_text(get(reply, i)),
				   v->text) == 0)
				break;
		CHECK(i < count);
	}
}

static void reply_all(const struct json *v)
{
	struct shyake_address *to[SHYAKE_RECIPIENTS_MAX];
	struct shyake_address *cc[SHYAKE_RECIPIENTS_MAX];
	struct shyake_address *sender = address(v, "sender");
	struct shyake_address *self = address(v, "self");
	struct shyake_content *content;
	struct shyake_reply   *reply;
	usize to_count = addresses(json_get(v, "content_to"), to);
	usize cc_count = addresses(json_get(v, "content_cc"), cc);

	fake_random_set(zero, SHYAKE_MESSAGE_ID_LEN);
	CHECK_STATUS(shyake_content_new(
			     &content, SHYAKE_CONTENT_TEXT,
			     (const struct shyake_address *const *)to, to_count,
			     (const struct shyake_address *const *)cc, cc_count,
			     NULL, 0, NULL, NULL, 0, NULL, 0),
		     SHYAKE_OK);
	CHECK_STATUS(shyake_reply_all(&reply, content, sender, self),
		     SHYAKE_OK);
	shyake_content_free(content);
	check_set(json_get(v, "to"), reply, shyake_reply_to_count(reply),
		  shyake_reply_to);
	check_set(json_get(v, "cc"), reply, shyake_reply_cc_count(reply),
		  shyake_reply_cc);
	shyake_reply_free(reply);
	free_addresses(to, to_count);
	free_addresses(cc, cc_count);
	shyake_address_free(sender);
	shyake_address_free(self);
}

static const struct vector_list lists[] = {
	{ "key_slot.json", "valid", slot_valid },
	{ "key_slot.json", "invalid", slot_invalid },
	{ "content_encryption.json", "valid", encryption_valid },
	{ "content_encryption.json", "invalid", encryption_invalid },
	{ "padme.json", "padme", padme },
	{ "padme.json", "padded_length", padded_length },
	{ "padme.json", "envelope_rule", envelope_rule },
	{ "sealed_content.json", "valid", content_valid },
	{ "sealed_content.json", "invalid", content_invalid },
	{ "envelope.json", "valid", envelope_valid },
	{ "envelope.json", "invalid_decode", envelope_invalid_decode },
	{ "envelope.json", "invalid_verify", envelope_invalid_verify },
	{ "envelope.json", "invalid_open", envelope_invalid_open },
	{ "mail_verification.json", "valid", mail_valid },
	{ "mail_verification.json", "signed_by_replaced_key",
	  mail_signed_by_replaced_key },
	{ "mail_verification.json", "invalid", mail_invalid },
	{ "file_parts.json", "split", parts_split },
	{ "file_parts.json", "join_valid", join_valid },
	{ "file_parts.json", "join_invalid", join_invalid },
	{ "reply_all.json", "valid", reply_all },
	{ "identity_change.json", "valid", change_valid },
	{ "identity_change.json", "invalid", change_invalid },
};

int main(int argc, char **argv)
{
	return run_lists("test_mail", argc, argv, lists,
			 sizeof(lists) / sizeof(lists[0]));
}
