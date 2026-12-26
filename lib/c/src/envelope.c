#include <string.h>

#include "alloc.h"
#include "content.h"
#include "envelope.h"
#include "padme.h"
#include "random.h"
#include "status.h"

#define MAGIC "SHYE"

/* SPEC.md §6.5. */
#define SLOTS_LEN  (2 * SHY_SLOT_LEN)
#define PREFIX_LEN 4

struct layout {
	struct shyake_header header;
	usize		     header_len;
};

static enum shyake_status read(struct layout *layout, const u8 *bytes,
			       usize len)
{
	struct shy_reader r = { .next = bytes, .left = len };
	struct shy_span	  sealed;

	shy_read_header(&r, MAGIC);
	shy_read_address(&r, &layout->header.sender);
	shy_read_address(&r, &layout->header.recipient);
	layout->header.created_at = shy_read_u64(&r);
	layout->header_len = len - r.left;
	shy_read_bytes(&r, SHY_SLOT_LEN);
	shy_read_bytes(&r, SHY_SLOT_LEN);
	sealed = shy_read_var(&r, PREFIX_LEN);
	if (sealed.len < SHY_AEAD_TAG_LEN ||
	    !shy_is_padded_len(sealed.len - SHY_AEAD_TAG_LEN))
		shy_read_fail(&r, SHYAKE_ERR_SEALED_CONTENT_LENGTH);
	shy_read_bytes(&r, SHY_MLDSA_SIG_LEN);
	return shy_read_end(&r);
}

enum shyake_status shy_envelope_decode(struct shyake_envelope **out,
				       const u8 *bytes, usize len)
{
	struct layout		layout = { 0 };
	struct shyake_envelope *envelope;
	enum shyake_status	status;

	*out = NULL;
	status = read(&layout, bytes, len);
	if (!status)
		status = shy_status(
			shy_sha256(layout.header.mail_id, bytes, len));
	if (status)
		return status;
	envelope = shy_alloc(sizeof(*envelope) + len);
	if (!envelope)
		return SHYAKE_ERR_MEMORY;
	envelope->header = layout.header;
	envelope->header_len = layout.header_len;
	envelope->len = len;
	memcpy(envelope->bytes, bytes, len);
	*out = envelope;
	return SHYAKE_OK;
}

enum shyake_status shy_envelope_verify(const struct shyake_envelope   *envelope,
				       const struct shyake_public_key *key)
{
	return shy_verify_object(envelope->bytes, envelope->len,
				 SHY_LABEL_ENVELOPE, key);
}

struct shy_span shy_envelope_header(const struct shyake_envelope *envelope)
{
	return (struct shy_span){ envelope->bytes, envelope->header_len };
}

const u8 *shy_envelope_slot(const struct shyake_envelope *envelope,
			    enum shy_role		  role)
{
	const u8 *slots = envelope->bytes + envelope->header_len;

	return role == SHY_SENDER_SLOT ? slots + SHY_SLOT_LEN : slots;
}

struct shy_span shy_envelope_sealed(const struct shyake_envelope *envelope)
{
	usize at = envelope->header_len + SLOTS_LEN + PREFIX_LEN;

	return (struct shy_span){ envelope->bytes + at,
				  envelope->len - at - SHY_MLDSA_SIG_LEN };
}

/* SPEC.md §5.4, §5.5, §6.5. */
static enum shyake_status seal(struct shyake_envelope		   *envelope,
			       const struct shyake_content	   *content,
			       const struct shyake_endorsement	   *recipient,
			       const struct shyake_endorsement	   *own,
			       const struct shyake_identity_secret *identity)
{
	struct shy_span	   header = shy_envelope_header(envelope);
	u8		  *slots = envelope->bytes + envelope->header_len;
	u8		  *sealed = slots + SLOTS_LEN + PREFIX_LEN;
	usize		   content_len;
	u8		   key[SHY_CONTENT_KEY_LEN];
	enum shyake_status status;

	shyake_content_bytes(content, &content_len);
	shy_write_uint(slots + SLOTS_LEN, content_len + SHY_AEAD_TAG_LEN,
		       PREFIX_LEN);
	status = shy_status(shy_random(key, sizeof(key)));
	if (!status)
		status = shy_slot_seal(slots, SHY_RECIPIENT_SLOT, recipient,
				       &header, key);
	if (!status)
		status = shy_slot_seal(slots + SHY_SLOT_LEN, SHY_SENDER_SLOT,
				       own, &header, key);
	if (!status)
		status = shy_content_seal(sealed, content, key, &header);
	shy_wipe(key, sizeof(key));
	if (!status)
		status = shy_sign_object(envelope->bytes, envelope->len,
					 SHY_LABEL_ENVELOPE,
					 identity->secret_key);
	if (!status)
		status = shy_status(shy_sha256(envelope->header.mail_id,
					       envelope->bytes, envelope->len));
	return status;
}

/* SPEC.md §8.3. */
static enum shyake_status
check_keys(const struct shyake_identity_secret	    *identity,
	   const struct shyake_verified_endorsement *own,
	   const struct shyake_contact		    *recipient,
	   const struct shyake_verified_endorsement *endorsement, u64 now)
{
	if (!shy_same_key(shyake_verified_endorsement_identity_key(own),
			  &identity->public_key) ||
	    !shy_same_key(shyake_verified_endorsement_identity_key(endorsement),
			  shyake_contact_identity_key(recipient)))
		return SHYAKE_ERR_KEY_MISMATCH;
	if (!shyake_verified_endorsement_valid_at(own, now) ||
	    !shyake_verified_endorsement_valid_at(endorsement, now))
		return SHYAKE_ERR_ENDORSEMENT_INVALID;
	return SHYAKE_OK;
}

enum shyake_status
shyake_envelope_seal(struct shyake_envelope		     **out,
		     const struct shyake_content	      *content,
		     const struct shyake_identity_secret      *identity,
		     const struct shyake_address	      *sender,
		     const struct shyake_verified_endorsement *own,
		     const struct shyake_contact	      *recipient,
		     const struct shyake_verified_endorsement *endorsement,
		     uint64_t				       created_at)
{
	u8 header[SHY_HEADER_LEN + 2 * (1 + SHYAKE_ADDRESS_MAX) + 8];
	struct shyake_envelope *envelope;
	enum shyake_status	status;
	usize			header_len, content_len, len;
	u8		       *end;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!content || !identity || !sender || !own || !recipient ||
	    !endorsement)
		return SHYAKE_ERR_ARGUMENT;
	status = check_keys(identity, own, recipient, endorsement, created_at);
	if (status)
		return status;
	end = shy_write_header(header, MAGIC);
	end = shy_write_address(end, sender);
	end = shy_write_address(end, shyake_contact_address(recipient));
	end = shy_write_u64(end, created_at);
	header_len = (usize)(end - header);
	shyake_content_bytes(content, &content_len);
	len = header_len + SLOTS_LEN + PREFIX_LEN + content_len +
	      SHY_AEAD_TAG_LEN + SHY_MLDSA_SIG_LEN;
	envelope = shy_alloc(sizeof(*envelope) + len);
	if (!envelope)
		return SHYAKE_ERR_MEMORY;
	envelope->header.sender = *sender;
	envelope->header.recipient = *shyake_contact_address(recipient);
	envelope->header.created_at = created_at;
	envelope->header_len = header_len;
	envelope->len = len;
	memcpy(envelope->bytes, header, header_len);
	status = seal(envelope, content,
		      shyake_verified_endorsement_get(endorsement),
		      shyake_verified_endorsement_get(own), identity);
	if (status) {
		shyake_envelope_free(envelope);
		return status;
	}
	*out = envelope;
	return SHYAKE_OK;
}

const uint8_t *shyake_envelope_bytes(const struct shyake_envelope *envelope,
				     size_t			  *len)
{
	*len = envelope->len;
	return envelope->bytes;
}

const struct shyake_header *
shyake_envelope_header(const struct shyake_envelope *envelope)
{
	return &envelope->header;
}

void shyake_envelope_free(struct shyake_envelope *envelope)
{
	if (envelope)
		shy_free(envelope, sizeof(*envelope) + envelope->len);
}

const struct shyake_address *
shyake_header_sender(const struct shyake_header *header)
{
	return &header->sender;
}

const struct shyake_address *
shyake_header_recipient(const struct shyake_header *header)
{
	return &header->recipient;
}

uint64_t shyake_header_created_at(const struct shyake_header *header)
{
	return header->created_at;
}

const uint8_t *shyake_header_mail_id(const struct shyake_header *header)
{
	return header->mail_id;
}
