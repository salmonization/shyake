#include <string.h>

#include "alloc.h"
#include "content.h"
#include "envelope.h"
#include "status.h"

struct shyake_sealed_mail {
	struct shyake_envelope *envelope;
	enum shy_role		role;
};

struct shyake_mail {
	struct shyake_header   header;
	struct shyake_content *content;
	bool		       sent;
	bool		       replaced;
};

/* SPEC.md §8.2 steps 2 and 3. */
static enum shyake_status check_header(const struct shyake_header  *header,
				       const u8			   *mail_id,
				       const struct shyake_address *own,
				       enum shy_role		   *role)
{
	if (mail_id &&
	    memcmp(header->mail_id, mail_id, SHYAKE_MAIL_ID_LEN) != 0)
		return SHYAKE_ERR_MAIL_ID_MISMATCH;
	if (strcmp(own->text, header->recipient.text) == 0)
		*role = SHY_RECIPIENT_SLOT;
	else if (strcmp(own->text, header->sender.text) == 0)
		*role = SHY_SENDER_SLOT;
	else
		return SHYAKE_ERR_NOT_ADDRESSED_TO_ME;
	return SHYAKE_OK;
}

enum shyake_status shyake_mail_receive(struct shyake_sealed_mail **out,
				       enum shyake_status	  *cause,
				       const uint8_t *bytes, size_t len,
				       const uint8_t		   *mail_id,
				       const struct shyake_address *own)
{
	struct shyake_envelope	  *envelope;
	struct shyake_sealed_mail *sealed;
	enum shyake_status	   status;
	enum shy_role		   role;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if ((!bytes && len) || !own)
		return SHYAKE_ERR_ARGUMENT;
	if (cause)
		*cause = SHYAKE_OK;
	status = shy_envelope_decode(&envelope, bytes, len);
	if (status)
		return shy_failure(status, SHYAKE_ERR_ENVELOPE_MALFORMED,
				   cause);
	status = check_header(&envelope->header, mail_id, own, &role);
	if (status) {
		shyake_envelope_free(envelope);
		return status;
	}
	sealed = shy_alloc(sizeof(*sealed));
	if (!sealed) {
		shyake_envelope_free(envelope);
		return SHYAKE_ERR_MEMORY;
	}
	sealed->envelope = envelope;
	sealed->role = role;
	*out = sealed;
	return SHYAKE_OK;
}

const struct shyake_header *
shyake_sealed_mail_header(const struct shyake_sealed_mail *mail)
{
	return &mail->envelope->header;
}

bool shyake_sealed_mail_sent(const struct shyake_sealed_mail *mail)
{
	return mail->role == SHY_SENDER_SLOT;
}

void shyake_sealed_mail_free(struct shyake_sealed_mail *mail)
{
	if (!mail)
		return;
	shyake_envelope_free(mail->envelope);
	shy_free(mail, sizeof(*mail));
}

/* SPEC.md §8.2 step 5. */
static enum shyake_status verify(const struct shyake_envelope *envelope,
				 const struct shyake_contact  *sender,
				 bool			      *replaced)
{
	enum shyake_status status;
	usize		   i;

	*replaced = false;
	status = shy_envelope_verify(envelope,
				     shyake_contact_identity_key(sender));
	for (i = 0; status == SHYAKE_ERR_SIGNATURE_INVALID &&
		    i < shyake_contact_replaced_key_count(sender);
	     i++) {
		status = shy_envelope_verify(
			envelope, shyake_contact_replaced_key(sender, i));
		*replaced = !status;
	}
	return status;
}

/* SPEC.md §8.2 step 6. */
static enum shyake_status open_slot(u8 key[SHY_CONTENT_KEY_LEN],
				    const struct shyake_sealed_mail	  *mail,
				    const struct shyake_kem_secret *const *keys,
				    usize count)
{
	const u8	  *slot = shy_envelope_slot(mail->envelope, mail->role);
	struct shy_span	   header = shy_envelope_header(mail->envelope);
	enum shyake_status status = SHYAKE_ERR_SLOT_UNOPENABLE;
	usize		   i;

	for (i = 0; i < count && status == SHYAKE_ERR_SLOT_UNOPENABLE; i++)
		status = shy_slot_open(key, slot, mail->role, keys[i], &header);
	return status;
}

/* SPEC.md §8.2 steps 6 and 7. */
static enum shyake_status
open_content(struct shyake_content **out, enum shyake_status *cause,
	     const struct shyake_sealed_mail	   *mail,
	     const struct shyake_kem_secret *const *keys, usize count)
{
	struct shy_span	   header = shy_envelope_header(mail->envelope);
	u8		   key[SHY_CONTENT_KEY_LEN];
	enum shyake_status status;

	status = open_slot(key, mail, keys, count);
	if (status)
		return status;
	status = shy_content_open(out, shy_envelope_sealed(mail->envelope), key,
				  &header);
	shy_wipe(key, sizeof(key));
	if (status == SHYAKE_ERR_CONTENT_MALFORMED)
		return status;
	return shy_failure(status, SHYAKE_ERR_CONTENT_MALFORMED, cause);
}

static enum shyake_status open_mail(struct shyake_mail		   **out,
				    enum shyake_status		    *cause,
				    const struct shyake_sealed_mail *sealed,
				    const struct shyake_contact	    *sender,
				    const struct shyake_kem_secret *const *keys,
				    usize count, bool want_replaced)
{
	struct shyake_content *content;
	struct shyake_mail    *mail;
	enum shyake_status     status;
	bool		       replaced;
	usize		       i;

	if (!out)
		return SHYAKE_ERR_ARGUMENT;
	*out = NULL;
	if (!sealed || !sender || (!keys && count))
		return SHYAKE_ERR_ARGUMENT;
	for (i = 0; i < count; i++)
		if (!keys[i])
			return SHYAKE_ERR_ARGUMENT;
	if (strcmp(shyake_contact_address(sender)->text,
		   sealed->envelope->header.sender.text) != 0)
		return SHYAKE_ERR_ARGUMENT;
	if (cause)
		*cause = SHYAKE_OK;
	status = verify(sealed->envelope, sender, &replaced);
	if (status)
		return status;
	if (replaced != want_replaced)
		return replaced ? SHYAKE_ERR_SIGNED_BY_REPLACED_KEY :
				  SHYAKE_ERR_ARGUMENT;
	status = open_content(&content, cause, sealed, keys, count);
	if (status)
		return status;
	mail = shy_alloc(sizeof(*mail));
	if (!mail) {
		shyake_content_free(content);
		return SHYAKE_ERR_MEMORY;
	}
	mail->header = sealed->envelope->header;
	mail->content = content;
	mail->sent = shyake_sealed_mail_sent(sealed);
	mail->replaced = replaced;
	*out = mail;
	return SHYAKE_OK;
}

enum shyake_status shyake_mail_open(struct shyake_mail		   **out,
				    enum shyake_status		    *cause,
				    const struct shyake_sealed_mail *sealed,
				    const struct shyake_contact	    *sender,
				    const struct shyake_kem_secret *const *keys,
				    size_t key_count)
{
	return open_mail(out, cause, sealed, sender, keys, key_count, false);
}

enum shyake_status shyake_mail_open_signed_by_replaced_key(
	struct shyake_mail **out, enum shyake_status *cause,
	const struct shyake_sealed_mail	      *sealed,
	const struct shyake_contact	      *sender,
	const struct shyake_kem_secret *const *keys, size_t key_count)
{
	return open_mail(out, cause, sealed, sender, keys, key_count, true);
}

const struct shyake_header *shyake_mail_header(const struct shyake_mail *mail)
{
	return &mail->header;
}

const struct shyake_content *shyake_mail_content(const struct shyake_mail *mail)
{
	return mail->content;
}

bool shyake_mail_sent(const struct shyake_mail *mail)
{
	return mail->sent;
}

bool shyake_mail_is_signed_by_replaced_key(const struct shyake_mail *mail)
{
	return mail->replaced;
}

void shyake_mail_free(struct shyake_mail *mail)
{
	if (!mail)
		return;
	shyake_content_free(mail->content);
	shy_free(mail, sizeof(*mail));
}
