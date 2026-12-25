# SPEC Issues

Questions about [SPEC.md](../SPEC.md) found while implementing it. Implementation work records
issues here instead of guessing. A design review decides each one, changes SPEC.md if needed, and
moves the entry to Resolved.

Template:

```markdown
### <short title>

- Section: SPEC.md §x.y
- Found by: <component or task>
- Question: <what is unclear, missing, or seems wrong>
- Options: <the readings or fixes you see>
- Blocks: <what work waits on the answer>
```

## Open

### No reason code for a text form or a verification URI

- Section: SPEC.md §6.2, §8.6, and the tables of conformance/README.md
- Found by: lib/c, round 2
- Question: the tables have no reason for base64url or hex with a character outside the alphabet,
  padding, or unused bits that are not zero, nor for a verification URI with another scheme or no
  `fp`. The vectors of `text_form.json` and `verification_uri_invalid` have no `reason`, so nothing
  fails. lib/go reports `text_form` and `verification_uri`, which the tables do not have. The two
  libraries also differ on hex of the wrong length: `text_form` in lib/go, and `length` in lib/c.
- Options:
  - (a) Add `text_form` for §6.2 and `verification_uri` for §8.6 to the tables, say which one hex of
    the wrong length gives, and add `reason` to those vectors.
  - (b) Say that these failures have no reason. lib/go then keeps its two names as its own.
- Blocks: nothing. lib/c returns `SHYAKE_ERR_TEXT_FORM`, for which `shyake_reason` gives `NULL`.

### The longest host without a local part

- Section: SPEC.md §4.1.1
- Found by: lib/c, round 2
- Question: an address has at most 255 bytes, so its host has at most 250. No rule limits a host on
  its own, as in a block target or `instance.host`. A host of 251 to 255 bytes can name no account.
- Options:
  - (a) A host has at most 250 bytes everywhere.
  - (b) A host on its own has at most 255 bytes, as lib/go and lib/c accept now.
- Blocks: nothing. No vector covers it.

### The case of the scheme in a verification URI

- Section: SPEC.md §8.6
- Found by: lib/c, round 2
- Question: §8.6 gives the scheme in lowercase. RFC 3986, Section 3.1, says that schemes are
  case-insensitive and that a reader should accept uppercase. `Shyake:` can come from software that
  capitalizes the start of a line. Is it a valid verification URI?
- Options:
  - (a) No. The URI has one form, as every other text form does. lib/go and lib/c do this.
  - (b) Yes, for the scheme only.
- Blocks: nothing. No vector covers it.

## Resolved

### Whether an ML-DSA secret key with a wrong `t0` belongs to its public key

- Section: SPEC.md §14.3 step 2
- Found by: lib/c, round 1
- Resolution: (a). Step 2 now says that every coefficient of `s1` and `s2` is in [−2, 2], and that
  `rho`, `s1`, and `s2` give the public key, `tr`, and `t0`. For ML-KEM-1024 it names the checks
  that all implementations already made: `ek` is the public key, `H(ek)` is right, and the key
  decapsulates. lib/go accepted a key with one bit of `t0` flipped, and a key with a coefficient of
  `s1` or `s2` written as 5, 6, or 7 with the public key, `tr`, and `t0` recomputed: circl decodes
  and encodes such a field to the same bytes. lib/c refused both. lib/go adds the two checks, and
  `export.json` gets `invalid_import` vectors for them.

### Content coding and "returned unchanged" on `GET accounts/<address>`

- Section: SPEC.md §9.5.2, §10.5
- Found by: conformance suite, follow-up 17
- Resolution: (a). "Unchanged" means the same status, and the same body once any content coding
  is removed. Go's HTTP client and workerd's `fetch` decode gzip before the instance sees the body,
  and a `Content-Encoding` that the client did not ask for would break content negotiation. Both
  servers and the conformance suite already did this.

### The address rule of check 2 and `PUT accounts/<address>/links`

- Section: SPEC.md §9.3 check 2, §9.5.12
- Found by: server/go, minor change 5
- Resolution: (a). Check 2 now names §9.5.12, and a request signed by another account answers
  `401 auth_failed`. Without the rule, `flat_white` could remove `salmon`'s links with an empty
  list. Both servers and the conformance suite already did this.

### The order of links

- Section: SPEC.md §9.5.12, §16.3
- Found by: conformance suite, follow-up 15
- Resolution: the instance keeps the links in the order of the request, and an import keeps the
  order of the export. `GET accounts/<address>` and the export list them in that order. Both
  servers already did this, and the suite compares links in order.

### The size of an answer from another instance

- Section: SPEC.md §4.1.10, §10.5
- Found by: server/worker, follow-up 5
- Resolution: an instance reads at most 1048576 bytes of an answer, counted after any content coding
  is removed, and treats a longer answer as none (D50). `implementation` has at most 128 bytes, so
  every answer without whitespace or unknown members is shorter. The largest such `GET accounts`
  answer, with 64 statements, 4 links of 8192 bytes, a 255-byte address, and a 22-byte
  `implementation`, is 977189 bytes. server/worker found that whitespace and unknown members can
  make a valid answer longer, and server/go asked how gzip counts, after the first wording.

### Which handshake headers reach a Cloudflare Worker

- Section: SPEC.md §9.6, Opening
- Found by: server/worker, follow-up 4
- Resolution: (b), as D38 does for rewritten targets (D49). An instance whose platform replaces
  handshake headers, or answers some handshakes itself, checks the headers as it sees them and
  documents what the platform does. workerd alone passes the headers as the client sent them.
  Under `wrangler dev`, the Worker always sees `Connection: Upgrade`, a new key, and version 13.
  What the edge passes is to be measured on a deployed Worker. §9.6 now asks for `Upgrade` with the
  single token `websocket`, so `h2c, websocket` is not an upgrade on either server.

### The version header on other `400` answers of `GET notify`

- Section: SPEC.md §9.6, Opening
- Found by: server/go, minor change 4
- Resolution: (a). Only an instance that serves the channel, and answers `400` because the request
  is not a WebSocket upgrade, sends the header. RFC 6455, Section 4.4, is version negotiation, and
  an instance without the channel has no version to offer. A target with a query fails §9.1 first,
  and its `400` has nothing to do with the version.

### More than 4 links when a link also breaks §9.1

- Section: SPEC.md §9.1, §9.5.12
- Found by: design review of F20
- Question: a body of `PUT accounts/<address>/links` with 5 links, one of them of the wrong type,
  breaks both §9.1 (`bad_request`) and the count (`malformed_object`). Which answer does it get?
- Resolution: the count comes first, before the members of each link, so it answers
  `malformed_object`. lib/go's `ParseLinksRequest` and the `checkLinks` of server/worker already
  check in this order, and the instance need not decode the keys of a list it refuses.

### Answering every recipient when the sender is in `cc`

- Section: SPEC.md §6.6, Recipients
- Found by: lib/go, F19
- Resolution: (a). An answer names each address once, in the first place the rule puts it, so a
  sender in `cc` goes in `to`. The answer is addressed to the sender. The same rule covers a sender
  that named itself in `to`.

### Answering every recipient past 64 addresses

- Section: SPEC.md §6.6, Recipients
- Found by: lib/go, F19
- Resolution: (a). The client lets the user choose which addresses to leave out. Only a blind copy
  recipient meets this case. A library returns the whole answer, and the limit of 64 applies when
  the content is encoded, so that a client can show every address.

### A link member of the wrong type in `GET accounts`

- Section: SPEC.md §9.1, §9.5.2, §8.7
- Found by: lib/go, F19
- Resolution: (a). §9.1 holds inside `links` as it does for every other member, and §9.5.2 now
  says so. Only a link that fails checks 1 to 4 of §8.7 is ignored. An instance that serves a link
  of the wrong type is broken, as it would be for any other member.

### The body limit of `PUT accounts/<address>/links`

- Section: SPEC.md §9.1, §9.5.12
- Found by: design review of F19
- Question: four links, each with an OpenPGP signature of 8192 bytes, make a body of about 98 KB,
  above the 65536 bytes that §9.1 allows. Which answer does a list of more than 4 links get, and
  when?
- Resolution: the endpoint gets a limit of 131072 bytes. More than 4 links answers
  `400 malformed_object`, checked with the body before §9.3, as lib/go's `ParseLinksRequest` does.
  A smaller limit for OpenPGP signatures would not fit post-quantum ones, of about 4.8 KB, and
  fewer links would leave no room for a change of OpenPGP key.

### Two parts with the same index

- Section: SPEC.md §6.6, Files in several mails
- Found by: lib/go, F18
- Resolution: (b). Repeats with the same `data` are one part, and repeats with different `data`
  disagree, so the client does not offer the file. A client that sends a part again, after a
  request that timed out, must not make the file unusable. The checks of `file_size` and
  `file_hash` still apply, so the client never offers a file the sender did not send.

### The checks of the target and request authentication

- Section: SPEC.md §9.1, §9.3, §9.5.8 to §9.5.10
- Found by: server/go, small fix 2
- Resolution: the rule for the body extends to the target. An instance checks the target, its
  parameters, and the form of each value in the path and the query before the proof of work and
  §9.3, as server/worker does: the `GET mail` parameters, including the form of a cursor, a Mail ID,
  and a block target. Checks that read stored data come after §9.3, such as whether a cursor is
  one the instance issued. Checks that need only the request cost less, and their answers say
  nothing that SPEC.md does not.

### The body checks of §9.1 and request authentication

- Section: SPEC.md §9.1, §9.3
- Found by: server/worker, follow-up 1
- Resolution: the body first. An instance checks the body after an address in the path and before
  the proof of work, §9.3, and the checks of the endpoint, on every endpoint. This is the order
  that §9.5.3 and §10.1 already give. Parsing the body costs less than verifying a signature.

### Which times import check 1 bounds

- Section: SPEC.md §16.3 check 1, §6.5, §6.7, §6.8, §11.1
- Found by: server/go, instance data import
- Resolution: option (a). Check 1 bounds the time fields of the export's records and an envelope's
  `created_at`, which `GET mail` answers as a JSON integer. The times inside endorsements and
  statements are not bounded, so an instance never holds an export that its own import rejects.

### How long an instance waits for an identity

- Section: SPEC.md §9.5.2, §10.4 step 8, §11.2 step 4
- Found by: server/worker, outbound requests
- Resolution: §10.5 limits every outbound request to 15 seconds, and a later answer counts as none.

### An identity answer that does not parse

- Section: SPEC.md §10.4 step 8, §11.2 step 4, §9.5.2
- Found by: server/worker, inbound relay
- Resolution: a `2xx` answer that a client would reject is `502 identity_unavailable`, as no answer
  is. The proxy of §9.5.2 still returns a `2xx` answer unchanged.

### Times above 2^53 − 1 in an instance export

- Section: SPEC.md §16.3, §9.1
- Found by: server/worker, instance data import
- Resolution: import check 1 rejects an export with a time above 2^53 − 1.

### The code for a malformed request authentication header

- Section: SPEC.md §9.3, §9.2
- Found by: server/worker, request authentication
- Resolution: §9.3 checks that every header is present and has its form before check 1, and a
  failure is `auth_failed`. `Shyake-Time` is decimal digits without a leading zero, at most
  2^53 − 1 as every integer of §9.1. The `Shyake-Address` of a registration keeps `address_invalid`
  (§9.5.3).

### A repeated `POST burn` after a relay that worked

- Section: SPEC.md §11.1, §11.3
- Found by: server/worker (second implementation), burn handling
- Resolution: the instance sends `POST relay/burn` on every `POST burn`, also when the record is
  marked as relayed. The mark is only for the export.

### A missing or undecodable `pow` in `POST relay`

- Section: SPEC.md §9.5.11, §10.4, §9.1
- Found by: server/worker (second implementation), inbound relay
- Resolution: both members of `POST relay` are REQUIRED. A missing or undecodable one is
  `400 bad_request` by §9.1, which now says that the body is checked before the checks of the
  endpoint, so before §10.4 step 1. A nonce that is not 16 bytes fails step 2 (`403 pow_invalid`).

### The `not_after` of an uploaded endorsement

- Section: SPEC.md §9.5.4, §7.2
- Found by: server/worker (second implementation), endorsement upload
- Resolution: §7.2 allows 300 seconds of clock difference, so the upload rejects an endorsement
  whose `not_after` is more than 300 seconds in the past.

### How deep a JSON body nests

- Section: SPEC.md §9.1
- Found by: review of server/worker
- Resolution: a body that nests arrays and objects more than 64 deep is rejected, with the body's
  object at depth 1. lib/go and server/go already did this. Both server/worker implementations
  accepted an empty array at depth 65.

### One `received_at` per mail, one per entry in an export

- Section: SPEC.md §9.5.9, §16.3 check 5
- Found by: server/go, instance data import
- Resolution: the inbox and sent entries of a mail to oneself have the same `received_at`, the one
  `GET mail/<mail_id>` answers. Import check 5 rejects an export where they differ.

### The address rule of check 2 and the identity proxy

- Section: SPEC.md §9.3 check 2, §9.5.2
- Found by: server/go, request authentication
- Resolution: the rule holds only for the endpoints that act on the account in their path,
  §9.5.4 to §9.5.6. A proxied `GET accounts/<address>` is signed by a local account whose address
  is never the one in the path.

### No error code for an internal failure

- Section: SPEC.md §9.2, §17.2
- Found by: server/go, storage errors
- Resolution: `500 internal_error`, transient in §17.2.

### Invalid base64url and wrong lengths in a body member

- Section: SPEC.md §6.2, §9.1, §9.2
- Found by: server/go, request bodies
- Resolution: a text form that does not decode, or a key of the wrong length, is a member of the
  wrong type (`400 bad_request`), as lib/go reads it. `malformed_object` is for a binary object
  that decodes from its text form and then fails its own rules.

### Time checks on the endorsement of a replacement

- Section: SPEC.md §9.5.5, §9.5.4
- Found by: server/go, identity replacement
- Resolution: the endorsement of a replacement passes the time checks of §9.5.4
  (`401 time_out_of_window`), as it does at registration. An account never publishes an
  endorsement that no sender can use.

### A sender or actor host that Section 10.5 refuses

- Section: SPEC.md §10.4 step 8, §11.2 step 4, §10.5
- Found by: server/go, inbound relay
- Resolution: `403 federation_refused`, without a connection, as §10.5 says for every refused
  host. The refusal is permanent, so the relaying client does not retry it as it would a `5xx`.

### Relaying a burn to a host that the policy does not allow

- Section: SPEC.md §11.1 step 6, §12.3
- Found by: server/go, burn
- Resolution: the relay has failed, and the instance does not connect. `POST burn` answers
  `{"relay": "failed"}`, because the local burn has already happened. The client can retry once
  the policy allows the host again.

### A relay refusal without a usable error code

- Section: SPEC.md §10.3 step 4
- Found by: server/go, outbound relay
- Resolution: a refusal is forwarded only when its body has an `error` code of §9.2. Any other
  answer is `502 relay_unreachable`, so another instance cannot put arbitrary text in the code a
  client reads.

### Errors of a registration before its signature is checked

- Section: SPEC.md §9.5.3, §9.3, §13.1
- Found by: server/go, registration
- Resolution: §9.5.3 now lists its checks in order. A missing or non-canonical `Shyake-Address`,
  or one of another host, is `400 address_invalid` and comes before the proof of work. The policy,
  the address, and the invite code come last, after the endorsement.

### Space in an invite code

- Section: SPEC.md §12.2, §6.1
- Found by: server/go, configuration
- Resolution: 0x21 to 0x7E, the printable ASCII of §6.1. §12.2 now says so.

### Invalid strings and numbers in members a receiver does not read

- Section: SPEC.md §9.1
- Found by: lib/go, JSON body parser (F10.2)
- Resolution: the text rules hold for the whole body. A body that is not valid UTF-8, or that has
  a string with an escaped unpaired surrogate anywhere, member names and unknown members included,
  is rejected. RFC 8259 §8.1 already requires UTF-8, and a strict decoder refuses both by default.
  The size of a number in an unknown member is no reason to reject a body, because a receiver reads
  no value there.

### Replaced keys above 64

- Section: SPEC.md §8.4, §14.2
- Found by: design review of F10
- Resolution: rule 6 of §8.4. A chain is not proven when the contact's `replaced_keys` and the
  chain's statements number more than 64 together. Without it, an instance that lies, together with
  a stolen recovery key, could give a contact more replaced keys than an export holds.

### JSON integers and text

- Section: SPEC.md §9.1, §4.1.10
- Found by: lib/go, JSON parser
- Resolution: an integer is digits only, with no sign, fraction, or exponent, and at most
  2^53 − 1. Any other value is a member of the wrong type. A string is valid UTF-8 with no escaped
  unpaired surrogate, a rule that now holds for the whole body (see above). Nesting limits stay
  implementation-defined.

### Required members and consistency of an identity answer

- Section: SPEC.md §9.5.2
- Found by: lib/go, identity answer parser
- Resolution: every member is required. A client rejects an answer whose `address` is not the
  address it asked for, or whose `instance.host` is not that address's host.

### Which descriptor values a client rejects

- Section: SPEC.md §4.1.10, §12.4, §13.1
- Found by: lib/go, Instance Descriptor parser
- Resolution: §4.1.10 now gives the ranges of `max_envelope_size` and `pow_bits`, and a client
  rejects any value outside the field rules. The sentence of §13.1 that let a client choose is
  gone.

### The pinned fingerprint in more than one statement

- Section: SPEC.md §8.4
- Found by: lib/go, identity chain check
- Resolution: if no statement or more than one has the pinned fingerprint as `old_fingerprint`,
  the replacement is not proven. With identity keys never reused (next entry), an honest instance
  never publishes such a list.

### An identity key replaced twice

- Section: SPEC.md §8.4, §9.5.5, §14.3
- Found by: lib/go, identity chain check
- Resolution: an identity key is never used again once replaced. An instance refuses such a
  statement, rule 4 of §8.4 counts identity keys (the pinned one, `replaced_keys`, and each new
  one) instead of fingerprints, and import checks that no `new_identity_key` repeats. D30 records
  why.

### Self-monitoring of the recovery key

- Section: SPEC.md §7.7
- Found by: lib/go, self-monitoring check
- Resolution: a client alerts on a published recovery key that is not its own, as lib/go does.

### Which slot opens a mail to oneself

- Section: SPEC.md §8.2 step 6
- Found by: lib/go, mail verification
- Resolution: either slot. A mail to oneself is both received and sent.

### Observing burn record release after the time window

- Section: SPEC.md §11.1 step 5, §11.3, §19.3
- Found by: conformance/suite, burn record expiry test
- Resolution: §19.3 now asks only for what a client can observe: an envelope is refused with
  `410 burned` while the record is kept, and with `401 time_out_of_window` once its `created_at`
  is out of the window. When an instance drops a record after that is its own choice (§11.3), so
  a `POST burn` past the window may answer either way and the suite does not test it.

### Error code for a signed request from a destroyed account

- Section: SPEC.md §9.2, §9.3 check 2, §9.4
- Found by: conformance/suite, account destruction and idempotency tests
- Resolution: a signed request for a destroyed account answers `410 account_destroyed`, on every
  endpoint. A request for an account that does not exist answers `401 auth_failed`. §9.2 says so,
  and §9.4 already matched.

### The method rule of a signed request

- Section: SPEC.md §9.3
- Found by: lib/go, request signing
- Resolution: `method` is `GET`, `POST`, `PUT`, or `DELETE`, the methods of §9.5. A client does not
  sign another method. An instance answers `400 bad_request` to a method and path that no endpoint
  has.

### The exact path grammar of §9.1

- Section: SPEC.md §9.1, §9.3
- Found by: lib/go, request signing
- Resolution: §9.1 gives the request target an ABNF. A target is not empty, has no empty, `.`, or
  `..` segment, has at most one `?`, and every query parameter is `name=value` with both parts
  non-empty. An instance answers `400 bad_request` to a target that does not match, to a parameter
  the endpoint does not define, and to a repeated parameter. The `path` field of §9.3 stays
  `text16` and matches `target`.

### Non-canonical secret keys in an export

- Section: SPEC.md §14.2, §14.3 step 2
- Found by: lib/go, ML-KEM key parsing
- Resolution: the check of step 2. A secret key belongs to its public key only in its canonical
  FIPS 203 or FIPS 204 encoding. lib/go and the `kem_secret_noncanonical` vector already do this.

### Import rejects encryption keys endorsed before an identity replacement

- Section: SPEC.md §14.3 step 3
- Found by: lib/go, export import checks
- Resolution: only the current key's endorsement is verified with `identity_key`. Retired keys
  are kept to read mail, and an identity replaced since may have signed them. Step 2 still checks
  that every `kem_secret` belongs to its key.

### What import checks on the statements in an export

- Section: SPEC.md §14.3 step 4
- Found by: lib/go, export import checks
- Resolution: import applies the chain rules of §8.4 from the first statement on: same address,
  each later statement verified with the previous `new_recovery_key`, no repeated fingerprint, at
  most 64. Only the first signature goes unchecked.

### Order and duplicates in export lists

- Section: SPEC.md §14.2
- Found by: lib/go, export payload decoder
- Resolution: order and uniqueness are decoding rules. `kem_keys` is non-empty and strictly
  decreasing in `not_before`. `contacts` are strictly increasing by address. `replaced_keys` and
  `statements` are oldest first, without repeats, at most 64 each.

### Non-zero trailing bits in base64url

- Section: SPEC.md §6.2
- Found by: lib/go, text form decoder
- Resolution: a decoder MUST reject them, so every value has one text form.

### FIPS 203 key check on an endorsed encryption key

- Section: SPEC.md §6.4
- Found by: lib/go, key slot construction
- Resolution: the check is part of decoding a Key Endorsement. An instance refuses such a key at
  upload with `malformed_object`, and a sender reports `endorsement_invalid`.
