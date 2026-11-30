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

### The address rule of check 2 and the identity proxy

- Section: SPEC.md §9.3 check 2, §9.5.2
- Found by: server/go, request authentication
- Question: check 2 says that when the path holds an address after `accounts/`, it is the
  account's address. `GET accounts/<address>` for another host is signed by a local account whose
  address is never the one in the path. Read literally, every proxied lookup fails check 2.
- Options: limit the rule to the account endpoints (`PUT …/endorsement`, `POST …/replacement`,
  `DELETE accounts/<address>`). Or say that the rule does not apply to `GET accounts/<address>`.
- Blocks: nothing. server/go applies the rule to the account endpoints only.

### No error code for an internal failure

- Section: SPEC.md §9.2, §17.2
- Found by: server/go, storage errors
- Question: §9.2 says `error` is a code from its table. No code fits an instance that cannot read
  or write its own storage. `relay_unreachable` and `identity_unavailable` name other instances.
- Options: add a code such as `internal_error` with status 500. Or allow any `5xx` with any code,
  since §17.2 already treats every `5xx` as transient.
- Blocks: nothing. server/go answers `500 internal_error`.

### Invalid base64url and wrong lengths in a body member

- Section: SPEC.md §6.2, §9.1, §9.2
- Found by: server/go, request bodies
- Question: a member holds a string that is not valid base64url, or a key of the wrong length. Is
  that a member of the wrong type (`bad_request`) or a binary object that fails strict decoding
  (`malformed_object`)?
- Options: `bad_request`, which is how lib/go classifies both (`JSONError` with reasons
  `text_form` and `length`). Or `malformed_object`, which the suite's mock peer answers for invalid
  base64url in `POST relay`.
- Blocks: nothing. server/go follows lib/go and answers `bad_request`. Two servers that choose
  differently answer the same request differently.

### Time checks on the endorsement of a replacement

- Section: SPEC.md §9.5.5, §9.5.4
- Found by: server/go, identity replacement
- Question: §9.5.5 says to verify the new endorsement with `new_identity_key`. §9.5.3 also asks for
  the checks of §9.5.4, which include the validity period against the clock. §9.5.5 does not. Can a
  replacement publish an endorsement that has expired or is not valid yet?
- Options: apply the clock checks of §9.5.4 (`401 time_out_of_window`). Or verify only, as written.
- Blocks: nothing. server/go verifies only, as written.

### A sender or actor host that Section 10.5 refuses

- Section: SPEC.md §10.4 step 8, §11.2 step 4, §10.5
- Found by: server/go, inbound relay
- Question: step 8 says that an answer other than `2xx`, or none, is `502 identity_unavailable`.
  §10.5 says that a refused host gets `403 federation_refused`. Which applies when the sender's host
  resolves to a reserved address?
- Options: `403 federation_refused`, because the instance refuses the host before it connects. Or
  `502 identity_unavailable`, because no answer came.
- Blocks: nothing. server/go answers `403 federation_refused`.

### Relaying a burn to a host that the policy does not allow

- Section: SPEC.md §11.1 step 6, §12.3
- Found by: server/go, burn
- Question: §12.3 applies the federation policy to burns. When the other party's host is not
  allowed (the policy changed after the mail was sent), what does `POST burn` answer? The local
  burn has already happened.
- Options: `{"relay": "failed"}` without a connection. Or `403 federation_refused` after the local
  burn.
- Blocks: nothing. server/go answers `{"relay": "failed"}`.

### A relay refusal without a usable error code

- Section: SPEC.md §10.3 step 4
- Found by: server/go, outbound relay
- Question: the instance forwards a `4xx` or `507` with "the same status and `error` code". The
  other instance can answer such a status with a body that has no `error` member, or one that is
  not a code.
- Options: forward the status with a code chosen from the status. Or treat it as no valid answer
  (`502 relay_unreachable`).
- Blocks: nothing. server/go answers `502 relay_unreachable`.

### Errors of a registration before its signature is checked

- Section: SPEC.md §9.5.3, §9.3, §13.1
- Found by: server/go, registration
- Question: the PoW challenge needs the address from `Shyake-Address`, so the instance reads it
  before the proof of work and before §9.3. A missing header, a non-canonical address, and an
  address of another host can each be `auth_failed` or `address_invalid`, before or after
  `pow_invalid`.
- Options: as server/go does: a missing header is `401 auth_failed`, a non-canonical address or
  another host is `400 address_invalid`, and both come before `pow_invalid`. Or check the proof of
  work first in every case.
- Blocks: nothing.

### Space in an invite code

- Section: SPEC.md §12.2, §6.1
- Found by: server/go, configuration
- Question: an invite code is "1 to 64 printable ASCII characters". §6.1 defines printable ASCII
  as 0x21 to 0x7E, without the space. Is 0x20 allowed in an invite code?
- Options: 0x21 to 0x7E, as in §6.1. Or 0x20 to 0x7E.
- Blocks: nothing. server/go accepts 0x21 to 0x7E.

## Resolved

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
