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

### Repeated `POST burn` when a burn record is already relayed

- Section: SPEC.md §11.1, §11.3
- Found by: server/cf, burn handling
- Question: When an instance receives `POST burn` for a mail it no longer holds and its burn record
  already marks the relay as succeeded (`relay = 2`), does it answer `200 {"relay": "done"}` from
  the record or send `POST relay/burn` to the other host again? If the other host is later offline
  or the federation policy changed, the two choices answer differently (`done` vs `failed`).
- Options:
  1. Answer `200 {"relay": "done"}` from the record when `relay = 2`, and contact the other host
     only when the relay has not yet succeeded. This matches why §11.3 and §16.3 store the relay
     state.
  2. Always send `POST relay/burn` again in §11.1 step 6 regardless of stored relay state.
- Blocks: Nothing. server/cf implements option 1.

### Missing or malformed `pow` in `POST relay` relative to step 1 size check

- Section: SPEC.md §9.1, §9.2, §9.5.11, §10.4
- Found by: server/cf, inbound relay
- Question: In `POST relay` (`{"envelope": "<b64>", "pow": "<b64>"}`), §9.1 makes a missing member
  or undecodable base64url `400 bad_request`, while §9.2 defines `pow_invalid` as a missing or too
  weak proof of work and §10.4 orders envelope size (`413 envelope_too_large`, step 1) ahead of
  proof of work (`403 pow_invalid`, step 2). When `pow` is missing, invalid base64url, or not 16
  bytes (especially with an oversized `envelope`), which error code applies?
- Options:
  1. Reject a non-string `pow` as `400 bad_request`, check envelope size first (`413
     envelope_too_large`), and treat an omitted, undecodable, or wrong-length `pow` as
     `403 pow_invalid` in step 2 (matching `Shyake-Pow` in `POST mail`).
  2. Reject an omitted or undecodable `pow` as `400 bad_request` before step 1, and return
     `403 pow_invalid` only for a 16-byte nonce that fails the difficulty check.
- Blocks: Nothing. server/cf implements option 1.

### Exact boundary for `not_after` on endorsement upload

- Section: SPEC.md §9.5.4, §7.2
- Found by: server/cf, endorsement upload
- Question: §9.5.4 rejects an endorsement "whose `not_after` has passed" (`401 time_out_of_window`),
  without stating whether `not_after == now` is accepted or whether the 300-second clock tolerance
  of §7.2 applies to `not_after` at upload.
- Options:
  1. Reject `not_after < now` (consistent with `at_not_after` in `endorsement.json`, with no past
     clock-skew grace at upload).
  2. Reject `not_after <= now`.
  3. Apply the 300-second clock tolerance of §7.2 (`not_after + 300 < now`).
- Blocks: Nothing. server/cf implements option 1.

## Resolved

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
