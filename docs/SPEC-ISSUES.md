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

### Invalid strings and numbers in members a receiver does not read

- Section: SPEC.md §9.1
- Found by: lib/go, JSON body parser (F10.2)
- Question: §9.1 makes a string that is not valid UTF-8, or holds an escaped unpaired surrogate, a
  member of the wrong type "where this specification expects one", and says that unknown members
  are ignored. It does not say what happens to such a string in an unknown member, or in a member
  name. RFC 8259 §8.1 requires the whole text to be UTF-8, so many parsers refuse the body. The same
  holds for a number that a parser cannot hold, such as `1E+400` in an unknown member: RFC 8259 §6
  lets an implementation limit the range, and some refuse the body.
- Options: (a) the body is malformed (`bad_request`), wherever the bad value is. (b) only the
  members a receiver reads matter, and the rest is ignored.
- Blocks: shared vectors for these cases. lib/go does (b) for strings, reads every number as text,
  and json_bodies.json has no vector for either case.

## Resolved

### JSON integers and text

- Section: SPEC.md §9.1, §4.1.10
- Found by: lib/go, JSON parser
- Resolution: an integer is digits only, with no sign, fraction, or exponent, and at most
  2^53 − 1. A string is valid UTF-8 with no escaped unpaired surrogate. Any other value is a member
  of the wrong type. Nesting limits stay implementation-defined.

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
