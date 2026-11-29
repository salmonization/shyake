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

### Observing burn record release after the time window

- Section: SPEC.md §11.1 step 5, §11.3, §19.3
- Found by: conformance/suite, burn record expiry test
- Question: §11.3 says an instance MUST keep a burn record "at least until the envelope's
  `created_at` is more than 300 seconds in the past", while §19.3 requires testing "records
  released after the window". Because `POST mail` checks `created_at` (§10.1 step 6,
  `401 time_out_of_window`) before the burn record (step 8, `410 burned`), the only black-box way
  to observe that a local or already-relayed burn record has been released is `POST burn` answering
  `404 mail_not_found` instead of `200`. Because §11.3 says "at least", an instance that sweeps
  expired records on a periodic timer could still answer `200` just past `created_at + 300`,
  disagreeing with an instance that checks expiry on read.
- Options:
  1. Require in §11.1 step 5 / §11.3 that once `created_at` is more than 300 seconds in the past and
     no burn relay is pending, the instance treats the record as expired (`POST burn` answers
     `404 mail_not_found`), even if storage cleanup runs later.
  2. Scope §19.3's black-box check to verifying refusal inside the window (`410 burned`) and time
     rejection past the window (`401 time_out_of_window`), leaving record reclamation to server unit
     tests.
- Blocks: the burn record release assertion in `conformance/suite`.

### Error code for a signed request from a destroyed account

- Section: SPEC.md §9.2, §9.3 check 2, §9.4
- Found by: conformance/suite, account destruction and idempotency tests
- Question: §9.3 check 2 requires "The account exists and is not destroyed", and §9.2 states
  "A failure of Section 9.3 is `time_out_of_window` (check 1) or `auth_failed` (checks 2 to 4)."
  However, §9.4 states "a repeated destruction finds the account destroyed (`410 account_destroyed`)."
  It is unclear whether a signed request from a destroyed account answers `401 auth_failed` or
  `410 account_destroyed`, and whether `DELETE accounts/<address>` differs from other signed
  endpoints.
- Options:
  1. Have §9.3 check 2 answer `410 account_destroyed` whenever the account is destroyed (for all
     signed endpoints, including a repeated `DELETE accounts/<address>`), and `401 auth_failed`
     when the account does not exist.
  2. Have §9.3 check 2 always answer `401 auth_failed` (so §9.4 changes to `401 auth_failed` for a
     repeated destruction).
- Blocks: the exact status/error assertion for repeated `DELETE accounts/<address>` and signed
  requests from destroyed accounts in `conformance/suite`.

## Resolved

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
