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

### What counts as a JSON integer

- Section: SPEC.md §9.1, §4.1.10
- Found by: lib/go, JSON body parser (F9.1)
- Question: §9.1 rejects "a member of the wrong type", and §4.1.10 types `protocol`,
  `max_envelope_size`, and `pow_bits` as integers. JSON has only numbers. SPEC.md does not say
  whether `22.0`, `2.2e1`, `-0`, or a number above 2^53 is an integer. It also does not say what a
  receiver does with a string that is not valid Unicode: invalid UTF-8, or a `\u` escape of a lone
  surrogate (RFC 8259 §8.2 leaves both open).
- Options: (a) an integer is a number without a sign, fraction, or exponent, at most 2^53 - 1, and a
  body that is not valid Unicode is malformed. (b) any number with an integral value. (c) leave it to
  each implementation.
- Blocks: nothing. lib/go does (a), rejects nesting deeper than 64, and the unit tests pin it. Shared
  vectors for JSON bodies wait on the answer.

### Members and consistency of an identity answer

- Section: SPEC.md §9.5.2
- Found by: lib/go, identity answer parser (F9.1)
- Question: the example lists `address`, `identity_key`, `recovery_key`, `endorsement`,
  `replacements`, and `instance`. SPEC.md does not say which are required, whether a client checks
  that `address` is the address it asked for, or that `instance.host` is the host of that address,
  or what it reports when they differ.
- Options: (a) all six are required. `address` must be the address asked for, and `instance.host`
  its host, or the answer is malformed (the client treats it like no answer). (b) only the keys and
  the endorsement are required.
- Blocks: nothing. lib/go does (a): `ParseIdentity` takes the address asked for and returns
  `address_mismatch` otherwise.

### Which Instance Descriptor values a receiver refuses

- Section: SPEC.md §4.1.10, §12.4, §13.1
- Found by: lib/go, Instance Descriptor parser (F9.1)
- Question: SPEC.md does not say what a client or an instance does with a descriptor whose
  `protocol` is not 1, whose `registration` or `federation` is not one of the listed values, or
  whose `max_envelope_size` or `pow_bits` is outside the ranges of §12.4 and §13.1. §13.1 also says
  that `pow_bits` is between 16 and 28, and then that a client MAY refuse an instance whose
  `pow_bits` is above 28, which implies that it may also accept one.
- Options: (a) the descriptor is malformed, so a lookup that carries it fails (§10.4 step 8 answers
  `502 identity_unavailable`). (b) only `protocol` and the enumerations are checked, and the ranges
  are the client's choice.
- Blocks: nothing. lib/go does (a) for all of them.

### A pinned fingerprint that starts more than one statement

- Section: SPEC.md §8.4
- Found by: lib/go, identity replacement chain (F9.2)
- Question: "the statement whose `old_fingerprint` is the pinned fingerprint" assumes there is one.
  An instance can publish two statements that name it (for example `A to B` and `A to C`, both
  signed by A's recovery key). Rule 4 catches a fingerprint that appears twice in the chain, but
  only after a start is chosen.
- Options: (a) more than one such statement, or none, means there is no valid chain. (b) start at
  the last one. (c) try each start.
- Blocks: nothing. lib/go does (a), as the review asked, and identity_change.json has the vectors
  `pinned_twice` and `pinned_not_found`.

### An identity key that is replaced twice

- Section: SPEC.md §8.4, §14.2
- Found by: lib/go, identity replacement chain (F9.2)
- Question: a valid chain can introduce an identity key that was replaced before, with another
  recovery key: (K1, R1) to (K2, R2) to (K1, R3). Its fingerprints differ, so rule 4 holds. §8.4
  adds "the replaced identity keys to `replaced_keys`", and §14.2 forbids a key that appears twice
  in `replaced_keys`. The current identity key can also be in `replaced_keys`.
- Options: (a) a key already in `replaced_keys` is not added again. (b) rule 4 compares identity
  keys, not fingerprints. (c) allow repeats in §14.2.
- Blocks: nothing. lib/go does (a).

### Self-monitoring and the recovery key

- Section: SPEC.md §7.7
- Found by: lib/go, self-monitoring (F9.5)
- Question: §7.7 names "an identity key that is not the client's own". A published recovery key
  that is not the client's own is as dangerous: contacts would pin it, and its holder can replace
  the identity. SPEC.md does not say whether the client alerts on it.
- Options: (a) alert on either key of the identity (Section 4.1.2). (b) only the identity key.
- Blocks: nothing. lib/go does (a) and reports which key differs.

### Which slot a mail to oneself opens

- Section: SPEC.md §8.2 step 3, step 6
- Found by: lib/go, mail verification (F9.3)
- Question: a mail from a client's own address to itself is both received and sent. Step 6 says
  `recipient_slot` for received mail and `sender_slot` for sent mail.
- Options: (a) the recipient slot. (b) either.
- Blocks: nothing. lib/go opens the recipient slot. Both slots hold the same content key.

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
