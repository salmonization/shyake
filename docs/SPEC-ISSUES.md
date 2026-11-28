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

### The method rule of a signed request

- Section: SPEC.md §9.3
- Found by: lib/go, request signing (review item F4)
- Question: `method` is an `ascii8`, "for example `POST`". The section does not say that a method
  is uppercase ASCII letters, or that a signer or verifier MUST reject any other method. lib/go now
  refuses to build signing bytes for `get`, `M-SEARCH`, or an empty method, as the review asked.
  That rule is not in SPEC.md, so another implementation can sign what lib/go refuses.
- Options: (a) add "`method` is one or more uppercase ASCII letters" to §9.3, and say that an
  instance answers `400 bad_request` otherwise. (b) list the methods of §9.5 as the only valid
  values. (c) keep `ascii8` and drop the rule from lib/go.
- Blocks: request.json `invalid_encode` vectors `method_lowercase`, `method_hyphen`, and
  `method_empty`. They follow the review, not SPEC.md, until this is decided.

### The exact path grammar of §9.1

- Section: SPEC.md §9.1, §9.3
- Found by: lib/go, request signing (review item F4)
- Question: §9.1 lists the characters of a path, and "query strings add `?`, `=`, and `&`". It does
  not say whether `?` may appear more than once, whether `=` and `&` are allowed before the first
  `?`, whether the path may be empty, or what an instance answers to a path that breaks the rule.
  §9.3 types `path` as `text16`, which allows much more. lib/go allows `?` anywhere, allows `=`
  and `&` only after the first `?`, rejects a leading `/`, and accepts an empty path.
- Options: (a) give the path an ABNF in §9.1 (for example `path = *pchar [ "?" query ]`, with
  `query = *( pchar / "=" / "&" )`, without a second `?`), and change the `path` type in §9.3 to
  match. (b) keep the character list and say that a second `?` is part of the query.
- Blocks: request.json vectors for a second `?` and for an empty path. lib/go has neither.

### Non-canonical secret keys in an export: decoding or import failure

- Section: SPEC.md §14.2, §14.3 step 2
- Found by: lib/go, ML-KEM key parsing (review item F1)
- Question: `kem_secret` is a FIPS 203 decapsulation key. Written with a coefficient of q or more,
  it decodes mod q to the same key, so the payload has a second encoding of the same value, which
  §6.1 forbids. The same holds for an `identity_secret` whose packed fields are not canonical.
  SPEC.md does not say whether the payload decoder rejects this (`malformed_object` style, step 1)
  or the key check of step 2 does. Both reject the whole export, so the outcome is the same. Only
  the failure reported differs.
- Options: (a) step 1: a payload decoder parses both secret keys and requires their canonical
  encoding. (b) step 2: "belongs to" includes the canonical encoding.
- Blocks: nothing. lib/go rejects in step 2, and the export.json vector `kem_secret_noncanonical`
  is in `invalid_import` with reason `key_mismatch`.

## Resolved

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
