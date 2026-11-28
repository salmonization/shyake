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

### Import rejects encryption keys endorsed before an identity replacement

- Section: SPEC.md §14.3 step 3, with §7.3 and §7.5
- Found by: lib/go, export import checks
- Question: Step 3 verifies every endorsement in `kem_keys` with `identity_key`. After an identity
  replacement, the client still holds the retired encryption keys until §7.3 lets it delete them,
  and §7.5 says mail sent to them stays readable. Those keys were endorsed by the old identity key.
  An export made in that period fails step 3, so the account cannot move to another client
  without losing mail.
- Options: (a) verify an endorsement with `identity_key` or with any `new_identity_key` of
  `statements`, and accept without verification the keys endorsed before the first statement,
  whose identity key is not in the export. (b) add the earlier identity keys to the payload. (c)
  require the client to finish §7.3 processing before it exports after a replacement. (d) keep the
  rule and document that the retired keys are lost.
- Blocks: export of an account between an identity replacement and the deletion of its last retired
  key. lib/go follows the rule as written. No vector covers this case yet.

### What import checks on the statements in an export

- Section: SPEC.md §14.3 step 4, §14.2
- Found by: lib/go, export import checks
- Question: Step 4 checks only that the fingerprints chain and that the last statement introduces
  `identity_key` and `recovery_key`. It does not say whether import also checks that each
  statement's `address` is the export's `address`, that each statement after the first verifies
  with the `new_recovery_key` of the one before it (§8.4 rule 3), that no fingerprint repeats (§8.4
  rule 4), or that there are at most 64 statements (§8.4). `list16` allows 65535.
- Options: (a) apply the §8.4 chain rules from the first statement on. The first statement's
  signature cannot be checked, because the old recovery key is not in the export. (b) keep step 4
  as written.
- Blocks: nothing in lib/go. It implements step 4 as written. Vectors for the extra checks wait on
  the answer.

### Order and duplicates in export lists

- Section: SPEC.md §14.2
- Found by: lib/go, export payload decoder
- Question: `kem_keys` is "newest first", `statements` and `replaced_keys` are "oldest first". The
  section does not say what "newest" orders by (`not_before`, presumably), whether a decoder MUST
  reject a list in another order, or whether it MUST reject two entries for the same key or two
  contacts with the same address. It also does not say whether `kem_keys` may be empty. If one
  implementation rejects what another writes, an export does not move between them.
- Options: (a) make order and uniqueness decoding rules, so that each payload has one valid
  encoding, as §6.1 asks of objects. (b) say that importers MUST NOT depend on the order and MUST
  reject duplicates. (c) say that order is a recommendation only.
- Blocks: nothing in lib/go. Its decoder checks neither order nor duplicates. No vector covers them.

### Non-zero trailing bits in base64url

- Section: SPEC.md §6.2
- Found by: lib/go, text form decoder
- Question: §6.2 lists padding and characters outside the alphabet as errors. A base64url string
  whose last character carries unused bits that are not zero (`AB` instead of `AA`) decodes to the
  same bytes as the canonical string in many decoders. The section does not say whether a decoder
  MUST reject it. Objects are hashed and signed in binary, so this does not change a Mail ID, but
  it gives one value two text forms.
- Options: (a) require rejection, as RFC 4648 Section 3.5 allows. (b) allow both.
- Blocks: nothing. lib/go rejects such strings. No vector covers them until this is decided.

### FIPS 203 key check on an endorsed encryption key

- Section: SPEC.md §6.4, §9.5.4, §8.3
- Found by: lib/go, key slot construction
- Question: FIPS 203 §7.2 requires the modulus check on an encapsulation key before
  encapsulation. A key that fails it can still be endorsed and signed correctly, so it decodes and
  verifies as an endorsement. The spec does not say whether the endorsement decoder or the
  instance (§9.5.4) MUST reject such a key, or only the sender, at §8.3. The failure code for the
  sender is also not named (`endorsement_invalid` fits).
- Options: (a) make the check part of decoding a Key Endorsement (`malformed_object` at the
  instance). (b) leave it to the sender, as `endorsement_invalid` before sending.
- Blocks: nothing in lib/go. It runs the check only when it builds a key slot, which then fails.
  primitives.json has FIPS 203 key check vectors, and endorsement.json has none for this case.

## Resolved

None yet.
