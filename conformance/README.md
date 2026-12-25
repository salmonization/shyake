# Conformance

Test vectors for the `Object Conformance` profile of [SPEC.md](../SPEC.md) §19.1, and for the
verification part of the `Client Conformance` profile (§19.2). Every library passes them. A vector
changes only when SPEC.md changes.

The instance and federation profiles (§19.3, §19.4) are black-box suites in `suite/`.
`reserved_addresses.json` is the exception: it is the shared vector file of §19.3 for reserved
addresses, and every instance implementation checks its own rule against it.

## Files

All vectors are in `vectors/`, one JSON file per topic.

| File | SPEC.md | What it covers |
|---|---|---|
| `keys.json` | §3.5, §5.8 | Named test keys, from seeds. Other files refer to them by name |
| `primitives.json` | §3.5, §5.1 | ML-KEM-1024 and ML-DSA-87 spot checks from NIST ACVP |
| `address.json` | §4.1.1 | Canonical, non-canonical, and invalid addresses and hosts |
| `text_form.json` | §6.2 | base64url without padding, lowercase hex |
| `padme.json` | §6.5, §6.6 | Padmé around each bucket edge, the envelope length rule |
| `sealed_content.json` | §6.6 | Sealed Content plaintext, recipient lists, attachments, and padding included |
| `key_slot.json` | §5.4 | Key slots with fixed encapsulation randomness, and their intermediates |
| `content_encryption.json` | §5.5 | Content encryption |
| `envelope.json` | §5.4 to §5.7, §6.5 | Complete envelopes and Mail IDs, and the failures of §8.2 steps 1, 5, 6, 7 |
| `endorsement.json` | §6.4, §7.2 | Key Endorsements, key IDs, the validity window |
| `burn.json` | §6.7 | Burn Statements |
| `replacement.json` | §6.8 | Identity Replacement Statements |
| `export.json` | §14 | Account exports: container, payload with its ordering rules, and the import checks of §14.3 steps 2 to 4 |
| `fingerprint.json` | §5.7, §8.5, §8.6 | Fingerprints, the display form, verification URIs |
| `recovery_phrase.json` | §6.9 | Recovery phrases both ways, bad checksums, unknown words |
| `randomart.json` | Appendix A | Randomart cells |
| `request.json` | §9.1, §9.3 | Request signing bytes, signatures, the four methods, and the target grammar |
| `notify.json` | §9.6 | Notification channel logins: signing bytes and signatures |
| `link.json` | §8.7, §9.5.12 | Links to OpenPGP keys: the text, the identity key signature, checks 1 to 4 of a client, the checks of an instance, and a GnuPG key and signature for check 5 |
| `pow.json` | §13.1 | Proof-of-work hashes, checks, challenges, nonce text form |
| `json_bodies.json` | §4.1.10, §9.1, §9.5.2, §9.5.12 | JSON bodies: the Instance Descriptor, `notify` included, the identity answer, `links` included, and the body of `PUT accounts/<address>/links` |
| `identity_change.json` | §8.4 | Client Conformance: following Identity Replacement Statements from a pinned contact |
| `mail_verification.json` | §8.2, §17.1 | Client Conformance: verifying a received or sent mail, step by step |
| `file_parts.json` | §6.6 | Client Conformance: splitting a file into parts, and joining parts into a file |
| `reply_all.json` | §6.6 | Client Conformance: the `to` and `cc` of an answer to every recipient |
| `reserved_addresses.json` | §10.5 | Instance Conformance: which IPv4 and IPv6 addresses an instance refuses to connect to |

## Format

Each file is one JSON object:

```json
{
  "topic": "endorsement",
  "spec": "SPEC.md §4.1.3, §6.4, §7.2",
  "description": "What the vectors in this file mean, and how to check them.",
  "source": "Where the expected values come from.",
  "valid": [ ... ],
  "invalid_decode": [ ... ]
}
```

- After the four header fields come one or more lists of vectors. The `description` of each file
  says what each list means. Lists named `valid` hold inputs and the outputs they give. Lists named
  `invalid...` hold inputs that an implementation MUST reject.
- Every vector has a `name`, unique within its list, and a one-line `description`.
- Binary data is lowercase hex. Text is a JSON string. Integers are JSON numbers. Every integer in
  these files is below 2^53, so any JSON parser reads it exactly.
- A key is named, as in `"identity": "salmon_identity"`. Look the name up in `keys.json`, which
  gives its seed, public key, and secret key.
- Field names follow SPEC.md: `not_before`, `kem_key_id`, `created_at`.
- Content (`content`) has `content_type`, `message_id` in hex, `to` and `cc` (lists of addresses),
  `subject`, `in_reply_to` (a `message_id` in hex, or `null`), `body`, and `attachments`. An
  attachment has `name`, `media_type`, `part`, and `data` in hex. `part` is `null` for a whole
  file, or has `file_id` and `file_hash` in hex, and `index`, `count`, and `file_size`.

### Invalid vectors and `reason`

Most invalid vectors carry a `reason`. It names the rule that the input breaks, so that a test can
check that the input fails for the intended reason and not by accident. Checking the reason is
OPTIONAL. Rejecting the input is REQUIRED.

Decoding failures (SPEC.md §6.1 and the rules of each object):

| Reason | Rule |
|---|---|
| `trailing_bytes` | Bytes left over after the last field |
| `truncated` | A field or a length runs past the end of the input |
| `bad_magic` | Unknown magic number |
| `bad_version` | Unknown version |
| `bad_optional_tag` | An `optional` tag other than 0 or 1 |
| `noncanonical_address` | An `address` that is not canonical |
| `not_printable_ascii` | An `ascii8` with a byte outside 0x21 to 0x7E |
| `invalid_utf8` | A `text16` or `text32` that is not valid UTF-8 |
| `nul_byte` | A `text16` or `text32` with a NUL byte |
| `content_type` | A content type other than `text/plain` and `application/json` |
| `subject_control_character` | A subject with U+0000 to U+001F or U+007F |
| `subject_too_long` | A subject longer than 256 bytes |
| `padding_not_zero` | Sealed Content padding that is not all zero |
| `padding_length` | Sealed Content whose length is not `padme(max(L, 1024))` |
| `sealed_content_length` | An envelope whose `sealed_content` breaks the rule of §6.5 |
| `not_after_before_not_before` | A Key Endorsement whose `not_after` is not greater than `not_before` |
| `kem_key_check` | A Key Endorsement whose `kem_key` fails the FIPS 203 encapsulation key check (§6.4) |
| `contact_state` | A contact state other than 1 and 2 |
| `scrypt_cost` | An export `log2_n` outside 15 to 20 |
| `kem_keys_empty` | An export payload without an encryption key (§14.2) |
| `kem_keys_order` | `kem_keys` not in strictly decreasing order of `not_before` (§14.2) |
| `contacts_order` | `contacts` not in strictly increasing order of `address`, a repeated address included (§14.2) |
| `replaced_key_repeated` | A key that appears twice in a contact's `replaced_keys` (§14.2) |
| `list_too_long` | More than 64 `replaced_keys` or `statements` (§14.2), more than 64 `attachments`, or more than 64 addresses in `to` and `cc` together (§6.6) |
| `recipient_repeated` | An address that appears twice in `to` and `cc`, in one list or across both (§6.6) |
| `link_text` | A link text that is not exactly the four lines of §8.7 |
| `attachment_name` | An attachment `name` that is empty, longer than 255 bytes, `.` or `..`, or has a control character, `/`, or `\` (§6.6). A NUL byte or invalid UTF-8 is `nul_byte` or `invalid_utf8`, the `text16` rules |
| `media_type` | An attachment `media_type` that is printable ASCII but does not match `media-type` (§6.6) |
| `attachment_part` | A `part` whose `count` is below 2 or whose `index` is not below `count` (§6.6) |
| `unknown_word`, `bad_checksum`, `word_count` | Recovery phrase errors |
| `json_syntax` | A body that is not JSON (RFC 8259), is not valid UTF-8, or has a string with an escaped unpaired surrogate. The last two hold for the whole body, member names and unknown members included (§9.1) |
| `json_type` | A member of the wrong type, including an integer that is not digits only or is above 2^53 − 1 (§9.1). A number in an unknown member is checked only against the grammar of RFC 8259 |
| `json_duplicate_name` | A member name that appears twice in one object, compared after escapes (§9.1) |
| `json_missing_member` | A REQUIRED member is missing. Names are case-sensitive |
| `descriptor_value` | An Instance Descriptor value outside the rules of §4.1.10 |
| `address_mismatch` | An identity answer for another address than the one asked for, or whose `instance.host` is not that address's host (§9.5.2) |
| `length` | A binary value of the wrong length |
| `text_form` | A base64url or hex text that is not the one text form of SPEC.md §6.2: padding, a character outside the alphabet, unused bits that are not zero, uppercase hex, or hex of the wrong length |
| `verification_uri` | A verification URI without the scheme `shyake:` or without `?fp=` (§8.6). Its address and its hex give `noncanonical_address` and `text_form` |

Every invalid vector breaks exactly one rule, so an implementation that checks the rules in another
order still gets the same reason.

The invalid vectors of `text_form.json`, `nonce_text_invalid` of `pow.json`, and
`verification_uri_invalid` of `fingerprint.json` carry a `reason` too. The address of a
verification URI is the text between `shyake:` and the first `?fp=`, and its hex is the rest, so a
`?` in the address gives `noncanonical_address` and anything after the hex gives `text_form`.

Other failures:

| Reason | Meaning |
|---|---|
| `signature_invalid` | The signature does not verify (SPEC.md §17.1) |
| `validity_too_long` | An endorsement period longer than `max_validity` (§7.2) |
| `slot_unopenable` | The key slot does not open, or the key does not match it (§17.1) |
| `content_malformed` | The content does not decrypt or does not decode (§17.1) |
| `decrypt_failed` | An export does not decrypt: wrong passphrase or changed container |
| `empty_passphrase` | An export passphrase that is empty |
| `key_mismatch` | Import: a secret key does not belong to its public key, or is not in its canonical FIPS encoding. For ML-DSA-87 this includes a `tr` or `t0` that `rho`, `s1`, and `s2` do not give, and a coefficient of `s1` or `s2` outside [−2, 2] (§14.3 step 2) |
| `chain_invalid` | Import: a statement for another address, a statement that does not name the fingerprint the one before it introduced, a repeated fingerprint or `new_identity_key`, or a last statement that does not introduce `identity_key` and `recovery_key` (§14.3 step 4, §8.4) |

### JSON bodies

`json_bodies.json` belongs to Object Conformance: it tests a parser, not a client's decisions. A
body is given as `body`, a JSON string, or as `body_hex` when the bytes are not valid UTF-8. Each
vector has one of the two.

`implementation` has at most 128 bytes, counted in UTF-8 after the JSON escapes are decoded. The
`implementation_*` vectors of `descriptor_valid` hold 128 bytes, in ASCII and with the 3-byte
character `€`. Those of `descriptor_invalid` hold 129 bytes, and so does
`instance_implementation_129_bytes` in an identity answer. They fail with `descriptor_value`. The
`implementation_escaped_*` vectors write the value with `\u` escapes, surrogate pairs included:
`implementation_escaped_128` takes 254 bytes in the body and 128 once decoded.

| List | Meaning |
|---|---|
| `descriptor_valid` | The body of `GET instance` parses to `descriptor`. `implementation` is `null` when the body has none |
| `descriptor_invalid` | The body does not parse, for `reason` |
| `identity_valid` | The body of `GET accounts/<asked_address>` parses to `identity`: keys by name, `endorsement` and `replacements` as decoded bytes |
| `identity_invalid` | The body does not parse, for `reason` |
| `links_request_valid` | The body of `PUT accounts/<address>/links` parses to `links`, each a link as `link.json` has it |
| `links_request_invalid` | The instance answers `400` with the error code `answer`, for `reason`, before it checks the links themselves |

In `links_request_invalid`, a body that breaks §9.1 answers `bad_request`, a key of the wrong
length and a base64url value with padding included. More than 4 links answers `malformed_object`,
as §9.5.12 says. The checks of the links themselves, after §9.3, are the `store_*` lists of
`link.json`. `largest` is the largest valid body: 4 links, each with an `openpgp_signature` of
8192 bytes. Its description gives its size, within the 131072 bytes of §9.1. The count of links is
checked before the members of each link, so 5 links where one also breaks §9.1 answer
`malformed_object` too (`links_5_bad_entry`).

### Client Conformance files

`identity_change.json` and `mail_verification.json` test what a client decides, not an encoding. A
contact (`contact`, `sender_contact`, `contact_after`) has `address`, `identity_key`,
`recovery_key`, `replaced_keys` (oldest first), and `state` (`tofu` or `verified`), with keys named
from `keys.json`. A fetched identity (`fetched`) has `identity_key`, `recovery_key`, and
`replacements`, the encoded statements oldest first, as `GET accounts/<address>` returns them.
`identity_change.json` also has `extra_keys`: ML-DSA-87 public keys with their seeds, which fill a
contact's `replaced_keys` up to the limit of rule 6. They have no secret key.

`identity_change.json`:

| List | Meaning |
|---|---|
| `valid` | The client follows `fetched` from `contact` (§8.4) and stores `contact_after` |
| `invalid` | The client reports `code` (`identity_changed`) and keeps `contact`. `reason` names the failed rule: `chain_invalid` (rules 1, 3 to 6, and the start of the chain), `signature_invalid` (rules 2 and 3), or `list_too_long` |

`mail_verification.json`. Each vector gives `envelope`, `asked_mail_id` (or `null`),
`own_address`, `own_kem_keys` (current and retired), `sender_contact` (the client's own identity
for sent mail), and `fetched`: the sender's identity if the client fetched it in step 4, or `null`.

| List | Meaning |
|---|---|
| `valid` | The mail verifies. `sent` says whether it opens the sender slot. The decrypted content is `content`, and the contact to store is `contact_after` |
| `signed_by_replaced_key` | The signature verifies only with a key in `replaced_keys`. The client reports `code` and MAY show `content` with that mark |
| `invalid` | The client reports `code`, a code of §17.1, and shows nothing of the mail |

Both files keep to one broken rule per invalid vector, as above.

### File parts

`file_parts.json` tests the client rules of §6.6 for a file in several mails. Parts are
attachments, as in `content`. `file_id` is fixed in `split`, where a client draws it at random.

| List | Meaning |
|---|---|
| `split` | `file` in parts of at most `part_size` bytes of data, with `file_id`, gives `parts`. A file that fits in one part is one attachment with `part` `null` |
| `join_valid` | `parts`, of one sender and one `file_id`, in the order given, join to `file`. Two parts with the same `index` and the same `data` count as one |
| `join_invalid` | The client MUST NOT offer a file from `parts`, for `reason` |

| Reason | Rule |
|---|---|
| `part_missing` | An index from 0 to `count` − 1 has no part |
| `parts_disagree` | Two parts differ in `name`, `media_type`, `file_id`, `count`, `file_size`, or `file_hash`, or have the same `index` and different `data` |
| `file_size` | The joined data is not `file_size` bytes |
| `file_hash` | The joined data does not have the SHA-256 `file_hash` |

### Links to OpenPGP keys

`link.json` tests the rules of §8.7 and §9.5.12. A link has `text`, `identity_key` and
`recovery_key` (names from `keys.json`), and `signature` and `openpgp_signature` in hex. A fetched
identity is `identity_key`, `recovery_key`, and its `replacements` in hex, oldest first.

| List | Meaning |
|---|---|
| `text_valid` | `address`, `fingerprint`, and `openpgp` encode to `text`, and `text` decodes to them |
| `text_invalid` | A strict decoder rejects `text`. `reason` is `link_text` |
| `check_valid` | Checks 1 to 4 of §8.7 pass for `link`, a link of the identity `fetched` of `account` |
| `check_invalid` | A client ignores `link`, for `reason`, and keeps the rest of the answer |
| `store_valid` | The checks of §9.5.12 pass for `link`, and the instance of `account` stores it. `account_identity` is the account's identity and statements |
| `store_invalid` | The instance answers `400 malformed_object`, for `reason` |
| `openpgp` | A GnuPG key and its detached signature over `text`, for check 5 in clients |

| Reason | Rule |
|---|---|
| `link_text` | Check 1: the text does not have exactly the form of §8.7 |
| `address_mismatch` | Check 1: the text's `address` is not the account's |
| `fingerprint_mismatch` | Check 2: `identity_key` and `recovery_key` do not give the text's `fingerprint` |
| `signature_invalid` | Check 3: `signature` does not verify with `identity_key` and the context `shyake/v1/link` |
| `chain_invalid` | Check 4: the fingerprint is not the fetched identity's, and the statements do not lead from it to the fetched identity |
| `not_account_identity` | §9.5.12 check 2: the fingerprint is neither the account's current one nor the `old_fingerprint` of one of its statements |
| `openpgp_signature_length` | §9.5.12 check 3: `openpgp_signature` has no bytes, or more than 8192 |

The instance checks of `store_invalid` that repeat checks 1 to 3 use their reasons.

### Reply to every recipient

`reply_all.json` tests the rule of §6.6 for answering every recipient. `sender` sent a message
with `content_to` and `content_cc`, and `self` received it. The answer has `to` and `cc`. The
order of the addresses within a list is not part of the rule, so compare each list as a set.

The answer can name more than 64 addresses, as `over_64` does. §6.6 lets the user choose which to
leave out, so the rule gives every address, and the content does not encode until the user has
left some out (`recipients_65` of `sealed_content.json`).

### Reserved addresses

`reserved_addresses.json` belongs to Instance Conformance (§19.3): it is the shared vector file
that §19.3 names for the outbound rule of §10.5. Every instance implementation, in any language,
checks its reserved address rule against it. Its one list, `addresses`, has no `name` field: each
`address` is unique and serves as the name.

| Field | Meaning |
|---|---|
| `address` | An IPv4 or IPv6 address in its canonical text form, RFC 5952 for IPv6 |
| `reserved` | Whether §10.5 reserves it |
| `block` | The block of the §10.5 table that holds it, `outside 2000::/3` for an IPv6 address outside `2000::/3`, or `""` when `reserved` is `false` |

An IPv4-mapped address (`::ffff:0:0/96`) gets the block of the IPv4 address it holds. Every block
of the table has its first, middle, and last address, and the addresses just before and just after
it. The other vectors cover the edges of `2000::/3`, NAT64, unique local, link-local, multicast,
loopback, unspecified, `5f00::/16`, IPv4-mapped and IPv4-compatible addresses, and public
addresses. The expected values are written by hand from the table, not computed by an
implementation.

### Size

`export.json` is the largest file, because every export holds full ML-DSA and ML-KEM keys. Each
invalid export vector uses the smallest payload that breaks only its one rule: one encryption key,
and no contacts or statements unless the rule needs them. The two limit vectors, 65 replaced keys
and 65 statements, cannot be smaller: every entry has to decode, and a statement is about 9.9 KB.
`identity_change.json` has the same kind of vector: 65 statements that each decode.

## Fixed Randomness

Every vector is reproducible:

- Keys come from seeds: `ML-DSA-87.KeyGen_internal(seed)` with a 32-byte seed, and
  `ML-KEM-1024.KeyGen_internal(d, z)` with `seed = d ‖ z`, 64 bytes. Two keys of `export.json` do
  not: `identity_secret_s1_range` and `identity_secret_s2_range` take `salmon_identity` and write
  the first coefficient of `s1` or of `s2` as the 3-bit field 5, which is −3. The public key, `tr`,
  and `t0` are recomputed from `rho`, `s1`, and `s2` (FIPS 204, Algorithm 6), and the endorsement
  is signed with that key, so only the range check of §14.3 step 2 fails.
- Encapsulation uses `ML-KEM-1024.Encaps_internal(ek, m)`. The vectors give `m`
  (`encaps_m`, `recipient_encaps_m`, `sender_encaps_m`).
- Signatures are deterministic ML-DSA-87: the hedged variant with `rnd` set to 32 zero bytes
  (FIPS 204 Algorithm 2), pure, with the context string of SPEC.md §5.3.
- Content keys, salts, and nonces are given in each vector.

SPEC.md §19.1 says this plainly: implementations need test-only access to deterministic key
generation, encapsulation, and signing for these vectors, and production code MUST NOT use it.

## Sources

Where an independent reference exists, the expected values come from it and not from the
generator:

- `primitives.json`: NIST ACVP-Server `gen-val/json-files`, commit
  `975de31eb83d87039ec88934fdc47d8c312b892d`. The ML-KEM-1024 key generation and encapsulation
  tests, the FIPS 203 key checks, ML-DSA-87 key generation, and deterministic ML-DSA-87 signing
  with a context (external interface, pure).
- `recovery_phrase.json`: the `bip39_*` vectors are every entry with 256 bits of entropy in the
  BIP-39 reference vectors (`trezor/python-mnemonic`, commit
  `b57a5ad77a981e743f4167ab2f7927a55c1e82a8`). The word list is `bitcoin/bips`
  `bip-0039/english.txt`, SHA-256 `2f5eed53a4727b4bf8880d8f3f199efc90e58503646d9ff8eff3a2ed3b24dbda`.
- `randomart.json`: the `openssh_*` vectors were captured from OpenSSH 9.6p1
  (`ssh-keygen -lv -E sha256`). The input is the decoded SHA256 fingerprint of the key, and the
  rows are the cells OpenSSH drew. They include a cell at the cap of 14 visits and walks that end
  on the start cell.
- `padme.json`: computed by hand from the definition. Each description shows `E`, `S`, and `z`.
- `fingerprint.json`: the `display` vectors are computed by hand.
- Everything else is made by the generator in `lib/go` from the fixed inputs in each vector. The
  non-post-quantum parts of those vectors (layouts, identifiers, HKDF, ChaCha20-Poly1305, scrypt,
  Padmé, phrases, randomart, request bytes, notification login bytes, recipient lists,
  attachments, file parts, answers to every recipient, proofs of work) were also checked by an
  independent implementation written from SPEC.md, using the intermediate values that the vectors
  include (`shared_secret`, `wrapping_key`, `header`, `plaintext`, `key`).
- `keys.json`, `sealed_content.json`, `content_encryption.json`, `envelope.json`,
  `mail_verification.json`, `burn.json`, `pow.json`, `file_parts.json`, `reply_all.json`,
  `link.json`, and the links and `links_request` lists of `json_bodies.json` were checked again by
  a second implementation written from SPEC.md, post-quantum parts included: ML-DSA-87 and
  ML-KEM-1024 from dilithium-py 1.5.1 and kyber-py 1.2.0, and GnuPG 2.4.4 for the OpenPGP
  signature.
- The invalid attachment and recipient vectors of `sealed_content.json` are assembled byte by byte
  in the generator, not encoded by lib/go, which refuses to encode them.
- `message_id` is fixed in every vector, where a client draws it at random.
- `link.json` `openpgp`: made once with GnuPG 2.4.4, and kept in `lib/go/shyake/testdata/openpgp`.
  The key is version 4 Ed25519, made with `gpg --faked-system-time 20251128T030000
  --quick-gen-key 'salmon (Shyake conformance test key) <salmon@eee.coffee>' ed25519 sign never`
  and no passphrase. The signature is `gpg --faked-system-time 20251128T032000 --digest-algo
  SHA256 --detach-sign` over the text of `check_valid` `current`. It was made again with the same
  key, after `gpg --import` of `secret_key`, when the first line of the text became
  `SHYAKE IDENTITY LINK`. The generator checks that the text it makes is the text GnuPG signed,
  byte for byte. `public_key` and `secret_key` are
  `gpg --export` and `gpg --export-secret-keys`, as OpenPGP packets without ASCII armor. The secret
  key is a test key: it signs nothing else. The independent implementation verified the signature
  with its own Ed25519 code, from RFC 9580.

## Regenerating

The generator is test code in `lib/go/shyake` (`vectors_gen_test.go`), so its deterministic
signing never reaches a production build.

```bash
cd lib/go
go test ./shyake -run TestVectorsUpToDate            # check that the files are current
go test ./shyake -run TestVectorsUpToDate -update    # rewrite them
```

Regenerate only when SPEC.md changes, and review the diff.
