# Shyake System Specification

- Status: Draft
- Version: 1
- Updated: 2026-12-25

Purpose: Define a post-quantum, end-to-end encrypted mail system: a network of federated instances
and the clients that use it. Any client and any instance can be implemented independently from this
document.

## Normative Language

The key words `MUST`, `MUST NOT`, `REQUIRED`, `SHALL`, `SHALL NOT`, `SHOULD`, `SHOULD NOT`,
`RECOMMENDED`, `NOT RECOMMENDED`, `MAY`, and `OPTIONAL` in this document are to be interpreted as
described in BCP 14 (RFC 2119, RFC 8174) when, and only when, they appear in all capitals, as shown
here.

`Implementation-defined` means the behavior is part of the implementation contract, but this
specification does not prescribe one universal policy. Implementations MUST document the selected
behavior.

`Client` means software that holds a user's secret keys and acts for that user. The user can be a
person or an automated agent. `Instance` means a server that hosts accounts and stores and relays
mail. `Operator` means the person or organization that runs an instance. `Account` means one
address on one instance and the keys registered for it.

`Mail` means one signed, encrypted message, carried in an envelope. This document uses it as a
countable noun: a mail, two mails.

## 1. Problem Statement

Shyake is a mail system. A user writes to another user by address, the way they would with email,
but every instance between them handles only ciphertext. The recipient's client, not any server,
decides whether a mail is authentic.

The system solves five problems:

- It keeps the subject, the body, the recipient lists, and the reply relation of every mail secret
  from every instance, including the instances of the sender and the recipient.
- It lets the recipient verify who sent a mail and that nobody changed it, without trusting any
  instance.
- It is post-quantum throughout. Key encapsulation and signatures both use post-quantum algorithms,
  so ciphertext collected today stays protected and signatures stay unforgeable against a future
  quantum adversary.
- It lets anyone run an instance at almost no cost, as a serverless worker or as a single binary.
  Open public instances and private self-hosted instances form one network.
- It limits the damage of a stolen key. Encryption keys rotate on their own and old secret keys are
  deleted, so a key stolen today does not open mail from earlier periods. A stolen identity key can
  be replaced with an offline recovery key.

Important boundary:

- This document specifies what every client and every instance MUST do to interoperate and to stay
  secure.
- Commands, user interface, configuration, and local storage layout are not part of this
  specification. Each client defines its own.
- A conforming client is conforming because it follows this document, not because it uses a
  particular library. `libshyake` is one implementation of the client side, not its definition.

## 2. Goals and Non-Goals

### 2.1 Goals

- Encrypt the subject, the body, the recipient lists, and the reply reference of every mail
  end to end.
- Let the recipient's client verify the sender's signature on every mail before it shows any
  content.
- Use post-quantum algorithms at the CNSA 2.0 level (ML-KEM-1024, ML-DSA-87) for all key
  encapsulation and all signatures.
- Provide forward secrecy per key period. Encryption keys rotate automatically, and retired secret
  keys are deleted.
- Make key rotation invisible to users. A user verifies a contact's identity once and never again
  for routine rotation.
- Let a user recover from a stolen identity key without asking every contact to verify again.
- Give every mail one content-addressed identifier that is the same on every instance and every
  client.
- Let open public instances and self-hosted instances federate on equal terms.
- Serve automated agents as well as people. Every operation can run without interaction, and an
  account can run unattended without holding its recovery key.
- Keep the system small enough to audit. Where two designs give the same security, choose the one
  with fewer parts.

### 2.2 Non-Goals

- Hiding from instances who sends mail to whom. Instances see addresses and timestamps (Section
  3.4). Users who need more metadata privacy run their own instance.
- Deniability. Every mail is signed with the sender's identity key, so a recipient can prove to a
  third party who wrote it.
- A public key directory or a key transparency log. Instances do not publish lists of their
  accounts.
- Key escrow, or any way for an operator or administrator to read mail. The system has no such
  mechanism and MUST NOT gain one.
- Per-message forward secrecy or ratcheting. The system does not assume that both parties are
  online. Mail can wait unread for weeks.
- Multi-device accounts. In this version an account is active on one device at a time.
- Guaranteed deletion of every copy. Burn removes the copies on instances but cannot remove a copy
  that a client has saved.
- Store-and-forward queues. Instances relay mail synchronously. A client that fails to send keeps
  the mail and retries.
- Interoperability with SMTP, IMAP, or OpenPGP.
- Binary attachments. A mail body is UTF-8 text in this version.
- Prescribing commands, a user interface, or local storage layout.

## 3. System Overview

### 3.1 Roles

1. `Client`
   - Generates and holds the user's secret keys. Secret keys never leave the client, except inside
     an encrypted account export (Section 14).
   - Encrypts, signs, verifies, and decrypts mail.
   - Keeps the user's contacts, pins their identities, and tracks their verification state.
   - Rotates the user's encryption keys and deletes retired secret keys.
   - Checks that its own instance publishes only keys that the client made.

2. `Instance`
   - Hosts accounts. For each account it stores the identity key, the recovery key, the current key
     endorsement, and any identity replacement statements.
   - Accepts mail from its own accounts and delivers it locally or relays it to the recipient's
     instance.
   - Accepts mail relayed from other instances for its own accounts.
   - Stores envelopes and serves them to the account that owns the mailbox.
   - Enforces its instance policy (Section 12) and abuse limits (Section 13).
   - Never holds a secret key of any user and never sees plaintext.

3. `Operator`
   - Deploys and configures an instance.
   - Chooses the instance policy: registration (`open`, `invite`, or `closed`) and federation
     (`open`, `allowlist`, or `off`).
   - Has no access to mail content. The operator sees what the instance sees (Section 3.4).

### 3.2 Abstraction Layers

Shyake is easiest to implement when kept in these layers:

1. `Primitive Layer`
   - ML-KEM-1024, ML-DSA-87, ChaCha20-Poly1305, SHA-256, HKDF-SHA-256, scrypt.
   - Domain separation labels (Section 5).

2. `Object Layer`
   - The binary encoding of key endorsements, envelopes, sealed content, statements, and account
     exports (Section 6, Section 14).
   - Pure functions: bytes in, bytes or a verified object out. No I/O.

3. `Protocol Layer`
   - The HTTP API, request authentication, delivery, federation, and burn (Sections 9 to 11).

4. `Client Behavior Layer`
   - Contacts, trust decisions, key rotation, retirement, recovery, and what a client MUST check
     before it shows content (Sections 7, 8, 15).

5. `Implementation Layer` (not specified)
   - Commands, user interface, configuration, local storage, packaging, and updates.

Design note: the object layer has no I/O so that it can be tested against the conformance vectors in
isolation and shared between clients and instances written in the same language.

### 3.3 Threat Model

The system assumes that any instance, including the user's own, can be malicious or compromised.

An instance can:

- Read the metadata listed in Section 3.4.
- Refuse, drop, or delay mail.
- Refuse to burn a mail, or keep a copy after it reports a burn.
- Serve a wrong identity for an address that the client has not pinned yet. Verification (Section
  8) detects this.

An instance cannot, against a conforming client:

- Read the subject, the body, the recipient lists, or the reply reference of a mail.
- Forge a mail from any user, or change a mail without detection.
- Substitute the identity of a pinned contact without the client raising an alert.
- Make a client encrypt to an encryption key that the recipient's identity key has not endorsed.
- Publish an encryption key for an account without that account's client detecting it (Section
  7.7).

An attacker who steals a user's identity secret key, but not the recovery phrase, can:

- Sign mail as the user and endorse encryption keys of its own choice, until the user notices.

It cannot:

- Read mail sent to encryption keys that were retired before the theft.
- Replace the user's identity or destroy the account. Both need the recovery key (Section 7).

The system does not protect against:

- A compromised client device. An attacker with the device and its passphrase has everything the
  user has, except the recovery phrase.
- Traffic analysis by a network observer beyond what TLS hides.
- Substitution on first contact when the user never verifies the contact (Section 8.1).

The system does not provide:

- Deniability. A signed mail proves its author to anyone who has the author's identity key.

### 3.4 Metadata Exposure

Each instance that stores or relays a mail sees:

- The sender address and the recipient address.
- The time it received the mail, and the creation time the sender's client put in the envelope.
- The padded size of the mail (Section 6.6), not its exact size.
- The mail ID, and therefore whether two instances hold the same mail.
- The time an account fetches or burns a mail.
- The client's network address, unless the client hides it.

An instance does not see:

- The subject, the body, the content type, the recipient lists, or the reply reference. The
  instance cannot tell whether a mail is a reply or which mail it answers.

On a public instance the operator sees this metadata for every account on that instance. When
sender and recipient share an instance, one operator sees both sides of the conversation. Even
across instances, the timing of a send and a delivery can link sender and recipient on a small
instance.

A message to several recipients is one envelope for each of them (Section 6.6). The sender's
instance receives them at about the same time and can guess that they belong together. It cannot
tell which recipients the sender named in `to` or `cc` and which got a blind copy.

### 3.5 External Dependencies

- ML-KEM-1024: FIPS 203.
- ML-DSA-87: FIPS 204, with the context string parameter and key generation from a seed.
- ChaCha20-Poly1305: RFC 8439.
- SHA-256: FIPS 180-4.
- HKDF-SHA-256: RFC 5869.
- scrypt: RFC 7914.
- The BIP-39 English word list, for the recovery phrase (Section 6.9).
- Transport: HTTPS (TLS 1.2 or later). An instance MAY serve plain HTTP only on a loopback address
  for development.

## 4. Core Domain Model

### 4.1 Entities

#### 4.1.1 Address

Names an account on an instance.

Fields:

- `local` (string)
  - REQUIRED. 4 to 32 characters from `a-z`, `0-9`, and `_`, with at least one letter.
  - Case-insensitive. The canonical form is lowercase.
- `host` (string)
  - REQUIRED. The host name of the instance, with an optional port (example: `eee.coffee`,
    `shyake-salmon.workers.dev`, `127.0.0.1:8787`).
  - Case-insensitive. The canonical form is lowercase. The port is omitted when it is 443.

Syntax of the canonical form (RFC 5234):

```abnf
address = local "@" host
local   = 4*32( lc / DIGIT / "_" )
host    = name [ ":" port ]
name    = label *( "." label )
label   = 1*63( lc / DIGIT / "-" )
port    = %x31-39 0*4DIGIT
lc      = %x61-7A
```

Rules the grammar does not express:

- The whole address is at most 255 bytes. A `host` is at most 250 bytes, the longest that fits in an
  address. This holds also where a host stands alone, as in an Instance Descriptor (Section 4.1.10)
  or a block target (Section 9.5.10).
- `local` contains at least one letter.
- A `label` does not start or end with `-`. A `name` has no trailing dot.
- `port` is 1 to 65535 and is never `443`.
- A `name` whose last label is all digits is an IPv4 address. It is valid only as four decimal
  numbers from 0 to 255 without leading zeros, inside `10.0.0.0/8`, `127.0.0.0/8`, `172.16.0.0/12`,
  or `192.168.0.0/16`. Such a host is for testing on one machine or one local network. Section 10.5
  reserves all of them, so an instance reaches one only through its development setting. IPv6
  literals are not supported.
- Internationalized domain names use their ASCII (Punycode) form.

The canonical text form is `local@host`. The system always carries the full canonical form. A
client MAY let users type only `local` for an account on their own instance, but it MUST expand it
before it builds an envelope or a request.

The instance for an address is reached at `https://<host>/_shyake/v1/`. The host can serve other
content under other paths. For example, `salmon@eee.coffee` is served at
`https://eee.coffee/_shyake/v1/` while a blog runs on the rest of `eee.coffee`.

Important boundary:

- The host in an address is the instance. There is no delegation and no lookup step.
- An instance serves exactly one host. It MUST refuse requests made to any other host name, so that
  two host names never become aliases for the same accounts.

#### 4.1.2 Identity

What other users verify and pin.

Fields:

- `identity_key` (bytes)
  - REQUIRED. ML-DSA-87 public key. Signs mail, requests, and key endorsements.
- `recovery_key` (bytes)
  - REQUIRED. ML-DSA-87 public key, derived from the recovery phrase (Section 5.8). Signs only
    identity replacement and account destruction.
- `fingerprint` (bytes)
  - Derived from both keys (Section 5.7).

An identity does not contain an address. The identity key does not change during normal use. Only
the recovery key can replace it (Section 7.5).

#### 4.1.3 Key Endorsement

An encryption public key, signed by an identity key. Senders encrypt only to endorsed keys.

Fields:

- `kem_key` (bytes)
  - REQUIRED. ML-KEM-1024 public key.
- `kem_key_id` (bytes, 8)
  - Derived: the first 8 bytes of SHA-256 over `kem_key`.
- `not_before` (integer, Unix seconds)
  - REQUIRED. When the key becomes valid.
- `not_after` (integer, Unix seconds)
  - REQUIRED. After this time senders MUST NOT encrypt to the key.
- `signature` (bytes)
  - REQUIRED. ML-DSA-87 signature by the identity key over the encoded fields above.

#### 4.1.4 Envelope

The signed, encrypted unit of mail. Instances store and relay envelopes byte for byte.

Fields:

- `version` (integer)
  - REQUIRED. `1` for this specification.
- `sender` (Address)
- `recipient` (Address)
- `created_at` (integer, Unix seconds)
  - Set by the sender's client.
- `recipient_slot` (Key Slot)
  - REQUIRED. The content key for the recipient.
- `sender_slot` (Key Slot)
  - REQUIRED. The content key for the sender, so that the sender can read their own sent mail.
- `sealed_content` (bytes)
  - REQUIRED. Sealed Content (Section 4.1.6), encrypted with the content key.
- `signature` (bytes)
  - REQUIRED. ML-DSA-87 signature by the sender's identity key over all preceding fields.

The binary layout is in Section 6.5.

#### 4.1.5 Key Slot

One copy of the content key, encapsulated to one encryption key.

Fields:

- `kem_key_id` (bytes, 8)
  - Names the endorsed key the slot is encapsulated to.
- `kem_ciphertext` (bytes)
  - ML-KEM-1024 ciphertext.
- `wrapped_key` (bytes)
  - The content key, encrypted with a key derived from the KEM shared secret (Section 5.4).

#### 4.1.6 Sealed Content

The plaintext a client encrypts as one unit. Instances never see it.

Fields:

- `content_type` (string)
  - REQUIRED. `text/plain` or `application/json` in this version.
- `message_id` (bytes)
  - REQUIRED. 16 random bytes that name the message. A message to several recipients is one
    envelope for each, and all of them carry the same `message_id` (Section 6.6).
- `to`, `cc` (lists of Address)
  - The recipients that the sender names. MAY be empty. A recipient in neither list got a blind
    copy.
- `subject` (string, UTF-8)
  - At most 256 bytes. MAY be empty.
  - MUST NOT contain control characters (U+0000 to U+001F, and U+007F).
- `in_reply_to` (Message ID or none)
  - The `message_id` of the message this one answers. None for a message that starts a thread.
- `body` (string, UTF-8)
  - MAY be empty.
- `attachments` (list)
  - Files that travel with the mail, in order. MAY be empty. Each has a name, a media type, and its
    bytes. A file too large for one mail travels as parts in several mails (Section 6.6).
- `padding` (bytes)
  - Zero bytes that round the encoded size up to a size bucket (Section 6.6).

Important boundary: all fields are encrypted together, under one key and one nonce. An instance
cannot swap one field for another.

#### 4.1.7 Mail ID

The identifier of a mail.

- The lowercase hex encoding of SHA-256 over the complete encoded envelope, signature included.
- The same on every instance and every client that holds the mail.
- A Mail ID names one envelope. A message to several recipients has one Mail ID for each envelope,
  and one `message_id` (Section 4.1.6).
- A client MUST accept the full Mail ID. It MAY also accept a prefix, resolved against the mail the
  client knows, and MUST reject a prefix that matches more than one known mail. How a client helps
  the user enter an ID (for example, completion) is implementation-defined.
- A client that shows a shortened Mail ID MUST show at least 7 hex digits, and more when 7 digits
  do not tell the known mail apart.
- The HTTP API (Section 9) accepts only full Mail IDs.

#### 4.1.8 Mailbox Entry

An instance's record of one envelope for one account.

Fields:

- `mail_id` (Mail ID)
- `envelope` (bytes)
- `folder` (enum)
  - `inbox` when the account is the recipient and `sent` when the account is the sender. A mail
    from an account to itself appears in both.
- `received_at` (integer, Unix seconds)
  - Set by the instance. The two entries of a mail from an account to itself have the same
    `received_at`.

#### 4.1.9 Contact

A client's record of another user's identity.

Fields:

- `address` (Address)
- `identity_key` (bytes)
- `recovery_key` (bytes)
- `replaced_keys` (list of bytes)
  - Earlier identity keys of the contact, kept after a proven replacement (Section 8.4).
- `state` (enum)
  - `tofu`: pinned on first contact, not verified.
  - `verified`: the user compared the fingerprint through a trusted channel (Section 8.6).
- `first_seen` (integer, Unix seconds)

Contacts are client state. A client MUST NOT send contact records to an instance. An instance can
infer from metadata whom an account mails (Section 3.4), but it MUST NOT learn which contacts the
user has verified: that would tell an attacker which identities it could substitute without
detection. Contacts are part of an account export (Section 14).

#### 4.1.10 Instance Descriptor

What an instance publishes about itself (Section 12).

Fields:

- `protocol` (integer)
  - REQUIRED. The protocol version. `1` for this specification.
- `host` (string)
  - REQUIRED. The canonical host the instance serves (Section 4.1.1).
- `registration` (enum)
  - REQUIRED. `open`, `invite`, or `closed`.
- `federation` (enum)
  - REQUIRED. `open`, `allowlist`, or `off`.
- `max_envelope_size` (integer, bytes)
  - REQUIRED. 65536 to 786432 (Section 12.4).
- `pow_bits` (integer)
  - REQUIRED. 16 to 28. The proof-of-work difficulty for requests that need one (Section 13).
- `notify` (boolean)
  - OPTIONAL. `true` when the instance serves the notification channel (Section 9.6). Absent means
    `false`.
- `implementation` (string)
  - OPTIONAL. Free text naming the server software and version, at most 128 bytes.

A client MUST reject a descriptor with a value outside these rules, for example a `protocol` other
than `1` or an unknown `registration`.

### 4.2 Identifiers and Normalization Rules

- Addresses are compared in canonical form (lowercase, default port omitted). An instance MUST
  canonicalize an address before it stores, compares, or relays it.
- Two accounts on one instance MUST NOT have the same canonical address.
- Mail IDs, fingerprints, and key IDs are compared as bytes. Their text form is lowercase hex.
- Content types are lowercase ASCII and compared as bytes.
- All integers on the wire are unsigned and big-endian unless a section says otherwise.
- All times are Unix seconds in UTC.

## 5. Cryptographic Primitives

### 5.1 Algorithm Suite

Protocol version 1 uses exactly one suite, at the CNSA 2.0 level. There is no negotiation.

| Purpose | Algorithm | Standard |
|---|---|---|
| Key encapsulation | ML-KEM-1024 | FIPS 203 |
| Signatures | ML-DSA-87 (pure, with context string) | FIPS 204 |
| Authenticated encryption | ChaCha20-Poly1305 | RFC 8439 |
| Hash | SHA-256 | FIPS 180-4 |
| Key derivation | HKDF-SHA-256 | RFC 5869 |
| Passphrase key derivation | scrypt | RFC 7914 |

Sizes, in bytes:

| Value | Size |
|---|---|
| ML-KEM-1024 public key | 1568 |
| ML-KEM-1024 ciphertext | 1568 |
| ML-KEM-1024 shared secret | 32 |
| ML-DSA-87 public key | 2592 |
| ML-DSA-87 signature | 4627 |
| ML-DSA-87 seed | 32 |
| ChaCha20-Poly1305 key | 32 |
| ChaCha20-Poly1305 nonce | 12 |
| Poly1305 tag | 16 |
| SHA-256 output | 32 |

Design notes:

- A new suite needs a new protocol version. A single fixed suite keeps every implementation small
  and removes downgrade attacks.
- The suite is post-quantum only, with no classical component. This is a deliberate choice: the
  system stays post-quantum for signatures as well as for encryption.

### 5.2 Randomness

- Implementations MUST take every random value from a cryptographically secure random number
  generator provided by the operating system or the cryptographic library.
- An operation that cannot get enough random bytes MUST fail. It MUST NOT continue with a partly
  filled buffer.
- ML-DSA-87 signing SHOULD use the hedged (randomized) variant of FIPS 204.

### 5.3 Domain Separation

Every signature and every key derivation carries a label. A label is an ASCII string. A value made
for one purpose cannot be accepted for another, because the label is part of what is signed or
derived.

| Label | Used for |
|---|---|
| `shyake/v1/endorsement` | ML-DSA context of a Key Endorsement (Section 6.4) |
| `shyake/v1/envelope` | ML-DSA context of an Envelope (Section 6.5) |
| `shyake/v1/burn` | ML-DSA context of a Burn Statement (Section 6.7) |
| `shyake/v1/replace` | ML-DSA context of an Identity Replacement Statement (Section 6.8) |
| `shyake/v1/request` | ML-DSA context of a signed HTTP request (Section 9) |
| `shyake/v1/notify` | ML-DSA context of a login to the notification channel (Section 9.6) |
| `shyake/v1/link` | ML-DSA context of a link to an OpenPGP key (Section 8.7) |
| `shyake/v1/key-slot` | HKDF `info` prefix for a key slot wrapping key (Section 5.4) |
| `shyake/v1/fingerprint` | Hash prefix of an identity fingerprint (Section 5.7) |
| `shyake/v1/pow` | Hash prefix of a proof of work (Section 13.1) |

Rules:

- A signer MUST pass the label as the FIPS 204 context string `ctx`. A verifier MUST pass the same
  label and MUST reject the signature otherwise.
- Implementations MUST NOT sign or verify with an empty context string.

### 5.4 Key Slot Construction

A key slot carries the content key `K` to one endorsed encryption key (Section 4.1.5).

`role` is one byte: `0x01` for `recipient_slot` and `0x02` for `sender_slot`.

To create a slot with role `role` for the encryption key `pk` with key ID `kid`:

1. `(ct, ss) = ML-KEM-1024.Encaps(pk)`
2. `wk = HKDF-SHA-256(ikm = ss, salt = empty, info = "shyake/v1/key-slot" ‖ role ‖ kid ‖ ct,
   L = 32)`
3. `wrapped_key = ChaCha20-Poly1305.Seal(key = wk, nonce = 12 zero bytes, aad = header, pt = K)`
4. The slot is `(kid, ct, wrapped_key)`. `wrapped_key` is 48 bytes.

To open a slot with the secret key `sk` that belongs to `kid`, with the `role` of the slot's
position in the envelope:

1. `ss = ML-KEM-1024.Decaps(sk, ct)`
2. Derive `wk` as above.
3. `K = ChaCha20-Poly1305.Open(key = wk, nonce = 12 zero bytes, aad = header, ct = wrapped_key)`
4. If `Open` fails, the slot is invalid. The client MUST NOT try the content with any other key.

`header` is the encoded envelope header (Section 6.5). It binds the slot to this envelope.

Design note: the fixed zero nonce is safe because `wk` comes from a fresh encapsulation and
encrypts exactly one value.

### 5.5 Content Encryption

- The sender's client MUST generate a fresh 32-byte content key `K` for every envelope.
- `sealed_content = ChaCha20-Poly1305.Seal(key = K, nonce = 12 zero bytes, aad = header,
  pt = encoded Sealed Content)` (Section 6.6).
- `K` MUST encrypt exactly one plaintext. A client MUST NOT reuse `K` for another envelope, a draft,
  or anything else.
- A client MAY store `K` itself, wrapped under a local key, so that it can still read a saved mail
  after the encryption key that the mail was sent to is retired (Section 7.4).

Design note: the fixed zero nonce is safe for the same reason as in Section 5.4. Each `K` encrypts
exactly one value.

### 5.6 Signatures

- Signatures are ML-DSA-87 in pure mode (not pre-hashed), over the exact bytes that the relevant
  part of Section 6 or Section 9 names, with the context string from Section 5.3.
- The identity key makes every signature, except two that only the recovery key makes: Identity
  Replacement Statements (Section 6.8) and account destruction requests (Section 7.6).
- A verifier MUST check the length of a signature (4627 bytes) and of a public key (2592 bytes)
  before it calls the verify function.

### 5.7 Hashes and Derived Identifiers

| Value | Definition |
|---|---|
| Mail ID | `SHA-256(envelope)`, over the complete encoded envelope |
| Key ID (`kem_key_id`) | first 8 bytes of `SHA-256(kem_key)` |
| Fingerprint | `SHA-256("shyake/v1/fingerprint" ‖ identity_key ‖ recovery_key)` |

The Mail ID is derived, not assigned: anyone who holds the envelope computes the same ID, and no
instance chooses it. It is the hash of the encrypted envelope, not of the content, so the same text
sent twice has two Mail IDs.

The envelope begins with its own magic number (Section 6.5), so the Mail ID needs no label. Both
keys in the fingerprint have a fixed length, so their concatenation is unambiguous.

### 5.8 Recovery Key Derivation

- The recovery key pair is `ML-DSA-87.KeyGen_internal(seed)` (FIPS 204, Algorithm 6), where `seed`
  is 32 random bytes.
- The seed is shown to the user as a recovery phrase of 24 words (Section 6.9). The phrase is the
  only form in which the seed is kept.
- An implementation MUST be able to derive an ML-DSA-87 key pair from a seed. A library that only
  generates keys from its own randomness is not enough.

## 6. Wire Format

This section defines the bytes of every signed or encrypted object. Signatures, Mail IDs, and key
IDs are computed over these bytes. An implementation that encodes or decodes them differently does
not interoperate.

### 6.1 Encoding Rules

Types:

| Type | Encoding |
|---|---|
| `u8`, `u16`, `u32`, `u64` | Unsigned integer, big-endian, 1, 2, 4, or 8 bytes |
| `bytes[N]` | Exactly `N` bytes, no length prefix |
| `var8`, `var16`, `var32` | A `u8`, `u16`, or `u32` length `n`, then `n` bytes |
| `text16` | A `var16` whose bytes are valid UTF-8 with no NUL byte |
| `text32` | A `var32` whose bytes are valid UTF-8 with no NUL byte |
| `ascii8` | A `var8` whose bytes are printable ASCII (0x21 to 0x7E) |
| `address` | An `ascii8` that holds a canonical address (Section 4.1.1) |
| `optional<T>` | A `u8` tag: `0` for none, or `1` followed by a `T` |
| `list16<T>`, `list32<T>` | A `u16` or `u32` count `n`, then `n` values of type `T` |

Fields follow each other with no gaps and no alignment.

Strict decoding:

- A decoder MUST reject an object with bytes left over after its last field.
- A decoder MUST reject a length that runs past the end of the input.
- A decoder MUST reject an unknown magic number or version.
- A decoder MUST reject an `optional` tag other than `0` or `1`.
- A decoder MUST reject an `address` that is not in canonical form, and a `text16`, `text32`, or
  `ascii8` that breaks its rule.

Important boundary: every object has exactly one valid encoding. This is what makes the Mail ID
stable and lets independent implementations agree on what was signed. A decoder that accepts a
second encoding of the same value breaks this rule.

### 6.2 Text Form

Where JSON (Section 9) or a URI carries binary data:

- Objects, keys, and signatures use base64url without padding (RFC 4648, Section 5).
- Mail IDs, fingerprints, and key IDs use lowercase hex.
- A decoder MUST reject padding characters, characters outside the alphabet, and uppercase hex.
- A decoder MUST reject base64url whose unused bits in the last character are not zero (RFC 4648,
  Section 3.5). Every value then has one text form.

### 6.3 Magic Numbers

Every top-level object begins with a 4-byte ASCII magic number and a `u8` version.

| Magic | Object |
|---|---|
| `SHYN` | Key Endorsement |
| `SHYE` | Envelope |
| `SHYB` | Burn Statement |
| `SHYR` | Identity Replacement Statement |
| `SHYX` | Account Export (Section 14) |
| `SHYI` | Instance Data Export (Section 16.3) |

Version is `1` for every object in this specification.

### 6.4 Key Endorsement

| Field | Type | Notes |
|---|---|---|
| `magic` | `bytes[4]` | `SHYN` |
| `version` | `u8` | `1` |
| `kem_key` | `bytes[1568]` | ML-KEM-1024 public key |
| `not_before` | `u64` | |
| `not_after` | `u64` | MUST be greater than `not_before` |
| `signature` | `bytes[4627]` | Identity key, over all preceding bytes, context `shyake/v1/endorsement` |

Total size: 6216 bytes.

Rules:

- A decoder MUST reject an endorsement whose `kem_key` fails the encapsulation key check of FIPS
  203, Section 7.2. An instance then refuses it at upload (`400 malformed_object`), and a sender
  reports `endorsement_invalid` (Section 17.1).
- A verifier MUST reject an endorsement whose validity period is longer than `max_validity`
  (Section 7.2).

### 6.5 Envelope

The envelope has four parts: header, key slots, sealed content, signature.

Header:

| Field | Type | Notes |
|---|---|---|
| `magic` | `bytes[4]` | `SHYE` |
| `version` | `u8` | `1` |
| `sender` | `address` | |
| `recipient` | `address` | |
| `created_at` | `u64` | Unix seconds, set by the sender's client |

Key slots, in this order:

| Field | Type | Notes |
|---|---|---|
| `recipient_slot` | `key_slot` | |
| `sender_slot` | `key_slot` | |

Each `key_slot`:

| Field | Type | Notes |
|---|---|---|
| `kem_key_id` | `bytes[8]` | |
| `kem_ciphertext` | `bytes[1568]` | |
| `wrapped_key` | `bytes[48]` | Section 5.4 |

Sealed content and signature:

| Field | Type | Notes |
|---|---|---|
| `sealed_content` | `var32` | Ciphertext and tag, Section 5.5 |
| `signature` | `bytes[4627]` | Sender's identity key, over all preceding bytes, context `shyake/v1/envelope` |

Rules:

- The header, encoded exactly as above, is the `aad` for both key slots (Section 5.4) and for the
  sealed content (Section 5.5).
- For a mail to oneself, both slots are made for the same key, with two separate encapsulations.
- Let `P` be the length of `sealed_content` minus 16. `P` MUST satisfy `P >= 1024` and
  `padme(P) == P` (Section 6.6). An instance MUST reject an envelope that breaks this rule.
- The envelope's total size MUST NOT exceed the recipient instance's `max_envelope_size` (Section
  4.1.10).

### 6.6 Sealed Content

The plaintext that `sealed_content` encrypts:

| Field | Type | Notes |
|---|---|---|
| `version` | `u8` | `1` |
| `content_type` | `ascii8` | `text/plain` or `application/json` |
| `message_id` | `bytes[16]` | Random, the same in every envelope of one message |
| `to` | `list16<address>` | |
| `cc` | `list16<address>` | |
| `subject` | `text16` | At most 256 bytes, no control characters |
| `in_reply_to` | `optional<bytes[16]>` | `message_id` of the answered message |
| `body` | `text32` | |
| `attachments` | `list16<attachment>` | At most 64 |
| `padding` | remaining bytes | All zero |

An `attachment`:

| Field | Type | Notes |
|---|---|---|
| `name` | `text16` | The file name, 1 to 255 bytes |
| `media_type` | `ascii8` | Below |
| `part` | `optional<part>` | Present when the file travels in several mails |
| `data` | `var32` | The file, or this part of it |

A `part`:

| Field | Type | Notes |
|---|---|---|
| `file_id` | `bytes[16]` | Random, the same in every part of one file |
| `index` | `u16` | `0` to `count` − 1 |
| `count` | `u16` | At least 2 |
| `file_size` | `u64` | The length of the whole file |
| `file_hash` | `bytes[32]` | SHA-256 of the whole file |

Subject:

- A decoder MUST reject a `subject` that contains a control character (Section 4.1.6).

Recipients:

- A decoder MUST reject `to` and `cc` that hold more than 64 addresses together, and an address
  that appears twice in them, in one list or across both.
- A message to several recipients is one envelope for each recipient, named or blind. Each envelope
  is sealed on its own, and all of them hold the same content, `message_id` included.
- A sender's client MUST NOT name a blind copy recipient in `to` or `cc`.
- `to` and `cc` are what the sender claims. A recipient's client MUST NOT present them as proof that
  anyone else got the message.
- To answer every recipient, a client puts the sender and the addresses of `to` in its `to`, and
  the addresses of `cc` in its `cc`. It leaves out its own address, and names each address once,
  in the first place this rule puts it. A sender in `cc` thus goes in `to`.
- When the answer would name more than 64 addresses, the client does not drop any on its own. It
  lets the user choose which to leave out before it sends.
- The sender chooses `message_id`, and it proves nothing. A client uses it only to show the
  envelopes of one message as one, for example in `sent`, and to find the message that an
  `in_reply_to` names.

Design note: the recipient lists are sealed, so no instance learns them. `in_reply_to` names a
`message_id` rather than a Mail ID because each recipient of a message holds a different envelope.
A Mail ID would lead to the answered message for one of them only.

Attachments:

- A decoder MUST reject more than 64 attachments, a `name` that is empty, longer than 255 bytes,
  `.`, or `..`, or that contains a control character, `/`, or `\`, a `media_type` that does not
  match `media-type` below, and a `part` whose `count` is below 2 or whose `index` is not below
  `count`.
- A sender uses `application/octet-stream` for a file whose type it does not know.

```abnf
media-type = mt-name "/" mt-name
mt-name    = mt-first *126( mt-first / "!" / "#" / "$" / "&" / "-" / "^" / "_" / "." / "+" )
mt-first   = %x61-7A / DIGIT
```

This is the `type-name "/" subtype-name` of RFC 6838 in lowercase, without parameters.

Files in several mails:

- A sender's client MAY split a file that does not fit in one mail. Each part is an attachment with
  `part`, in its own mail to the same recipients. All parts of one file have the same `name`,
  `media_type`, `file_id`, `count`, `file_size`, and `file_hash`. The `data` of parts `0` to
  `count` − 1, in order, is the file.
- A recipient's client joins the parts of one sender and one `file_id` once it holds all of them.
  It MUST check that the joined file has `file_size` bytes and the SHA-256 `file_hash`, and MUST
  NOT offer a file that fails, or parts that disagree on these fields.
- Two parts with the same `index` and the same `data` are one part, as when a sender's client
  sends a part again. Two parts with the same `index` and different `data` disagree.
- A mail that carries a part MAY carry a body and other attachments too.

Content type:

- A sender MUST use `text/plain` or `application/json`.
- A recipient MUST treat any other value as a decoding failure.
- For `application/json`, the body SHOULD be one JSON value (RFC 8259). A client MAY show it as
  plain text.

Padding:

- Let `L` be the encoded length of `version` through `attachments`.
- The plaintext length MUST be `padme(max(L, 1024))`, where `padme` is the Padmé function:

```text
padme(L):
    E = floor(log2(L))
    S = floor(log2(E)) + 1
    z = E - S
    mask = (1 << z) - 1
    return (L + mask) & ~mask
```

- A recipient's client MUST reject sealed content whose padding bytes are not all zero, or whose
  length is not the padded length of its fields.

Design note: Padmé leaks only the rough order of magnitude of a mail's length, with at most about
12% overhead. Fixed power-of-two buckets would waste up to half the space. Attachments are inside
the padded plaintext, so an instance sees neither their names nor their number.

### 6.7 Burn Statement

Signed by the sender or the recipient of a mail to burn it on every instance that holds it
(Section 11).

| Field | Type | Notes |
|---|---|---|
| `magic` | `bytes[4]` | `SHYB` |
| `version` | `u8` | `1` |
| `mail_id` | `bytes[32]` | |
| `actor` | `address` | The sender or the recipient of the mail |
| `issued_at` | `u64` | |
| `signature` | `bytes[4627]` | Actor's identity key, over all preceding bytes, context `shyake/v1/burn` |

### 6.8 Identity Replacement Statement

Signed by an account's recovery key to replace its identity (Section 7.5).

| Field | Type | Notes |
|---|---|---|
| `magic` | `bytes[4]` | `SHYR` |
| `version` | `u8` | `1` |
| `address` | `address` | The account |
| `old_fingerprint` | `bytes[32]` | Fingerprint of the identity being replaced |
| `new_identity_key` | `bytes[2592]` | |
| `new_recovery_key` | `bytes[2592]` | MAY equal the old recovery key |
| `issued_at` | `u64` | |
| `signature` | `bytes[4627]` | Old recovery key, over all preceding bytes, context `shyake/v1/replace` |

### 6.9 Recovery Phrase

The recovery phrase encodes the 32-byte recovery seed (Section 5.8) as 24 words from the BIP-39
English word list:

```text
checksum = first byte of SHA-256(seed)
bits     = seed ‖ checksum                      # 264 bits
for i in 0 .. 23:
    index[i] = bits[11i .. 11i+10], read as a big-endian integer
    word[i]  = BIP-39 English word number index[i]
phrase   = word[0] " " word[1] " " ... " " word[23]
```

- Only the encoding of BIP-39 is used. The seed is the 32 bytes themselves. The BIP-39 PBKDF2
  step is not used.
- A decoder MUST reject a word that is not in the list and a phrase whose checksum does not match.
- A client MAY accept the first four letters of each word, which are unique in the list.

### 6.10 Size Summary

A mail has this fixed overhead:

| Part | Bytes |
|---|---|
| Header | 15 + length of both addresses |
| Two key slots | 2 × 1624 = 3248 |
| Sealed content length prefix and tag | 4 + 16 = 20 |
| Signature | 4627 |
| Total fixed overhead | about 7.7 KiB |

The sealed content adds its padded length, at least 1024 bytes.

## 7. Key Lifecycle

### 7.1 Account Creation

1. The client generates a recovery seed and derives the recovery key pair (Section 5.8). It shows
   the recovery phrase to the user once, then erases the seed and the recovery secret key.
2. The client generates an ML-DSA-87 identity key pair.
3. The client generates an ML-KEM-1024 key pair and signs a Key Endorsement for it (Section 6.4).
4. The client registers the identity key, the recovery key, and the endorsement with an instance
   (Section 9).

Rules:

- All key generation happens on the client. A secret key MUST NOT leave the client, except inside
  an encrypted account export (Section 14).
- A client MUST NOT store the recovery seed or the recovery secret key. An account export contains
  the recovery public key only.
- A client MUST also be able to create an account from a recovery public key that it is given,
  instead of generating one. The recovery phrase then never reaches the machine that runs the
  account. An operator of many automated accounts can keep one phrase for all of them.

### 7.2 Encryption Key Rotation

Parameters:

- `rotation_interval`: RECOMMENDED 30 days. Implementation-defined.
- `max_validity`: 90 days. A Key Endorsement MUST NOT have `not_after - not_before` greater than
  this. Verifiers MUST reject one that does.

Rules:

- A client SHOULD rotate when its current encryption key is older than `rotation_interval`. It MUST
  rotate before the current key's `not_after`.
- To rotate, the client generates a new ML-KEM-1024 key pair, signs a new endorsement, and uploads
  it (Section 9). The instance then publishes the new endorsement in place of the old one.
- A client SHOULD rotate in the background, without asking the user. Rotation does not change the
  identity, so contacts see no alert.
- An instance stores one endorsement per account. It MUST replace the stored one only with an
  endorsement whose `not_before` is greater. An upload with an equal or smaller `not_before`
  changes nothing, so the result does not depend on the order in which uploads arrive.
- A client SHOULD set `not_after` to `not_before + rotation_interval + 14 days`, not to the
  maximum. Rotation does not revoke the old key before its `not_after` (Section 18).

Sending to an encryption key:

- A sender's client MUST verify the recipient's endorsement with the recipient's pinned identity key
  before it creates a key slot (Section 8.3).
- A sender's client MUST NOT encrypt to a key outside its validity period. It SHOULD fetch the
  endorsement again before each send. It MAY cache an endorsement, but never past `not_after`.
- Implementations MUST allow a clock difference of up to 300 seconds when they check `not_before`
  and `not_after`.

### 7.3 Key Retirement

An encryption key is retired when a newer one replaces it. Retirement is what gives the system
forward secrecy: once the secret key is gone, nobody can open the key slots that were made for it,
including the copies that instances still hold.

A client MUST delete the secret key of a retired encryption key once both of these hold:

1. At least 24 hours have passed since the key's `not_after`. Senders may encrypt to the key until
   `not_after`, and relays take time.
2. The client has processed every mailbox entry that has a key slot for the key. An entry is
   processed when it has been burned, or when the client has stored what it needs to read the mail
   without the retired key (Section 7.4).

A client SHOULD process mailbox entries in the background, without asking the user. A client that
stays offline keeps its retired keys until it next connects and processes its mail. No mail becomes
unreadable because a client was offline.

The sender slot follows the same rule. A sent mail stays readable to its sender through the same
local storage.

### 7.4 Saved Mail and Retired Keys

- A client MUST NOT make saved mail depend on a retired secret key. Before it deletes a retired key,
  it MUST keep each saved mail readable in another way. For example, it can store the mail's content
  key `K` wrapped under a local key (Section 5.5).
- A client SHOULD keep the original envelope bytes of each saved mail, so that the Mail ID and the
  sender's signature can still be checked later.
- How a client stores saved mail is implementation-defined.

### 7.5 Identity Replacement

Only the recovery key can replace an identity. The identity key cannot replace itself, so an
attacker who steals it cannot lock the user out.

To replace an identity:

1. The user enters the recovery phrase on a client. The client derives the recovery secret key.
2. The client generates a new identity key pair. It SHOULD also generate a new recovery phrase,
   because the old one has now been typed on a device.
3. The client signs an Identity Replacement Statement with the old recovery key (Section 6.8). It
   signs a new Key Endorsement with the new identity key.
4. The client submits both (Section 9) and erases the recovery seed and secret key.
5. The instance verifies the statement with the recovery key it stores. It then stores the new
   identity key, the new recovery key, and the new endorsement, and publishes the statement.

Rules:

- An instance MUST keep every Identity Replacement Statement of an account, in order, and publish
  them with the identity (Section 9). Contacts follow the chain from the identity they pinned.
- Identity replacement does not delete the account's mail. Mail sent to earlier encryption keys
  stays readable to the client that still holds those keys.
- If the recovery phrase is lost, the account cannot replace its identity through the protocol.
  Recovery is then implementation-defined (for example, an operator resets the account), and
  contacts see an unproven identity change (Section 8.4).

### 7.6 Account Destruction

- An account is destroyed by a request signed with its recovery key (Section 9). An attacker who
  steals only the identity key cannot destroy it.
- The instance MUST delete the account's keys, endorsement, and mailbox entries.
- The instance MUST NOT assign the address to another identity afterward. A destroyed address stays
  reserved, so that nobody can register it later and receive mail meant for the old owner.

### 7.7 Self-Monitoring

A client MUST check that its instance publishes only what the client made:

- The client MUST keep a record of every Key Endorsement and Identity Replacement Statement it
  created for its account.
- The client MUST fetch its own published identity, endorsement, and replacement statements
  (Section 9) each time it connects, and SHOULD do so at least once a day while it runs.
- If the instance publishes an endorsement or a statement that the client did not create, or an
  identity key or a recovery key that is not the client's own, the client MUST alert the user.
  The alert SHOULD say that the identity key may be stolen and that the recovery phrase can
  replace it.

Design note: an attacker with a stolen identity key gains most by quietly endorsing its own
encryption key. Self-monitoring is what detects that.

### 7.8 Secret Keys on the Client

- A client SHOULD encrypt secret keys at rest with a key derived from a passphrase. The storage
  format is implementation-defined. The account export format (Section 14) is the only format that
  this specification fixes.
- A client SHOULD overwrite secret key material in memory once it no longer needs it.

## 8. Trust Model

Shyake uses trust on first use (TOFU), with verification through a trusted channel. A client pins
an identity: the identity key and the recovery key. Encryption keys are not pinned. They are
trusted because the pinned identity key signs them.

### 8.1 Contacts and Pinning

- A user adds a contact before writing to it. To add a contact, the client fetches the identity of
  the address (Section 9), pins it as a Contact with state `tofu` (Section 4.1.9), and SHOULD offer
  to verify it at once (Section 8.6).
- A client MUST NOT send to an address that is not a contact. It MAY add the contact as part of a
  send, but it MUST tell the user that it pinned a new identity.
- When a client verifies mail from an address that is not a contact, it MUST pin the sender's
  identity as a Contact with state `tofu`. It MAY show contacts pinned this way apart from contacts
  the user added.
- Later the client compares every identity it receives for a contact with the pinned identity
  (Section 8.4).

Important boundary: a contact in state `tofu` is only as trustworthy as the first fetch. The
instance that answered it could have served a wrong identity. Verification closes this gap.

### 8.2 Verifying a Mail

Before a client shows any part of a mail, it MUST do all of the following, in this order:

1. Decode the envelope strictly (Section 6.1).
2. Compute the Mail ID from the envelope bytes. If the client asked for the mail by ID, the ID
   MUST match.
3. Check that the client's own address is the `recipient`, or the `sender` for a sent mail.
4. Get the sender's identity key: the pinned one if the sender is a contact, otherwise fetch it and
   pin it (Section 8.1). If a fetched identity differs from the pinned one, apply Section 8.4.
5. Verify the envelope signature with that identity key (Section 5.6). If it fails, the client MAY
   try the contact's `replaced_keys`. A mail that verifies only with a replaced key is
   `signed_by_replaced_key` (Section 8.4). Such a mail goes on to steps 6 and 7. If one of them
   fails, the client reports that step's failure.
6. Open the key slot for the client: `recipient_slot` for received mail, `sender_slot` for sent
   mail (Section 5.4). A mail to oneself is both, and either slot opens it.
7. Decrypt `sealed_content` (Section 5.5) and decode it strictly, padding and content type included
   (Section 6.6).

If any step fails, the client MUST NOT show the subject, the body, or the reply reference. It MUST
show that the mail failed verification and SHOULD say which step failed. The one exception is a mail
that is `signed_by_replaced_key`, which the client MAY show with that mark (Section 8.4).

A client that never pinned an earlier identity of the sender cannot verify mail signed with it. It
reports `signature_invalid`.

Important boundary: an instance verifies the signature too (Section 10), but a client MUST NOT rely
on that. Step 5 is what protects the user from a malicious instance.

### 8.3 Verifying a Recipient's Key Before Sending

Before it creates a key slot for a recipient, a client MUST:

1. Take the recipient's identity key from the contact (Section 8.1).
2. Fetch the recipient's Key Endorsement (Section 9).
3. Verify the endorsement's signature with the identity key.
4. Check that the current time is inside the endorsement's validity period (Section 7.2).

If any step fails, the client MUST NOT send. It SHOULD keep the mail as a draft.

### 8.4 Identity Changes

When a client fetches the identity of a contact and it differs from the pinned identity, the client
MUST check the Identity Replacement Statements that the instance publishes (Section 7.5).

Replacement proven by the recovery key:

- The client starts at the statement whose `old_fingerprint` is the pinned fingerprint, and
  ignores the statements before it. If no statement or more than one has it, the replacement is
  not proven. The chain from there is valid when all of these hold:
  1. Every statement's `address` is the contact's address.
  2. The first statement is signed by the pinned recovery key.
  3. Each later statement names the fingerprint that the one before it introduced, and is signed
     by that one's `new_recovery_key`.
  4. No identity key appears twice, counting the pinned identity key, the contact's
     `replaced_keys`, and the `new_identity_key` of every statement in the chain.
  5. The last statement introduces the fetched identity.
  6. The contact's `replaced_keys` and the statements of the chain number at most 64 together, so
     that `replaced_keys` stays within its limit (Section 14.2).
- A client MUST reject a list of more than 64 statements. An instance MUST NOT accept a 65th
  replacement for an account.
- If the chain is valid, the client MUST accept the new identity, keep the contact's state, add the
  replaced identity keys to `replaced_keys`, and tell the user that the contact replaced its
  identity.
- After that, the client MUST NOT show mail signed by a replaced identity key, which it had not
  verified before, as verified mail from the contact. It MAY show such mail marked as
  `signed_by_replaced_key`. Whoever stole the old key could have signed it.

Replacement not proven:

- The client MUST NOT send to the contact.
- The client MUST NOT show mail signed by the new identity key as mail from the contact.
- The client MUST alert the user. The alert SHOULD say that this can be an attack, and that the user
  should verify the new fingerprint through a trusted channel.
- The client MUST NOT accept the new identity without an explicit action by the user. When the user
  accepts it, the contact's state becomes `tofu`, or `verified` if the user verifies it at that
  point.

### 8.5 Fingerprint

The fingerprint identifies an identity (Section 5.7):

```text
fp = SHA-256("shyake/v1/fingerprint" ‖ identity_key ‖ recovery_key)
```

Display form. Every client MUST show fingerprints in this form:

```text
for i in 0 .. 5:
    n = the 5 bytes fp[5i .. 5i+4], read as a big-endian integer
    group[i] = n mod 100000, written as 5 decimal digits with leading zeros
display = group[0] " " group[1] " " ... " " group[5]
```

Example form: `38201 59934 07122 88410 61537 20096`.

- The display form has 30 digits, about 100 bits. That is enough to make a second identity with the
  same display form infeasible.
- Two fingerprints are equal for verification only when all 30 digits are equal.
- The fingerprint changes when the identity is replaced (Section 7.5), but not when encryption keys
  rotate.

Design note: digits are easy to read aloud in any language, which makes comparing them by phone
practical.

### 8.6 Verification

A user verifies a contact by comparing its fingerprint through a channel that the contact's
instance does not control.

The verification URI of an identity is:

```text
shyake:<address>?fp=<lowercase hex of all 32 bytes of fp>
```

Example: `shyake:salmon@eee.coffee?fp=9c1e…`

The URI has this one form: the scheme `shyake:` in lowercase, the canonical address, and lowercase
hex. Any other text, such as one that starts with `Shyake:`, is not a verification URI.

- Users publish their verification URI or the display form of their fingerprint where they are
  already known, for example on a personal site or a social profile. A channel run by the same
  party as the instance proves little. Publishing in more than one place is RECOMMENDED.
- A client MUST let the user compare the display form of a contact's fingerprint with one the user
  obtained elsewhere.
- A client SHOULD accept a pasted verification URI. It MUST fetch the identity for the address,
  compute `fp`, and compare all 32 bytes with the URI.
  - If they match, the contact becomes `verified`. If there is no contact yet, the client adds one
    with state `verified`.
  - If they do not match, the client MUST alert the user and MUST NOT pin or change anything.
- How a client shows or reads the URI (for example, as a QR code) is implementation-defined.
- A client SHOULD also show the randomart of a fingerprint (Appendix A). It MUST NOT make randomart
  the only way to verify.

### 8.7 Links to OpenPGP Keys

A user who already has an OpenPGP key (RFC 9580) can link it to the identity. Anyone who trusts that
OpenPGP key can then verify the identity without comparing fingerprints. A link holds two
signatures over one text, one by the OpenPGP key and one by the identity key. Both sides agree to
the link, so nobody can claim another user's account or another user's OpenPGP key.

The link text is ASCII, exactly these four lines, each ending with LF (0x0A):

```text
SHYAKE IDENTITY LINK
address: <address>
fingerprint: <lowercase hex of all 32 bytes of fp>
openpgp: <uppercase hex of the fingerprint of the OpenPGP primary key>
```

- `openpgp` has 40 hex digits for a version 4 key, and 64 for a version 6 key.
- The first line keeps a signature made for any other purpose from passing as a link.

A link, as `GET accounts` carries it (Section 9.5.2):

```json
{"text": "<link text>", "identity_key": "<b64>", "recovery_key": "<b64>",
 "signature": "<b64>", "openpgp_signature": "<b64>"}
```

- `identity_key` and `recovery_key` are the identity whose fingerprint the text names.
- `signature` is made by `identity_key` over the bytes of `text`, with the context
  `shyake/v1/link`.
- `openpgp_signature` is a detached OpenPGP signature over the bytes of `text`, as OpenPGP packets
  without ASCII armor, of 1 to 8192 bytes. The primary key that `openpgp` names makes it, or one of
  that key's signing subkeys.

A client checks each link of a fetched identity in this order:

1. `text` has exactly the form above, and its `address` is the account's address.
2. The fingerprint of `identity_key` and `recovery_key` is the text's `fingerprint`.
3. `signature` verifies.
4. The text's `fingerprint` is the fetched identity's, or the account's statements lead from it to
   the fetched identity by rules 1 to 5 of Section 8.4, with the link's identity as the pinned one
   and no `replaced_keys`.
5. The OpenPGP signature verifies, with an OpenPGP implementation and keyring of the user's
   choice, as a good signature by the key that `openpgp` names. That key is neither revoked nor
   expired.

Rules:

- A client ignores a link that fails one of checks 1 to 4.
- A link that passes checks 1 to 4 is the account's own claim. When the client cannot run check 5,
  for example because it has no OpenPGP implementation or the key is not in the keyring, it MAY
  show the claim, marked as not verified, with the text and the OpenPGP signature for the user to
  check by hand.
- When a link passes every check, and the user's keyring gives the OpenPGP key full or ultimate
  validity, the client MAY set the contact to `verified`. It MUST tell the user which OpenPGP key
  verified it.
- A link does not prove an identity change that Section 8.4 cannot prove. The client MAY show a
  link that passes every check for the new identity, to help the user decide. The decision stays
  with the user.
- Libraries do not verify OpenPGP signatures. A client runs check 5 with an OpenPGP implementation
  it trusts, for example GnuPG with the user's keyring.
- A client publishes links with `PUT accounts/<address>/links` (Section 9.5.12).

Design note: links reuse the trust that people have already placed in OpenPGP keys, for example a
key ID on a developer's profile. A link is only as strong as its OpenPGP key, and most OpenPGP keys
use classical algorithms. Whoever can forge that key's signatures can make a substituted identity
look verified. Mail encrypted before stays as safe as it was. A link to an older identity stays
valid through every replacement that the recovery key proves. The OpenPGP key signs again only
when the user wants the text to show the current fingerprint, or after an identity change that no
statement proves.

## 9. Instance HTTP API

### 9.1 Transport

- Every endpoint is under the base URL `https://<host>/_shyake/v1/` (Section 4.1.1). Paths in this
  section are relative to it.
- Request and response bodies are JSON (RFC 8259), sent as `application/json`. Binary values use
  the text forms of Section 6.2. A member whose text form does not decode, or a key of the wrong
  length, is a member of the wrong type.
- A body, where there is one, is a JSON object in UTF-8. Member names are case-sensitive. A
  receiver MUST reject a body that is not valid UTF-8, that has a string with an escaped unpaired
  surrogate, that repeats a member name in one object, that nests arrays and objects more than 64
  deep, that has a member of the wrong type, or that lacks a REQUIRED member. The body's object is
  at depth 1. The first four rules hold for the whole body, member names and members the receiver
  does not know included. An instance answers such a request `400 bad_request`.
- A receiver MUST ignore members it does not know, and MUST NOT reject a body for the size of a
  number in one of them.
- An integer is a JSON number written with digits only, with no sign, fraction, or exponent, and
  at most 2^53 − 1. A receiver MUST treat any other value where this specification expects an
  integer as a member of the wrong type.
- The request target after the base URL matches `target` below. A `segment` is never `.` or `..`.
  Clients MUST send the target unencoded. An instance MUST use the raw request target it received,
  without decoding or normalizing it.
- Some platforms rewrite the target before the instance sees it: they resolve `.` and `..`
  segments, merge empty segments, turn `\` into `/`, or decode percent-encoded letters, digits,
  `-`, `.`, `_`, and `~`. An instance on such a platform answers as for the target it sees, and
  MUST document the rewrites. Only a malformed request gets a different answer, because a client
  never sends such a target.
- An instance MUST answer `400 bad_request` to a target that does not match `target`, to a method
  and path that no endpoint of Section 9.5 has, to a query parameter that the endpoint does not
  define, and to a parameter that appears twice.
- An instance MUST answer `421 wrong_host` to a request whose host is not the host it serves.
- An instance MUST check a request in this order: the target, its parameters, and the form of each
  value in the path and the query (Section 9.5); the body; the proof of work, when the request
  needs one (Section 13.1); the request authentication (Section 9.3); then the other checks of the
  endpoint, such as whether a cursor is one the instance issued. The checks before the proof of
  work need nothing but the request. Where a section lists the checks of an endpoint in order,
  that list follows the target and keeps its own order.
- Every `2xx` response has a JSON object as its body. An endpoint with nothing to return answers
  `{}`.
- An instance SHOULD reject a request body larger than the request needs: for `POST mail` and
  `POST relay`, `ceil(max_envelope_size × 4 / 3) + 4096` bytes, for
  `PUT accounts/<address>/links` 131072 bytes, and 65536 bytes for any other request. It answers
  `413 envelope_too_large` or `400 bad_request`.

Syntax of the request target (RFC 5234):

```abnf
target  = path [ "?" query ]
path    = segment *( "/" segment )
segment = 1*pchar
query   = param *( "&" param )
param   = 1*pchar "=" 1*pchar
pchar   = ALPHA / DIGIT / "-" / "." / "_" / "~" / "@" / ":"
```

A target is never empty, has no empty segment and no trailing `/`, and has at most one `?`.

### 9.2 Errors

An error response has a non-2xx status and this body:

```json
{"error": "blocked", "message": "The recipient has blocked this sender."}
```

- `error` is a code from the table below. Clients MUST act on `error` and MUST NOT parse
  `message`.
- `message` is free text for people. It MAY be in any language.

| Code | Status | Meaning |
|---|---|---|
| `bad_request` | 400 | The request target, the JSON, or a parameter is malformed, or no endpoint matches |
| `malformed_object` | 400 | A binary object in the body fails strict decoding (Section 6.1), breaks a rule, or has a signature that does not verify |
| `address_invalid` | 400 | An address is not valid or not canonical |
| `auth_failed` | 401 | The request signature, account, or key is wrong |
| `time_out_of_window` | 401 | A time is more than 300 seconds from the instance's clock |
| `pow_invalid` | 403 | The proof of work is missing or too weak (Section 13.1) |
| `registration_closed` | 403 | The instance does not accept new accounts |
| `invite_required` | 403 | Registration needs an invite code |
| `invite_invalid` | 403 | The invite code is unknown, used up, or expired |
| `federation_refused` | 403 | The instance policy does not allow this host (Section 12.3) |
| `blocked` | 403 | The recipient has blocked the sender's address or host |
| `not_a_party` | 403 | The burn actor is neither the sender nor the recipient |
| `account_not_found` | 404 | No account has this address |
| `mail_not_found` | 404 | The account has no mail with this ID |
| `address_taken` | 409 | The address is registered or reserved |
| `account_destroyed` | 410 | The account was destroyed |
| `burned` | 410 | The mail was burned and cannot be stored again |
| `envelope_too_large` | 413 | The envelope is larger than `max_envelope_size` |
| `wrong_host` | 421 | The request reached a host that this instance does not serve |
| `rate_limited` | 429 | Too many requests (Section 13.4) |
| `internal_error` | 500 | The instance failed on its own side, for example in its storage |
| `relay_unreachable` | 502 | The other instance did not answer in time, or answered with an error |
| `identity_unavailable` | 502 | The instance could not fetch an identity it needs from another instance |
| `mailbox_full` | 507 | The recipient's mailbox has no space left |

Which code a failed check gives:

- A failure of Section 9.3 is `time_out_of_window` (check 1), `account_destroyed` when check 2
  finds the account destroyed, and `auth_failed` otherwise.
- A check on an object in the body gives the code that the check names. When it names none, the
  answer is `malformed_object`. This covers a `sender`, `actor`, `address`, or `old_fingerprint`
  that is not the one the endpoint needs, and a signature that does not verify.
- A path segment that holds an address answers `address_invalid` when the address is not
  canonical. Any other parameter that is malformed or out of range answers `bad_request`.

When an instance forwards the refusal of another instance (Section 10.3), it MUST keep that
instance's `error` code and status.

### 9.3 Request Authentication

A signed request carries these headers:

| Header | Value |
|---|---|
| `Shyake-Address` | The account's canonical address |
| `Shyake-Key` | `identity` or `recovery`: which key signed |
| `Shyake-Time` | Unix seconds, decimal |
| `Shyake-Signature` | base64url of the signature |

The signature is over these bytes, encoded by the rules of Section 6.1, with the context
`shyake/v1/request`:

| Field | Type | Notes |
|---|---|---|
| `method` | `ascii8` | `GET`, `POST`, `PUT`, or `DELETE` |
| `host` | `ascii8` | The canonical host of the instance |
| `path` | `text16` | The request target after the base URL, as sent. It matches `target` (Section 9.1) |
| `address` | `address` | Same as `Shyake-Address` |
| `key` | `u8` | `1` for `identity`, `2` for `recovery` |
| `time` | `u64` | Same as `Shyake-Time` |
| `body_hash` | `bytes[32]` | SHA-256 of the exact body bytes, or of the empty string |

Example: for `GET https://eee.coffee/_shyake/v1/mail?folder=inbox&limit=50`, `path` is
`mail?folder=inbox&limit=50`.

A client MUST NOT sign a `method` or `path` outside these rules. An instance refuses such a request
before it checks the signature (Section 9.1).

An instance MUST verify the following, after the target and the body (Section 9.1) and, when the
request needs one, the proof of work (Section 13.1). Before check 1, every header of the table is
present and has its form: `Shyake-Time` is an integer of Section 9.1 in decimal digits without a
leading zero, and `Shyake-Signature` decodes to a signature. A request that fails this is
`auth_failed`, except for the `Shyake-Address` of a registration (Section 9.5.3).

1. `Shyake-Time` is within 300 seconds of its clock.
2. The account exists and is not destroyed. For registration, the identity key is the one in the
   body (Section 9.5). For the endpoints that act on the account in their path (Sections 9.5.4
   to 9.5.6, and 9.5.12), the address in the path is the account's address.
3. The signature is valid for the account's key named by `Shyake-Key`.
4. The endpoint accepts that key. Only the endpoints marked "recovery" in Section 9.5 accept the
   recovery key, and they accept no other.

Design note: the host is part of what is signed, so a request made for one instance cannot be
replayed to another.

### 9.4 Idempotency

Every request has the same effect when it is repeated. Instances therefore keep no record of seen
signatures or proofs of work. The time window of Section 9.3 is the only replay limit.

- Submitting the same envelope twice stores it once. Both answers carry the same Mail ID.
- Uploading, replacing, burning, blocking, or destroying a second time changes nothing more. The
  answer can differ when the first request changed what the second depends on: a repeated
  replacement is signed by a recovery key that is no longer current (`401 auth_failed`), and a
  repeated destruction finds the account destroyed (`410 account_destroyed`). A client that gets
  such an answer after a lost response checks the published identity (Section 9.5.2).
- A replay within the time window can undo a later change to the same block (for example, replay a
  block after an unblock). This is the one known effect of replays. It needs a party that can read
  the request in transit.

### 9.5 Endpoints

Public endpoints need no signature:

| Method | Path | Description |
|---|---|---|
| `GET` | `instance` | The Instance Descriptor (Section 4.1.10) |
| `GET` | `accounts/<address>` | The identity of a local address. Another host needs a signature |

Account endpoints. "Identity" and "recovery" name the key that signs. "PoW" means the request needs
a proof of work (Section 13.1).

| Method | Path | Key | Description |
|---|---|---|---|
| `POST` | `accounts` | identity, PoW | Register an account |
| `PUT` | `accounts/<address>/endorsement` | identity | Upload a new Key Endorsement |
| `POST` | `accounts/<address>/replacement` | recovery | Replace the identity (Section 7.5) |
| `DELETE` | `accounts/<address>` | recovery | Destroy the account (Section 7.6) |

Mail endpoints, all signed with the identity key:

| Method | Path | Description |
|---|---|---|
| `POST` | `mail` | Submit an envelope (Section 10.1). Needs PoW |
| `GET` | `mail?folder=<folder>&after=<cursor>&limit=<n>&wait=<s>` | List mailbox entries |
| `GET` | `mail/<mail_id>` | Fetch one envelope |
| `POST` | `burn` | Burn a mail (Section 11) |
| `GET` | `blocks` | List the account's blocks |
| `PUT` | `blocks/<target>` | Block an address or a host |
| `DELETE` | `blocks/<target>` | Remove a block |

An instance whose descriptor has `notify` also serves `GET notify`, the notification channel
(Section 9.6). It needs no request signature, because the client logs in on the channel.

Federation endpoints, called by other instances. They need no request signature, because the
objects they carry are signed (Section 10.4):

| Method | Path | Description |
|---|---|---|
| `POST` | `relay` | Deliver an envelope for a local account |
| `POST` | `relay/burn` | Deliver a Burn Statement |

#### 9.5.1 `GET instance`

Answers the Instance Descriptor:

```json
{"protocol": 1, "host": "eee.coffee", "registration": "invite", "federation": "open",
 "max_envelope_size": 262144, "pow_bits": 22, "implementation": "shyake-server-go v1.0.0"}
```

#### 9.5.2 `GET accounts/<address>`

Answers the identity of the address:

```json
{"address": "salmon@eee.coffee", "identity_key": "<b64>", "recovery_key": "<b64>",
 "endorsement": "<b64>", "replacements": ["<b64>", "..."], "links": [{"...": "..."}],
 "instance": {"...": "..."}}
```

- `replacements` lists the account's Identity Replacement Statements, oldest first. It is empty for
  an account that never replaced its identity.
- `instance` is the Instance Descriptor of the address's instance, so that a sender learns the
  recipient's `max_envelope_size` and `pow_bits` with the same request.
- `replacements` has at most 64 entries (Section 8.4).
- `links` lists the account's links to OpenPGP keys (Section 8.7), at most 4. It is empty for an
  account without links. A client ignores a link that fails checks 1 to 4 of Section 8.7, and
  keeps the rest of the answer. A link that breaks Section 9.1, for example a member that is
  missing or a key of the wrong length, makes the whole answer invalid, as any other member does.
- Every member is REQUIRED. A client MUST reject an answer whose `address` is not the address it
  asked for, or whose `instance.host` is not the host of that address.
- When the address belongs to another host, the request MUST be signed by a local account's
  identity key (Section 9.3). An unsigned request for another host answers `401 auth_failed`. The
  instance then fetches the answer from that host and returns it unchanged, if its federation
  policy allows that host and Section 10.5 allows the connection. It MAY cache the answer for up to
  300 seconds.
- A `2xx` answer, or a `4xx` answer other than `408` and `429`, is returned unchanged: the same
  status, and the same body once any content coding is removed (Section 10.5). On any other outcome
  (no connection, a timeout, a redirect, `408`, `429`, or `5xx`), the instance answers
  `502 identity_unavailable`.
- A client MAY also ask the other host directly.
- The answer is not trusted. A client verifies it as Section 8 says.
- Errors: `account_not_found`, `account_destroyed`, `federation_refused`, `identity_unavailable`.

#### 9.5.3 `POST accounts`

Registers an account. `Shyake-Address` is the new address. The signature is checked with the
`identity_key` in the body.

```json
{"identity_key": "<b64>", "recovery_key": "<b64>", "endorsement": "<b64>", "invite": "..."}
```

- `invite` is present only when the instance's registration policy is `invite`.
- The instance MUST check, in this order:
  1. The body follows Section 9.1 (`400 bad_request`).
  2. `Shyake-Address` is present, is a canonical address, and its host is the instance's host
     (`400 address_invalid`).
  3. The proof of work. Its challenge is the fingerprint of the new identity followed by the
     address (Section 13.1, `403 pow_invalid`).
  4. The checks of Section 9.3, with the `identity_key` of the body.
  5. The endorsement verifies with the identity key and passes the checks of Section 9.5.4.
  6. When the address is already registered with an identity of the same fingerprint, the
     instance answers `201` again and changes nothing.
  7. The registration policy is not `closed` (`403 registration_closed`).
  8. The address is neither registered nor reserved (`409 address_taken`).
  9. The invite code, when the policy is `invite` (`403 invite_required`, `403 invite_invalid`).
- Answers `201` with `{}`.
- Errors: `address_invalid`, `address_taken`, `registration_closed`, `invite_required`,
  `invite_invalid`, `pow_invalid`, `malformed_object`.

#### 9.5.4 `PUT accounts/<address>/endorsement`

```json
{"endorsement": "<b64>"}
```

- The instance MUST verify the endorsement with the account's identity key. It MUST reject one
  whose `not_after` is more than 300 seconds in the past, whose `not_before` is more than 300
  seconds in the future, or whose validity period is longer than `max_validity` (Section 7.2).
- The instance then stores it as Section 7.2 says. Answers `200` with `{}`.
- Errors: `malformed_object`, `time_out_of_window`, `auth_failed`.

#### 9.5.5 `POST accounts/<address>/replacement`

Signed with the account's current recovery key.

```json
{"statement": "<b64>", "endorsement": "<b64>"}
```

- The instance MUST check that the statement's `address` is the account, its `old_fingerprint` is
  the current fingerprint, and its signature is valid for the current recovery key.
- It MUST verify the endorsement with the statement's `new_identity_key`, and check its times as
  Section 9.5.4 says (`401 time_out_of_window`).
- It MUST refuse a 65th statement for the account (`400 bad_request`).
- It MUST refuse a statement whose `new_identity_key` is the current identity key or one that an
  earlier statement of the account replaced. An identity key is never used again once replaced.
- A statement or endorsement that fails a check with no code here answers `400 malformed_object`.
- It then applies Section 7.5. Answers `200` with `{}`.

#### 9.5.6 `DELETE accounts/<address>`

Signed with the account's recovery key. Destroys the account as Section 7.6 says. Answers `200`
with `{}`.

#### 9.5.7 `POST mail`

Submits an envelope from the account. Needs a proof of work whose challenge is the Mail ID.

```json
{"envelope": "<b64>"}
```

- Section 10.1 lists the checks. Answers `201` with `{"mail_id": "<hex>"}`, or `200` with the same
  body when the instance already holds the mail.

#### 9.5.8 `GET mail`

Lists mailbox entries, oldest first.

- `folder` is `inbox` or `sent`. REQUIRED.
- `after` is a cursor from an earlier answer. Without it the list starts at the oldest entry.
- `limit` is 1 to 500. Default 100.
- `wait` is 0 to 30 seconds. Default 0. When the list after the cursor is empty, the instance
  holds the request open until a new entry arrives or `wait` seconds pass. This is how clients learn
  of new mail without polling often.

```json
{"entries": [{"mail_id": "<hex>", "sender": "flat_white@shyake-latte.workers.dev",
              "recipient": "salmon@eee.coffee", "created_at": 1764300000,
              "received_at": 1764300002, "size": 9134}],
 "cursor": "<opaque>"}
```

- `size` is the envelope's size in bytes.
- `cursor` is opaque to the client. Passing it as `after` lists only newer entries.
- `cursor` consists only of the characters `A-Z a-z 0-9 . _ ~ -`, and is at most 128 characters.
- Cursors are monotonic. A cursor stays valid when the mail it points at is burned.
- An instance answers `400 bad_request` to a cursor it did not issue, such as one from before the
  instance moved (Section 16.3). It never reads such a cursor as a position in its list, for
  example because every cursor holds a random value chosen at import. The client then lists from
  the oldest entry again and skips the Mail IDs it already holds.
- When `entries` is empty, `cursor` is the `after` that the client sent, or a cursor for the end of
  the list when the client sent none. It is never empty.
- An entry lists only what the envelope header already shows. To read a mail, the client fetches
  the envelope.

#### 9.5.9 `GET mail/<mail_id>`

```json
{"envelope": "<b64>", "folders": ["inbox"], "received_at": 1764300002}
```

- Errors: `mail_not_found`.

Design note: envelopes never change, so a client fetches each one once and keeps it. The Mail ID
lets the client check that the instance returned the right one.

#### 9.5.10 Blocks

- `<target>` is a canonical address (`flat_white@shyake-latte.workers.dev`) or a canonical host
  (`shyake-latte.workers.dev`).
- `GET blocks` answers `{"blocks": ["<target>", "..."]}`.
- `PUT` and `DELETE` answer `200` with `{}` and are idempotent. A target that is neither a canonical
  address nor a canonical host answers `400 address_invalid`.

#### 9.5.11 `POST relay` and `POST relay/burn`

Used between instances only. Section 10.4 and Section 11 describe them.

```json
{"envelope": "<b64>", "pow": "<b64>"}
```

Both members are REQUIRED, and a missing or undecodable one is `400 bad_request` (Section 9.1).
`pow` is the nonce of Section 13.1. A nonce that is not 16 bytes fails step 2 of Section 10.4.

```json
{"statement": "<b64>"}
```

#### 9.5.12 `PUT accounts/<address>/links`

Replaces the account's links to OpenPGP keys (Section 8.7).

```json
{"links": [{"text": "<link text>", "identity_key": "<b64>", "recovery_key": "<b64>",
 "signature": "<b64>", "openpgp_signature": "<b64>"}]}
```

- `links` has at most 4 entries. An empty list removes every link. The instance checks the count
  with the body, before Section 9.3, and answers `400 malformed_object` to more than 4. It checks
  the count before the members of each link, so more than 4 links answer `malformed_object` even
  when one of them breaks Section 9.1.
- After the checks of Section 9.3, the instance MUST check every link, and answers
  `400 malformed_object` when one fails:
  1. Checks 1 to 3 of Section 8.7.
  2. The text's `fingerprint` is the account's current fingerprint, or the `old_fingerprint` of one
     of the account's statements.
  3. `openpgp_signature` has 1 to 8192 bytes.
- The instance does not verify OpenPGP signatures.
- The instance keeps the links in the order of the request, and an import keeps the order of the
  export. `GET accounts/<address>` (Section 9.5.2) and the instance data export (Section 16.3)
  list them in that order.
- The instance keeps the links through identity replacements. It deletes them when it destroys the
  account.
- Answers `200` with `{}`.
- Errors: `malformed_object`, `auth_failed`.

### 9.6 Notification Channel

An instance MAY serve a WebSocket (RFC 6455) that tells a client when a folder of its account gets
a new entry. The client still lists and fetches mail as Section 9.5 says. The channel replaces only
the waiting of Section 9.5.8. An instance that serves it sets `notify` to `true` in its descriptor
(Section 4.1.10).

Opening:

- The client opens `wss://<host>/_shyake/v1/notify` with no query and no signature headers.
- An instance answers `400 bad_request` (Section 9.1) when it does not serve the channel, and
  when the request is not a WebSocket upgrade. One that refuses to open the channel answers with
  the errors of Section 9.2, for example `429 rate_limited`.
- A request is a WebSocket upgrade when it has the headers that RFC 6455, Section 4.1, requires,
  in this form: one `Upgrade` whose value is the single token `websocket`, `Connection` with the
  token `Upgrade`, one `Sec-WebSocket-Key` whose base64 decodes to 16 bytes, and
  `Sec-WebSocket-Version: 13`. Tokens are compared without regard to ASCII case. An `Upgrade` with
  another token as well, such as `h2c, websocket`, is not an upgrade. The client sends these
  headers.
- When an instance that serves the channel answers `400` because a request is not a WebSocket
  upgrade, and the request has a `Sec-WebSocket-Version` other than `13`, the answer has the header
  `Sec-WebSocket-Version: 13` (RFC 6455, Section 4.4). No other answer has it.
- Some platforms handle part of the handshake before the instance sees the request. They replace
  `Connection`, `Sec-WebSocket-Key`, or `Sec-WebSocket-Version` with headers of their own, or
  answer some malformed handshakes themselves. An instance on such a platform checks the headers
  as it sees them, and MUST document what the platform does. Only a malformed handshake gets a
  different answer, because a client sends the headers above.
- An instance MUST NOT refuse a channel for its `Origin` header. The login authenticates the
  channel, not a cookie, so a page of another origin that opens one gains nothing.

Messages are WebSocket text messages. Each holds one JSON object that follows Section 9.1, except
`ping` and `pong` below. A message from the client is at most 8192 bytes.

Login:

1. Once the channel is open, the instance sends `{"challenge": "<b64>"}`, 32 random bytes that are
   new for each channel.
2. The client answers `{"address": "<address>", "signature": "<b64>"}`. The signature is made with
   the account's identity key, with the context `shyake/v1/notify`, over these bytes (Section 6.1):

   | Field | Type | Notes |
   |---|---|---|
   | `host` | `ascii8` | The canonical host of the instance |
   | `address` | `address` | The account |
   | `challenge` | `bytes[32]` | From the instance's first message |

3. The instance checks that the account exists and is not destroyed, and that the signature
   verifies with its identity key. It then sends `{"ready": true}`.

Notifications:

- After `ready`, the instance sends `{"folder": "inbox"}` or `{"folder": "sent"}` when that
  folder of the account gets a new entry. One message MAY stand for several entries.
- A notification carries nothing else. The client then lists the folder from its cursor
  (Section 9.5.8).
- Notifications are not guaranteed. Each time a client opens the channel, it lists the folders it
  follows, because notifications sent while it was away are lost.

Keeping the channel open:

- Either side MAY send WebSocket pings, and the other answers with pongs (RFC 6455).
- A client that cannot send pings, such as a browser, sends the text `ping`, and the instance
  answers `pong`.
- A client SHOULD send a ping when it has received nothing for 60 seconds.
- A client that loses the channel SHOULD open it again after a delay that starts at 1 second and
  doubles with each failure, up to 5 minutes. Meanwhile it MAY wait with `wait` (Section 9.5.8).

The instance closes the channel with one of these codes:

| Code | Meaning |
|---|---|
| 4000 | The client sent a message that this section does not allow |
| 4001 | The login failed, or did not arrive within 10 seconds |
| 4002 | The account's identity was replaced (Section 7.5), or the account was destroyed |
| 4003 | The account has too many channels open |

Rules:

- The client sends one login. The instance closes the channel with `4000` on any other message
  from the client except `ping`, on a binary message, on a message longer than 8192 bytes, and on
  a login that is not a JSON object with the string members `address` and `signature`.
- A login fails, with `4001`, when its address is not the canonical address of an account of the
  instance, when the account is destroyed, and when the signature does not decode or does not
  verify. A login that arrives more than 10 seconds after the channel opened also fails, even if
  the instance has not closed the channel yet.
- An instance MUST close every channel of an account with `4002` when it replaces the account's
  identity or destroys the account.
- An instance MAY limit the channels of one account. It SHOULD allow at least 8. The limit counts
  the channels that have logged in. The instance checks it once a login verifies, and closes a
  channel over the limit with `4003`.
- Opening a channel counts against the limits of Section 13.4. An instance logs it as
  `GET notify`.

Design note: a waiting request (Section 9.5.8) ends every 30 seconds, and the client sends a new
one. A channel costs one request to open and nothing while no mail arrives. A browser cannot set the
headers of Section 9.3 on a WebSocket, so the client logs in on the channel. The challenge is new
for each channel, so a captured login cannot be replayed, and the host in the signed bytes keeps one
instance from passing another instance's challenge to its users.

## 10. Delivery and Federation

### 10.1 Submission

When an account submits an envelope (`POST mail`), its instance MUST check, in this order:

1. The envelope is not larger than the instance's `max_envelope_size` (`413 envelope_too_large`).
2. The proof of work meets the instance's `pow_bits`, with the Mail ID as challenge
   (`403 pow_invalid`). The Mail ID is the SHA-256 of the envelope bytes, so this needs no decoding
   of the envelope itself.
3. The request is signed by the account's identity key (Section 9.3).
4. The envelope decodes strictly and follows the rules of Section 6.5, padding length included
   (`400 malformed_object`).
5. The envelope's `sender` is the account (`400 malformed_object`).
6. `created_at` is within 300 seconds of the instance's clock (`401 time_out_of_window`).
7. The envelope's signature is valid for the account's identity key (`400 malformed_object`).
8. The Mail ID is not burned on this instance (`410 burned`, Section 11).

If the instance already holds the mail, it answers `200` with the Mail ID and does nothing more.
Otherwise it delivers locally (Section 10.2) or relays (Section 10.3).

Design note: the instance can check the signature, but not the key slots or the content. A client
still verifies every mail itself (Section 8.2).

### 10.2 Local Delivery

When the recipient's host is the instance's own host:

1. The recipient account MUST exist and not be destroyed (`404 account_not_found`,
   `410 account_destroyed`).
2. The recipient MUST NOT have blocked the sender's address or the sender's host (`403 blocked`).
3. The recipient's mailbox MUST have space for the mail (`507 mailbox_full`).
4. The instance stores one `sent` entry for the sender and one `inbox` entry for the recipient. A
   mail to oneself gets both entries in the same account.
5. It answers `201` with the Mail ID.

### 10.3 Relay

When the recipient's host is another host:

1. The instance's federation policy MUST allow the recipient's host (Section 12.3,
   `403 federation_refused`).
2. The instance sends `POST relay` to `https://<recipient host>/_shyake/v1/relay` with the envelope
   and the client's proof of work. It waits at most 15 seconds.
3. If the other instance answers `2xx`, the instance stores the `sent` entry and answers `201`.
4. If the other instance answers `4xx` other than `408` and `429`, or `507`, with an error body
   whose `error` is a code of Section 9.2, the instance stores nothing and answers with the same
   status and `error` code.
5. On any other outcome (no connection, a timeout, a redirect, `408`, `429`, another `5xx`, or a
   refusal without such a code), the instance stores nothing and answers
   `502 relay_unreachable`.

Rules:

- Instances relay synchronously and never queue mail. The sender's `created_at` stops being
  accepted 300 seconds after it was set, and only the sender's client can sign a new envelope.
- When a send fails, the client keeps the mail as a draft. It MAY submit the same envelope again
  while `created_at` is in the window. After that it MUST build a new envelope, which has a new Mail
  ID.
- A client SHOULD mint a proof of work that meets the larger of its own instance's and the
  recipient instance's `pow_bits` (Section 9.5.2).

### 10.4 Receiving a Relay

When an instance receives `POST relay`, it MUST check, in this order:

1. The envelope is not larger than `max_envelope_size` (`413 envelope_too_large`).
2. The proof of work meets the instance's `pow_bits`, with the Mail ID as challenge
   (`403 pow_invalid`).
3. The envelope decodes strictly and follows the rules of Section 6.5 (`400 malformed_object`).
4. The recipient's host is the instance's own host, and the recipient account exists and is not
   destroyed (`404 account_not_found`, `410 account_destroyed`).
5. The sender's host is not the instance's own host, and the federation policy allows it
   (`403 federation_refused`).
6. `created_at` is within 300 seconds of the instance's clock (`401 time_out_of_window`), and the
   Mail ID is not burned on this instance (`410 burned`).
7. The recipient has not blocked the sender's address or host (`403 blocked`).
8. The instance fetches the sender's identity from the sender's host (`GET accounts/<sender>`),
   and the envelope's signature is valid for that identity key. It MAY cache the identity for up to
   300 seconds. A host that Section 10.5 refuses is `403 federation_refused`, and the instance does
   not connect. An answer other than `2xx`, a `2xx` answer that a client would reject
   (Section 9.5.2), or none, is `502 identity_unavailable`. A signature that does not verify is
   `400 malformed_object`.

Then it stores the `inbox` entry, if it does not hold the mail yet, and answers `201` with the Mail
ID. A full mailbox answers `507 mailbox_full`.

Important boundary: the relay endpoint does not ask who is calling. Only the sender's own host
can say which identity key signs for the sender, so an envelope that passes step 8 is genuine,
whoever delivers it.

### 10.5 Outbound Requests

An instance connects to other hosts for relays, relayed burns, and identity lookups. Those hosts
come from addresses that anyone can write. An instance MUST therefore:

- Resolve the host before it connects, and refuse it when any resolved address is reserved, as
  defined below.
- Connect only to an address it checked, so that a second resolution cannot lead elsewhere.
- Not follow HTTP redirects.
- Use HTTPS, on port 443 or on the port in the address.
- Wait at most 15 seconds for each answer, and treat a later answer as none.
- Read at most 1048576 bytes of each answer, counted after any content coding is removed, and
  treat a longer answer as none. An answer without whitespace between tokens, and without members
  this specification does not define, is always shorter.

A reserved address is an IPv4 address in a block of the table below, an IPv6 address outside
`2000::/3`, or an IPv6 address in a block of the table below. An IPv4-mapped IPv6 address
(`::ffff:0:0/96`) counts as the IPv4 address it holds.

| Block | What it is |
|---|---|
| `0.0.0.0/8` | This network |
| `10.0.0.0/8` | Private |
| `100.64.0.0/10` | Shared address space (carrier-grade NAT) |
| `127.0.0.0/8` | Loopback |
| `169.254.0.0/16` | Link-local |
| `172.16.0.0/12` | Private |
| `192.0.0.0/24` | IETF protocol assignments |
| `192.0.2.0/24` | Documentation |
| `192.88.99.0/24` | Deprecated 6to4 relay anycast |
| `192.168.0.0/16` | Private |
| `198.18.0.0/15` | Benchmarking |
| `198.51.100.0/24` | Documentation |
| `203.0.113.0/24` | Documentation |
| `224.0.0.0/4` | Multicast |
| `240.0.0.0/4` | Reserved, with the limited broadcast address |
| `2001::/23` | IETF protocol assignments, Teredo included |
| `2001:db8::/32` | Documentation |
| `2002::/16` | 6to4 |
| `3fff::/20` | Documentation |

The blocks come from the IANA IPv4 and IPv6 Special-Purpose Address Registries. A whole block
counts, even where a registry marks a part of it globally reachable. Every IPv6 address outside
`2000::/3` counts, among them loopback `::1`, unspecified `::`, NAT64 `64:ff9b::/96`, unique local
`fc00::/7`, link-local `fe80::/10`, and multicast `ff00::/8`.

A refused host gets `403 federation_refused`. An instance MAY have an explicit setting for
development and testing that names hosts it may reach at reserved addresses and over plain HTTP.
It MUST be off by default and MUST NOT widen the rules for any host it does not name. The
conformance suites use it (Section 19). An implementation whose platform cannot reach private
networks MAY rely on the platform for the first two rules, and MUST document that it does.

## 11. Burn

Burn removes a mail from every instance that holds it. The sender and the recipient can both burn
a mail, and burning removes it for both.

### 11.1 Burning a Mail

1. The client signs a Burn Statement (Section 6.7) with its identity key. The `actor` is its own
   address.
2. It sends the statement with `POST burn` to its own instance.
3. The instance MUST check that the request's account is the `actor`, and that the statement's
   signature is valid for the actor's identity key (`400 malformed_object`).
4. If the instance holds the mail, it MUST check that the `actor` is the mail's sender or
   recipient (`403 not_a_party`). It then deletes every entry of the mail on this instance, in both
   folders, and keeps a burn record (Section 11.3).
5. If it does not hold the mail but keeps a burn record for the Mail ID, it MUST check that the
   `actor` is the sender or the recipient in the record (`403 not_a_party`), and goes on to step 6.
   Otherwise it answers `404 mail_not_found`.
6. If the other party's host is another host, the instance sends `POST relay/burn` with the
   statement to that host and waits at most 15 seconds. It marks the record as relayed when that
   host answers `2xx`. When its federation policy or Section 10.5 refuses the host, it does not
   connect, and the relay has failed.
7. It answers `200` with `{"relay": "done"}`, `{"relay": "failed"}`, or `{"relay": "none"}` when the
   other party is local.

When the relay fails, the client MAY send the same statement with `POST burn` again later. The
instance relays it again from its burn record. It sends `POST relay/burn` on every `POST burn`,
also when the record is already marked as relayed. Burn Statements do not expire, because burning
twice changes nothing.

### 11.2 Receiving a Burn

When an instance receives `POST relay/burn`, it MUST:

1. Decode the statement strictly (`400 malformed_object`).
2. If it does not hold the mail, answer `200` with `{}` and do nothing more.
3. Check that the `actor` is the mail's sender or recipient (`403 not_a_party`), and that the
   actor's host is not the instance's own host and the federation policy allows it
   (`403 federation_refused`).
4. Fetch the actor's identity from the actor's host (Section 10.5), and check that the statement's
   signature is valid for that identity key. A host that Section 10.5 refuses is
   `403 federation_refused`, and the instance does not connect. An answer other than `2xx`, a
   `2xx` answer that a client would reject (Section 9.5.2), or none, is
   `502 identity_unavailable`. A signature that does not verify is `400 malformed_object`.
5. Delete every entry of the mail, keep a burn record, and answer `200` with `{}`.

### 11.3 Burn Records

- When an instance burns a mail, it keeps a burn record: the Mail ID, the sender and recipient
  addresses, and the envelope's `created_at`. When the other party is on another host, the record
  also holds the Burn Statement and whether its relay succeeded.
- An instance MUST refuse to store an envelope whose Mail ID has a burn record (`410 burned`).
- It MUST keep the record at least until the envelope's `created_at` is more than 300 seconds in the
  past. After that, the time check of Section 10 rejects the envelope anyway.
- It SHOULD keep a record whose relay has not succeeded for 7 days, so that the client can retry
  (Section 11.1). After that it MAY drop the record.

### 11.4 Limits

- Burn removes copies on instances. It cannot remove a copy that a client has saved.
- An instance that does not follow this section can keep its copy. The sender's client cannot
  detect that.
- A client MAY delete its own cached copy of a mail that its instance no longer lists. What it does
  with mail the user chose to save is implementation-defined.

## 12. Instance Policy

### 12.1 Instance Descriptor

Every instance MUST answer `GET instance` (Section 9.5.1). Clients SHOULD read it before they
register, so that they can ask for an invite code when one is needed.

### 12.2 Registration

| Policy | Behavior |
|---|---|
| `open` | Anyone can register, with a proof of work |
| `invite` | Registration needs a valid invite code, and a proof of work |
| `closed` | The instance answers `403 registration_closed` |

- An invite code is a string of 1 to 64 printable ASCII characters (0x21 to 0x7E, Section 6.1).
  How codes are created, how many times each can be used, and when they expire are
  implementation-defined.
- The invite code is part of the signed request body, so it cannot be swapped in transit.
- An instance MAY reserve addresses (for example, `admin`). Destroyed addresses stay reserved
  (Section 7.6). A reserved address answers `409 address_taken`.

### 12.3 Federation

| Policy | Behavior |
|---|---|
| `open` | Exchange mail and identity lookups with any host |
| `allowlist` | Exchange them only with hosts on the operator's list |
| `off` | Local delivery only |

- The policy applies in both directions: relays out (Section 10.3), relays in (Section 10.4), burns,
  and identity lookups for other hosts (Section 9.5.2).
- A refused host gets `403 federation_refused`.
- How the operator sets the allowlist is implementation-defined. The list itself is not published.

### 12.4 Limits

- `max_envelope_size` MUST be between 65536 and 786432 bytes. RECOMMENDED: 262144.
- A sender's client SHOULD check the recipient instance's `max_envelope_size` before it sends.
- Mailbox quotas and retention are implementation-defined. An instance with a retention period
  MUST document it. A full mailbox answers `507 mailbox_full`.
- An instance MAY limit the share of one inbox that the mail of one sender address, or of one
  sender host, can fill. Mail over that share answers `507 mailbox_full`.

Design note: the limit counts the envelope, the bytes an instance receives, because an instance
never sees the plaintext. The envelope adds about 8 KB to the padded plaintext of Section 6.6, so
an envelope of 786432 bytes carries at most 770048 bytes of padded plaintext, and one of 262144
bytes at most 253952. At the ceiling the body of `POST mail` stays near 1 MiB, and an instance on
the Cloudflare Workers Free plan can still check the envelope within its CPU time. A larger file
travels in parts (Section 6.6). A much higher ceiling would need the envelope sent as a binary
body, since base64url in JSON costs that plan about 4 ms of CPU time for each MiB.

## 13. Abuse Resistance

### 13.1 Proof of Work

Two requests need a proof of work: registration and mail submission. The same proof travels with a
relayed mail. No other request needs one.

```text
h = SHA-256("shyake/v1/pow" ‖ challenge ‖ nonce)
```

- `nonce` is 16 bytes, chosen by the client, sent in the `Shyake-Pow` header (or the `pow` field
  of a relay) as base64url.
- The proof is valid when the first `pow_bits` bits of `h` are zero, counting from the most
  significant bit of `h[0]`.
- The decoded nonce MUST be exactly 16 bytes.
- `challenge` for registration: the fingerprint of the new identity (32 bytes) followed by the
  canonical address in ASCII.
- `challenge` for mail: the Mail ID (32 bytes).

Rules:

- `pow_bits` is implementation-defined, between 16 and 28. RECOMMENDED: 22.
- An instance MUST check the proof before it verifies any signature or reads its storage.

Design note: the challenge binds the proof to one request. A proof cannot be spent on a second
request, and spending it again on the same request changes nothing (Section 9.4), so instances keep
no record of used proofs. A proof costs the same for every envelope size. Making large mails cost
more would slow every sender of attachments, while an attacker with a GPU fills a mailbox in
seconds either way. Quotas and the share of Section 12.4 limit that instead.

### 13.2 Time Window

- Signed requests (Section 9.3) and envelope submissions and relays (Section 10) are accepted only
  within 300 seconds of the instance's clock.
- Clients SHOULD keep their clock synchronized. A client that gets `time_out_of_window` SHOULD tell
  the user to check the clock.

### 13.3 Blocks

- An account can block an address or a whole host (Section 9.5.10).
- Instances enforce blocks on local delivery and on relays. The sender gets `403 blocked`.
- Blocks are stored on the recipient's instance and never sent to other instances.

### 13.4 Rate Limits

- An instance SHOULD limit requests per account, per client network address, and per remote host.
  The limits are implementation-defined.
- An instance over a limit answers `429 rate_limited` and SHOULD send a `Retry-After` header.
- An instance MUST NOT log request bodies, request targets, addresses, Mail IDs, or client network
  addresses. It logs the endpoint instead, for example `GET mail/<mail_id>`. Its limits MAY hold
  addresses and client network addresses in memory. Beyond that, what it logs is
  implementation-defined and MUST be documented.

## 14. Account Export Format

An account export moves an account to another client. It is the only client storage format that
this specification fixes, so that any client can import what another exported.

### 14.1 Container

| Field | Type | Notes |
|---|---|---|
| `magic` | `bytes[4]` | `SHYX` |
| `version` | `u8` | `1` |
| `log2_n` | `u8` | scrypt cost, `N = 2^log2_n`. MUST be 15 to 20. RECOMMENDED: 17 |
| `salt` | `bytes[32]` | Random |
| `nonce` | `bytes[12]` | Random |
| `ciphertext` | `var32` | The encrypted payload (Section 14.2) and its tag |

Encryption:

```text
key        = scrypt(passphrase, salt, N = 2^log2_n, r = 8, p = 1, dkLen = 32)
header     = magic ‖ version ‖ log2_n ‖ salt ‖ nonce
ciphertext = ChaCha20-Poly1305.Seal(key, nonce, aad = header, pt = payload)
```

- `passphrase` is the UTF-8 encoding of the passphrase in Unicode Normalization Form C. It MUST NOT
  be empty.
- scrypt with `r = 8` needs `1024 × N` bytes of memory: 32 MiB at `log2_n = 15`, 128 MiB at 17,
  and 1 GiB at 20. A client on a small device SHOULD write a lower value. Every client MUST be able
  to import every value from 15 to 20.
- A client MUST NOT write an export without encryption.

### 14.2 Payload

| Field | Type | Notes |
|---|---|---|
| `version` | `u8` | `1` |
| `address` | `address` | The account |
| `identity_key` | `bytes[2592]` | ML-DSA-87 public key |
| `identity_secret` | `bytes[4896]` | ML-DSA-87 secret key, FIPS 204 encoding |
| `recovery_key` | `bytes[2592]` | ML-DSA-87 public key. Never the recovery secret |
| `kem_keys` | `list16<kem_entry>` | Every encryption key not yet deleted, newest first |
| `contacts` | `list32<contact_entry>` | Every contact |
| `statements` | `list16<var32>` | The account's own Identity Replacement Statements, oldest first |
| `exported_at` | `u64` | |

Each `kem_entry`:

| Field | Type | Notes |
|---|---|---|
| `kem_secret` | `bytes[3168]` | ML-KEM-1024 decapsulation key, FIPS 203 encoding |
| `endorsement` | `bytes[6216]` | The key's Key Endorsement |

Each `contact_entry`:

| Field | Type | Notes |
|---|---|---|
| `address` | `address` | |
| `identity_key` | `bytes[2592]` | |
| `recovery_key` | `bytes[2592]` | |
| `replaced_keys` | `list16<bytes[2592]>` | Earlier identity keys, oldest first |
| `state` | `u8` | `1` for `tofu`, `2` for `verified` |
| `first_seen` | `u64` | |

Ordering rules, so that every payload has one valid encoding (Section 6.1):

- `kem_keys` has at least one entry. Entries are in strictly decreasing order of their
  endorsement's `not_before`. The first entry is the current encryption key.
- `contacts` are in strictly increasing byte order of their canonical `address`, so no address
  appears twice.
- `replaced_keys` of a contact are oldest first, no key appears twice, and there are at most 64.
- `statements` are oldest first, and there are at most 64.

A decoder MUST reject a payload that breaks these rules.

Saved mail and drafts are not part of the export. How a client moves them is implementation-defined.

### 14.3 Import

A client that imports an export MUST:

1. Decrypt it and decode the payload strictly (Section 6.1).
2. Check that `identity_secret` belongs to `identity_key`, and that each `kem_secret` belongs to the
   key in its endorsement. A secret key belongs to its public key only in its canonical encoding:
   decoding it and encoding it again by FIPS 203 or FIPS 204 gives the same bytes. An ML-DSA-87
   secret key also belongs only when every coefficient of its `s1` and `s2` is in [−2, 2], and its
   `rho`, `s1`, and `s2` give its public key, its `tr`, and its `t0` (FIPS 204, Algorithm 6). An
   ML-KEM-1024 secret key also belongs only when its `ek` is the public key, its `H(ek)` is right,
   and it decapsulates what that public key encapsulates. Nothing checks `K` of ML-DSA-87 or `z` of
   ML-KEM-1024: they are random.
3. Verify the endorsement of the first entry of `kem_keys`, the current key, with
   `identity_key`. The other entries are retired keys, kept only to read mail. An identity that was
   replaced since may have signed their endorsements (Section 7.5), so an importer does not verify
   them.
4. Decode each of `statements` strictly and check them as Section 8.4 checks a chain, from the
   first statement on: every statement's `address` is the payload's `address`, each later
   statement names the fingerprint that the one before it introduced and verifies with that one's
   `new_recovery_key`, no fingerprint and no `new_identity_key` appears twice, and the last one
   introduces `identity_key` and `recovery_key`. The first statement's signature cannot be
   checked, because the export does not hold the recovery key that made it.
5. Fetch the account's published identity (Section 9.5.2) and run the self-monitoring check
   (Section 7.7) before it sends anything.

If any step fails, the client MUST reject the whole export.

### 14.4 One Active Client

- An account MUST be active on one client at a time. Two clients that rotate encryption keys for the
  same account would replace each other's endorsements.
- A client SHOULD warn the user, when it exports, that the old client needs to stop using the
  account once the new one imports it.

### 14.5 Moving to Another Instance

There is no move procedure. A user who moves registers the same identity at a new address and tells
contacts the new address. Contacts add it as a new contact and see the same fingerprint, so they
can tell that it is the same identity.

## 15. Client Conformance Requirements

This section collects the requirements on clients. The sections it cites are normative.

### 15.1 Security

A conforming client MUST:

- Generate all keys on the device, and never send a secret key anywhere except inside an encrypted
  export (Section 7.1, Section 14).
- Never store the recovery seed or the recovery secret key (Section 7.1).
- Verify every mail as Section 8.2 says before it shows any part of it.
- Verify the recipient's endorsement as Section 8.3 says before it sends.
- Pin identities and handle identity changes as Section 8.4 says. It never accepts an unproven
  identity change without an explicit user action.
- Delete retired encryption secret keys as Section 7.3 says, and keep saved mail readable as
  Section 7.4 says.
- Run self-monitoring as Section 7.7 says.
- Never send contact records to an instance (Section 4.1.9).
- Show fingerprints in the display form of Section 8.5.
- Escape control characters, including terminal escape sequences, in text from other users before
  it shows that text (Section 18).
- Never open or run an attachment by itself. Before it writes one to a file, clean its name for the
  local file system, write only inside the directory the user chose, and never replace an existing
  file without asking (Section 6.6).

### 15.2 Functions

A conforming client MUST be able to:

- Create an account, with a new recovery phrase or with a given recovery public key (Section 7.1).
- Register it, with an invite code when the instance needs one (Section 9.5.3).
- Add a contact and verify it by comparing the fingerprint (Section 8.1, Section 8.6).
- Send a mail, a reply, and a mail to itself (Section 6.5).
- Send a mail to several recipients, blind copies included (Section 6.6).
- List and read the inbox and the sent mail (Section 9.5.8).
- Burn a mail (Section 11).
- Block and unblock an address or a host (Section 9.5.10).
- Rotate encryption keys (Section 7.2).
- Replace the identity with the recovery phrase (Section 7.5).
- Destroy the account (Section 7.6).
- Export and import the account (Section 14).

### 15.3 Recommended

A client SHOULD:

- Rotate keys and process mail in the background (Section 7.2, Section 7.3).
- Keep a failed mail as a draft (Section 10.3).
- Accept a pasted verification URI (Section 8.6).
- Show the randomart of fingerprints (Appendix A).
- Wait for new mail on the notification channel where the instance offers it (Section 9.6), and
  otherwise with `wait`, instead of polling often (Section 9.5.8).
- Send and save attachments, and join files that arrive in parts (Section 6.6).
- Read the Instance Descriptor before registering (Section 12.1).
- Show threads, by following `in_reply_to` (Section 6.6).
- Show `to` and `cc`, and offer to answer every recipient (Section 6.6).
- Check the links to OpenPGP keys of a contact, and let the user publish links of its own
  (Section 8.7).
- Encrypt secret keys at rest and clear them from memory after use (Section 7.8).
- Offer every function without interaction, for automated use. For example: options instead of
  prompts, machine-readable output, and a passphrase from a file or a key store instead of a
  terminal.

### 15.4 Implementation-Defined

A client MUST document:

- Its `rotation_interval` (Section 7.2).
- How it stores secret keys, saved mail, and drafts.
- What it does with mail that its instance no longer lists (Section 11.4).

## 16. Instance Conformance Requirements

### 16.1 Requirements

A conforming instance MUST:

- Serve exactly one host, under `/_shyake/v1/` (Section 4.1.1, Section 9.1).
- Answer every endpoint of Section 9.5 with the bodies and error codes of Section 9.
- Check requests as Section 9.3 says, and proofs of work as Section 13.1 says.
- Treat every request as idempotent and keep no replay records (Section 9.4).
- Check submissions and relays in the order of Section 10.1 and Section 10.4.
- Relay synchronously and never queue (Section 10.3).
- Burn as Section 11 says, and keep burn records as Section 11.3 says.
- Publish exactly one endorsement per account (Section 7.2), and every Identity Replacement
  Statement (Section 7.5).
- Keep destroyed addresses reserved (Section 7.6).
- Enforce its registration and federation policy (Section 12) and its blocks (Section 13.3).
- Store envelopes byte for byte and never change them.
- Log nothing that Section 13.4 forbids.
- Guard its outbound requests as Section 10.5 says.
- If its descriptor has `notify`, serve the notification channel as Section 9.6 says.

### 16.2 Implementation-Defined

An instance MUST document:

- Its `pow_bits` and `max_envelope_size` (Section 12.4, Section 13.1).
- How invite codes are created and limited (Section 12.2).
- How the federation allowlist is set (Section 12.3).
- Its rate limits, mailbox quotas, and retention (Section 12.4, Section 13.4).
- What it logs (Section 13.4).
- How it recovers an account whose recovery phrase is lost, if it does (Section 7.5).
- How an operator runs an instance data export and import, if it offers them (Section 16.3).

### 16.3 Instance Data Export

An operator moves an instance to another implementation or another machine with an instance data
export. An implementation MAY offer it. One that does MUST follow this section, so that any two
implementations can move data in both directions.

- The export moves a whole instance to one that serves the same host. Addresses hold the host and
  appear in signed objects, so a new host means new accounts (Section 14.5).
- Export and import are operator tools, not endpoints of the HTTP API.
- The export is one consistent state of the instance, for example read in one transaction or while
  the instance is stopped.
- The export holds no secret key. It does hold who wrote to whom and when, and every block. The
  operator MUST protect it as well as the instance's own storage.
- It holds accounts, destroyed addresses, envelopes, mailbox entries, blocks, and burn records. It
  does not hold configuration, invite codes, reserved addresses other than destroyed ones, rate
  limit state, caches, or cursors. The operator sets up configuration and invite codes on the new
  instance.

The export is a stream of records, so that neither side has to hold it in memory. It is encoded by
the rules of Section 6.1 and begins with this header:

| Field | Type | Notes |
|---|---|---|
| `magic` | `bytes[4]` | `SHYI` |
| `version` | `u8` | `1` |
| `host` | `ascii8` | The canonical host of the instance |
| `exported_at` | `u64` | |

Each record follows as:

| Field | Type | Notes |
|---|---|---|
| `kind` | `u8` | Which record, from the list below |
| `body` | `var32` | The record's fields, with no bytes left over |

Kind `1`, an account:

| Field | Type | Notes |
|---|---|---|
| `address` | `address` | |
| `identity_key` | `bytes[2592]` | |
| `recovery_key` | `bytes[2592]` | |
| `endorsement` | `bytes[6216]` | The published Key Endorsement |
| `statements` | `list16<var32>` | Identity Replacement Statements, oldest first |
| `replaced_keys` | `list16<bytes[2592]>` | The identity keys the account replaced, oldest first |
| `links` | `list16<link>` | Links to OpenPGP keys (Section 8.7) |

A `link`:

| Field | Type | Notes |
|---|---|---|
| `text` | `var16` | The link text |
| `identity_key` | `bytes[2592]` | |
| `recovery_key` | `bytes[2592]` | |
| `signature` | `bytes[4627]` | |
| `openpgp_signature` | `var16` | |

Kind `2`, a destroyed address:

| Field | Type | Notes |
|---|---|---|
| `address` | `address` | |

Kind `3`, an envelope:

| Field | Type | Notes |
|---|---|---|
| `envelope` | `var32` | The envelope, byte for byte |

Kind `4`, a mailbox entry:

| Field | Type | Notes |
|---|---|---|
| `address` | `address` | The account |
| `folder` | `u8` | `1` for `inbox`, `2` for `sent` |
| `mail_id` | `bytes[32]` | |
| `received_at` | `u64` | |

Kind `5`, a block:

| Field | Type | Notes |
|---|---|---|
| `address` | `address` | The account that blocks |
| `target` | `ascii8` | A canonical address or host (Section 9.5.10) |

Kind `6`, a burn record (Section 11.3):

| Field | Type | Notes |
|---|---|---|
| `mail_id` | `bytes[32]` | |
| `sender` | `address` | |
| `recipient` | `address` | |
| `created_at` | `u64` | The envelope's `created_at` |
| `burned_at` | `u64` | When this instance burned the mail |
| `relay` | `u8` | `0` when there is nothing to relay, `1` when the relay failed, `2` when it succeeded |
| `statement` | `optional<var32>` | The Burn Statement. Present exactly when `relay` is not `0` |

Kind `7`, the end:

| Field | Type | Notes |
|---|---|---|
| `records` | `u64` | The number of records before this one |
| `hash` | `bytes[32]` | SHA-256 of every byte of the export before this record |

Records come in increasing order of `kind`. Kinds `1` to `6` can repeat or be absent. The end
record comes once, last, and nothing follows it. The entries of one account and folder come in
mailbox order, oldest first.

An importer MUST check all of these, and MUST reject the whole export if any fails:

1. The header's `host` is the importing instance's host. Every object decodes strictly
   (Section 6.1). The `address` of every account, destroyed address, entry, and block has that
   host. No time field of a record, and no envelope's `created_at`, is above 2^53 − 1, the
   largest integer of Section 9.1. The times inside endorsements and statements have no such
   bound, since no answer carries them as JSON integers.
2. No address appears in two records of kind `1` or `2`.
3. Each account's endorsement verifies with its `identity_key`. Its statements, at most 64, pass
   the checks of Section 14.3 step 4 with the account's address, `identity_key`, and
   `recovery_key`. `replaced_keys` has one key per statement, and each key after the first is the
   `new_identity_key` of the statement before it. No identity key appears twice among
   `replaced_keys` and `identity_key`. Its links, at most 4, pass the checks of Section 9.5.12.
4. No two envelopes have the same Mail ID, and at least one entry names each envelope.
5. Each entry names an account of the export and an envelope that came before it. In `inbox` the
   account is the envelope's recipient, and in `sent` it is the sender. No entry appears twice.
   When an account has an entry in both folders for one envelope, a mail to itself, both have the
   same `received_at`, the one `GET mail/<mail_id>` answers (Section 9.5.9).
6. Each block names an account of the export. No block appears twice.
7. No two burn records have the same Mail ID, and no envelope has a burn record's Mail ID. The
   sender or the recipient of each burn record has the instance's host. A statement decodes
   strictly, names the record's Mail ID, and its `actor` is the record's sender or recipient.
8. The end record's `records` and `hash` match the export.

An importer does not verify the signatures of envelopes and Burn Statements. The identity keys that
made them may have been replaced since.

Import:

- An instance imports only into empty storage. If the import fails, the instance stays empty.
- It stores every envelope and entry, even above its own `max_envelope_size` or mailbox quota.
  Those limits apply to new mail.
- After the import, it holds the same accounts, mail, blocks, and burn records, and answers the API
  from them. Destroyed addresses stay reserved. Burn records are kept as Section 11.3 says, counted
  from `burned_at`.
- Cursors from before the import are not valid (Section 9.5.8).

## 17. Failure Model

### 17.1 Verification Failures on the Client

When a mail fails one of the steps of Section 8.2, the client shows the failure instead of the mail.
Implementations SHOULD name failures with these codes, so that tools and logs agree:

| Code | Step | Meaning |
|---|---|---|
| `envelope_malformed` | 1 | The envelope does not decode strictly |
| `mail_id_mismatch` | 2 | The envelope's hash is not the Mail ID asked for |
| `not_addressed_to_me` | 3 | The client's address is neither recipient nor sender |
| `identity_changed` | 4 | The sender's identity differs from the pinned one, with no valid chain |
| `signature_invalid` | 5 | The envelope signature does not verify |
| `signed_by_replaced_key` | 5 | The signature verifies only with a replaced identity key (Section 8.4) |
| `slot_unopenable` | 6 | No own key matches the slot, or the slot does not open |
| `content_malformed` | 7 | The content does not decrypt or does not decode strictly |

Before sending, a failure of Section 8.3 is `endorsement_invalid` (bad signature or validity
period) or `identity_changed`.

A client that has deleted the key a slot needs reports `slot_unopenable`. This is the expected
result for mail on an instance after retirement, unless the client stored the mail first
(Section 7.4).

### 17.2 Instance Errors

| Kind | Codes | What the client does |
|---|---|---|
| Transient | `relay_unreachable`, `identity_unavailable`, `rate_limited`, `internal_error`, any `5xx` | Keep the draft and retry later |
| Clock | `time_out_of_window` | Tell the user to check the clock, then retry |
| Policy | `blocked`, `federation_refused`, `registration_closed`, `invite_required`, `invite_invalid` | Tell the user. Do not retry |
| Account | `account_not_found`, `account_destroyed`, `address_taken` | Tell the user. Do not retry |
| Request | `bad_request`, `malformed_object`, `address_invalid`, `auth_failed`, `pow_invalid`, `wrong_host` | Treat as a bug in the client or a mismatch with the instance |
| Content | `envelope_too_large`, `mailbox_full`, `burned`, `not_a_party`, `mail_not_found` | Tell the user |

### 17.3 Partial Outcomes

- A burn can succeed locally and fail to relay (`{"relay": "failed"}`). The client SHOULD keep the
  Burn Statement and send it again later (Section 11.1).
- A relay that times out may still have reached the other instance. Submitting the same envelope
  again is safe (Section 9.4).
- A client that was offline for a long time keeps its retired keys until it has processed its mail
  (Section 7.3). No mail is lost because of an outage.

## 18. Security Considerations

- **Post-quantum only.** The suite has no classical component. If ML-KEM or ML-DSA were broken,
  nothing would remain to protect mail. This is a deliberate choice (Section 5.1). Implementations
  SHOULD use libraries that are tested against the FIPS vectors and that compute in constant time.
- **Non-repudiation.** Every mail is signed. A recipient can prove to anyone who wrote it. Users who
  need deniability should not use this system for that purpose.
- **First contact.** A contact in state `tofu` can have been substituted by the instance that
  answered the first lookup. Only verification (Section 8.6) rules this out.
- **OpenPGP links.** A link marks a contact verified on the strength of an OpenPGP key, which is
  usually classical (Section 8.7). Whoever can forge that key's signatures, for example with a
  quantum computer, can make a substituted identity look verified. This is the only place where a
  classical algorithm decides anything, and only when the user relies on the link.
- **Recipient lists.** `to` and `cc` are the sender's claim. A blind copy recipient who answers
  every recipient shows that it got the message.
- **Metadata.** Instances see who mails whom and when (Section 3.4). Self-hosting limits this to
  the instances of the other parties.
- **Stolen identity key.** Until the user notices, an attacker can sign mail and endorse its own
  encryption key. Self-monitoring (Section 7.7) shortens this window. The recovery phrase ends it.
- **Recovery phrase.** The phrase controls the account completely. Users SHOULD keep it offline and
  enter it only on a device they trust. A client SHOULD offer a new phrase after each use (Section
  7.5). An operator who shares one recovery key across many accounts makes that phrase a single
  point of failure for all of them.
- **Shared recovery keys.** `GET accounts` publishes each account's recovery key. Anyone can
  therefore link accounts that share one recovery key to one controller.
- **Rotation is not revocation.** An endorsement stays valid until its `not_after`. A malicious
  instance can keep serving an old endorsement to senders while it shows the new one to the
  account's own client. A user who rotates because a secret key may have leaked stays exposed to
  that instance until the old `not_after`. Short validity periods (Section 7.2) limit this.
- **Untrusted text.** Subjects and bodies come from other users. Clients MUST escape control
  characters, including terminal escape sequences, before they show them.
- **Attachments.** An attachment is a file from another user, and its name and media type are what
  the sender chose. A client that opens attachments by itself, or trusts their names as paths, lets
  any sender run code or overwrite files (Section 15.1).
- **Outbound requests.** Addresses name hosts that instances connect to. Section 10.5 keeps
  instances from being turned against private networks or used as open proxies.
- **Export passphrase.** An export is as strong as its passphrase. Clients SHOULD refuse weak
  passphrases.
- **Clocks.** Request signatures, endorsements, and envelopes depend on reasonably correct clocks.
  A client with a wrong clock cannot send, but cannot be tricked into accepting expired keys beyond
  the 300-second tolerance either.
- **Replays.** Requests can be replayed within 300 seconds by a party that can read them in transit.
  All requests are idempotent, so the only effect is on blocks (Section 9.4).
- **Padding.** Padmé hides the exact length of a mail, not its order of magnitude.
- **Burn.** Burn depends on every instance holding a copy to follow Section 11. It is not a
  guarantee.
- **Instances.** A malicious instance can refuse service, drop mail, or delay it. The system makes
  this visible to users at most as missing mail. It cannot prevent it.
- **Parsers.** Every decoder handles data from untrusted parties. Implementations SHOULD fuzz their
  decoders of Section 6 and Section 14.

## 19. Test and Validation Matrix

Test profiles:

- `Object Conformance`: a library's encoders, decoders, and cryptographic constructions.
- `Client Conformance`: a client's verification and key lifecycle.
- `Instance Conformance`: one instance, tested through its HTTP API.
- `Federation Conformance`: two instances relaying to each other.

The repository's `conformance/` directory holds the vectors and the black-box suites. Every
library, client, and instance MUST pass the profiles that apply to it.

### 19.1 Object Conformance

- Encode and decode every object of Section 6 and Section 14 against fixed vectors, byte for byte.
- Reject every invalid vector: trailing bytes, short lengths, unknown magic or version, bad
  `optional` tags, non-canonical addresses, invalid UTF-8, NUL bytes, wrong padding, wrong content
  type, recipient lists that are too long or repeat an address, and attachments with a bad name,
  media type, or part.
- Key slots and content encryption with fixed randomness. Vectors fix the ML-KEM encapsulation
  randomness (FIPS 203 `Encaps_internal`) and use deterministic ML-DSA signing, so results are
  reproducible.
- Padmé for lengths around each bucket edge.
- Fingerprints and their display form.
- Recovery phrases, both ways, including bad checksums and unknown words.
- Randomart cells.
- Request signing bytes (Section 9.3), notification logins (Section 9.6), and proofs of work
  (Section 13.1).
- Link texts to OpenPGP keys and their identity key signatures (Section 8.7).

Implementations need test-only access to deterministic key generation, encapsulation, and signing
for these vectors. Production code MUST NOT use it.

### 19.2 Client Conformance

- Each failure of Section 17.1, from a crafted envelope.
- Identity changes with a valid chain, a broken chain, a chain with a wrong address, a loop, more
  than 64 statements, and no chain (Section 8.4).
- Old mail signed by a replaced key, reported as `signed_by_replaced_key`.
- Rotation, and retirement with mail still unprocessed and with all mail processed (Section 7.3).
- Saved mail stays readable after retirement (Section 7.4).
- Self-monitoring alerts on a foreign endorsement and a foreign statement (Section 7.7).
- Export and import round trip, and rejection of a tampered export (Section 14).

### 19.3 Instance Conformance

- Every endpoint of Section 9.5, every error code of Section 9.2 that the endpoint can return.
- Checks of Section 10.1 in order, one failing case each.
- Idempotency: every request sent twice gives the same state.
- Time window edges at ±300 seconds.
- Burn records: envelopes refused while the record is kept, refused by the time check once
  `created_at` is out of the window, and a failed burn relay retried with the same statement.
- Registration policies and invite codes.
- `wrong_host` for a request to another host name.
- Outbound requests refused for reserved addresses and redirects (Section 10.5). Which addresses
  are reserved is checked against shared vectors.
- Logs that hold none of what Section 13.4 forbids, for every request the suite sends.
- The notification channel, where offered: login, a notification for each folder, the closing
  codes, and `ping`.
- Instance data export, where offered: a populated instance moves between every pair of
  implementations that offer it, and the new instance answers the same. An export that breaks a
  rule of Section 16.3 is refused, and the instance stays empty.

### 19.4 Federation Conformance

- Relay, both directions, between two instances.
- Refusals forwarded with their codes. Timeouts reported as `relay_unreachable`.
- Burn relayed, and a relayed burn for an unknown mail ignored.
- Federation policies `allowlist` and `off`, both directions.
- Identity lookups through the proxy, unchanged.
- Every pair of server implementations, for example Go with Go and Go with the Worker.

## 20. Implementation Checklist (Definition of Done)

### 20.1 Library

- Algorithm suite of Section 5.1, with context strings and seeded ML-DSA key generation.
- Every object of Section 6 and Section 14, encoded and decoded strictly.
- Key slots, content encryption, fingerprints, recovery phrases, Padmé, request signing, proofs of
  work.
- `Object Conformance` passes.

### 20.2 Client

- Everything in Section 15.1 and Section 15.2.
- `Client Conformance` passes.
- Section 15.4 documented.

### 20.3 Instance

- Everything in Section 16.1.
- `Instance Conformance` and `Federation Conformance` pass, against itself and against every other
  server implementation.
- Section 16.2 documented.

### 20.4 Before Production (RECOMMENDED)

- Fuzz every decoder.
- Review constant-time behavior of the cryptographic libraries in use.
- Model the mail flow and the identity replacement in a protocol verifier (for example, ProVerif or
  Tamarin).
- Have the specification and `libshyake` reviewed by an outside party.

## Appendix A. Randomart

Randomart helps a user notice that a familiar fingerprint changed. It is not a way to verify a
fingerprint (Section 8.6).

The randomart of a fingerprint is the OpenSSH "drunken bishop" walk over all 32 bytes of `fp`:

```text
width = 17, height = 9
count[x][y] = 0 for all cells
x = 8, y = 4                       # start in the center
for each byte b of fp, in order:
    repeat 4 times:
        x = x + 1 if (b & 1) else x - 1
        y = y + 1 if (b & 2) else y - 1
        clamp x to 0 .. 16 and y to 0 .. 8
        if count[x][y] < 14: count[x][y] = count[x][y] + 1
        b = b >> 2
symbols = " .o+=*BOX@%&#/^"        # index 0 .. 14
cell(x, y) = symbols[count[x][y]]
cell(8, 4) = "S"                   # start
cell(x, y) = "E"                   # end, last position, overrides "S"
```

- The 17 × 9 cells are normative. Every client that draws randomart MUST draw the same cells for
  the same fingerprint.
- The frame and its labels are implementation-defined. RECOMMENDED: `[ML-DSA-87]` in the top border
  and `[SHA256]` in the bottom border.
