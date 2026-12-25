# Design Decisions

Why Shyake is designed the way it is. Each entry states the decision, the reason, and what the
decision gives up. [SPEC.md](../SPEC.md) states the rules. This file explains them.

A decision changes only by a new entry that replaces the old one. Rejected alternatives are listed
so that they are not proposed again without a new reason.

## Scope and Process

### D1. The specification is the authority

- **Decision:** SPEC.md defines the system. Every library, client, and server implements it.
  `libshyake` is one implementation, not the definition.
- **Why:** the pre-refactor SPEC described whatever the CLI did. Several clients in several
  languages need one contract that none of them owns.
- **Gives up:** a single shared library as the shortcut to compatibility. Each language pays for
  its own object layer, checked by the conformance vectors.

### D2. Simpler wins when security is equal

- **Decision:** where two designs give the same security, choose the one with fewer parts.
- **Why:** a system that people can audit is more trustworthy than one with more features.
- **Gives up:** features whose only benefit is convenience or future-proofing.

### D3. Go first, then the Worker

- **Decision:** build `conformance/`, `lib/go`, and `server/go` first. The Cloudflare Worker
  server follows and is required. Then `lib/c` and the POSIX CLI. Other clients come after the
  protocol is stable.
- **Why:** few hands. Two complete lines that pass the conformance suites are worth more than six
  half-finished clients.
- **Gives up:** early availability of the GUI clients.

## Cryptography

### D4. Post-quantum only, at the CNSA 2.0 level

- **Decision:** ML-KEM-1024 and ML-DSA-87. No classical component, no hybrid.
- **Why:** being post-quantum for signatures as well as encryption is the project's identity. Both
  algorithms are FIPS standards. CNSA 2.0 takes the same position.
- **Gives up:** the hedge that a hybrid gives if lattice cryptography is broken. Larger keys and
  signatures: about 7.7 KiB of fixed overhead per mail.
- **Rejected:** X-Wing and composite ML-DSA with Ed25519 signatures.

### D5. One fixed suite, no negotiation

- **Decision:** protocol version 1 has exactly one algorithm suite. A new suite means a new
  version.
- **Why:** no downgrade attacks, and every implementation stays small.
- **Gives up:** algorithm agility within a version.

### D6. Canonical binary encoding for signed objects

- **Decision:** everything that is signed, encrypted, or hashed has one strict binary encoding.
  JSON carries these objects over HTTP only, as base64url.
- **Why:** the pre-refactor protocol signed a JSON subset that every implementation had to rebuild
  byte for byte like cJSON. That cannot be implemented reliably in many languages.
- **Gives up:** human-readable signed objects.

### D7. One AEAD for all mail content, with padding

- **Decision:** subject, body, content type, and reply reference are one plaintext under one key,
  bound to the envelope header as AAD, padded with Padmé.
- **Why:** the pre-refactor protocol encrypted fields separately without AAD, so an instance could
  swap them. Padding hides exact lengths.
- **Gives up:** nothing of value. The overhead is at most about 12%.

## Identity and Keys

### D8. Three keys: recovery, identity, encryption

- **Decision:** an offline recovery key (24 words) controls an identity key, which endorses
  encryption keys that rotate.
- **Why:** routine rotation becomes invisible to contacts, because they pin the identity, not the
  encryption key. A stolen identity key can be replaced without asking every contact to verify
  again, because the recovery key never touched the device.
- **Gives up:** the simplicity of one flat key pair. Users must keep a recovery phrase.
- **Rejected:** a migration statement signed by the old identity key. The stolen key could sign it
  too.

### D9. Only the recovery key replaces an identity or destroys an account

- **Decision:** the identity key cannot replace itself or destroy the account.
- **Why:** destroyed addresses stay reserved forever. A thief with the identity key must not be
  able to take the account or the address away.
- **Gives up:** a lost recovery phrase means manual recovery by the operator, if at all.

### D10. Forward secrecy per key period

- **Decision:** encryption keys rotate (30 days recommended, 90 days maximum). Retired secret keys
  are deleted once the mail that needs them is processed. Saved mail keeps its content key locally.
- **Why:** a key stolen today should not open mail from earlier periods, including the copies that
  instances still hold. Mail waits unread for weeks, so per-message schemes do not fit.
- **Gives up:** per-message forward secrecy. Clients carry the most state of the whole system here.
- **Rejected:** a double ratchet (needs both parties online), one-time prekeys (prekey stock on
  servers, little gain for an inbox that users keep).

### D11. One device per account in version 1

- **Decision:** an account is active on one client at a time. The envelope has exactly two key
  slots: recipient and sender.
- **Why:** two clients rotating keys for one account would overwrite each other's endorsements.
  Both multi-device designs (shared keys, per-device keys) need sync or device lists.
- **Gives up:** multi-device use. A later version can add it with a new envelope version.
- **Rejected:** a variable-length slot list kept for a future feature.

## Trust

### D12. Non-repudiation, no deniability

- **Decision:** every mail is signed with the sender's identity key. A recipient can prove the
  author to a third party.
- **Why:** deniable authentication needs a secret shared by the two parties. Post-quantum
  non-interactive ways to get one are not standardized. Classical Diffie-Hellman would make
  authentication non-post-quantum. A KEM handshake at contact time is too heavy for mail.
- **Gives up:** deniability. SPEC.md says so plainly.

### D13. Trust on first use, verification through independent channels

- **Decision:** a client pins a contact's identity when it adds the contact. The user verifies by
  comparing a 30-digit fingerprint, or by pasting a `shyake:` URI that the contact published
  elsewhere.
- **Why:** after one verification, an instance cannot substitute keys without detection, because
  encryption keys are endorsed by the pinned identity.
- **Gives up:** protection of unverified contacts on first contact.
- **Rejected:** a key transparency log. Without a post-quantum VRF it would publish every address
  on every instance. Automated domain proofs. A user's blog and instance often share a domain, which
  makes the proof weak and the mechanism inelegant.

### D14. Self-monitoring

- **Decision:** a client records every endorsement and statement it creates and checks what its
  instance publishes each time it connects.
- **Why:** quietly endorsing its own encryption key is what a thief with an identity key gains most
  from. This check costs almost nothing.
- **Gives up:** nothing.
- **Rejected:** lookups through several paths. As a MAY it added reading without adding a
  guarantee.

### D15. Contacts are added before writing

- **Decision:** a user adds a contact, and the client offers verification at that moment. Sending
  goes only to contacts.
- **Why:** the pre-refactor client fetched keys only on the first send, which left no natural point
  to verify.
- **Gives up:** sending to an address in one step without seeing that a new identity was pinned.

### D16. Numeric fingerprints, randomart as an aid

- **Decision:** the normative display is 30 digits in six groups. Randomart is a SHOULD and lives
  in an appendix. QR codes are left to clients.
- **Why:** digits are easy to read aloud in any language. Randomart helps notice a change, not to
  verify.
- **Gives up:** nothing that SPEC.md needs to fix.

## Network

### D17. The host in an address is the instance

- **Decision:** `salmon@eee.coffee` is served at `https://eee.coffee/_shyake/v1/`. No delegation.
- **Why:** works the same for a dedicated host, a host shared with a blog (route one path prefix),
  and a `workers.dev` host. No lookup step.
- **Gives up:** pointing an address at a server on another host. Static-only hosting needs a
  subdomain.
- **Rejected:** `.well-known` delegation.

### D18. Instances see who mails whom

- **Decision:** envelopes carry sender and recipient in the clear. Users who want more metadata
  privacy run their own instance.
- **Why:** sealed sender breaks server-side blocks and abuse control, and the timing of a send and
  a delivery links the parties on small instances anyway. Self-hosting is cheap.
- **Gives up:** metadata privacy on shared public instances.
- **Rejected:** sealed sender, mixnets.

### D19. Synchronous relay, no queues

- **Decision:** the sender's instance relays at once and reports the result. A client that fails
  keeps a draft and retries.
- **Why:** the envelope's time window ends after 300 seconds and only the sender can sign again.
  Queues would add state without delivering more.
- **Gives up:** delivery to an instance that is down for longer than a retry.

### D20. Every request is idempotent

- **Decision:** repeating any request changes nothing. Instances keep no record of seen signatures
  or proofs of work. A 300-second window is the only replay limit.
- **Why:** the two pre-refactor servers disagreed on replay handling. Removing the replay store
  makes them agree by construction and keeps the Worker free of an extra table.
- **Gives up:** a replay of a block within the window can undo a later unblock.

### D21. Proof of work only where abuse starts

- **Decision:** registration and mail submission need a SHA-256 proof of work, bound to the new
  identity or to the Mail ID. Reads need none.
- **Why:** the pre-refactor protocol asked for a proof on every request, which slowed phones and
  barely slowed abusers. Binding to the request makes reuse harmless.
- **Gives up:** nothing.

### D22. Burn removes both copies

- **Decision:** the sender or the recipient can burn a mail. Burning removes it from every instance
  that holds it, for both parties.
- **Why:** the pre-refactor burn deleted both copies on one instance but only one across
  instances. One meaning everywhere.
- **Gives up:** nothing. Burn was never a guarantee against saved copies, and SPEC.md says so.

### D23. Instance policy, never escrow

- **Decision:** operators choose open, invite-only, or closed registration, and open,
  allowlisted, or no federation. No mechanism lets an operator read mail.
- **Why:** organizations need private instances. Key escrow would end end-to-end encryption.
- **Gives up:** compliance features that need access to content.

## Content and Clients

### D24. Two content types, no attachments

- **Decision:** a body is UTF-8 text with the type `text/plain` or `application/json`. Any other
  type is a decoding failure.
- **Why:** agents exchange structured data. A closed list keeps decoders strict.
- **Gives up:** attachments and other media in version 1.
- **Superseded in part:** D43 adds attachments. The two body types stay.

### D25. Agents are first-class users

- **Decision:** every client function can run without interaction. An account can run from a given
  recovery public key, so the phrase never reaches the machine. One operator may share one recovery
  key across many accounts.
- **Why:** encrypted mail between automated agents is one of the system's purposes.
- **Gives up:** unlinkability of accounts that share a recovery key.

### D26. A fixed account export, without mail

- **Decision:** the export format is fixed and includes keys and contacts. Saved mail and drafts
  are not part of it.
- **Why:** moving between clients must not lose verification state. Mail storage stays each
  client's own business.
- **Gives up:** moving saved mail between different clients.

### D27. No address change statement

- **Decision:** a user who moves registers the same identity at a new address. Contacts add the new
  address and see the same fingerprint.
- **Why:** moves are rare, and one object type and its rules fewer is easier to audit.
- **Gives up:** automatic contact updates on a move.

### D28. Few error codes, chosen by rule

- **Decision:** a failed check of request authentication answers `auth_failed` or
  `time_out_of_window`. A failed check on an object in the body answers `malformed_object`, unless
  the check names a more specific code. There is no separate code for a bad object signature or a
  wrong field.
- **Why:** clients act on the code, and for these failures every client does the same thing: it
  treats them as a bug or a mismatch (SPEC.md §17.2). Fewer codes leave fewer ways for two servers
  to answer the same request differently.
- **Gives up:** the code alone does not say which rule failed. `message` can.

### D29. A named development setting, not test endpoints

- **Decision:** the conformance suites run instances on loopback over plain HTTP, through a
  development setting that names the hosts it applies to (SPEC.md §10.5). There are no test-only
  endpoints and no clock control.
- **Why:** the suites test the same HTTP API that production serves. A setting that names its hosts
  cannot open a production instance to private networks by accident.
- **Gives up:** the suites do not test TLS. Tests that depend on time use envelopes near the edge
  of the window instead of a fake clock.
- **Rejected alternatives:** a test certificate authority in every instance (setup in every server
  and platform, for nothing the suites check). Endpoints that set state or the clock (a second API
  to secure).

### D30. A replaced identity key is never used again

- **Decision:** an instance refuses a replacement that brings back an identity key the account
  used before, and clients reject a chain that does.
- **Why:** a key is replaced because it may be stolen. If it came back, mail signed by whoever
  stole it would verify as current mail, and contacts would hold the key as both current and
  replaced.
- **Gives up:** returning to an earlier identity key. The user makes a new one.

## Implementations

### D31. shyake-server-go keeps its state in one bbolt file

- **Decision:** shyake-server-go stores all state in one bbolt file under its data directory. Each
  request that changes state is one write transaction, and the checks a write depends on run again
  inside it. Signatures, proofs of work, and outbound requests run outside transactions.
- **Why:** bbolt is pure Go, small, and gives atomic multi-key writes and crash safety in one file.
  Two independent implementations of shyake-server-go were compared, and the one on bbolt was kept.
- **Gives up:** SQL queries, and access by more than one process at a time. Neither is needed by a
  single self-hosted instance.
- **Rejected alternatives:** SQLite (cgo, or a much larger dependency tree in pure Go). One state
  file rewritten on every change (every write costs as much as the whole state, under one lock).

### D32. A defined instance export, not a shared database schema

- **Decision:** an instance moves to another implementation or machine with the instance data
  export of SPEC.md §16.3: a stream of records built from the objects SPEC.md already encodes. Each
  implementation stores its state as it likes.
- **Why:** any two implementations can move data in both directions, and each keeps the storage
  that fits its platform (D31, D34). Envelopes, endorsements, and statements are already
  canonical, so the format is small, and Mail IDs stay the same after a move.
- **Gives up:** copying a database file. Each implementation writes an exporter and an importer.
  Cursors do not survive a move, so clients list their mailboxes again once.
- **Rejected alternatives:** one database schema shared by every server (the legacy servers did
  this: it tied their storage together, moved data one way only, and still needed fixes on import).
  SQL dumps (tied to one database). An export endpoint in the HTTP API (a new way to read the
  metadata of every account). JSON Lines (a second text encoding around objects that are binary).

### D33. Instance logs hold no user metadata

- **Decision:** an instance never logs request bodies, request targets, addresses, Mail IDs, or
  client network addresses (SPEC.md §13.4). It logs the endpoint. The conformance suite checks the
  logs of every request it sends.
- **Why:** an instance already sees who writes to whom. Logs are copied, shipped, and kept longer
  than the data they describe, so they would be a second place where that metadata leaks.
- **Gives up:** following one user's requests through the logs. An operator who wants network
  addresses for abuse tools takes them from the reverse proxy in front of the instance.
- **Rejected alternatives:** a SHOULD with an exception for what rate limits need (each
  implementation reads the exception differently, and no suite can check it).

### D34. shyake-server-worker keeps its state in one Durable Object

- **Decision:** shyake-server-worker keeps all state of an instance in one SQLite-backed Durable
  Object. Each request that changes state is one transaction in it, and the checks a write depends
  on run inside it. The same object holds the requests that wait for new mail (`wait`, SPEC.md
  §9.5.8) and wakes them. Signatures and proofs of work are checked in the Worker before it calls
  the object. The instance data export and import of SPEC.md §16.3 are required.
- **Why:** one object gives transactions that read and then write, as bbolt does for server/go
  (D31). New mail and the requests waiting for it meet in one place, so no wakeup is lost. A waiting
  request keeps an object billed for its wall-clock time, and that time is shared by all requests
  in the object. One object for the whole instance keeps a small instance with clients that wait
  all day inside the Workers Free plan.
- **Gives up:** Cloudflare's tools cannot read the data. Only the Worker's code can, so the export
  is the way out and must work from the first release (D32). One object serves the whole instance,
  which limits how far one instance grows.
- **Rejected alternatives:** D1 (a batch of statements is atomic, but a transaction cannot read and
  then decide, so the checks of a write race with other requests, and waking a waiting request
  needs a Durable Object anyway). One object for each account (every client that waits keeps its
  own object billed, and two such clients exceed the Free plan).

### D35. shyake-server-worker verifies ML-DSA with the Web Crypto of Workers

- **Decision:** shyake-server-worker verifies ML-DSA-87 signatures, with the context strings of
  SPEC.md §3.5, through the Web Crypto API of the Workers runtime (the `webcrypto_modern_algorithms`
  compatibility flag). One module wraps it. If the API changes or goes away, a WebAssembly build
  takes its place behind the same module.
- **Why:** the runtime implements ML-DSA natively, with BoringSSL. In local workerd a verification
  took about 0.15 ms, and the Free plan allows 10 ms of CPU time for each request. Nothing extra is
  bundled.
- **Gives up:** the API is behind a flag and follows a draft, so it can change. The conformance
  vectors catch a change when the runtime is updated.
- **Rejected alternatives:** pure JavaScript implementations (about 4 ms for each verification by
  their own figures, close to the Free plan's limit for one request). WebAssembly as the first
  choice (slower than native and part of the bundle). It stays the fallback.

### D36. shyake-server-worker leaves the address checks of Section 10.5 to its platform

- **Decision:** on Cloudflare, shyake-server-worker relies on its platform for the first two rules
  of SPEC.md §10.5, as that section allows, and its README says so. For self-hosted workerd it ships
  a network configuration that allows public addresses only and denies every block of the §10.5
  table. It checks a host that is an IPv4 address itself (D37).
- **Why:** `fetch` resolves names inside the runtime. A Worker never sees the address it connects
  to and cannot pin one. On Cloudflare a Worker runs outside the operator's networks, and anyone can
  deploy a Worker that fetches any address, so tricking this one gains an attacker nothing.
  Self-hosted workerd filters the addresses a lookup returns when it connects, which meets both
  rules once its deny list adds the blocks its default misses, such as `64:ff9b::/96` and
  `2002::/16`.
- **Gives up:** on Cloudflare the guard is the platform's, not the code's, and no test shows it.
- **Rejected alternatives:** a DNS over HTTPS lookup before each `fetch` (an extra request each
  time, and `fetch` resolves the name again, so a second answer can still lead elsewhere).

### D37. An instance's host is a domain name

- **Decision:** the host of an address is a domain name. An IPv4 address is a valid host only in
  the loopback and private blocks, for testing on one machine or one local network (SPEC.md
  §4.1.1). IPv6 literals are not valid.
- **Why:** an instance on the Internet always has a name, if only the one its platform gives it,
  such as a `workers.dev` subdomain. Workers cannot connect to a bare IP address, so
  shyake-server-worker could not reach a public IPv4 host. Section 10.5 reserves every private and
  loopback address anyway, so allowing them for tests reaches nothing new.
- **Gives up:** an instance without a domain name.
- **Rejected alternatives:** any IPv4 address (what SPEC.md allowed before). No IPv4 address at
  all (the conformance suites run instances on `127.0.0.1`).

### D38. A rewritten request target is answered as the instance sees it

- **Decision:** an instance whose platform rewrites the request target before the instance sees it
  answers as for the target it sees, and documents the rewrites (SPEC.md §9.1). For such targets
  the conformance suite accepts `400 bad_request` or that answer.
- **Why:** workerd resolves `.` and `..` segments and turns `\` into `/` before a Worker runs.
  Cloudflare merges adjacent slashes even with URL normalization off, and by default also decodes
  percent-encoded letters, digits, `-`, `.`, `_`, and `~`. So shyake-server-worker cannot see the
  raw target. A client never sends such a target. A signed request covers the target the client
  sent, so a rewritten one fails its signature check, and an unsigned one reads only public data.
- **Gives up:** two servers answer a malformed request differently. The suite no longer catches an
  instance that starts to normalize targets itself. For server/go the lint rule against
  `ServeMux` still does.
- **Rejected alternatives:** a suite setting that skips these cases for an implementation that
  declares such a platform (more machinery for requests no client sends).

### D39. shyake-server-worker exports through an admin entry that is off by default

- **Decision:** shyake-server-worker serves the instance data export and import of SPEC.md §16.3 at
  `/_shyake-admin/export` and `/_shyake-admin/import`, outside the API's base URL. The entry is off
  unless the operator sets the Worker secret `SHYAKE_ADMIN_SECRET` to at least 32 characters. A
  request then carries the secret as a bearer token, compared in constant time over SHA-256
  digests. The export streams out of the Durable Object, which refuses writes until the stream
  ends. The import streams into empty storage, and a failed import leaves it empty.
- **Why:** only the Worker's code can read a Durable Object (D34), so the operator's way in is an
  HTTP request. D32 keeps export out of the protocol, so the entry is not under `/_shyake/v1/`.
  Streaming keeps an export of any size within the 32 MiB limit of one RPC message and the memory
  of one isolate.
- **Gives up:** while the secret is set, an entry that reads every stored byte is on the Internet.
  The README tells the operator to set it only for a migration. Writes answer `internal_error`
  while an export runs.
- **Rejected alternatives:** the whole export in one RPC call (the second implementation did this,
  and it fails above 32 MiB). A separate Worker or a Cloudflare Access policy (more setup for each
  operator than one secret).

### D40. shyake-server-worker checks the envelope signature in its Durable Object

- **Decision:** shyake-server-worker checks the envelope signature of SPEC.md §10.1 step 7 and §10.4
  step 8 in its Durable Object. Every other signature and every proof of work is checked in the
  Worker before it calls the object, as D34 says. The order of the checks is the one SPEC.md gives.
- **Why:** ML-DSA hashes the whole message, so the signature of a 768 KiB envelope takes about
  3 ms, most of the CPU time of a large submission. A Worker has 10 ms of CPU time on the Free plan,
  and a Durable Object request has 30 seconds.
- **Gives up:** the one object of the instance spends that time, and it serves one request at a
  time.
- **Rejected alternatives:** every check in the Worker (a large envelope comes within a few
  milliseconds of the limit). Every check in the object (the object works for every request of
  the instance).

### D41. shyake-server-worker fetches through the public Internet only

- **Decision:** shyake-server-worker turns on the `global_fetch_strictly_public` compatibility flag.
- **Why:** without it, a Worker's `fetch` to a host of its own Cloudflare zone goes straight to the
  zone's origin server. An address on the operator's own domain could then reach an origin that is
  not public. With the flag, the request goes through Cloudflare's public front, like any other
  request from the Internet (SPEC.md §10.5).
- **Gives up:** a relay between two instances on one zone takes the longer way.
- **Rejected alternatives:** none that the code controls. The operator could keep every origin of
  the zone public, but nothing checks that.

### D42. New mail is announced on an optional WebSocket with a challenge login

- **Decision:** an instance MAY serve a WebSocket at `notify` (SPEC.md §9.6) and says so with
  `notify` in its descriptor. The client logs in by signing a challenge from the instance, with the
  context `shyake/v1/notify`. A notification names only the folder, and the client then lists it
  with `GET mail`. server/go serves it with `github.com/coder/websocket` (ISC, no dependencies).
- **Why:** a client that waits with `wait` sends a request every 30 seconds. On the Cloudflare
  Workers Free plan that is one Worker request and two Durable Object requests each time, so about
  17 such clients use the day's quota (D34). A Durable Object sleeps while its WebSockets stay open
  under the Hibernation API, its messages out are free, and pings do not wake it, so an open channel
  costs about one request each time it opens. A browser cannot set the headers of §9.3 on a
  WebSocket. A fresh challenge for each channel keeps a captured login from being replayed. A
  notification that names only the folder adds no second way to read the mailbox.
- **Gives up:** one more signed object, one more endpoint for two servers, and a list request after
  each notification. Notifications can be lost, so clients still list after each reconnect. The
  60-second ping interval comes from no measurement yet: how long Cloudflare keeps an idle channel,
  and whether its automatic `pong` counts as a request, need a deployed instance.
- **Rejected alternatives:** a ticket from a signed request, then a channel opened with the ticket
  in its URL (two more object requests per channel, and a token in a URL that proxies may log). The
  request signature in the URL or in `Sec-WebSocket-Protocol` (a 6 KB value in places that are
  logged, replayable for 300 seconds, and a signed path that contains its own signature).
  Notifications with the whole entry (a second way to list, with its own cursor rules). Server-Sent
  Events (no login message, and the Hibernation API covers only WebSockets). Trying the endpoint
  without a descriptor member (a failed request, and no way to tell a missing endpoint from one
  that is down).

### D43. Attachments are part of the sealed content, and large files travel in parts

- **Decision:** the sealed content has a list of attachments, each with a name, a media type, and
  its bytes (SPEC.md §6.6). A file larger than one mail travels in numbered parts, each in its own
  mail, with the size and SHA-256 of the whole file. The recipient's client joins them.
- **Why:** pre-refactor Shyake sent small images and archives as base64 in the body and larger
  files as split archives. That needed no protocol change, but no format said what such a mail looks
  like, so clients could not handle it. Inside the sealed content, attachments are encrypted and
  padded with the rest, and an instance sees nothing new. One strict binary layout keeps one valid
  encoding (§6.1).
- **Gives up:** a client must decode the list, check names and media types, and join parts. Each
  part costs its own proof of work.
- **Rejected alternatives:** MIME `multipart/mixed` in the body (a large format with many valid
  encodings, hard to decode strictly). A convention for clients outside the protocol (what
  pre-refactor Shyake had).

### D44. The envelope limit and the proof of work stay as they are

- **Decision:** `max_envelope_size` stays at most 786432 bytes, and a proof of work costs the same
  for every envelope size (SPEC.md §12.4, §13.1). An instance MAY limit the share of one inbox that
  one sender address or host can fill.
- **Why:** files larger than one mail travel in parts (D43). A much higher limit would need the
  envelope sent as a binary body, because base64url in JSON costs the Workers Free plan about 4 ms
  of CPU time for each MiB, of its 10 ms. A proof that grows with size, one bit for each doubling
  above 64 KiB, makes a 768 KiB mail 16 times the work: about 9 seconds on one core instead of
  0.6 at `pow_bits` 22, and minutes for a file in parts. It raises the cost of filling a mailbox
  about 12 times, but an attacker with a GPU fills one in seconds either way. A share for each
  sender stops one sender from filling an inbox, at no cost to anyone else.
- **Gives up:** large mails cost less work per byte than small ones.
- **Rejected alternatives:** a proof of work that grows with the envelope size (above). A higher
  limit now (needs a binary body, and measurements on the platforms first).

### D45. A message names its recipients and has its own ID

- **Decision:** the sealed content holds `to` and `cc`, at most 64 addresses together, and a
  random `message_id` of 16 bytes (SPEC.md §6.6). A message to several recipients is one envelope
  for each, with the same content. A blind copy recipient is in neither list. `in_reply_to` names a
  `message_id`, not a Mail ID.
- **Why:** before this, a mail to three people was three mails that knew nothing of each other.
  Nobody could see who else got it or answer everyone. Inside the sealed content, the lists are as
  secret as the subject. Each recipient holds a different envelope with its own Mail ID, so a reply
  that names a Mail ID threads for one recipient only. A `message_id` is the same for all of them,
  and lets a client show the envelopes of one message in `sent` as one.
- **Gives up:** one proof of work and one envelope for each recipient. The sender's instance sees
  the envelopes leave together and can guess the group. `to` and `cc` are the sender's claim, and
  a `message_id` is the sender's choice, so neither proves anything.
- **Rejected alternatives:** one envelope with a key slot for each recipient (an instance would see
  every recipient of the message, and the envelope layout and its relay would change). Recipient
  lists in the envelope header (the same exposure). Threads by Mail ID (above). Mailing lists in
  the protocol: a list is a program that runs an account, and needs only these lists and a way to
  forward the original envelope. It comes after client/posix.

### D46. An identity can be linked to an OpenPGP key

- **Decision:** a link is a short text that names an address, its Shyake fingerprint, and an
  OpenPGP primary key fingerprint, signed by both keys (SPEC.md §8.7). The account publishes up to
  4 links with its identity. A client checks the Shyake side itself, and the OpenPGP side with an
  OpenPGP implementation the user trusts, such as GnuPG. A link that passes, from a key the user's
  keyring trusts fully, MAY mark the contact verified.
- **Why:** many people already publish an OpenPGP key ID on their profiles and keep its primary
  key offline. A link lets everyone who trusts that key verify a Shyake identity without comparing
  fingerprints. Two signatures stop anyone from claiming another user's account or another user's
  OpenPGP key, as OpenPGP's own back signatures do for subkeys. A link to an older identity stays
  valid through replacements that the recovery key proves, so the OpenPGP key rarely signs again.
- **Gives up:** the OpenPGP side is usually classical. A link can mark a contact verified on the
  strength of an RSA or elliptic curve key, the only place a classical algorithm decides anything.
  It decides nothing unless the user relies on the link. One more signed object, one more endpoint,
  and a field in the instance data export.
- **Rejected alternatives:** OpenPGP as the encryption of Shyake, or as one choice among several
  (optional or mixed encryption is what kept encrypted email rare, and an instance would then hold
  plaintext). OpenPGP code in the libraries (a large format, and the user's own GnuPG already knows
  which keys the user trusts). A link signed by the OpenPGP key only (anyone could claim any
  account). A Shyake fingerprint inside the OpenPGP key as a notation (every change needs the
  offline primary key, and clients would have to parse OpenPGP keys).

### D47. An instance publishes no list of its accounts

- **Decision:** no endpoint lists the accounts of an instance (SPEC.md §2.2).
  `GET accounts/<address>` answers for one address that the asker already knows.
- **Why:** a list would hand every address of an instance to spammers and to anyone who maps who
  uses it, and nothing in the protocol needs one. A user learns an address from its owner, as with
  email. Verification needs no directory either: fingerprints and links to OpenPGP keys cover it
  (§8.6, §8.7).
- **Gives up:** discovery. Nobody can find a user they do not know. A lookup still tells whether an
  address exists, so anyone can test guessed addresses, such as common names. The rate limit of
  §13.4 slows this, and does not stop it.
- **Rejected alternatives:** a public directory of accounts, or a key transparency log (above, and
  a non-goal of version 1). The same answer for a missing address as for an existing one (a
  sender needs the keys of a real address, and registration tells whether an address is taken
  anyway).

### D48. A notification channel opens only on a complete version 13 handshake

- **Decision:** `GET notify` is a WebSocket upgrade only with the headers that RFC 6455, Section
  4.1, requires, at version 13. Any other request gets `400 bad_request`. A request for another
  version also gets the header `Sec-WebSocket-Version: 13`, from an instance that serves the
  channel (SPEC.md §9.6).
- **Why:** both servers must answer the same request the same way. A review found that server/go
  answered every incomplete handshake with `400 bad_request`, while the Workers runtime under
  server/worker opened a channel without `Connection` or with a short key, and answered a wrong
  version with a plain text `426`. Neither of those is an error of §9.2.
- **Gives up:** the `426` that RFC 6455 gives as its example. RFC 6455 asks only for an
  appropriate error code with the version header, and `400` with that header is one.
- **Rejected alternatives:** `426` for a wrong version and `400` for the rest (two error forms on
  one endpoint). Leaving the handshake to each platform (the two servers then differ).
- **Superseded in part:** D49 lets a platform handle `Connection`, `Sec-WebSocket-Key`, and
  `Sec-WebSocket-Version`. The rest stays.

### D49. A platform's part of the WebSocket handshake is documented, as a rewritten target is

- **Decision:** an instance whose platform replaces handshake headers, or answers some handshakes
  itself, checks the headers as it sees them and documents what the platform does (SPEC.md §9.6).
  For a handshake with a malformed `Connection`, `Sec-WebSocket-Key`, or `Sec-WebSocket-Version`,
  the conformance suite accepts `400 bad_request` or the platform's answer: `101`, a plain text
  `400`, or `426`. An answer to another version carries `Sec-WebSocket-Version: 13` either way.
  `Upgrade` is the single token `websocket`, and tokens are compared without regard to ASCII case.
- **Why:** a review measured what a Worker sees.
  - workerd alone passes the four headers as the client sent them. It answers a request without a
    key with a plain text `400`, and another version with `426`. It opens a channel without
    `Connection`, or with a short key.
  - Under `wrangler dev`, which runs the suites, miniflare makes a new handshake for the Worker.
    The Worker always sees `Connection: Upgrade`, a new key, and version 13. miniflare checks the
    client's headers only after the Worker answers `101`.
  - Cloudflare does not document what its edge passes to a Worker.

  So server/worker cannot pass a strict suite case for these headers, whatever it checks. A client
  never sends such a handshake, and the login authenticates every channel, so an extra channel
  gains nothing.
- **Why one token:** workerd refuses to return a WebSocket for `Upgrade: h2c, websocket`. With a
  single token, the two servers answer that request the same way.
- **Why ASCII:** RFC 6455 compares these tokens without regard to ASCII case. server/go compared
  them with Unicode case folding, and opened a channel for `websoc\u212Aet`, a Kelvin sign in
  place of `k`.
- **Gives up:** part of D48. Two servers may answer a malformed handshake differently. The suite
  no longer catches an instance that skips these checks. The unit tests of server/go still do.
- **Rejected alternatives:** checking all four headers in server/worker after a test on a deployed
  Worker (the suites run under `wrangler dev`, where the Worker never sees the client's headers).
  Dropping from §9.6 the headers that a platform may replace (server/go's WebSocket library then
  refuses such requests with answers of its own, which are not errors of §9.2). A suite setting
  that skips these cases for one platform (more machinery for requests no client sends, as in
  D38).

### D50. An instance reads at most 1 MiB of an answer from another instance

- **Decision:** an instance reads at most 1048576 bytes of an answer from another instance, and
  treats a longer answer as none (SPEC.md §10.5). `implementation` in the Instance Descriptor has
  at most 128 bytes (§4.1.10).
- **Why:** server/go read up to 4 MiB of an answer, and server/worker up to 1 MiB. One returned an
  answer between the two unchanged, and the other answered `502 identity_unavailable`. Without
  whitespace or unknown members, the largest answer is a `GET accounts` answer with 64 statements, 4
  links with OpenPGP signatures of 8192 bytes, and an address of 255 bytes. server/worker measured
  it at 977189 bytes, with an `implementation` of 22 bytes. Only `implementation` had no bound, so
  with one, every such answer fits.
- **Why decoded bytes:** Go's HTTP client and the `fetch` of workerd both remove gzip by
  themselves, so both servers already counted the decoded bytes. A small compressed answer that
  decodes to much more is then cut at the same point.
- **Why 1 MiB:** it is the smallest power of two above that answer, and server/worker already used
  it. A larger bound admits only answers that no valid identity needs.
- **Gives up:** about 70 KB of headroom. A new member of the identity answer must fit in it, or the
  bound changes with it.
- **Rejected alternatives:** no bound in SPEC.md, with each implementation choosing its own (two
  servers then answer the same peer differently). A bound on the answer alone, without one on
  `implementation` (a valid answer could exceed it).

### D51. lib/c takes ML-KEM and ML-DSA from the PQ Code Package, and the rest from libsodium

- **Decision:** lib/c takes ML-KEM-1024 from mlkem-native and ML-DSA-87 from mldsa-native, the
  C libraries of the PQ Code Package. It vendors both at a release tag, unmodified, built for one
  parameter set each. It takes ChaCha20-Poly1305, SHA-256, HMAC-SHA-256, and scrypt from libsodium,
  uses only functions that libsodium 1.0.18 has, and builds HKDF-SHA-256 on its HMAC. Packages of a
  distribution link libsodium dynamically. Binaries that the project publishes link it statically.
  lib/c reads random bytes from the operating system itself (`getrandom`, `getentropy`,
  `arc4random_buf`, or `BCryptGenRandom`), and returns an error when that fails.
- **Why:** SPEC.md asks more of ML-KEM and ML-DSA than key generation, encapsulation, and
  signatures (§3.5, §5.8, §14.3, §19). mlkem-native and mldsa-native have each of these in their
  public API:
  - Key generation from a seed (`keypair_derand`, `keypair_internal`), for the recovery phrase and
    the vectors.
  - Deterministic encapsulation and signing (`enc_derand`, `signature_internal`), for the vectors.
  - ML-DSA context strings (`signature`, `verify`).
  - The FIPS 203 hash check (`check_sk`), and the public key of an expanded ML-DSA secret key with
    its checks (`pk_from_sk`), for import.
  - A `randombytes` hook that can fail, so lib/c never aborts.

  CBMC proves their portable C code memory-safe and type-safe. HOL Light proves their AArch64 and
  x86_64 assembly correct and constant-time. Both are under Apache-2.0, ISC, or MIT, and both test
  MSVC and MinGW on Windows. liboqs 0.16 uses the same code. libsodium has every symmetric
  primitive that SPEC.md needs, including scrypt with any `N`, `r`, and `p`. It is audited, under
  ISC, and packaged for every platform of PLAN.md.
- **Why HKDF on HMAC:** libsodium has HKDF only since 1.0.19, and Debian 12 and Ubuntu 24.04 ship
  1.0.18. HKDF is two HMAC steps (RFC 5869), and its test vectors check it.
- **Why two ways to link:** linked dynamically, libsodium gets the security updates of the
  distribution, with no new release of Shyake. A published binary runs on systems with other
  versions of libsodium, whose shared library changed from `libsodium.so.23` in 1.0.18 to
  `libsodium.so.26`, and macOS and Windows have none. ChaCha20-Poly1305, SHA-256, and scrypt give
  the same bytes in every version, so the two builds agree.
- **Gives up:** mldsa-native has been stable only since v2.0.0, in August 2026. Its scope is timing
  side channels. Power, electromagnetic, and fault attacks are out of it. Vendored code needs
  updates by hand. The portable C backend has no constant-time proof, only the assembly does.
- **Rejected alternatives:**
  - OpenSSL 3.5 or later. It has every primitive in one library, but its ML-KEM and ML-DSA have no
    formal proofs, and its API is large. Debian 12 and Ubuntu 24.04 ship 3.0, and macOS and
    Windows ship none, so most clients would bundle it.
  - liboqs. Its ML-KEM and ML-DSA are mlkem-native and mldsa-native, under a larger library with
    dozens of other algorithms.
  - libsodium alone. It has ML-KEM-768 and ML-DSA-44, not ML-KEM-1024 and ML-DSA-87.
  - AWS-LC. It has everything and a FIPS validation, but it is a full TLS library, far larger than
    lib/c needs.
  - Monocypher for ChaCha20-Poly1305, with the scrypt reference code for SHA-256 and scrypt. It
    has no dependency, but joins three sources, and lib/c would track each one.

### D52. Each sender address gets a quarter of an inbox, and each sender host a half

- **Decision:** an instance limits the share of an inbox (SPEC.md §12.4) by default. The mail of one
  sender address fills at most 25% of the inbox quota, and the mail of one sender host at most 50%.
  A share counts the envelopes in the inbox, as the quota does. An operator can set either share up
  to 100%, which turns it off. Mail to oneself counts toward neither share, and the instance's own
  host has no host share.
- **Why:** D44 keeps the proof of work the same for every envelope size, so a share is what stops
  one sender from filling an inbox. A part of the quota fits every quota: server/go and
  server/worker have different defaults, and operators change them. The host share is larger than
  the address share, so the users of a large host together get more room than one of them. All
  users of the instance are on its own host, so a host share there would give all of them together
  half of each inbox. Each of them still has an address share. The sender is authenticated where
  the share is checked: at §10.2 step 3 the sender has signed in, and §10.4 checks the space after
  step 8. So no sender can fill the share of another.
- **Gives up:** a contact who sends a large file in parts can fill their share, and the recipient
  then burns mail before more arrives. An attacker with many hosts gets a share on each (PLAN.md,
  client/posix).
- **Rejected alternatives:**
  - A share in bytes. One size is too large for a small quota and too small for a large one.
  - A share in mails. The quota counts bytes, and a few large mails fill an inbox.
  - A host share for the instance's own host (above).
  - No share by default. Then the limit of D44 protects only the inboxes of operators who set it.
