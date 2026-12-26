# Threat Model

SPEC.md says what the protocol protects: its threat model (Section 3.3), what instances see
(Section 3.4), and its security considerations (Section 18). This document adds what SPEC.md
leaves out: the code in this repository, what it depends on, where it runs, and how it reaches
users. For each threat it names the defense and the check that keeps the defense in place. Where
nothing checks a defense yet, it says so.

It is written for reviewers. Section numbers are those of SPEC.md, and `D` numbers are those of
[DECISIONS.md](DECISIONS.md).

## 1. Assets

| Asset | Where it is | What protects it |
|---|---|---|
| The recovery phrase | With the user, offline. A client takes it only to replace or destroy an account, and never stores it (§7.1, §7.5, §15.1) | The user |
| The identity secret key | On the client, and in an account export | Encryption at rest (§7.8), the export passphrase (§14.1) |
| The encryption secret keys | On the client, until a retired key is deleted (§7.3) | As the identity secret key |
| Mail content: subject, body, recipient lists, reply reference, attachments | In plaintext on the clients of sender and recipient only | ML-KEM-1024 and ChaCha20-Poly1305 (§5.4, §5.5) |
| Contacts and their pinned identities | On the client only (§4.1.9) | They never leave the client |
| The metadata of §3.4 | On every instance that stores or relays the mail | Nothing. Instances see it by design (§2.2, D18) |
| Account state on an instance: identity, endorsements, links | On the instance | Signatures of the account's keys, checked by every client (§8) |
| An instance data export (§16.3) | In the operator's files | The operator. It holds all the metadata of the instance |
| Service | Instances | Proof of work, quotas, shares, rate limits (§13, D52) |

## 2. Adversaries

1. **An instance.** Any instance, the user's own included, can be malicious or compromised. It can
   do what §3.3 lists and no more.
2. **A hosting platform.** Cloudflare runs shyake-server-worker, and a host or provider runs
   shyake-server-go. Each sees what its instance sees and can change the code that the instance
   runs. It is an instance in the sense of §3.3, and gains nothing beyond that.
3. **Another instance.** A peer answers identity lookups and sends relays and burns. It can answer
   slowly, with large or malformed bodies, or with any identity for an address on its own host.
4. **Another user.** A sender chooses every byte of the envelopes it signs, including the text and
   the attachments that the recipient's client shows. It can register many addresses, on many
   hosts.
5. **A network attacker.** It reads and changes traffic that TLS does not protect, and can replay
   what it reads within 300 seconds (§18).
6. **A thief of an identity secret key** who does not have the recovery phrase (§3.3).
7. **A quantum computer, now or later.** It can break the classical cryptography of recorded
   traffic and of the Web PKI.
8. **A supply chain attacker.** It changes a dependency, a toolchain, a CI action, or a release
   artifact.

## 3. Trust Boundaries

- **Client and instance.** A client trusts its instance for service only. It checks every object
  it fetches against the keys it pinned (§8).
- **Instance and instance.** An instance learns the identity of a remote sender from the sender's
  host over HTTPS (§10.4 step 8). It trusts DNS and the Web PKI to reach that host. An attacker who
  subverts them can make an instance store a forged mail. The recipient's client still rejects
  it, unless the sender is a first contact that the user never verified (§8.1).
- **Library and caller.** lib/go and lib/c do no I/O. Untrusted bytes enter a library once,
  through a strict decoder (§6.1), and leave it as a verified object.
- **Worker and Durable Object.** shyake-server-worker keeps all state in one Durable Object (D34)
  and checks envelope signatures there (D40).
- **Client and the user's screen and files.** Text and attachments from other users are data. A
  client never runs them and never trusts their names as paths (§15.1).

## 4. Threats, Defenses, and Checks

### 4.1 Protocol

The defenses are in SPEC.md. The vectors of conformance/vectors check every library against them
(§19.1, §19.2).

| Threat | Defense | Check |
|---|---|---|
| An instance reads or changes a mail | §5.4, §5.5, §6.5, §8.2 | Vectors `key_slot`, `content_encryption`, `envelope`, `mail_verification` |
| An instance substitutes a pinned identity | §8.4 | Vectors `identity_change` |
| An instance serves an encryption key that the identity did not endorse | §8.3 | Vectors `endorsement` |
| A signature made for one purpose is accepted for another | Domain separation (§5.3) | Vectors for each context. Mutations of the labels in lib/c |
| Two implementations decode the same bytes differently | One strict encoding (§6.1) | Every vector file in lib/go, lib/c, and server/worker. A differential test of lib/c against lib/go |

### 4.2 Libraries

| Threat | Defense | Check |
|---|---|---|
| Memory corruption from untrusted bytes in lib/c | Strict decoders, C11 without the string functions that AGENTS.md bans | AddressSanitizer, UndefinedBehaviorSanitizer, and ThreadSanitizer in CI. Fuzz targets, 10 seconds each in CI. `test_memory` covers every out-of-memory path |
| A panic or unbounded work on untrusted bytes in lib/go | Strict decoders with fixed limits | Fuzz targets, 10 seconds each in CI |
| A timing leak of a secret key | mlkem-native and mldsa-native in lib/c (D51), circl in lib/go. lib/go's own checks of a secret key run in constant time | None. The assembly of mlkem-native and mldsa-native has constant-time proofs, and their portable C has none (D51) |
| Weak or repeated randomness | The operating system's random source, and an error when it fails (§5.2) | `test_no_random` and `test_random_failure` in lib/c. The deterministic functions for vectors stay out of the libraries: `check-symbols` in lib/c, test files only in lib/go |
| A secret key left in memory | Overwritten after use (§7.8) | `test_alloc` and `test_memory` check the wipe on free in lib/c. Go and JavaScript cannot promise it, because their garbage collectors move and copy memory |
| A library that does I/O | Architecture rules of AGENTS.md | depguard in lib/go. `check-platform` keeps each platform dependency of lib/c in one file |

### 4.3 Instances

| Threat | Defense | Check |
|---|---|---|
| An instance turned against a private network, or used as a proxy | §10.5. shyake-server-worker leaves part of it to Cloudflare (D36, D41) | Suite: reserved addresses and redirects for relays and identity lookups. Vectors `reserved_addresses` |
| An instance exhausted by a peer's answer | At most 1 MiB of an answer, compressed or not (D50), and timeouts | Suite: the remote identity proxy, with bodies over 1 MiB and a gzip bomb |
| An inbox filled by one sender | Proof of work (§13.1), a quota, a share for each sender address and host (D52), blocks (§13.3) | Suite: the shares to the byte, a full mailbox, blocks |
| A forged or replayed request | Request signatures within 300 seconds (§9.3), idempotent requests (§9.4) | Suite. Vectors `request` |
| A race between an identity change and a write | Each write is one transaction that checks what it depends on | Store tests of both servers |
| Logs that leak metadata | D33 | Suite: the log audit looks for addresses, Mail IDs, parts of bodies, invite codes, request targets, and client addresses |
| State files read by other users of the host | shyake-server-go creates `data_dir` with mode 0700 and exports with mode 0600 | Tests of server/go |
| Abuse of the notification channel | A challenge login (D42), a complete handshake (D48), a limit of channels per account (§9.6) | Suite: notification channel tests |
| A Worker out of CPU time | Envelope signatures checked in the Durable Object (D40), the envelope limit (D44) | None on Cloudflare yet. PLAN.md lists the measurements |

### 4.4 Clients

No client exists yet. Section 15.1 lists what a conforming client must do. lib/go and lib/c give a
client the checks of Section 8, so that it does not write its own. The threats that remain for a
client are its own: terminal escapes in text from other users, attachment names used as paths, a
weak export passphrase, and secret keys at rest.

A program that runs an account is a client too (D25). Its machine holds the identity secret key
and not the recovery key, so a thief of that machine gets what a thief of a device gets (§3.3),
and the owner can still replace the identity from elsewhere (§7.5).

### 4.5 Supply Chain and Releases

| Threat | Defense | Check |
|---|---|---|
| A changed Go or npm dependency | `go.sum`, and `package-lock.json` with `npm ci` | The checksums only |
| A changed mlkem-native or mldsa-native | Vendored at v2.1.0 | `check-vendor` compares the vendored files with upstream at a fixed commit |
| A flawed libsodium | Linked dynamically, so that the operating system updates it, or statically in a release (D51) | None |
| A changed CI action | Actions named by major version tag | None. A tag can move |
| A changed release artifact | None yet | release.yml is not rewritten for this layout, and no artifact is signed (PLAN.md) |

AI coding sessions write the code, the tests, and the text of SPEC.md. Another session reviews each
change before it is merged, by running the checks of [WORKFLOW.md](WORKFLOW.md). The maintainer
makes the design decisions. No person has audited the code. A flaw that every session missed, and
that no check covers, can reach a release.

## 5. Assumptions

- ML-KEM-1024, ML-DSA-87, ChaCha20-Poly1305, SHA-256, HKDF-SHA-256, and scrypt are secure
  (§3.5). Nothing classical stands behind the first two (D4).
- The operating system's random source works, or fails in a way that a program sees.
- DNS and the Web PKI lead an instance to the right host. The Web PKI is classical. A quantum
  computer that forges certificates can do what an attacker on DNS can do (Section 3 above).
- Clocks are correct within 300 seconds (§18).
- Users verify the contacts that matter to them (§8.6).
- The client device is not compromised (§3.3).

## 6. Known Limits

These add to the considerations of Section 18.

- No audit by a person, and no symbolic model of the protocol yet (PLAN.md). AI coding sessions
  write and review the code (Section 4.5).
- Fuzzing in CI runs 10 seconds for each target and keeps no corpus.
- No test measures the timing of code that handles secrets.
- Go and JavaScript cannot promise that a secret leaves memory.
- The portable C of mlkem-native and mldsa-native has no constant-time proof (D51).
- shyake-server-worker trusts Cloudflare as its operator, and its limits on Cloudflare are not
  measured yet.
- TLS between client and instance negotiates its own key exchange. A recorded session that used a
  classical one shows a quantum computer what the instance itself sees: the metadata of §3.4,
  public keys, and envelopes that ML-KEM still protects. No mail content and no secret key travel
  in it.
- CI actions are named by tag, not by commit, and releases are not signed.

## 7. Out of Scope

As Section 3.3 says: a compromised client device, traffic analysis beyond what TLS hides, and
substitution on first contact when the user never verifies. Also a malicious instance that refuses
service to its own users. The system makes that visible as missing mail, and cannot prevent it
(§18).
