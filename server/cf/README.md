# shyake-server-cf

Cloudflare Workers server implementation of [SPEC.md](../../SPEC.md) (package `shyake-server-cf`).

All state for an instance lives in one SQLite-backed Durable Object (`ShyakeInstance`,
[DECISIONS.md](../../docs/DECISIONS.md) D34). Cryptographic operations (ML-DSA-87 with FIPS 204
context strings and SHA-256) run through the Workers Web Crypto API (`webcrypto_modern_algorithms`,
D35), isolated behind [`src/crypto.ts`](src/crypto.ts). The Worker has zero runtime dependencies
and does not enable `nodejs_compat`.

## Development and CI Commands

Requires Node.js 22+. All commands run from `server/cf/` unless noted otherwise.

```bash
# Install dependencies (reproducible from package-lock.json)
npm ci

# Lint (Google TypeScript Style via gts)
npm run lint

# Typecheck
npm run typecheck

# Unit, conformance vector, fuzz, outbound guard, and DO concurrency tests (inside workerd)
npm test
```

### Running the Black-Box Conformance Suite

From the repository root (requires Go 1.26+):

```bash
# Instance Conformance (§19.3), Export/Import (§16.3), and Federation Conformance (cf <-> cf)
SHYAKE_SUITE_SERVER="$PWD/server/cf/bin/suite-server.sh" \
  tools/review/suite.sh . /tmp/suite-cf

# Build server/go with the race detector for cross-implementation federation tests
go -C server/go build -race -o /tmp/shyake-server-go ./cmd/shyake-server

# Federation Conformance: server/cf as SERVER, server/go as PEER
SHYAKE_SUITE_SERVER="$PWD/server/cf/bin/suite-server.sh" \
SHYAKE_SUITE_PEER=/tmp/shyake-server-go \
  tools/review/suite.sh . /tmp/suite-cf-to-go -run TestFederation

# Federation Conformance: server/go as SERVER, server/cf as PEER
SHYAKE_SUITE_SERVER=/tmp/shyake-server-go \
SHYAKE_SUITE_PEER="$PWD/server/cf/bin/suite-server.sh" \
  tools/review/suite.sh . /tmp/suite-go-to-cf -run TestFederation
```

The wrapper [`bin/suite-server.sh`](bin/suite-server.sh) sets `WRANGLER_SEND_METRICS=false`,
bypasses any `HTTP(S)_PROXY` for `127.0.0.1`, uses `--inspector-port 0` so multiple instances run
concurrently without port conflicts, persists state to `data_dir` (`--persist-to`), passes
`--log-level error` so `wrangler dev` does not log raw request paths, and handles
`SHYAKE_SUITE_ACTION=export|import`.

## Conformance Vectors Coverage

[`test/vectors.test.ts`](test/vectors.test.ts) runs inside `workerd` against every vector file in
[`conformance/vectors/`](../../conformance/vectors/) that applies to an instance:

| Vector file | Status | Notes |
|---|---|---|
| `keys.json` | Run | Lookup table for named test keys |
| `primitives.json` | Run (partial) | Runs `ml_dsa_sign` (non-empty context) and `ml_kem_encaps_key_check` (FIPS 203 §7.2). Skips `ml_dsa_keygen`, `ml_kem_keygen`, `ml_kem_encaps`, `ml_kem_decaps_key_check` because an instance never generates keys or encapsulates |
| `address.json` | Run | All canonical, noncanonical, and invalid addresses and hosts (including D37 IPv4 rules) |
| `text_form.json` | Run | All base64url and lowercase hex vectors |
| `padme.json` | Run | All Padmé and envelope length rule vectors |
| `endorsement.json` | Run | All valid, `invalid_decode`, `invalid_verify`, and `validity_window` vectors |
| `envelope.json` | Run (partial) | Runs `valid` (decode, re-encode, Mail ID, signature), `invalid_decode`, `invalid_verify`. Skips `invalid_open` because an instance never opens key slots or decrypts content |
| `burn.json` | Run | All valid, `invalid_decode`, and `invalid_verify` vectors |
| `replacement.json` | Run | All valid, `invalid_decode`, and `invalid_verify` vectors |
| `fingerprint.json` | Run (partial) | Runs `valid` and `display`. Skips `verification_uri_invalid` (client-only `shyake:` URI) |
| `request.json` | Run | All valid signing bytes/signatures, `invalid_encode`, and `invalid_verify` vectors |
| `pow.json` | Run | All hash, bit check, registration challenge, and nonce text vectors |
| `json_bodies.json` | Run | All descriptor and identity response valid/invalid vectors |
| `reserved_addresses.json` | Run | All IPv4 and IPv6 §10.5 reserved address vectors |
| `sealed_content.json` | Skipped | Client-only plaintext structure (instances see only ciphertext, SPEC.md §3.4) |
| `key_slot.json` | Skipped | Client-only ML-KEM encapsulation and ChaCha20-Poly1305 wrapping |
| `content_encryption.json` | Skipped | Client-only ChaCha20-Poly1305 content encryption |
| `export.json` | Skipped | Client-only encrypted Account Export (`SHYX`, SPEC.md §14). Instance Data Export (`SHYI`, §16.3) is tested in [`test/fuzz.test.ts`](test/fuzz.test.ts), [`test/concurrency.test.ts`](test/concurrency.test.ts), and `conformance/suite` |
| `recovery_phrase.json` | Skipped | Client-only BIP-39 recovery phrase (§6.9) |
| `randomart.json` | Skipped | Client-only fingerprint randomart (Appendix A) |
| `identity_change.json` | Skipped | Client-only contact pinning decisions (§8.4) |
| `mail_verification.json` | Skipped | Client-only end-to-end mail verification and decryption (§8.2) |

[`test/fuzz.test.ts`](test/fuzz.test.ts) runs mutation tests on every untrusted-bytes decoder
(endorsements, envelopes, burn statements, replacement statements, SHYI exports, base64url, hex,
addresses, hosts, request targets, and strict JSON) and checks that every accepted binary input
re-encodes byte-for-byte identically.

## Deploying on Cloudflare Workers (Free Plan)

### 1. Choose a Host

An instance serves exactly one canonical host under `/_shyake/v1/` (SPEC.md §4.1.1).

- **`workers.dev` subdomain:** Set `SHYAKE_HOST` to `<worker>.<subdomain>.workers.dev` in
  `wrangler.jsonc`.
- **Custom domain:** Attach a custom domain or route `https://eee.coffee/_shyake/v1/*` to the
  Worker (which lets another site share the rest of `eee.coffee`), and set `SHYAKE_HOST` to
  `eee.coffee`.

### 2. Configure the Instance (SPEC.md §16.2)

Set variables in `wrangler.jsonc` under `"vars"` (or secrets via `wrangler secret put`):

| Variable | Required | Default | Meaning |
|---|---|---|---|
| `SHYAKE_HOST` | Yes | — | Canonical host served by this instance (`eee.coffee`, `shyake-salmon.workers.dev`) |
| `SHYAKE_REGISTRATION` | No | `open` | `open`, `invite`, or `closed` (§12.2) |
| `SHYAKE_INVITES` | When `invite` | `[]` | JSON array of invite definitions, e.g. `[{"code":"summer-2026","max_uses":5,"expires_at":1798761600}]`. Each `code` is 1–64 printable ASCII bytes (`0x21`–`0x7E`). `expires_at` is Unix seconds (`0` or omitted = no expiry). Use `wrangler secret put SHYAKE_INVITES` so codes do not live in source control |
| `SHYAKE_RESERVED_LOCALS` | No | `[]` | JSON array or comma-separated list of canonical local parts to reserve (e.g. `["admin","postmaster"]`). Attempting to register one answers `409 address_taken` |
| `SHYAKE_FEDERATION` | No | `open` | `open`, `allowlist`, or `off` (§12.3) |
| `SHYAKE_FEDERATION_ALLOWLIST` | When `allowlist` | `[]` | JSON array or comma-separated list of canonical remote hosts allowed to federate |
| `SHYAKE_POW_BITS` | No | `22` | Proof-of-work difficulty, integer `16` to `28` (§13.1) |
| `SHYAKE_MAX_ENVELOPE_SIZE` | No | `262144` | Maximum envelope size in bytes, integer `65536` to `786432` (§12.4) |
| `SHYAKE_MAX_MAILBOX_BYTES` | No | `104857600` (100 MiB) | Per-account quota over stored distinct envelopes. Exceeding it answers `507 mailbox_full`. Retention: mail is kept until burned or the account is destroyed |
| `SHYAKE_DEV_ALLOW_HOSTS` | No | `[]` | Development only (§10.5). Leave unset in production. Names canonical hosts allowed over plain HTTP and at reserved addresses; never widens §10.5 for unlisted hosts |
| `SHYAKE_ADMIN_TOKEN` | No | Unset (disabled) | Worker secret enabling `/_admin/export` and `/_admin/import` (see below) |

**Rate limits (§13.4):** Token-bucket limits are held in isolate memory only and never persisted
to storage (per-IP: 120 req burst / 2 req/s reads, 60 req burst / 1 req/s relay and mail, 20 req
burst / 0.5 req/s registration; per-account: 120 req burst / 2 req/s reads, 60 req burst / 1 req/s
writes; per-remote-host: 60 req burst / 1 req/s). Exceeding a limit answers `429 rate_limited`
with `Retry-After`.

**Lost recovery phrases (§7.5, §16.2):** This server provides no operator account-reset mechanism.
An account whose recovery phrase is lost cannot replace its identity through the protocol.

### 3. Deploy

```bash
cd server/cf
npm ci
npx wrangler deploy
```

### 4. Free Plan Usage and CPU Budget

#### Estimated Daily Quota for a Small Instance

Consider a personal or small-group instance with 10 accounts, 50 mails per day, and 5 clients
holding `GET mail?wait=30` open 24 hours a day:

| Resource | Cloudflare Free Plan Limit | Estimated Daily Usage | Share of Limit |
|---|---|---|---|
| Worker requests | 100,000 / day | ~14,400 long-poll + ~500 API ≈ 15,000 / day | ~15% |
| Durable Object requests | 100,000 / day | ~15,000 / day | ~15% |
| Durable Object duration | 400,000 GB-s / day | 1 shared DO × 86,400 s × 0.125 GB = 10,800 GB-s / day | ~2.7% |
| DO SQLite rows read | 5,000,000 / day | ~45,000 / day | <1% |
| DO SQLite rows written | 100,000 / day | ~500 / day | <1% |
| DO SQLite storage | 5 GB total | ~1 MB / day (~50 mails × ~20 KiB) | <0.1% / day |

Sharing one Durable Object across the whole instance (D34) keeps wall-clock duration at most
10,800 GB-s/day regardless of how many clients wait simultaneously. Note that every 30-second
`wait` poll counts as one Worker request and one DO request; roughly 30 always-on polling clients
approach the 100,000 requests/day Free plan cap.

#### CPU Time per Request (10 ms Worker vs 30 s Durable Object)

Measured locally in `workerd` (`webcrypto_modern_algorithms`, BoringSSL ML-DSA-87):

| Workload | Max ML-DSA-87 Verifications | Measured CPU Time | Where It Runs |
|---|---|---|---|
| `GET instance`, `GET accounts/<local>` | 0 | <0.1 ms | Worker |
| `GET mail`, `GET mail/<id>`, `GET/PUT/DELETE blocks`, `DELETE accounts`, `GET accounts/<remote>`, `POST relay`, `POST relay/burn` | 1 | ~0.30 ms | Worker (10 ms limit) |
| `POST accounts`, `PUT endorsement`, `POST mail`, `POST burn` | 2 | ~0.40 ms | Worker (10 ms limit) |
| `POST accounts/<address>/replacement` | 3 | ~0.65 ms | Worker (10 ms limit) |
| `POST /_admin/import` (1 account with 64-statement chain + endorsement) | 64 per account | ~14.80 ms per account | Durable Object (30 s limit) |

Every normal HTTP API request performs at most 3 ML-DSA-87 verifications (~0.65 ms CPU), well
within the 10 ms Worker Free plan limit, so signature and PoW verification runs in the Worker
before invoking the Durable Object (D34). Instance data import (`SHYI`, §16.3) can verify up to
64 signatures per account (~14.8 ms for a single account, exceeding the 10 ms Worker limit), so
import decoding and signature verification run inside `ShyakeInstance.importInstance` in the
Durable Object, which has a 30-second CPU budget per request even on the Free plan.

## Instance Data Export and Import (SPEC.md §16.3, D32)

Because Cloudflare tools cannot inspect a Durable Object's SQLite database directly (D34), the
Worker provides an operator-only entrypoint outside `/_shyake/v1/`:

- `GET /_admin/export` — streams a consistent `SHYI` snapshot of the instance.
- `POST /_admin/import` — validates all 8 rules of SPEC.md §16.3 and atomically imports into an
  empty instance. If validation fails or storage is non-empty, nothing is written and an empty
  instance remains empty.

Security controls:

- **Disabled by default.** Requests to `/_admin/*` are rejected as unknown paths unless the
  operator sets the Worker secret `SHYAKE_ADMIN_TOKEN`.
- **Constant-time verification.** The `Authorization: Bearer <token>` header is compared against
  `SHYAKE_ADMIN_TOKEN` by comparing their SHA-256 digests in constant time.
- **Temporary secret workflow.** Enable the endpoint only while running a migration, then delete
  the secret immediately:

```bash
# Generate a 256-bit token and enable the admin entrypoint
TOKEN=$(openssl rand -hex 32)
printf '%s' "$TOKEN" | npx wrangler secret put SHYAKE_ADMIN_TOKEN

# Export
curl -fS -H "Authorization: Bearer $TOKEN" \
  https://eee.coffee/_admin/export -o instance.shyi

# Import into a fresh empty instance serving the same host
curl -fS -X POST -H "Authorization: Bearer $TOKEN" \
  -H "Content-Type: application/octet-stream" \
  --data-binary @instance.shyi \
  https://eee.coffee/_admin/import

# Disable the admin entrypoint immediately after migration
npx wrangler secret delete SHYAKE_ADMIN_TOKEN
```

**Risks:** While `SHYAKE_ADMIN_TOKEN` is set, anyone who obtains the token can download the entire
`SHYI` export (which contains ciphertext envelopes, account public keys, blocks, burn records, and
sender/recipient/timestamp metadata) or populate an empty instance. Always use HTTPS, use a
high-entropy random token, protect the exported `.shyi` file with the same care as the database,
and delete `SHYAKE_ADMIN_TOKEN` when finished.

## Self-Hosted `workerd` Deployment

[`workerd.capnp`](workerd.capnp) runs `shyake-server-cf` standalone on `workerd` with local disk
SQLite Durable Object storage and a strict SPEC.md §10.5 outbound network filter:

```bash
cd server/cf
npm ci
npx wrangler deploy --dry-run --outdir dist
mkdir -p data
# Edit bindings in workerd.capnp (SHYAKE_HOST, policy, etc.)
workerd serve --directory-path storage=./data workerd.capnp
```

Place a TLS-terminating reverse proxy in front of `127.0.0.1:8787` that passes the raw request
target without normalizing paths and forwards the `Host` header unchanged.

`workerd.capnp` configures `publicInternet` with `allow = ["public"]` and an explicit `deny` list
containing every IPv4 block of SPEC.md §10.5, all IPv6 addresses outside `2000::/3` (`0000::/3`,
`4000::/2`, `8000::/1` — covering `::1`, `::ffff:0:0/96`, NAT64 `64:ff9b::/96`, `fc00::/7`,
`fe80::/10`, `ff00::/8`, etc.), and every reserved IPv6 block inside `2000::/3` (`2001::/23`,
`2001:db8::/32`, `2002::/16`, `3fff::/20`). `workerd`'s default `"public"` preset alone omits
several of these blocks (such as `64:ff9b::/96` and `2002::/16`), so the explicit `deny` list is
required.

## Platform-Dependent Behavior

### Outbound Address Checks (SPEC.md §10.5, D36, D37)

- **Cloudflare Workers:** Workers `fetch` resolves DNS inside the platform runtime and cannot
  connect to private or internal networks. As permitted by SPEC.md §10.5, this implementation
  relies on the Cloudflare platform for the first two rules of §10.5 (DNS resolution check and IP
  pinning). Bare IPv4 hosts are checked in code against the §10.5 reserved table, `localhost` and
  `*.localhost` are rejected in code, redirects are refused (`redirect: "manual"`), only HTTPS on
  port 443 or the explicit host port is used, and timeouts are capped at 15 seconds.
- **Self-hosted `workerd`:** `workerd.capnp` enforces both DNS-resolution filtering and
  connect-time address checks for every IPv4 and IPv6 block of §10.5.

### Request Target Rewrites (SPEC.md §9.1, D38)

The Worker validates the raw target it receives without decoding or normalizing it, but the
platform rewrites certain malformed targets before the Worker runs:

- **`workerd` runtime:** Resolves `.` and `..` path segments before invoking the Worker.
- **Cloudflare URL Normalization — RFC 3986 type (default):** Decodes percent-encoded unreserved
  characters (`A-Z`, `a-z`, `0-9`, `-`, `.`, `_`, `~`) and uppercases hex digits in remaining
  percent-encodings. On a custom domain, operators can turn off URL Normalization under
  *Rules → Settings → URL Normalization* ("Normalize incoming URLs"). On `workers.dev`, this
  setting cannot be turned off.
- **Cloudflare URL Normalization — Cloudflare type:** Performs RFC 3986 normalization and also
  merges consecutive slashes (`//` → `/`) and replaces backslashes (`\` → `/`). Operators on
  custom domains SHOULD disable URL Normalization or keep **RFC 3986** rather than selecting
  **Cloudflare** type.

Conforming clients never send these malformed targets. For signed requests, the client signs the
raw target it sent, so any platform rewrite causes request signature verification to fail
(`401 auth_failed`).

### Logging and Metadata Visibility (SPEC.md §13.4, D33)

- **Worker logs:** [`src/logger.ts`](src/logger.ts) logs only the endpoint template and status
  code (for example `{"endpoint":"GET mail/<mail_id>","status":200}`). It never logs request
  paths, query parameters, addresses, Mail IDs, request bodies, or client network addresses.
- **Cloudflare platform logs:** **Workers Logs**, **Logpush**, **Real-time Logs (`wrangler tail`)**,
  and Cloudflare HTTP request analytics record full request URLs (which contain addresses and Mail
  IDs in path segments), headers, and client IP addresses at the edge. Operators MUST leave
  Workers Logs and Logpush disabled (or explicitly strip URLs and client IPs) to uphold §13.4 in
  stored logs. Even with logging disabled, Cloudflare terminates TLS at the edge and observes
  in-transit metadata (addresses in URLs, timestamps, padded sizes, client IP addresses). Users
  requiring full metadata isolation from Cloudflare can self-host with `workerd` or `server/go`.
