# Shyake Conformance Suite

Black-box conformance test suites for [SPEC.md](../../SPEC.md) §19.3 (`Instance Conformance`) and
§19.4 (`Federation Conformance`).

The suites treat every server as a black box behind its HTTP API. They test only what SPEC.md
requires, with no test-only endpoints and no clock control (see
[docs/DECISIONS.md](../../docs/DECISIONS.md) D29).

## Running

Without a server command, black-box tests skip and only the suite's own unit tests (harness, mock
peer, and test helpers) run:

```bash
cd conformance/suite
go test -count=1 -race ./...
```

To run `Instance Conformance` and same-implementation `Federation Conformance` against a server:

```bash
SHYAKE_SUITE_SERVER='/path/to/shyake-server' go test -v -count=1 ./...
```

To run `Federation Conformance` across two different server implementations (for example, Go with
Cloudflare Workers, or two independent Go servers):

```bash
SHYAKE_SUITE_SERVER='/path/to/server-a' \
SHYAKE_SUITE_PEER='/path/to/server-b' \
go test -v -count=1 ./...
```

Use `-run TestInstance` or `-run TestFederation` to run only one profile.

### Environment Variables

| Variable | Required | Meaning |
|---|---|---|
| `SHYAKE_SUITE_SERVER` | No | Shell command that starts the instance under test. When unset or empty, all black-box tests skip. |
| `SHYAKE_SUITE_PEER` | No | Shell command that starts the peer instance in `Federation Conformance` (§19.4). Defaults to `SHYAKE_SUITE_SERVER` when unset. |

## Server Contract

Every server implementation that runs against this suite MUST obey the contract below. A thin
wrapper script is fine when a server uses flags, environment variables, or a platform tool such as
`wrangler dev`.

### Process Lifecycle

1. The suite allocates a free TCP port on `127.0.0.1` and a fresh empty temporary directory
   (`data_dir`) for each instance it needs. Multiple instances run concurrently to cover different
   policies. One test stops an instance and starts it again on the same `data_dir` and port, with
   a different `dev_allow_hosts` (SPEC.md §11.2 step 4). The instance MUST keep its state across
   that restart. The suite restarts no other instance.
2. The suite writes a JSON configuration file and sets `SHYAKE_SUITE_CONFIG` in the child
   environment to its absolute path.
3. The suite executes the configured command via `/bin/sh -c <command>` in its own process group.
4. The instance MUST bind `127.0.0.1:<port>` over plain HTTP (SPEC.md §10.5) and serve the Shyake
   API at `http://127.0.0.1:<port>/_shyake/v1/`.
5. The suite polls `GET http://127.0.0.1:<port>/_shyake/v1/instance` (with `Host: 127.0.0.1:<port>`)
   until it receives `200 OK` with a JSON body whose `host` equals the configured `host`, up to a
   30-second startup timeout.
6. When tests finish, the suite sends `SIGTERM` to the server's process group, waits up to 5 seconds
   for exit, sends `SIGKILL` if still running, and removes `data_dir` and the config file.

### Instance Data Export and Import (SPEC.md §16.3)

The suite runs instance data export and import using the same server command (`SHYAKE_SUITE_SERVER`
or `SHYAKE_SUITE_PEER`) and the same `SHYAKE_SUITE_CONFIG` file, with two additional environment
variables:

- `SHYAKE_SUITE_ACTION`: `export` or `import`. When unset or empty, the command starts the HTTP
  server as usual.
- `SHYAKE_SUITE_EXPORT`: absolute path to the export file. `export` writes to this path; `import`
  reads from it.

Rules:

- No server process is using `data_dir` when `export` or `import` runs. The command performs the
  action and exits within 60 seconds.
- Exit code `0` means success.
- Exit code `3` means the implementation does not offer instance data export (SPEC.md §16.3 is
  `MAY`); the suite skips export/import tests for that implementation.
- Any other non-zero exit code means rejection or failure.
- After a failed `import`, the suite starts the instance normally on `data_dir` and checks that it
  is empty (or, when importing into a non-empty `data_dir`, that the existing data is unchanged).

### Configuration File (`SHYAKE_SUITE_CONFIG`)

The configuration file is one JSON object with these fields:

```json
{
  "host": "127.0.0.1:18421",
  "port": 18421,
  "data_dir": "/tmp/shyake-suite-123456/data",
  "registration": "open",
  "invites": [
    {"code": "once-code", "max_uses": 1},
    {"code": "expired-code", "max_uses": 5, "expires_at": 1700000000}
  ],
  "reserved_locals": ["admin"],
  "federation": "open",
  "federation_allowlist": ["127.0.0.1:18422"],
  "pow_bits": 16,
  "max_envelope_size": 65536,
  "dev_allow_hosts": ["127.0.0.1:18422", "127.0.0.1:18423"],
  "max_mailbox_bytes": 16384,
  "sender_share_percent": 100,
  "host_share_percent": 100
}
```

Field definitions:

| Field | Type | Required | Meaning |
|---|---|---|---|
| `host` | string | Yes | Canonical host the instance serves (SPEC.md §4.1.1), always `127.0.0.1:<port>`. Published in `GET instance` and enforced for `421 wrong_host` (§9.1). |
| `port` | integer | Yes | TCP port on `127.0.0.1` to listen on with plain HTTP. Always matches the port in `host`. |
| `data_dir` | string | Yes | Absolute path to a dedicated directory for this instance's persistent state. It is empty at the first start, and holds that state when the suite starts the instance again. |
| `registration` | string | Yes | Registration policy (§12.2): `"open"`, `"invite"`, or `"closed"`. |
| `invites` | array | No | Pre-seeded invite codes when `registration` is `"invite"`. Each entry is `{"code": string, "max_uses": int, "expires_at": int}`. `max_uses` is the total number of distinct accounts that may register with the code (idempotent retries for the same account do not consume a use, §9.5.3). `expires_at` is an optional Unix timestamp in seconds; `0` or omitted means no expiry. |
| `reserved_locals` | array of strings | No | Canonical local parts reserved by the operator (§12.2). Attempting to register `<local>@<host>` MUST answer `409 address_taken`. |
| `federation` | string | Yes | Federation policy (§12.3): `"open"`, `"allowlist"`, or `"off"`. |
| `federation_allowlist` | array of strings | No | Canonical hosts allowed when `federation` is `"allowlist"`. Empty when omitted. |
| `pow_bits` | integer | Yes | Proof-of-work difficulty (§13.1). The suite sets `16` (the minimum) to keep runs fast. |
| `max_envelope_size` | integer | Yes | Maximum envelope size in bytes (§12.4). The suite sets `65536` (the minimum) so size-limit tests stay small. |
| `dev_allow_hosts` | array of strings | No | Explicit development setting of SPEC.md §10.5. Names canonical hosts that this instance MAY connect to at reserved addresses and over plain HTTP. MUST NOT widen §10.5 for any host not listed: other reserved addresses MUST still be refused (`403 federation_refused`), and HTTP redirects MUST still be refused. |
| `max_mailbox_bytes` | integer | No | Optional per-account mailbox quota in bytes. `0` or omitted means no small test cap (use the implementation default). Set on the dedicated `quota` and `share` instances so the suite can test `507 mailbox_full` (§10.2 step 3, §10.4, §12.4) without uploading gigabytes of mail. The quota applies to stored envelopes in an account's mailbox (a single small envelope is ~9 KiB; the `quota` instance sets `16384` so one inbox envelope fits and a second fails with `507 mailbox_full`). |
| `sender_share_percent` | integer | Yes | Maximum percentage (`1` to `100`) of `max_mailbox_bytes` that inbox envelopes from one sender address may fill (SPEC.md §12.4, docs/DECISIONS.md D52). The byte limit is `floor(max_mailbox_bytes * sender_share_percent / 100)`. `100` disables the limit. Mail to oneself is exempt. The suite writes `100` for every instance that does not configure a smaller share. |
| `host_share_percent` | integer | Yes | Maximum percentage (`1` to `100`) of `max_mailbox_bytes` that inbox envelopes from one sender host (including port when present) may fill (SPEC.md §12.4, docs/DECISIONS.md D52). The byte limit is `floor(max_mailbox_bytes * host_share_percent / 100)`. `100` disables the limit. Does not apply to mail to oneself or to the instance's own host. The suite writes `100` for every instance that does not configure a smaller share. |

### Implementation-Defined Behavior Under Test

- **Rate limiting (§13.4):** Rate limits are implementation-defined. When started with
  `SHYAKE_SUITE_CONFIG`, an instance SHOULD disable rate limiting (or set limits high enough that
  the suite's loopback traffic does not trigger `429 rate_limited`).
- **Burn record expiry (§11.3, §19.3):** Without clock control (D29), the suite submits an
  envelope with `created_at = now - 290`, burns it, verifies that resubmitting it inside the window
  answers `410 burned`, waits until `now > created_at + 300`, and verifies that resubmitting it
  after the window answers `401 time_out_of_window`.
- **Notification channel limit (§9.6):** SPEC.md §9.6 says an instance MAY limit open channels per
  account and SHOULD allow at least 8. The suite assumes the default per-account limit of 8 used by
  both `server/go` and `server/worker`: when the descriptor sets `"notify": true`, it opens 8
  logged-in channels and checks that a 9th closes with `4003`.
- **No test-only endpoints:** The suite uses only the endpoints of SPEC.md §9.5 and §9.6.
