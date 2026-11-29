# shyake-server-go

The Go server implementation of a Shyake instance ([SPEC.md](../../SPEC.md) §9–§13, §16).

Module: `github.com/salmonization/shyake/server/go`. Binary: `cmd/shyake-server`.

## Dependencies

Only the Go standard library and `github.com/salmonization/shyake/lib/go` (no cgo, no third-party
storage libraries). Persistent state is stored under `data_dir` as an atomically replaced JSON
metadata snapshot (`state.json`) alongside content-addressed envelope files (`envelopes/<mail_id>`).

## Build and Test

Go 1.26 or later. No cgo.

```bash
cd server/go
gofmt -l .
go vet ./...
golangci-lint run ./...
go test -count=1 -race ./...
go build -trimpath -o shyake-server ./cmd/shyake-server
```

Run fuzz smoke tests:

```bash
cd server/go
go test ./internal/server -run '^$' -fuzz '^FuzzParseQueryStrict$' -fuzztime 10s
go test ./internal/server -run '^$' -fuzz '^FuzzParseStrictUint$' -fuzztime 10s
```

## Running the Conformance Suite

Build the binary (with `-race` if you want race detection during black-box tests) and run the
conformance suite from `conformance/suite`:

```bash
cd server/go
go build -race -o /tmp/shyake-server ./cmd/shyake-server

cd ../../conformance/suite
SHYAKE_SUITE_SERVER='/tmp/shyake-server' go test -v -count=1 ./...
```

When `SHYAKE_SUITE_CONFIG` is set in the environment, `shyake-server` loads that JSON file per the
conformance suite contract, binds `127.0.0.1:<port>` over plain HTTP, and disables rate limiting.

## Production Deployment

Run `shyake-server` behind a TLS-terminating reverse proxy (such as Caddy or nginx) that listens on
port 443 and forwards `/_shyake/v1/` to the local `shyake-server` listener while preserving the
original `Host` header and the raw request URI without path normalization.

Example production configuration (`config.json`):

```json
{
  "host": "eee.coffee",
  "listen": "127.0.0.1:8080",
  "data_dir": "/var/lib/shyake",
  "registration": "invite",
  "invites": [
    {"code": "welcome-2026", "max_uses": 10}
  ],
  "reserved_locals": ["admin", "postmaster"],
  "federation": "open",
  "pow_bits": 22,
  "max_envelope_size": 262144,
  "max_mailbox_bytes": 104857600
}
```

Start the server:

```bash
./shyake-server -config /etc/shyake/config.json
```

Example Caddy reverse-proxy block:

```caddyfile
eee.coffee {
    handle /_shyake/v1/* {
        reverse_proxy 127.0.0.1:8080 {
            header_up Host {http.request.host}
        }
    }
}
```

Note on nginx: use `proxy_pass http://127.0.0.1:8080;` without a URI part so nginx forwards the raw
request target unchanged, and set `proxy_set_header Host $http_host;`.

## Implementation-Defined Behavior (SPEC.md §16.2)

- **`pow_bits` and `max_envelope_size` (§12.4, §13.1):** Configurable in the JSON config file.
  Defaults in production mode are `pow_bits = 22` (valid range: `16`–`28`) and
  `max_envelope_size = 262144` bytes (valid range: `65536`–`786432`).
- **Invite codes (§12.2):** Pre-seeded in the `invites` array of the configuration file. Each entry
  specifies `code` (1–64 printable ASCII characters), `max_uses` (total distinct accounts allowed to
  register with the code; idempotent retries do not consume a use), and optional `expires_at` (Unix
  seconds; `0` or omitted means no expiry). Usage counts persist in `data_dir/state.json` across
  restarts.
- **Federation allowlist (§12.3):** Configured via `federation: "allowlist"` and the
  `federation_allowlist` array of canonical host names in the JSON config file. The allowlist is not
  published.
- **Rate limits, mailbox quotas, and retention (§12.4, §13.4):**
  - *Rate limits:* In production mode, an in-memory token bucket limits requests per client IP
    (30 req/s, burst 120) and per authenticated account (20 req/s, burst 80), answering
    `429 rate_limited` with a `Retry-After` header. Disabled when started with `SHYAKE_SUITE_CONFIG`
    or `"disable_rate_limit": true`.
  - *Mailbox quotas:* Per-account cap on stored envelope bytes, configurable via
    `max_mailbox_bytes` (default: 100 MiB = `104857600` bytes). Exceeding the quota answers
    `507 mailbox_full`.
  - *Retention:* Stored envelopes are retained indefinitely until burned or the account is
    destroyed. Burn records are kept at least until `created_at + 300s`, and unrelayed remote burn
    records are retained for 7 days (`604800` seconds) for client retries (§11.3).
- **Logging (§13.4):** Structured JSON logs are written to `stderr` via `log/slog`. Each HTTP request
  logs only `method`, static `route` pattern (for example `POST /_shyake/v1/mail`, `wrong_host`,
  `unmatched`), `status`, `duration_ms`, and `error` (error code on non-2xx responses). Request
  paths, account addresses, mail IDs, request bodies, and client network addresses are never logged.
- **Lost recovery phrase (§7.5):** This implementation provides no automated protocol-level recovery
  when a user loses their recovery phrase. An operator who chooses to reset an account must stop the
  server and edit `data_dir/state.json` manually; contacts will observe an unproven identity change
  per SPEC.md §8.4.
- **Outbound SSRF protection (§10.5):** Outbound requests resolve DNS before dialing, reject any
  host that resolves to loopback, private, link-local, unique local, multicast, unspecified, CGNAT,
  documentation, or other reserved ranges (`403 federation_refused`), dial only the validated IP,
  never follow HTTP redirects, and require HTTPS (TLS 1.2+). The optional `dev_allow_hosts` setting
  is off by default and relaxes reserved-address and plain-HTTP rules only for the exact canonical
  hosts it names; redirects remain refused for all hosts.
