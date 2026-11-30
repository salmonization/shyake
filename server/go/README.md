# shyake-server-go

A Shyake instance as a single Go binary, for self-hosting. It implements the instance side of
[SPEC.md](../../SPEC.md): the HTTP API of §9, delivery and federation of §10, burn of §11, policy
of §12, and abuse limits of §13. Every object-layer check (strict decoding, signatures, proofs of
work, request signing bytes, the target grammar, strict JSON bodies, identity answers) is done by
[lib/go](../../lib/go).

Module: `github.com/salmonization/shyake/server/go`. Binary: `cmd/shyake-server`.

## Build and Test

Go 1.26 or later. No cgo.

```bash
cd server/go
go build -o shyake-server ./cmd/shyake-server
go vet ./...
golangci-lint run ./...
go test -race -count=1 ./...
```

golangci-lint must be v2.15.0 or later, built with Go 1.26 or later.

Fuzz the request handling (target, routing, query, headers, and bodies) and the decimal parser:

```bash
go test ./internal/server -run '^$' -fuzz '^FuzzServe$' -fuzztime 60s
go test ./internal/server -run '^$' -fuzz '^FuzzParseDecimal$' -fuzztime 60s
```

## Conformance Suite

Build the server, then run both profiles from `conformance/suite`:

```bash
cd server/go && go build -o /tmp/shyake-server ./cmd/shyake-server
```

```bash
cd conformance/suite && SHYAKE_SUITE_SERVER=/tmp/shyake-server go test -count=1 ./...
```

The server reads the file that `SHYAKE_SUITE_CONFIG` names when it has no `-config` flag. That file
has the fields of the suite contract (`conformance/suite/README.md`). Under it, rate limiting is
off. A full run takes about 70 seconds. Most of that is the burn record test, which waits for the
300-second window of an envelope made 290 seconds in the past, and the 15-second relay timeouts.

## Running

```bash
shyake-server -config /etc/shyake/config.json
```

The smallest configuration:

```json
{"host": "eee.coffee", "data_dir": "/var/lib/shyake"}
```

This serves `eee.coffee` on `127.0.0.1:8080` over plain HTTP, with registration `closed` and
federation `open`. All members:

| Member | Default | Meaning |
|---|---|---|
| `host` | required | The canonical host the instance serves (SPEC.md §4.1.1) |
| `data_dir` | required | Directory of the state file `shyake.db`. Created with mode 0700 |
| `listen` | `127.0.0.1:8080` | IP address and port to listen on. Without TLS it must be a loopback address (SPEC.md §3.5) |
| `tls_cert`, `tls_key` | none | PEM files. When set, the instance serves HTTPS itself |
| `registration` | `closed` | `open`, `invite`, or `closed` (SPEC.md §12.2) |
| `invites` | none | Invite codes: `{"code": "...", "max_uses": 1, "expires_at": 0}` |
| `reserved_locals` | none | Local parts nobody can register, for example `["admin"]` |
| `federation` | `open` | `open`, `allowlist`, or `off` (SPEC.md §12.3) |
| `federation_allowlist` | none | Canonical hosts for `allowlist` |
| `pow_bits` | `22` | 16 to 28 (SPEC.md §13.1) |
| `max_envelope_size` | `262144` | 65536 to 786432 bytes (SPEC.md §12.4) |
| `max_mailbox_bytes` | `268435456` | Inbox quota per account, in bytes |
| `rate_limit` | `600` | Requests per minute per client network address, and per account once its signature verifies. `-1` turns it off |
| `client_ip_header` | none | Header that a reverse proxy sets to the client's address, for example `X-Real-IP` |
| `dev_allow_hosts` | none | Development only. Hosts that may be reached at reserved addresses and over plain HTTP (SPEC.md §10.5) |
| `port` | none | Suite contract only. Listen on `127.0.0.1:<port>` |

An unknown member is an error, so a misspelled member does not go unnoticed.

The process stops on `SIGTERM` or `SIGINT`. Long polls end at once, and other requests get 5
seconds to finish.

## Deployment

The usual setup is a reverse proxy that terminates TLS and forwards `/_shyake/v1/` to the instance
on loopback. The proxy must:

- Pass the `Host` header unchanged. The instance answers `421 wrong_host` to any other host.
- Pass the request target unchanged: no decoding, no merging of slashes, no removal of `.` or `..`
  segments. The instance checks the raw target (SPEC.md §9.1) and the request signature covers it.
- Allow requests of up to `ceil(max_envelope_size × 4 / 3) + 4096` bytes, and responses that take
  up to 30 seconds (the `wait` of `GET mail`) plus 15 seconds (a relay).
- Set `client_ip_header` to a header it sets itself, so that rate limits apply per client.

An nginx example:

```nginx
server {
    listen 443 ssl;
    server_name eee.coffee;
    merge_slashes off;
    client_max_body_size 1100k;

    location /_shyake/v1/ {
        proxy_pass http://127.0.0.1:8080;
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 60s;
    }
}
```

`proxy_pass` without a URI part forwards the original request target. Other paths of `eee.coffee`
can serve a site as before (SPEC.md §4.1.1).

Without a proxy, set `tls_cert`, `tls_key`, and `listen` (for example `0.0.0.0:443`).

Back up `data_dir/shyake.db` while the server is stopped, or copy it with a tool that reads bbolt
files in a read transaction.

## Operator Policy (SPEC.md §16.2)

- **`pow_bits` and `max_envelope_size`:** the configured values, 22 and 262144 by default. Both are
  published in `GET instance`.
- **Invite codes:** the operator lists them in `invites`. Each has `max_uses`, the number of
  distinct accounts that may register with it, and an optional `expires_at` in Unix seconds. Uses
  are counted in the state file, so a restart does not reset them. Repeating a registration that
  already succeeded does not use the code again (SPEC.md §9.5.3). Codes are 1 to 64 characters
  from 0x21 to 0x7E. To add or remove a code, edit the file and restart.
- **Federation allowlist:** the `federation_allowlist` member, used when `federation` is
  `allowlist`. It is never published.
- **Rate limits:** a token bucket of `rate_limit` requests per minute, with bursts of up to one
  minute's worth. Every request counts against its client network address, before routing. A
  signed request also counts against its account, but only after its signature verifies
  (SPEC.md §9.3), so nobody can spend the limit of an account they cannot sign for. Relays and
  relayed burns are limited by the address of the instance that sends them. A request over a
  limit answers `429 rate_limited` with `Retry-After: 60`. The buckets live in memory only.
- **Mailbox quota:** `max_mailbox_bytes` per account, counted over the envelopes in the inbox. A
  mail to oneself counts once. Sent entries do not count, because only the account itself creates
  them, with a proof of work each. A delivery that does not fit answers `507 mailbox_full`.
- **Retention:** mail stays until it is burned or the account is destroyed. There is no expiry.
  A burn record is kept until the mail's `created_at` is 360 seconds in the past. A record whose
  relay to the other party's host has not succeeded is kept for 7 days (SPEC.md §11.3). Expired
  records are removed every 10 minutes. A destroyed account keeps only a marker that reserves its
  address, forever.
- **Logging:** JSON lines on standard error, through `log/slog`. One line per request: the route
  pattern (for example `GET accounts/{address}`), the status, and the time taken in milliseconds.
  One line at start (version, host, listen address, whether TLS is on) and one at stop. Internal
  failures log the route and the error. Nothing logs request bodies, paths, query parameters,
  addresses, keys, or client network addresses. The `net/http` server's own error log is discarded,
  because it prints client network addresses.
- **Lost recovery phrase:** the instance offers no recovery. An account whose recovery phrase is
  lost keeps working with its identity key, but it cannot replace its identity or be destroyed.

## Outbound Requests (SPEC.md §10.5)

Relays, relayed burns, and identity lookups go through `internal/fed`:

- The host is resolved first. If any resolved address is reserved, the request is refused with
  `403 federation_refused` before any connection. Reserved means the IPv4 and IPv6
  special-purpose blocks that are not globally reachable (loopback, private, link-local, unique
  local, multicast, unspecified, CGNAT, documentation, benchmarking, 6to4, NAT64, and the rest),
  and every IPv6 address outside `2000::/3`.
- The connection goes only to an address from that check. The dialer gets the checked addresses
  and never resolves the name again.
- Redirects are never followed. A `3xx` counts as a failed answer.
- Requests use HTTPS, to port 443 or to the port in the address, with the system's certificate
  authorities. Proxy environment variables are ignored.
- The instance waits at most 15 seconds for an answer.
- `dev_allow_hosts` lets only the hosts it names resolve to reserved addresses, and only those are
  reached over plain HTTP. Every other host keeps every rule above. Redirects stay refused for all.

The instance does not cache identities. Every inbound relay and relayed burn fetches the
sender's or actor's identity from its host, and every proxied lookup asks the other host again.

## Design

Packages:

- `cmd/shyake-server`: flags, configuration, listener, signals, housekeeping.
- `internal/config`: the configuration file and its checks.
- `internal/server`: the HTTP API. It checks the raw request target, then routes. It does not use
  `http.ServeMux`, which cleans paths and redirects before a handler could check them.
- `internal/store`: all persistent state, in one bbolt file.
- `internal/fed`: outbound requests.

Storage: [bbolt](https://github.com/etcd-io/bbolt) (`go.etcd.io/bbolt`), a pure-Go embedded
key-value store with ACID transactions. It is the one dependency besides the standard library and
lib/go. It gives atomic multi-key writes and crash safety in one file without cgo, which a
hand-written file format would need much more code to match. A pure-Go SQLite brings in a much
larger dependency tree for the same guarantees.

Concurrency: each request that changes state runs in one bbolt write transaction, and bbolt runs
write transactions one at a time. Every check that a write depends on runs again inside that
transaction: the account's keys did not change since the signature was checked, the address is
free, the invite has a use left, the stored endorsement is older, the mail is not burned, the
recipient has not blocked the sender, and the mailbox has space. Two requests that race therefore
see each other's writes in some order and never interleave. Signatures, proofs of work, and
outbound requests run outside transactions, so they never hold the write lock. Reads use
concurrent read transactions.

Long polling: `GET mail` with `wait` takes the account's notification channel, reads the mailbox,
and, when the list is empty, waits on that channel, the `wait` timer, or the end of the request.
Every delivery closes the channels of the sender and the recipient after its transaction commits.
Because a waiter takes the channel before it reads, a delivery that commits after the read still
wakes it.

## Dependencies

- `github.com/salmonization/shyake/lib/go` (this repository), and through it
  `github.com/cloudflare/circl`, `golang.org/x/crypto`, `golang.org/x/text`.
- `go.etcd.io/bbolt` v1.4.3, which needs `golang.org/x/sys`.
- The Go standard library.
