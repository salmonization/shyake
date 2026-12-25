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

Fuzz the request handling (target, routing, query, headers, and bodies), the decimal parser, and
the decoder of instance data exports:

```bash
go test ./internal/server -run '^$' -fuzz '^FuzzServe$' -fuzztime 60s
go test ./internal/server -run '^$' -fuzz '^FuzzParseDecimal$' -fuzztime 60s
go test ./internal/export -run '^$' -fuzz '^FuzzDecode$' -fuzztime 60s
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
| `sender_share_percent` | `25` | 1 to 100. The part of an inbox that the mail of one sender address can fill (SPEC.md §12.4). `100` is no limit |
| `host_share_percent` | `50` | 1 to 100. The part of an inbox that the mail of one other sender host can fill (SPEC.md §12.4). `100` is no limit |
| `rate_limit` | `600` | Requests per minute per client network address, and per account once its signature verifies. `-1` turns it off |
| `client_ip_header` | none | Header that a reverse proxy sets to the client's address, for example `X-Real-IP` |
| `notify` | `on` | `on` or `off`: serve the notification channel `GET notify` (SPEC.md §9.6) |
| `notify_channels` | `8` | Logged-in notification channels per account. At least 1. SPEC.md §9.6 asks for at least 8 |
| `dev_allow_hosts` | none | Development only. Hosts that may be reached at reserved addresses and over plain HTTP (SPEC.md §10.5) |
| `port` | none | Suite contract only. Listen on `127.0.0.1:<port>` |

An unknown member is an error, so a misspelled member does not go unnoticed.

The process stops on `SIGTERM` or `SIGINT`. Long polls end at once, and other requests get 5
seconds to finish. Then every notification channel closes with `1001`.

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

    location = /_shyake/v1/notify {
        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_read_timeout 300s;
    }
}
```

The notification channel needs the second location: nginx forwards a WebSocket upgrade only with
HTTP/1.1 and the two upgrade headers. A client pings after 60 seconds of silence (SPEC.md §9.6), so
`proxy_read_timeout` must be longer than that.

`proxy_pass` without a URI part forwards the original request target. Other paths of `eee.coffee`
can serve a site as before (SPEC.md §4.1.1).

Without a proxy, set `tls_cert`, `tls_key`, and `listen` (for example `0.0.0.0:443`).

Back up `data_dir/shyake.db` while the server is stopped, or copy it with a tool that reads bbolt
files in a read transaction.

The state file never gets smaller by itself. bbolt reuses the pages that deleted data frees, but
it does not return them to the file system. After many burns or destroyed accounts, stop the
server and compact the file with the `bbolt` tool (`go install go.etcd.io/bbolt/cmd/bbolt@v1.4.3`):

```bash
bbolt compact -o /var/lib/shyake/shyake.db.new /var/lib/shyake/shyake.db
```

```bash
mv /var/lib/shyake/shyake.db.new /var/lib/shyake/shyake.db
```

Then start the server again.

## Links to OpenPGP Keys (SPEC.md §8.7, §9.5.12)

`PUT accounts/<address>/links` replaces the account's links. `GET accounts/<address>` answers them
in the order they were stored, and an empty list for an account without links.

- Order of checks (SPEC.md §9.1): the target and the form of the address in the path, then the
  body, then the request authentication of §9.3 with the identity key, then every link.
- The body limit of this endpoint is 131072 bytes, and 65536 for the other endpoints that carry no
  envelope. A larger body answers `400 bad_request`.
- The body is parsed with `ParseLinksRequest` of lib/go. A body that breaks §9.1 answers
  `400 bad_request`. More than 4 links answers `400 malformed_object`, even when one of them breaks
  §9.1, since the count comes first.
- The request must be signed by the account in the path. One signed by another account, or with
  the recovery key, answers `401 auth_failed` (docs/SPEC-ISSUES.md).
- Each link is checked with `CheckLinkToStore` of lib/go (`KeysAtAuth.CheckLinks`), against the
  fingerprint and the statements of the account as authentication read them. One that fails
  answers `400 malformed_object`, and nothing is stored. The instance does not verify OpenPGP
  signatures.
- Success answers `200 {}`. The new list replaces the old one. An empty list removes every link.
- A replacement keeps the links. Destruction deletes them with the rest of the account.

Storage: the links are a member of the account record, so they are written, replaced, and deleted
in the same transaction as the rest of the account. The write takes only links that passed the
check, together with the keys that authentication read, and runs only while the account is not
destroyed and still has those keys. A replacement always changes the identity key and is the only
change to the statements, so the same keys mean the same fingerprint and statements that the links
were checked against. A `PUT` that races a replacement answers `401 auth_failed`, and one that
races a destruction answers `410 account_destroyed`. Neither stores a link. bbolt runs write
transactions one at a time, so a destruction that commits after the links deletes them.

Measured with `go test -bench 'PutLinksLargest' ./internal/server` and
`go test -bench 'LargestLinks' ./internal/store` on a 4-core 2.1 GHz Xeon: the largest request, 4
links with an OpenPGP signature of 8192 bytes each (97111 bytes), takes about 5.3 ms and 1.7 MB in
612 allocations, most of it 5 ML-DSA-87 verifications and the fsync of the write. Exporting an
account with those links takes about 1.7 ms and 0.53 MB, and importing it about 2.4 ms and
0.9 MB.

## Notification Channel (SPEC.md §9.6, D42)

`GET notify` opens a WebSocket that tells a logged-in client when its inbox or sent folder gets a
new entry. It is on by default. With `notify` set to `off`, the descriptor has no `notify` and
`GET notify` answers `400 bad_request`, as any endpoint the instance does not serve.

The WebSocket is [github.com/coder/websocket](https://github.com/coder/websocket) v1.8.16.

Opening:

- The target check of §9.1 (no query) and the rate limit per client address run before the
  upgrade, as for every request. A request that is not a WebSocket upgrade by the test of §9.6
  answers `400 bad_request`. The test is HTTP/1.1, exactly one `Upgrade` whose value is the
  single token `websocket`, `Connection` with the token `Upgrade` (a list such as
  `keep-alive, Upgrade` passes, as do several `Connection` lines), exactly one `Sec-WebSocket-Key`
  of 16 bytes, and exactly one `Sec-WebSocket-Version: 13`. `h2c, websocket`, or `Upgrade` sent
  twice, is not an upgrade. Tokens are compared without regard to ASCII case only, so
  `websoc\u212Aet` (Kelvin sign) and `web\u017Focket` (long s) fail, though `strings.EqualFold`
  and coder/websocket would let them pass. Every request that `websocket.Accept` would refuse fails
  the test, so Accept never answers on its own.
- When any `Sec-WebSocket-Version` of a request is not `13`, for example `13` and `8` on two
  lines, its `400` has `Sec-WebSocket-Version: 13` (RFC 6455 §4.4). A request without the header
  gets a plain `400`, and so does every other `400` of `GET notify`.
- Origin: coder/websocket refuses a request whose `Origin` differs from its `Host` with `403`.
  SPEC.md §9.6 forbids refusing a channel for its `Origin`, so the server sets
  `InsecureSkipVerify`. The login authenticates the channel, and no cookie is involved.
- Compression is off. The messages are a few dozen bytes, and permessage-deflate keeps a window
  per connection.
- The read and write deadlines of `http.Server` (60 and 90 seconds) still hold on a hijacked
  connection. The server clears them before the upgrade, and puts a 10-second timeout on each
  write instead. A client that does not take a message within 10 seconds loses the channel.

Login:

- The challenge is 32 bytes from `crypto/rand`. The signature is checked with `VerifyNotifyLogin`
  of lib/go.
- A binary message, a text over 8192 bytes, a text that is not a JSON object of §9.1 with string
  members `address` and `signature`, a second login, and any message after `ready` other than
  `ping` close the channel with `4000`. Members other than those two are ignored, as in request
  bodies.
- An address that is not a canonical address of this host, an unknown or destroyed account, a
  signature that does not decode or does not verify, and a login more than 10 seconds after the
  channel opened close it with `4001`. A timer closes a channel that has not logged in after 10
  seconds with `4001`.
- Once the signature verifies, the channel joins its account in one step (`joinIfStillCurrent`):
  under the lock that replacement and destruction also take to close channels, it reads the
  account again and joins only when the identity key is still the one that verified. An identity
  replaced while the signature was checked gives `4001`. The `notify_channels` limit is checked
  there, and a channel over it closes with `4003`.
- coder/websocket closes a message over its read limit with `1009` by itself. The server reads at
  most 8193 bytes of each message through an `io.LimitReader`, closes with `4000` when it got all
  8193, and sets the library's limit to 8193, so the library's own limit is never reached.

Notifications:

- `POST mail`, `POST relay`, and the store of a sent copy after a relay notify after the store
  commits, from the same place that wakes a waiting `GET mail`. The store returns the entries that
  a committed write added, and only those notify. A transaction that fails notifies nobody, and
  neither does a mail that the instance already holds.
- Each channel has a set of pending folders (two bits) and a wake signal with room for one. A new
  entry sets the bit and tries to send the signal without blocking. If the signal is already there,
  the entries merge, as §9.6 allows. The channel's own goroutine takes the bits and writes one
  `{"folder": ...}` per folder. A slow client blocks only its own goroutine, never a delivery.
- `ping` is answered `pong`, before and after the login. coder/websocket answers protocol pings.
- Replacing an identity or destroying an account closes every channel of the account with `4002`
  once the store commits.

Logs: one line per channel, `GET notify` with status 101, written when the channel ends. Nothing
about the account, the challenge, or the signature.

### Limits

Measured on Linux amd64 with Go 1.26, 1000 logged-in channels of one account on loopback, the
server as its own process:

- 2 goroutines per channel: the handler, which writes, and one reader.
- About 21 KiB of live memory per channel after a GC (17 MB heap and 4 MB stacks for 1000). The
  resident size grows by about 90 KiB per channel during the logins, because the Go runtime keeps
  the garbage of the signature checks for a while.
- One file descriptor per channel, for as long as it is open. Go raises the soft limit of open
  files to the hard limit when the process starts, so the hard limit (`ulimit -Hn`, or
  `LimitNOFILE=` in a systemd unit) bounds the open channels plus the requests in progress plus
  about 10. Once it is reached, `accept` fails and new requests wait. Set it above the number of
  channels you expect.
- 1000 logins cost about 0.9 seconds of CPU in total, mostly the ML-DSA-87 verification.
- A delivery reached all 1000 channels within about 6 ms of the `POST mail` answer.

`Server.Shutdown` closes every channel with `1001` and waits until their goroutines have ended.
`http.Server.Shutdown` does not do this, since it forgets hijacked connections.

## Instance Data Export (SPEC.md §16.3)

An instance data export moves the whole instance to another machine, or to another implementation
that serves the same host. It holds the accounts with their links to OpenPGP keys, destroyed
addresses, envelopes, mailbox entries, blocks, and burn records. It holds no secret key, but it
shows who wrote to whom and when, and every block. Protect it as well as the state file. The file
is written with mode 0600.

It does not hold the configuration, invite codes, reserved local parts, or rate limit state. Copy
the configuration to the new instance yourself, and keep the same `host`.

Stop the server, then export. The state file admits one process at a time, so the command fails
after 5 seconds while the server runs.

```bash
shyake-server export -config /etc/shyake/config.json -out /var/backups/shyake.shyi
```

The export is read in one read transaction. It is written to a temporary file in the same
directory, which is renamed to the name you gave once it is complete.

On the new machine, with a `data_dir` that holds no state yet:

```bash
shyake-server import -config /etc/shyake/config.json -in /var/backups/shyake.shyi
```

Then start the server as usual. The import:

- Refuses storage that already holds state: accounts, mail, blocks, burn records, or invite uses.
- Runs every check of SPEC.md §16.3 and refuses the whole export when one fails. It runs in one
  write transaction, so after a failure the storage is still empty, and the error names the check.
- Refuses, by check 1, a time above 2^53 − 1 in the header's `exported_at`, an envelope's
  `created_at`, an entry's `received_at`, or a burn record's `created_at` and `burned_at`. It does
  not check the times inside endorsements and statements (docs/SPEC-ISSUES.md).
- Refuses, by check 3, an account with more than 4 links, or with a link that fails the checks of
  SPEC.md §9.5.12 against the account's own identity and statements.
- Stores every envelope and entry, even above `max_envelope_size`, `max_mailbox_bytes`, or a share
  of an inbox. Those limits apply to new mail.
- Keeps destroyed addresses reserved, and keeps burn records as SPEC.md §11.3 says, counted from
  their `burned_at`.
- Picks a new random value for cursors, so that `GET mail` answers `400 bad_request` to a cursor
  from before the move. Clients then list from the oldest entry again.

A record body can be at most 8 MiB. The largest record that SPEC.md allows, an account with 64
statements and 4 links, is below 1 MiB.

Both commands exit with 0 on success and with 1 when they fail. Under the suite contract
(`conformance/suite/README.md`), the server runs the action that `SHYAKE_SUITE_ACTION` names
(`export` or `import`) on the file that `SHYAKE_SUITE_EXPORT` names, with the configuration of
`SHYAKE_SUITE_CONFIG`, then exits.

## Operator Policy (SPEC.md §16.2)

- **`pow_bits` and `max_envelope_size`:** the configured values, 22 and 262144 by default. Both are
  published in `GET instance`.
- **`implementation`:** `shyake-server-go` and the version, which a release build takes from its
  tag. It is cut to 128 bytes (SPEC.md §4.1.10).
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
- **Share of an inbox (SPEC.md §12.4, D52):** the mail of one sender address fills at most
  `sender_share_percent` of `max_mailbox_bytes`, and the mail of one sender host at most
  `host_share_percent`. A share is `floor(max_mailbox_bytes × percent / 100)` bytes. It counts the
  envelopes in the inbox, as the quota does, so a burn frees it. A delivery over a share answers
  `507 mailbox_full`. The rules:
  - The host is the canonical host of the sender's address, with its port when it has one.
  - Mail to oneself has no share. The instance's own host has no host share, but each of its
    accounts has an address share.
  - Only a mail that adds an inbox entry is checked. A relay of a mail that the instance already
    holds still answers `201`.
  - `import` does not check the shares, but the mail it stores counts for new deliveries.
  - A share smaller than an envelope refuses every such mail. The smallest envelope is about 9 KB,
    so keep `max_mailbox_bytes` well above `max_envelope_size` × 100 / `sender_share_percent`.

  The state file keeps the bytes per recipient and sender address, and per recipient and sender
  host. The transaction that adds or removes an inbox entry updates them, and the check runs in
  the transaction that adds the entry. The first start with a state file from before the shares
  counts its entries once. Do not run an older version on the file after that, because it does not
  update the counts. On a 4-core 2.1 GHz Xeon, with 28000 envelopes in the inbox (260 MB), the
  check takes about 3 µs. A sum over the entries would take about 170 ms.
- **Retention:** mail stays until it is burned or the account is destroyed. There is no expiry.
  A burn record is kept until the mail's `created_at` is 360 seconds in the past. A record whose
  relay to the other party's host has not succeeded is kept for 7 days (SPEC.md §11.3). Expired
  records are removed every 10 minutes. A destroyed account keeps only a marker that reserves its
  address, forever.
- **Logging (SPEC.md §13.4):** JSON lines on standard error, through `log/slog`. The server logs:
  - One line per request: the route pattern (for example `GET mail/{mail_id}`), the status, and
    the time taken in milliseconds.
  - One line at start (version, host, listen address, whether TLS is on) and one at stop.
  - For an internal failure, the route pattern and the error.
  - For a housekeeping failure, the error.

  `export` and `import` log one line when they finish, or the error when they fail.

  Nothing logs request bodies, request targets, query parameters, addresses, Mail IDs, keys, or
  client network addresses. The `net/http` server's own error log is discarded, because it prints
  client network addresses. The rate limits hold addresses and client network addresses in memory
  only.
- **Lost recovery phrase:** the instance offers no recovery. An account whose recovery phrase is
  lost keeps working with its identity key, but it cannot replace its identity or be destroyed.

## Outbound Requests (SPEC.md §10.5)

Relays, relayed burns, and identity lookups go through `internal/fed`:

- The host is resolved first. If any resolved address is reserved, the request is refused with
  `403 federation_refused` before any connection. Reserved addresses are the ones of SPEC.md
  §10.5, as lib/go's `shyake.ReservedAddr` reports them.
- The connection goes only to an address from that check. The dialer gets the checked addresses
  and never resolves the name again.
- Redirects are never followed. A `3xx` counts as a failed answer.
- Requests use HTTPS, to port 443 or to the port in the address, with the system's certificate
  authorities. Proxy environment variables are ignored.
- The instance waits at most 15 seconds for an answer.
- It reads at most 1048576 bytes of an answer. A longer one counts as no answer, whatever its
  status: `502 identity_unavailable` for an identity, `502 relay_unreachable` for a relay, and
  `"relay": "failed"` for a relayed burn. An answer with `Content-Encoding: gzip` is counted after
  it is decoded.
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
- `internal/auth`: the signature check of a request, and the value that proves it passed.
- `internal/store`: all persistent state, in one bbolt file, and the export and import of it.
- `internal/export`: the encoding of the instance data export, and the import checks that one
  record can show on its own.
- `internal/fed`: outbound requests.

Storage: [bbolt](https://github.com/etcd-io/bbolt) (`go.etcd.io/bbolt`), a pure-Go embedded
key-value store with ACID transactions. It is the one dependency besides the standard library and
lib/go. It gives atomic multi-key writes and crash safety in one file without cgo, which a
hand-written file format would need much more code to match. A pure-Go SQLite brings in a much
larger dependency tree for the same guarantees.

Verified values: `internal/store` takes the results of checks as types with unexported fields, so
that no other package can fill them in. `auth.Verify` makes an `auth.Signer`. `Account.AtAuth`
turns it into `KeysAtAuth`, the keys that every signed write depends on. `Registration`,
`Replacement`, and `Envelope` come only from constructors that take lib/go's verified types.
`verifySignature` also counts the request against its account's rate limit, so nothing can count a
request whose signature did not verify.

Concurrency: each request that changes state runs in one bbolt write transaction, and bbolt runs
write transactions one at a time. Every check that a write depends on runs again inside that
transaction: the account's keys did not change since the signature was checked, the address is
free, the invite has a use left, the stored endorsement is older, the mail is not burned, the
recipient has not blocked the sender, and the mailbox has space. Unchanged keys also mean unchanged
statements, which the checks of links depend on. Two requests that race therefore see each other's
writes in some order and never interleave. Signatures, proofs of work, and outbound requests run
outside transactions, so they never hold the write lock. Reads use concurrent read transactions.

Cursors: a cursor is a random value of the state file and a position in the account's mailbox.
The random value is chosen when the state file is created and again at each import. A cursor with
another value answers `400 bad_request` (SPEC.md §9.5.8).

Long polling: `GET mail` with `wait` above 0 (`notifier.readUntil`) registers a channel of its own
for the account and folder, reads the mailbox, and, when the list is empty, waits on that channel,
the `wait` timer, or the end of the request. A delivery closes the channels of the sender's `sent`
folder and the recipient's `inbox` after its transaction commits, so sending does not wake a wait
on the inbox. Because a waiter registers before it reads, a delivery that commits after the read
still wakes it. A wait that ends any other way removes its channel. `wait=0` registers none.

## Dependencies

- `github.com/salmonization/shyake/lib/go` (this repository), and through it
  `github.com/cloudflare/circl`, `golang.org/x/crypto`, `golang.org/x/text`.
- `go.etcd.io/bbolt` v1.4.3, which needs `golang.org/x/sys`.
- The Go standard library.
