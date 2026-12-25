# shyake-server-worker

A Shyake instance on Cloudflare Workers ([SPEC.md](../../SPEC.md) §16). It runs on the Workers Free
plan, and on self-hosted [workerd](https://github.com/cloudflare/workerd). Its design is
[docs/DECISIONS.md](../../docs/DECISIONS.md) D34 to D38.

- `src/index.ts`: the Worker. It parses the request target, the JSON body, and the objects in it,
  checks proofs of work and request signatures, and talks to other instances.
- `src/store.ts`: one SQLite-backed Durable Object, `InstanceStore`, that holds all state.
- `src/address.ts`, `bytes.ts`, `json.ts`, `objects.ts`, `mail.ts`, `protocol.ts`, `identity.ts`,
  `link.ts`, `exportfmt.ts`: the object layer, with no I/O.
- `src/crypto.ts`: the only module that calls ML-DSA and SHA-256, through Web Crypto (D35).
- `src/outbound.ts`: the guard and the client for requests to other instances (§10.5).
- `workerd/shyake.capnp`: a configuration for self-hosted workerd.
- `scripts/suite-server`: the server command of the conformance suite.

There are no runtime dependencies, and no `nodejs_compat`.

## Build and Test

Node.js 22 or later. The versions of every tool are fixed in `package-lock.json`.

```bash
cd server/worker
npm ci
```

```bash
npm run lint
```

```bash
npm test
```

`npm run lint` runs `gts lint`, ESLint on `scripts/`, and `tsc --noEmit`. `npm test` runs the unit
tests inside workerd (`@cloudflare/vitest-plugin`).

The conformance suite, from the repository root. The first command builds server/go for the
federation runs, as [tools/review/suite.sh](../../tools/review/suite.sh) does:

```bash
(cd server/go && go build -race -o /tmp/shyake-go ./cmd/shyake-server)
```

```bash
SHYAKE_SUITE_SERVER=$PWD/server/worker/scripts/suite-server tools/review/suite.sh . /tmp/suite-cf
```

```bash
SHYAKE_SUITE_SERVER=$PWD/server/worker/scripts/suite-server SHYAKE_SUITE_PEER=/tmp/shyake-go tools/review/suite.sh . /tmp/suite-cf-go
```

```bash
SHYAKE_SUITE_SERVER=/tmp/shyake-go SHYAKE_SUITE_PEER=$PWD/server/worker/scripts/suite-server tools/review/suite.sh . /tmp/suite-go-cf
```

The first run covers Instance Conformance and Federation Conformance with this server on both
sides. The other two cover federation and the movement of an instance data export between the two
implementations, in both directions.

### The suite wrapper

`scripts/suite-server` reads `SHYAKE_SUITE_CONFIG` and starts `wrangler dev` on
`127.0.0.1:<port>` over plain HTTP, with `--persist-to <data_dir>`. It writes a temporary Wrangler
configuration with the suite's settings as variables, so several instances run side by side. It:

- runs with `--log-level warn`, because `wrangler dev` logs the path of every request at `info`.
- turns off telemetry (`WRANGLER_SEND_METRICS=false`), the local explorer, and local observability
  (`X_LOCAL_EXPLORER=false`, `X_LOCAL_OBSERVABILITY=false`), which keep request traces.
- drops `HTTP_PROXY`, `HTTPS_PROXY`, and `ALL_PROXY` from the environment, because `wrangler dev`
  sends the Worker's `fetch` through them, and the suite's peers are on `127.0.0.1`.
- passes `--inspector-port 0`, so the debugger takes a free port instead of 9229.
- for `SHYAKE_SUITE_ACTION=export` or `import`, starts `wrangler dev` on a free port with a random
  admin secret, calls the admin entry, and stops. It exits `0` on success and `1` otherwise. A
  normal start sets no secret, so the admin entry is off and answers `404`, as in production.

`wrangler dev` is ready in about 2 seconds. It exits on `SIGTERM`.

## Configuration

Settings are Worker variables. Set them in `wrangler.jsonc` under `vars`, in the dashboard, or with
`wrangler secret put` for the ones marked secret.

| Variable | Default | Meaning |
|---|---|---|
| `SHYAKE_HOST` | none, required | The canonical host the instance serves (§4.1.1): `shyake-salmon.workers.dev`, `eee.coffee`. Requests for any other host answer `421 wrong_host` |
| `SHYAKE_REGISTRATION` | `closed` | `open`, `invite`, or `closed` (§12.2) |
| `SHYAKE_INVITES` | `[]` | Secret. A JSON array of `{"code": "...", "max_uses": n, "expires_at": t}`. A code is 1 to 64 printable ASCII characters. `max_uses` counts accounts that registered with it. A repeated registration of the same identity does not count again. `expires_at` is Unix seconds, and `0` or absent means no expiry |
| `SHYAKE_RESERVED_LOCALS` | empty | Local parts nobody can register, separated by commas: `admin,postmaster`. They answer `409 address_taken` |
| `SHYAKE_FEDERATION` | `open` | `open`, `allowlist`, or `off` (§12.3) |
| `SHYAKE_FEDERATION_ALLOWLIST` | empty | Canonical hosts, separated by commas, for `allowlist` |
| `SHYAKE_POW_BITS` | `22` | 16 to 28 (§13.1) |
| `SHYAKE_MAX_ENVELOPE_SIZE` | `262144` | 65536 to 786432 bytes (§12.4) |
| `SHYAKE_MAX_MAILBOX_BYTES` | `67108864` | The quota of each inbox: the sum of the sizes of the envelopes in it. A mail that does not fit answers `507 mailbox_full`. Sent mail does not count |
| `SHYAKE_SENDER_SHARE_PERCENT` | `25` | 1 to 100: how much of an inbox the mail of one sender address may fill, in percent of the quota (§12.4, D52). `100` turns the share off |
| `SHYAKE_HOST_SHARE_PERCENT` | `50` | The same for the mail of all addresses of one sender host. `100` turns the share off |
| `SHYAKE_RATE_LIMIT` | `600` | Requests per minute from one client network address, in one Worker isolate. `0` turns it off |
| `SHYAKE_ACCOUNT_RATE_LIMIT` | `300` | Signed requests per minute of one account, in one Worker isolate, counted after the signature verifies. `0` turns it off |
| `SHYAKE_NOTIFY` | `on` | `on` or `off`: the notification channel (§9.6). When `on`, the descriptor has `"notify": true`. When `off`, `GET notify` answers `400 bad_request` |
| `SHYAKE_NOTIFY_CHANNELS` | `8` | Channels one account may have logged in at once. A login over it closes with `4003` |
| `SHYAKE_DEV_ALLOW_HOSTS` | empty | Development only (§10.5). Hosts, separated by commas, that the instance may reach at reserved addresses and over plain HTTP. It widens nothing for any other host |
| `SHYAKE_ADMIN_SECRET` | empty | Secret. Turns on the admin entry for export and import when it has at least 32 characters |

An invalid setting makes every request answer `500 internal_error`, and the Worker logs the name
of the setting.

Changing a variable redeploys the Worker. Invite use counts are kept in the Durable Object, by code.

## Deploying on the Free Plan

1. `npx wrangler login`.
2. Edit `wrangler.jsonc`: set `name`, and `SHYAKE_HOST` to the host clients will use.
   - With a `workers.dev` subdomain, the host is `<name>.<subdomain>.workers.dev`.
   - With a custom domain, add `"routes": [{"pattern": "eee.coffee", "custom_domain": true}]`,
     set `"workers_dev": false`, and set `SHYAKE_HOST` to `eee.coffee`. The domain's zone must be on
     the account. To serve other content on the rest of the domain, route only
     `eee.coffee/_shyake/*` to the Worker instead (§4.1.1).
3. `npx wrangler secret put SHYAKE_INVITES` for an invite policy.
4. `npm run deploy`.
5. Check `https://<host>/_shyake/v1/instance`.

`wrangler.jsonc` keeps Workers Logs off (`"observability": {"enabled": false}`). Keep it off (see
Logs).

### What a small instance uses each day

The Free plan gives 100,000 Worker requests a day, 10 ms of CPU time for each, and for Durable
Objects 100,000 requests, 13,000 GB-s of duration, and 5 GB of stored data. Every call from the
Worker to the object is a Durable Object request.

| Request | Worker requests | Object requests |
|---|---|---|
| `GET instance` | 1 | 0 |
| `GET accounts/<address>`, local | 1 | 1 |
| `POST accounts` | 1 | 1 |
| A signed read: list, fetch, blocks | 1 | 2 (the key, then the read). A list with `wait` is a `fetch` to the object instead of an RPC call, which counts the same |
| `POST mail`, local | 1 | 2 |
| `POST mail`, relayed | 1 | 3 |
| `POST relay` | 1 | 2 |
| `POST burn` | 1 | 2 or 3 |

A client that waits for mail with `wait=30` all day sends 2,880 requests, so 5,760 object requests.
Ten such clients use about 29,000 Worker requests and 58,000 object requests a day, with room for
some thousands of mails. The object stays in memory while a request waits, and is billed for that
time at 128 MB: one object for a whole day is 0.128 GB × 86,400 s ≈ 11,060 GB-s, inside the 13,000
GB-s. This is why the instance uses one object and not one per account (D34). About 17 clients
that always wait reach the object request limit first. A client that waits less often, or uses a
shorter `wait`, costs proportionally more requests.

When a client disconnects during a wait, the object ends that wait at once, so a client that goes
away does not keep the object in memory until `wait` runs out. This needs the compatibility flag
`enable_request_signal`, which `wrangler.jsonc` sets. A wait on the inbox wakes only for a new inbox
entry of that account, and a wait on `sent` only for a new sent entry.

A list with `wait` goes to the object as a `fetch`, because with the `compatibility_date` of
`wrangler.jsonc` an RPC call cannot carry an `AbortSignal`. The compatibility flag
`enable_abortsignal_rpc` allows it, and is on by default from the date 2027-01-12
([Compatibility flags](https://developers.cloudflare.com/workers/configuration/compatibility-flags/)).
When `compatibility_date` moves to that date or later, decide again whether this `fetch` becomes an
RPC call.

Storage: each mail is about 9 KiB at the smallest, so 5 GB holds roughly half a million small mails.

### CPU time

Measured in local workerd (`test/cpu.test.ts`, `npm test -- test/cpu.test.ts --silent=false`). The
runtime's clock has a resolution of 1 ms.

| Path | Median | First call |
|---|---|---|
| Worker, `POST mail` with a 768 KiB envelope: JSON, base64url, SHA-256, PoW, request signature, decode | 3 ms | 9 ms |
| Object, the signature of a 768 KiB envelope | 3 ms | 4 ms |
| Worker, `POST relay` with a 768 KiB envelope and a sender with 64 statements | 3 ms | 4 ms |
| Worker, `POST accounts/<address>/replacement`: three ML-DSA signatures | 1 ms | 1 ms |
| Worker, `PUT accounts/<address>/links` with 4 links of 8192-byte OpenPGP signatures: 97 KB of JSON, the request signature, 5 fingerprints, 4 link signatures | 2 ms | 3 ms |
| Object, import of one account with 64 statements | 17 ms | 20 ms |
| Object, import of one account with 64 statements and 4 such links | 14 ms | 18 ms |

An ML-DSA-87 verification of a short message takes about 0.2 ms. Over a 768 KiB envelope it takes
about 3 ms, because ML-DSA hashes the whole message. That one check was most of the CPU time of a
large submission, so the object checks the envelope signature (§10.1 step 7, §10.4 step 8), in the
same order of checks. Every other signature is checked in the Worker. The most a Worker request
verifies is five signatures (`PUT accounts/<address>/links`: the request and four links). The
first call of a new isolate is slower, while the JavaScript is compiled. Durable Objects have 30
seconds of CPU time for each request, and an import runs entirely inside the object.

The shares of an inbox (§12.4) are counts in the SQLite table `inbox_shares`: one row for each
sender address and each remote sender host with mail in an inbox. The transaction that adds or
removes an inbox entry changes them, and a count that reaches zero is deleted, so no trace of the
sender stays there. An object of an older version fills the table from its entries when it first
starts. Do not roll back to an older version after that, because it does not update the counts.

`npx vitest run -c vitest.load.config.ts --reporter=verbose test/load/shares` measures one
delivery in the object, without the envelope signature, into an inbox of 64 MiB that holds about
6,900 mails (medians of three runs):

| Delivery | Time in the object | Rows written |
|---|---|---|
| Without shares | 92 to 116 µs | 8 |
| From a sender of this instance | 124 to 130 µs | 9 |
| From a sender of another host | 132 to 140 µs | 10 |

Summing the entries at each delivery instead takes about 40 ms for each share at that size, and
reads every entry of the inbox.

`test/limits.test.ts` runs the largest inputs through the whole request in local workerd:

- The largest envelope that `max_envelope_size` 786432 allows is 778004 bytes, because of Padmé
  (§6.6). `POST mail` with it took 54 ms of wall time in all, Worker, object, and storage, and
  `GET mail/<mail_id>` returns it byte for byte.
- A body of `ceil(786432 × 4 / 3) + 4096` bytes is read, and one byte more answers `413`.
- The largest `GET accounts/<address>` answer, written without white space, has 64 statements, 4
  links of 8192-byte OpenPGP signatures, an address of 255 bytes, and an `implementation` of 128
  ASCII bytes, the most §4.1.10 allows. It is 977295 bytes (`test/cpu.test.ts`), 71281 below the
  bound of the next item. With the 26 bytes of `shyake-server-worker 0.1.0` it is 977193 bytes.
- An answer from another instance is read up to 1048576 bytes (§10.5, D50). One byte more counts
  as no answer, and an identity lookup answers `502 identity_unavailable` (`test/answers.test.ts`).
- 45 such envelopes give an export of 36 MB, above the 32 MiB limit of one RPC message. It streams
  out of one object and into another in under a second.

### Platform limits

From Cloudflare's documentation, for the Free plan:

| Limit | Value | How the instance stays within it |
|---|---|---|
| CPU time per Worker request | 10 ms | Measured above. The envelope signature is checked in the object (D40) |
| CPU time per Durable Object request | 30 s | An import of one account with 64 statements and 4 links takes under 20 ms |
| Memory per isolate | 128 MB | Bodies are at most about 1 MiB. Export and import stream |
| Request body | 100 MB | Only the admin import comes near it |
| One RPC message | 32 MiB | Export and import stream through the object (D39) |
| Subrequests per request | 50 | A request makes at most one outbound request and three object calls |
| Worker requests per day | 100,000 | See above |
| Durable Object requests per day | 100,000 | See above |
| Durable Object duration per day | 13,000 GB-s | One object, and a wait ends when its client goes |
| Stored data | 5 GB | Mailbox quota per inbox |
| Workers Logs | Off in `wrangler.jsonc` | See Logs |
| WebSockets per object (Hibernation API) | 32,768 | One object holds every channel. CPU and memory may lower the practical number. `SHYAKE_NOTIFY_CHANNELS` bounds one account |
| WebSocket attachment | 16,384 bytes | About 150 bytes: tag, challenge, state |
| Tags per WebSocket | 10, 256 characters each | One tag of 32 hex characters |
| WebSocket message received | 32 MiB | Every valid message is under 7 KB, and no message is kept |
| Hibernation | After about 10 seconds idle, with no timer, request, or unfinished I/O | The login timeout is an alarm, not a timer. Hibernated channels stay connected |
| Deploys | A hibernated object adopts new code and keeps its channels. A forced update, or one that reaches its delay before the object hibernates, closes them | Clients reconnect and list (§9.6) |
| Shutdown or eviction of the object | Closes every channel | The `channels` table is cleared when the object starts with no WebSockets |
| Rows written per day | 100,000 | About 4 to 5 for each channel opened |
| Outbound network | Public Internet only | See Outbound requests |

## Links to OpenPGP Keys (§9.5.12)

`PUT accounts/<address>/links` replaces the account's links. The Worker checks, in this order:

1. The target, and that the address in the path is canonical (`address_invalid`).
2. The body, up to 131072 bytes, by §9.1. More than 4 links answer `400 malformed_object` before
   the members of each link are read, so 5 links of which one breaks §9.1 answer
   `malformed_object` too. Any other fault of the body answers `400 bad_request`.
3. The request signature (§9.3), with the identity key of the account in the path.
4. Each link, cheapest check first, and `400 malformed_object` when one fails: the text has the
   form of §8.7 and names the account, the keys give the text's fingerprint, that fingerprint is
   the account's current one or the `old_fingerprint` of one of its statements, the OpenPGP
   signature has 1 to 8192 bytes, and the identity key's signature verifies with the context
   `shyake/v1/link`. The OpenPGP signature itself is not verified.

The object stores the links in its SQLite table `links`, one row per link with its position, and
replaces them in one transaction. An empty list deletes every row. `GET accounts/<address>` lists
the links in the order they were sent. A replacement of the identity keeps them, and the
destruction of the account deletes them in the transaction that destroys it.

Concurrent changes: the Worker reads the account's identity and statements after the signature
check, and refuses the request with `401 auth_failed` unless the identity key it read is the one
that signed. It checks the links against the fingerprints it read, and passes that set to the
object with the links. The object computes the set again from what it stores, and its transaction
stores the links only when the account exists, its identity key is the one that signed, and the
two sets are the same. Sets that differ under the same identity key answer `500 internal_error`:
§7.5 leaves no way to that state, so it is a fault of the instance. A replacement or a
destruction that commits first makes the store answer `auth_failed` or `account_destroyed`, and
nothing is written. One that commits after it finds the links stored: a replacement keeps them,
and they stay valid, since the replaced fingerprint becomes the `old_fingerprint` of the new
statement. A destruction deletes them.

The export carries the links in each account record (§16.3). An import checks them as §9.5.12
does, at most 4 per account, and rejects the whole export when one fails. It writes them
in the transaction that writes the account. An export from a server/worker before links has no
`links` field in its account records, and does not import.

## Notification Channel (§9.6, D42)

`GET notify` opens a WebSocket that tells a logged-in client when its inbox or sent folder gets a
new entry. It is on by default. Set `SHYAKE_NOTIFY` to `off` to turn it off: the descriptor then
has no `notify`, and `GET notify` answers `400 bad_request`, as for any endpoint the instance does
not serve.

How it runs:

- The Worker checks the target (§9.1: no query), the client's rate limit, and that the request is a
  WebSocket upgrade (`400 bad_request` otherwise), then passes it to the object.
- The object accepts it with the Hibernation API (`ctx.acceptWebSocket`), so the object can sleep
  while the channel stays open. It never calls `accept()`, which would bill duration for the whole
  life of the connection.
- The challenge and the login state live in the WebSocket's attachment
  (`serializeAttachment`, about 150 bytes), so they outlive a hibernation.
- The object keeps one row per channel in its SQLite table `channels`: a random tag, the address
  once logged in, and the time it opened. Each WebSocket is accepted with its tag. A new entry
  looks up the rows of that address through an index, and finds each WebSocket with
  `ctx.getWebSockets(tag)`. A delivery touches only the channels of the account, never all of
  them, and deserializes no attachment. The table is not part of an export.
- The login signature is verified in the object, as the envelope signature is (D40).
- A notification is sent after the transaction that stored the entry commits, from the same place
  that wakes a waiting `GET mail`. A failed transaction sends nothing. The runtime also holds
  outgoing messages until the write is durable.
- `ping` is answered `pong` by `setWebSocketAutoResponse`, without waking the object.
- The 10 seconds for the login are an alarm, set when a channel opens and no alarm is set. It
  closes every channel still not logged in after 10 seconds with `4001`, and sets itself again for
  the next one. A login that leaves no channel waiting deletes the alarm, so it fires only when a
  client opens a channel and does not log in. The alarm can fire a few seconds late, so a login
  also checks the time the channel opened, kept in its row, and fails with `4001` after 10 seconds.
- Replacing an identity or destroying an account removes the account's rows in the same
  transaction, and closes their WebSockets with `4002` once it commits.

Closing codes: `4000` for a binary message, a text of more than 8192 UTF-8 bytes (checked before
the JSON), a text that is not a JSON object of §9.1 with string `address` and `signature`, a second
login message, or any message after `ready` other than `ping`. `4001` for a login that fails any
check: a login more than 10 seconds after the channel opened, an address that is not a canonical
address of this host, an unknown or destroyed account, a signature that does not decode, has the
wrong size, or does not verify, or an identity replaced while the signature was checked. The
`Origin` header is not read.

Handshake: the Worker answers `400 bad_request` unless `Upgrade` is the single token `websocket`,
compared without regard to ASCII case. It leaves the other headers of the handshake to the
platform, as "Notify handshake" under What Depends on the Platform says.

### What the channel costs on the Free plan

From Cloudflare's pricing page: a request opens a WebSocket, incoming messages count as 1 request
per 20, outgoing messages and protocol pings cost nothing, alarm invocations are requests, each
`setAlarm` is a row written, and an object that can hibernate is not billed for duration.

| Event | Worker requests | Object requests | Rows written |
|---|---|---|---|
| Open a channel and log in | 1 | 1 + 1/20 for the login message | 1 (row) + 1 (`setAlarm`) + 1 (address) + `deleteAlarm` |
| Close a channel | 0 | 0 | 1 |
| A channel whose login never comes | 1 | 1 + 1 alarm, shared by the channels that opened within its 10 seconds | 3 |
| A text `ping` | 0 | 0 (automatic response), see below | 0 |
| One mail delivered to an account with open channels | as `POST mail` | as `POST mail`. The notifications are outgoing messages | 0 |

A client that reconnects once an hour costs 24 Worker requests and about 25 object requests a day,
against 2,880 and 5,760 for one that always waits with `wait=30`. The limit that comes first is
then rows written (100,000 a day), at about 4 to 5 for each channel opened, so about 20,000 channel
openings a day. While no mail arrives and no channel opens, the object hibernates and uses no
duration.

### What needs a deployed instance

These are not in Cloudflare's documentation, and local workerd cannot show them:

- How long Cloudflare keeps a channel open that carries nothing. §9.6 has the client send a ping
  after 60 seconds of silence, and D42 records that this interval comes from no measurement.
- Whether the automatic `pong` of `setWebSocketAutoResponse` counts as a request. The documentation
  says it causes no duration and does not wake the object, and is silent on the request count.
- How often the object really hibernates, and so how much duration a busy instance uses.

### Measured locally

`npm test` runs `test/notify.test.ts`: the closing codes, the folders, `ping`, `4002`, a delivery
whose storage fails, and channels that survive an eviction of the object (`evictDurableObject`
with hibernated WebSockets, which local workerd supports).

`npx vitest run -c vitest.load.config.ts --reporter=verbose` opens 1000 channels of one account in
local workerd, logs each in, and delivers one mail (`test/load/notify.load-test.ts`). Times are wall
time in the object, measured around each handler. The object makes no outside I/O in them, so they
stand for its CPU time:

| Measure (three runs) | Result |
|---|---|
| Object, opening 1000 channels: challenge, row, alarm | 90 to 154 ms in all |
| Object, 1000 logins: parse, ML-DSA verification, rows | 362 to 420 ms in all, about 0.4 ms each |
| Object, sending one notification to 1000 channels | 9 to 15 ms |
| `POST mail` submitted until all 1000 channels have the notification | 50 to 67 ms |

The test's own client runs in the same process, so the test as a whole (about 7 seconds for 1000
channels) is mostly the client signing 1000 logins. Every handler stays far under the 30 seconds
of CPU time an object has for each request or message.

## Admin Entry: Export and Import

The instance data export of §16.3 is not part of the API (D32). The Worker has a separate admin
entry, off by default:

- `GET /_shyake-admin/export` streams an export.
- `POST /_shyake-admin/import` reads one, into empty storage only.

It is on only when `SHYAKE_ADMIN_SECRET` holds at least 32 characters. Each request carries
`Authorization: Bearer <secret>`. The Worker compares the SHA-256 of both values with
`crypto.subtle.timingSafeEqual`. Without a secret, the paths answer `404` like any other unknown
path.

```bash
openssl rand -hex 32 | npx wrangler secret put SHYAKE_ADMIN_SECRET
```

```bash
curl -fsS -H "Authorization: Bearer $SECRET" https://eee.coffee/_shyake-admin/export -o instance.shyi
```

```bash
curl -fsS -H "Authorization: Bearer $SECRET" --data-binary @instance.shyi https://eee.coffee/_shyake-admin/import
```

```bash
npx wrangler secret delete SHYAKE_ADMIN_SECRET
```

Risks:

- Whoever has the secret can read who wrote to whom and when, every block, and every envelope. Set
  the secret only for the move, and delete it afterwards.
- The export holds that same metadata. Protect the file as well as the instance itself (§16.3).
- The request goes over the Internet, through Cloudflare. Use the custom domain or `workers.dev`
  with HTTPS only.
- A Worker request body is at most 100 MB on the Free plan, so an import over the Internet is
  limited to that size. A larger instance imports through self-hosted workerd, or `wrangler dev`
  with `--persist-to`, as the suite wrapper does.

While an export streams, every request that would write answers `500 internal_error`, so the
export is one state (§16.3). Reads go on as usual. An import refuses every request until it ends.
An import checks the whole export as §16.3 says, inside the object. When any check fails, it
deletes what it wrote and the instance is empty again. If the object stops during an import, it
deletes the partial import when it starts.
After an import, cursors carry a new random value, so cursors from before answer `400 bad_request`
(§9.5.8).

The export needs no inbound HTTP when it runs locally: the suite wrapper calls the admin entry of a
`wrangler dev` that only it can reach.

## Self-Hosted workerd

```bash
npm run bundle
```

```bash
SHYAKE_ADMIN_SECRET=... npx workerd serve workerd/shyake.capnp
```

`npm run bundle` writes `dist/index.js`. Edit the bindings in `workerd/shyake.capnp` for the
settings above, the storage path (`/var/lib/shyake`), and the listening address. workerd serves
plain HTTP. Put a reverse proxy with TLS in front of it, and have the proxy pass the `Host` header
unchanged.

The configuration sends every outbound request through the network service `internet`. workerd
resolves each name and checks every address it gets before it connects. The service allows
`public` addresses and denies every block of the §10.5 table and every IPv6 address outside
`2000::/3`. workerd's own `public` set misses blocks such as `64:ff9b::/96` and `2002::/16`, so the
deny list names them. `test/workerd-config.test.ts` checks the list against
`conformance/vectors/reserved_addresses.json`. The list also denies every IPv4-mapped IPv6 address,
which is stricter than §10.5.

On workerd the network service is the stricter guard. `SHYAKE_DEV_ALLOW_HOSTS` cannot open a
reserved address there. For local tests, use `wrangler dev`.

## What Depends on the Platform

### Outbound requests (§10.5, D36)

On Cloudflare, `fetch` resolves names inside the runtime, and the Worker never sees the address it
connects to. The instance relies on the platform for the first two rules of §10.5: a Worker on
Cloudflare cannot reach the operator's private networks, and the name is resolved once, where the
connection is made. The code itself:

- refuses a host that is an IPv4 address in a reserved block, and `localhost` and `*.localhost`
  (RFC 6761), unless `SHYAKE_DEV_ALLOW_HOSTS` names that host.
- never follows a redirect (`redirect: "manual"`). A `3xx` answer is a failed request.
- uses HTTPS on the port of the host, and plain HTTP only for hosts that `SHYAKE_DEV_ALLOW_HOSTS`
  names.
- waits at most 15 seconds for a request and its answer (§10.3), for identity lookups too.
- reads at most 1048576 bytes of an answer, and treats a longer one as none.
- sets `global_fetch_strictly_public`, so a request to a host in the same Cloudflare zone goes over
  the public Internet and not straight to an origin.

`wrangler dev` runs on the operator's machine and reaches `127.0.0.1` and private networks. The
code refuses what it can see, as above. A name that resolves to a private address is not refused by
`wrangler dev`. Use `wrangler dev` for development only.

### Request targets (§9.1, D38)

The instance answers the target as the Worker sees it, and checks it against the grammar of §9.1.
Before the Worker runs:

- workerd resolves `.` and `..` segments, as for any URL, and turns `\` into `/`. This happens on
  Cloudflare, in `wrangler dev`, and on self-hosted workerd.
- Cloudflare's URL normalization, "Normalize incoming URLs", is on by default for a zone. It has
  two types:
  - RFC 3986, the default: decodes percent-encoded letters, digits, `-`, `.`, `_`, and `~`, writes
    the hex digits of the remaining percent-encodings in uppercase, and resolves `.` and `..`
    segments.
  - Cloudflare: all of the above, and before it, turns `\` into `/` and merges successive slashes.
- Cloudflare always merges adjacent slashes for proxied traffic, even with normalization off.

What this means for operators: `GET inst%61nce` answers as `GET instance`, and `GET a/../instance`
as `GET instance`, where a server that sees the raw target answers `400 bad_request`. Only
malformed targets change. No client sends them (§9.1), and a signed request covers the target the
client sent, so a rewritten signed request fails its signature check.

On a custom domain, the operator can turn off "Normalize incoming URLs" under Rules > Settings for
the zone, or choose its type there. Cloudflare's documentation lists URL normalization for every
plan. The decoding of percent-encodings and the uppercase hex then stop. The rewrites by workerd
and the merging of adjacent slashes stay. For `workers.dev`, no documentation says whether
normalization can be turned off. Its settings are those of a zone, and `workers.dev` is not the
operator's zone. Either setting is fine for clients.

### Notify handshake (§9.6, D49)

The Worker checks only `Upgrade`: one value, the single token `websocket`, compared without regard
to ASCII case (`websoc\u212Aet`, with a Kelvin sign, is not an upgrade). It answers anything else
`400 bad_request`. It does not check `Connection`, `Sec-WebSocket-Key`, or
`Sec-WebSocket-Version`, and leaves them to the platform. A review measured what each platform
does with them:

| Platform | What the Worker sees | What the platform answers itself |
|---|---|---|
| workerd alone (`workerd serve`) | The four headers as the client sent them, with lowercase names and repeated headers joined with `, ` | A plain text `400` (`Missing Sec-WebSocket-Key`) without a key. `426` with `Sec-WebSocket-Version: 13` for a missing version or one other than 13. `101` without `Connection`, for a short key, and for two keys |
| `wrangler dev` (the suites and CI) | `connection: Upgrade`, a new valid key, and `sec-websocket-version: 13`, whatever the client sent. No `Upgrade` and no `Connection` for `h2c, websocket`, two `Upgrade` headers, or non-ASCII characters | After the Worker answers `101`, miniflare checks the client's headers: a plain text `400` without a key, and `426` with the version header for another version, two version headers (`13` and `8`) included |
| Cloudflare's edge | Not documented | Not known |

Under `wrangler dev` a check of the three headers would never fire, since the Worker sees only what
miniflare made. What the edge passes is to be measured on a deployed Worker (PLAN.md). Until then
server/worker leaves the three headers to the platform, and decides after the measurement whether to
check them. A client always sends a valid handshake (§9.6), so only a malformed one gets a
different answer from server/go, and the login authenticates every channel.

### Logs (§13.4, D33)

The Worker logs one line per request: the endpoint and the status, for example
`GET mail/<mail_id> 200`. It never logs a target, an address, a Mail ID, a body, or a client network
address. An invalid setting logs the name of the setting, and an unexpected failure logs the name
of the error. A notification channel is logged once, as `GET notify 101` when it opens. The object
logs nothing of a channel: no address, challenge, signature, login, notification, or closing code.
`test/logs.test.ts` checks this. The rate limit keeps client network addresses in the isolate's
memory for one minute and never stores them.

The platform keeps logs of its own:

- **Workers Logs** record each invocation with the request URL, method, and headers. They are off
  in `wrangler.jsonc`. Keep them off.
- **`wrangler tail`** and **Tail Workers** show each request with its URL, headers, and Cloudflare
  metadata (`cf`), which holds the client's country and network. Do not run them on a production
  instance, or not for longer than you need.
- **Logpush** of Workers trace events sends the same to a third party. Do not turn it on.
- **Cloudflare itself** sees each request: client network address, URL, headers, and body, as the
  TLS endpoint. Its analytics in the dashboard show paths and countries. This is what §3.4 means by
  an instance seeing metadata, and an operator who does not accept it self-hosts.
- **`wrangler dev`** logs every request path at `info`. Run it with `--log-level warn` or lower.
  It also writes a log file under `~/.config/.wrangler/logs`, or `WRANGLER_LOG_PATH`.
- **Self-hosted workerd** logs a refused outbound connection with the host and port it refused
  (`connecting to 127.0.0.1:8443 is not allowed`). That names the host of an address. Its own
  logs hold nothing else of a request.

## Implementation-Defined Behavior (§16.2)

- `pow_bits` and `max_envelope_size`: the settings above.
- Invite codes: created by the operator in `SHYAKE_INVITES`, with a use count and an expiry.
- Federation allowlist: `SHYAKE_FEDERATION_ALLOWLIST`.
- Rate limits: `SHYAKE_RATE_LIMIT` per client network address, before anything else is checked,
  and `SHYAKE_ACCOUNT_RATE_LIMIT` per account, once the request signature verifies. Both count
  requests in fixed one-minute windows, in each isolate. Over the limit, the answer is
  `429 rate_limited` with `Retry-After` set to the seconds until the window ends. Each table keeps
  at most 10,000 keys, and a new key past that drops the oldest. A Worker runs in many isolates, so
  these are loose limits. Use Cloudflare's rate limiting rules for a stronger one. There is no limit
  per remote host.
- Mailbox quota: `SHYAKE_MAX_MAILBOX_BYTES` per inbox. Retention: none. Mail stays until it is
  burned or its account is destroyed. Burn records stay until the envelope's `created_at` is 300
  seconds past, and records whose relay failed stay 7 days (§11.3).
- Logs: as above.
- Lost recovery phrase: no recovery. The operator has no tool to reset an account.
- Instance data export and import: the admin entry above.
- Notification channel: on by default, at most `SHYAKE_NOTIFY_CHANNELS` (8) logged-in channels per
  account, counted at login. A channel over it closes with `4003` after its login verifies. Opening
  a channel counts once against `SHYAKE_RATE_LIMIT`. Messages on an open channel count against no
  limit, since the only one allowed is the login.
- Shares of an inbox (§12.4, D52): the mail of one sender address fills at most
  `SHYAKE_SENDER_SHARE_PERCENT` (25%) of the quota, and the mail of one sender host at most
  `SHYAKE_HOST_SHARE_PERCENT` (50%). A share is the quota times the percentage, rounded down to a
  byte. A mail over either share answers `507 mailbox_full`, as one over the quota does.
  - The shares count the envelopes in the inbox, not sent mail. A burn frees the size.
  - The host is the canonical one, with its port, so two ports are two hosts.
  - Mail to oneself has no share. The instance's own host has no host share, and its senders each
    have an address share.
  - They are checked with the quota, in the transaction that stores the mail (§10.2 step 3, and
    after §10.4 step 8). A mail the instance already holds is not checked again. An import checks
    neither the quota nor the shares.
  - One envelope larger than a share never fits. With a quota under four times
    `SHYAKE_MAX_ENVELOPE_SIZE`, the default address share refuses the largest envelopes.

## Conformance Vectors

`npm test` runs these files of `conformance/vectors`:

| File | What runs |
|---|---|
| `address.json` | All lists |
| `text_form.json` | All lists |
| `padme.json` | All lists |
| `endorsement.json` | All lists |
| `envelope.json` | `valid`, `invalid_decode`, `invalid_verify`. `invalid_open` envelopes are checked to decode and verify, as an instance must accept them |
| `burn.json` | All lists |
| `replacement.json` | All lists |
| `request.json` | All lists |
| `pow.json` | All lists |
| `json_bodies.json` | All lists. An instance parses an identity answer at §10.4 step 8 and §11.2 step 4 |
| `fingerprint.json` | `valid` (the fingerprint) |
| `primitives.json` | `ml_dsa_sign` (verified with Web Crypto), `ml_kem_encaps_key_check` |
| `reserved_addresses.json` | IPv4 and IPv4-mapped addresses against the code. All addresses against `workerd/shyake.capnp` |
| `keys.json` | Used by the others |

Skipped, because an instance never does what they test:

- `fingerprint.json` `display` and `verification_uri_invalid`: display forms are client behavior.
- `primitives.json` key generation, encapsulation, decapsulation, and the decapsulation key check:
  an instance holds no secret key.
- `sealed_content.json`, `key_slot.json`, `content_encryption.json`: an instance cannot decrypt.
- `export.json`: the account export of §14 is client storage.
- `recovery_phrase.json`, `randomart.json`: client behavior.
- `identity_change.json`, `mail_verification.json`: Client Conformance.

`test/fuzz.test.ts` mutates valid inputs of every decoder of untrusted bytes, 20,000 times each:
endorsements, envelopes, Burn and Replacement Statements, instance exports, JSON bodies, request
targets, base64url, addresses, and hosts. Every input a decoder accepts must encode back to the
same bytes.
