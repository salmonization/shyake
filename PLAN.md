# Shyake PLAN

**Libraries**:

- libshyake (C)
- libshyake-go (Go)
- libshyake-rs (Rust), deferred (see GPShyake below)

**Clients**:

| Client | Language | UI | Platform |
|---|---|---|---|
| Shyake (`shyake`) | C | CLI | POSIX |
| CocoaShyake | Obj-C | AppKit | macOS |
| NTShyake | C | Win32 | Windows |
| Shyake GTK (`shyake-gtk`) | C | GTK3 | Linux, BSD |
| Shyake WebUI (`shyake-webui`) | Go, TypeScript | HTML5, CSS3 | multi |
| GPShyake | Rust | GPUI | multi |

GPShyake comes last, and may be dropped. libshyake-rs waits for the same decision.

**Servers**:

| Server | Language | Notes |
|---|---|---|
| shyake-server-cf | TypeScript | Runs on Cloudflare Workers. State in one Durable Object (D34) |
| shyake-server-go | Go | For self-hosting. State in one bbolt file (D31) |

**Codebase Structure**:

```
shyake/
├── docs/
│   └── i18n/
├── conformance/
├── lib/
│   ├── c           # libshyake
│   ├── go          # libshyake-go
│   └── rust        # libshyake-rs (deferred)
├── client/
│   ├── posix       # Shyake
│   ├── osx         # CocoaShyake
│   ├── win32       # NTShyake
│   ├── gtk         # Shyake GTK
│   ├── webui       # Shyake WebUI
│   └── gpui        # GPShyake (deferred)
├── server/
│   ├── cf          # shyake-server-cf
│   └── go          # shyake-server-go
├── tools/
│   ├── golayout    # Go line break check
│   └── review      # checks before a merge
└── SPEC.md
```

## Next

In progress:

- Follow-ups to the SPEC.md changes of 2026-12-02 (JSON depth, header forms, relay `pow`,
  repeated burns, identity answers, import times): server/go and server/cf, the vectors, and the
  suite.

Then, in this order:

1. **Notification channel (SPEC.md design), once server/cf is stable.** An optional WebSocket
   endpoint that tells a client when a folder has a new entry. The client then lists with
   `GET mail` as now, and falls back to `wait` (§9.5.8) where the instance has no such endpoint.
   - Why: a waiting request costs one Worker request and two Durable Object requests every 30
     seconds, so the Free plan holds about 17 clients that always wait (D34). A Durable Object
     sleeps with WebSockets open under Cloudflare's WebSocket Hibernation API. Its messages out are
     free and pings do not wake it, so a client that stays connected costs a few requests a day.
   - Open: how the instance descriptor says it has the endpoint, how a client authenticates when
     a browser cannot set the signature headers, what a message holds, and what server/go uses to
     serve WebSockets.
2. **Attachments and the envelope limit (SPEC.md design), before client/posix.** Legacy sent small
   images and tarballs as base64 in the body and larger files as split archives. It worked without
   protocol changes, but no format said what such a mail looks like or what a client does with it.
   - Attachments as binary parts of the sealed content (§6.6), with a name and a media type, and
     rules for clients: never run one, clean the file name.
   - A file larger than one envelope as numbered parts in several mails, which the recipient's
     client joins.
   - The ceiling of `max_envelope_size` (786432 now, §12.4) chosen from measurements. The Worker
     spends about 4 ms of CPU time on each MiB of a JSON body with base64url, of the 10 ms of the
     Free plan, so a much higher ceiling needs the envelope sent as a binary body. A proof of work
     costs the same for every size, so a larger ceiling makes filling a mailbox cheaper.
3. **lib/c.** Choose its ML-KEM and ML-DSA implementation first.
4. **client/posix.** Its interface is open: a mailx-style interactive mode with numbered lists,
   next to commands for scripts.

Before v1.0.0-alpha.1:

- Rewrite `.github/workflows/release.yml` for the new layout.
- Move `actions/checkout` and `actions/setup-go` to the major versions that leave Node 20.
- A threat model, and SECURITY.md: how to report a flaw, what is in scope, the known limits, and
  the reward.

Review, in place of a paid audit:

- A symbolic model of the protocol in ProVerif or Tamarin: sender authentication, the secrecy of
  mail content, and identity replacement.
- The ML-KEM and ML-DSA edge-case vectors of Wycheproof and CCTV (C2SP), next to the ACVP ones.
- A scheduled CI job that fuzzes each target for longer than the smoke test and keeps the corpus.
- AddressSanitizer, UndefinedBehaviorSanitizer, and fuzzing for lib/c from its first commit.
- A public call for review once server/go and client/posix run: the specification, the threat
  model, a small reward, and a Show HN post.
