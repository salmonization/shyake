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

- Suite follow-up 8: the one `received_at` of a mail to oneself outside export (SPEC.md §4.1.8).

Then, in this order:

1. **server/cf.** Storage, waiting requests, export, and ML-DSA are decided (D34, D35). These
   still need a decision before the prompt:
   - SPEC.md §10.5 on Workers. `fetch` does not show the address it connects to. The plan: rely on
     the platform on Cloudflare, as §10.5 allows, ship a `deny` list of the reserved blocks for
     self-hosted workerd, and check IPv4 hosts in the code.
   - IPv4 hosts. Cloudflare's `fetch` cannot reach a bare IP address, so server/cf cannot relay to
     such a host.
   - SPEC.md §9.1 on Workers. The runtime resolves `.` and `..` segments before the Worker sees the
     target, and Cloudflare merges `//`, so server/cf cannot see the raw target that §9.1 checks.

   Then two sessions build it to compare ([docs/WORKFLOW.md](docs/WORKFLOW.md)).
2. **lib/c.** Choose its ML-KEM and ML-DSA implementation first.
3. **client/posix.** Its interface is open: a mailx-style interactive mode with numbered lists,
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
