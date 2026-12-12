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

- The share of an inbox per sender (SPEC.md §12.4, D44). Neither server limits it yet.
- Recipient lists and message IDs (SPEC.md §6.6, D45), and links to OpenPGP keys (§8.7, D46). The
  vectors and lib/go are in. Both servers answer `GET accounts` with an empty `links`. Next:
  `PUT accounts/<address>/links`, its storage, and links in the instance data export (§16.3), in
  server/go and server/cf, then the suite.

Then, in this order:

1. **lib/c.** Choose its ML-KEM and ML-DSA implementation first.
2. **client/posix.** Its interface is open: a mailx-style interactive mode with numbered lists,
   next to commands for scripts. It checks links to OpenPGP keys with the user's GnuPG.
3. **Mailing lists.** A list is an account that a program runs, for announcement lists and
   discussion lists (D45).
   - The program is a separate Go program on lib/go, and the list's owner runs it, not the
     instance. It holds the list's secret keys and reads its posts, which an instance never does.
     It cannot run as a Worker, because it makes a proof of work for every member. Its account
     starts from a recovery public key (D25), so the phrase never reaches its machine.
   - A post to the list address goes to every member, and so does a reply to the list address. A
     reply to the author goes to the author only. The program keeps each post's `message_id` and
     `in_reply_to`, so threads match for every member. Members join and leave by mail to the list.
   - By default it forwards a post under the list's own signature and deletes the original, so a
     leak proves only what the list sent. An author MAY ask it to forward the original envelope
     with its content key, so that members can verify the author.
   - Members are never named in `to` or `cc`, so no member learns who else is subscribed. The
     program keeps the roster to itself by default, and its owner decides whether it tells the
     number of members. The instances still see which addresses get mail from the list.
   - Members can be on any instance. The program makes one envelope and one proof of work for
     each member, and both instances' federation policies, rate limits, shares per sender, and
     envelope limits apply to each.
   - The protocol still needs two things: a field that names the author of a forwarded post, and
     the form of a forwarded original.
   - A guide for users, since few people have used a mailing list: what a list is, how to post,
     how to answer the list or only the author, and how to join and leave.
   - An author who posts from a second account gives that account its own recovery phrase
     (SPEC.md §18). The list's owner can link the list's identity to an OpenPGP key (§8.7), so
     that members know who runs it.
   - Later, a kit for programs that run accounts: the loop that receives, verifies, opens, and
     answers mail. It does network I/O, so it is a module of its own, not part of lib/go.

Before v1.0.0-alpha.1:

- Measure on an instance deployed to Cloudflare: how long an idle notification channel stays open,
  whether the automatic `pong` counts as a request, and the CPU time of `POST mail` bodies of 1, 2,
  and 4 MiB. The ping interval of §9.6 and any change to the envelope limit (D44) wait for these.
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
