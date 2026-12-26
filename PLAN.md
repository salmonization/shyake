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
| 9shyake | C | to decide | Plan 9, tested on 9front |

GPShyake comes last, and may be dropped. libshyake-rs waits for the same decision.

9shyake is under consideration. It is tested on 9front, the Plan 9 system that is still developed,
and keeps to what all Plan 9 systems share where that costs little. Other Plan 9 systems are not
promised: their TLS may not reach an instance. 9front has its own C compilers and mk, no POSIX
threads, and no libsodium, so lib/c needs a port first.

**Servers**:

| Server | Language | Notes |
|---|---|---|
| shyake-server-worker | TypeScript | Runs on Cloudflare Workers and on workerd. State in one Durable Object (D34) |
| shyake-server-go | Go | For self-hosting. State in one bbolt file (D31) |

**Programs**:

- shoal (`shyake-shoal`), in Go, which runs a mailing list (D45)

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
│   ├── plan9       # 9shyake (under consideration)
│   └── gpui        # GPShyake (deferred)
├── server/
│   ├── go          # shyake-server-go
│   └── worker      # shyake-server-worker
├── tools/
│   ├── golayout    # Go line break check
│   └── review      # checks before a merge
└── SPEC.md
```

## Next

In progress:

- lib/c, at its mail step (1 below). One session builds it, and another reviews it.

Then, in this order:

1. **lib/c.** ML-KEM-1024 and ML-DSA-87 from mlkem-native and mldsa-native, vendored at v2.1.0.
   The rest from libsodium, and random bytes from the operating system (D51). It grows in steps,
   each one checked by a set of vector files:
   - The cryptographic layer. Done.
   - The public API, and the objects of an identity: `address`, `text_form`, `endorsement`, `burn`,
     `replacement`, `fingerprint`, `recovery_phrase`, `randomart`. Done.
   - Mail: `key_slot`, `content_encryption`, `padme`, `sealed_content`, `envelope`,
     `mail_verification`, `file_parts`, `reply_all`, and `identity_change`, which
     `mail_verification` needs.
   - `export`, `request`, `notify`, `link`, `pow`.
   - The JSON answers and the HTTP requests, as client/posix needs them.
   - The public API reports a failure with the reason code of conformance/README.md. It has an
     explicit initialization, and a shared library exports only its functions.
2. **client/posix.** Its interface is open: a mailx-style interactive mode with numbered lists,
   next to commands for scripts. It checks links to OpenPGP keys with the user's GnuPG.
   - Two changes to SPEC.md, to decide once it runs:
     - Mail from senders that the user never added goes in a place of its own. Section 8.1 says a
       client MAY show these contacts apart. Make it SHOULD. A new account costs one proof of work,
       under a second at 22 bits. The share per sender (§12.4) limits one address or one host, and
       new accounts spread over many hosts get a share each.
     - Introductions. salmon can already mail flat_white the verification URI of latte, and
       flat_white can paste it. The contact then becomes `verified`, as if flat_white had compared
       the fingerprint itself. A state `introduced`, with the address of the contact who vouched,
       keeps the two apart. If that contact's key is stolen, the client knows which contacts it
       vouched for. The client offers it when a mail from a verified contact holds a verification
       URI. It reaches one step, never further. It changes §4.1.9, §8.6, and the account export
       (§14). Instances see nothing new.
     - Rejected for introductions: a public web of signatures, as OpenPGP has. It publishes who
       trusts whom, which §4.1.9 keeps even from instances. A keyserver that holds such signatures
       can be flooded with them, as the SKS keyservers were in 2019.
3. **Mailing lists.** A list is an account that a program, shoal, runs, for announcement lists
   and discussion lists (D45). A shoal is a group of fish that swim together.
   - shoal is a separate Go program on lib/go, and the list's owner runs it, not the
     instance. It holds the list's secret keys and reads its posts, which an instance never does.
     It cannot run as a Worker, because it makes a proof of work for every member. Its account
     starts from a recovery public key (D25), so the phrase never reaches its machine.
   - A post to the list address goes to every member, and so does a reply to the list address. A
     reply to the author goes to the author only. shoal keeps each post's `message_id` and
     `in_reply_to`, so threads match for every member. Members join and leave by mail to the list.
   - By default it forwards a post under the list's own signature and deletes the original, so a
     leak proves only what the list sent. An author MAY ask it to forward the original envelope
     with its content key, so that members can verify the author.
   - Members are never named in `to` or `cc`, so no member learns who else is subscribed. shoal
     keeps the roster to itself by default, and its owner decides whether it tells the
     number of members. The instances still see which addresses get mail from the list.
   - Members can be on any instance. shoal makes one envelope and one proof of work for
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
  Also which handshake headers reach a Worker as the client sent them (D49): a Worker that echoes
  its request headers, and raw handshakes without `Connection`, without a key, with a short key,
  and with version 8. Until then server/worker leaves `Connection`, the key, and the version to the
  platform. If they arrive unchanged, decide whether server/worker checks them.
- Rewrite `.github/workflows/release.yml` for the new layout.
- Move `actions/checkout` and `actions/setup-go` to the major versions that leave Node 20.
- SECURITY.md: how to report a flaw, what is in scope, and the reward. The known limits are in
  docs/THREAT-MODEL.md.
- The README says what Shyake is and where the work stands. It still needs two things: why
  Shyake is post-quantum only (D4) and not OpenPGP, and a citation of xkcd 3338, *Internet
  Friends* (https://xkcd.com/3338/), with thanks. The comic shows the problem that verified
  identities answer. The README links to it and does not copy the image, which is under
  CC BY-NC 2.5 while the repository is under the BSD 2-Clause License.

Review, in place of a paid audit:

- A symbolic model of the protocol in ProVerif or Tamarin: sender authentication, the secrecy of
  mail content, and identity replacement.
- The ML-KEM and ML-DSA edge-case vectors of Wycheproof and CCTV (C2SP), next to the ACVP ones.
- A scheduled CI job that fuzzes each target for longer than the smoke test and keeps the corpus.
- AddressSanitizer, UndefinedBehaviorSanitizer, and fuzzing for lib/c from its first commit.
- A public call for review once server/go and client/posix run: the specification, the threat
  model, a small reward, and a Show HN post.
