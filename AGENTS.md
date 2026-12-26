# AGENTS.md

Guidance for AI coding agents working in this repository.

## Project

**Shyake** is a post-quantum, end-to-end encrypted mail system: a network of federated instances
and the clients that use them. Instances store and relay only ciphertext. Every public-key
operation is post-quantum (ML-KEM-1024, ML-DSA-87).

The repository is being rebuilt on the `refactor` branch, from a new specification.

## Sources of Truth

Read these before you write any code:

1. [SPEC.md](SPEC.md): the system specification. It is the only authority on protocol, wire
   format, cryptography, API, and client and instance behavior.
2. [docs/DECISIONS.md](docs/DECISIONS.md): why the design is the way it is, and which
   alternatives were rejected.
3. [PLAN.md](PLAN.md): the components, the repository layout, and the next work.

[docs/WORKFLOW.md](docs/WORKFLOW.md) says how the sessions divide the work, what a report holds,
and how work is reviewed before it is merged.

Rules:

- Code follows SPEC.md. Do not add protocol behavior that SPEC.md does not describe, and do not
  leave out behavior it requires.
- **When SPEC.md is ambiguous, incomplete, or seems wrong, do not guess.** Add an entry to
  [docs/SPEC-ISSUES.md](docs/SPEC-ISSUES.md): the section, the question, the options you see, and
  what blocks on it. Continue only with work the question does not affect.
- Implementation work does not edit SPEC.md or docs/DECISIONS.md. Changes to them are decided
  separately and land in their own commits.
- Do not reintroduce a design that docs/DECISIONS.md rejects. If you think a rejection is wrong,
  write it in docs/SPEC-ISSUES.md.
- The pre-refactor implementation (v0.4.1) is not in this tree. It stays in git history and its
  tag. Do not restore it, build on it, or copy its behavior: the new protocol is incompatible by
  design.

## Repository Layout

```
shyake/
├── SPEC.md
├── PLAN.md
├── docs/
│   ├── DECISIONS.md
│   ├── SPEC-ISSUES.md
│   ├── THREAT-MODEL.md
│   ├── WORKFLOW.md
│   └── i18n/
├── conformance/        # test vectors and black-box suites (SPEC.md §19)
├── lib/
│   ├── c/              # libshyake
│   ├── go/             # libshyake-go
│   └── rust/           # libshyake-rs (deferred)
├── client/
│   ├── posix/          # Shyake (CLI)
│   ├── osx/            # CocoaShyake
│   ├── win32/          # NTShyake
│   ├── gtk/            # Shyake GTK
│   ├── webui/          # Shyake WebUI
│   └── gpui/           # GPShyake (deferred)
├── server/
│   ├── go/             # shyake-server-go
│   └── worker/         # shyake-server-worker (Cloudflare Workers, workerd)
└── tools/
    ├── golayout/       # Go line break check (Coding Conventions, Go)
    └── review/         # checks before a merge (docs/WORKFLOW.md)
```

Directories appear as work reaches them. The current order is: `conformance/` and `lib/go`, then
`server/go`, then `server/worker`, `lib/c`, and `client/posix`. `lib/rust` and `client/gpui` come
last, if at all. `conformance/`, `lib/go`, `lib/c`, `server/go`, `server/worker`, and `tools/` exist
now.

## Architecture Rules

- **Libraries hold the protocol, not a client.** `lib/*` implements SPEC.md's object layer
  (Sections 5, 6, 14) and the client-side rules that any client needs. No user interface, no
  prompts, no printing, no configuration files.
- **Libraries do no I/O.** The object layer is pure: bytes in, bytes or a verified object out.
  Network and storage belong to the caller. Where a library offers HTTP helpers, they build
  requests and parse responses, and the caller sends them.
- **Public C API uses opaque handles.** `lib/c`'s public header exposes no struct layouts, only
  opaque types and accessor functions, so that FFI bindings never mirror memory layouts.
- **Conformance vectors are the cross-language contract.** Every library, client, and instance
  passes the profiles of SPEC.md §19 that apply to it. A vector changes only when SPEC.md changes.
- **Both servers answer the same request the same way.** Any server change is checked against the
  federation suite with every pair of server implementations.
- **Clients are peers.** No client is the reference for behavior. SPEC.md is.

## Security Rules

- Take every random value from the operating system's CSPRNG. Fail when it fails.
- Use FIPS 203 and FIPS 204 implementations that support ML-DSA context strings and seeded key
  generation (SPEC.md §3.5). For Go: `github.com/cloudflare/circl`. For shyake-server-worker: the
  Web Crypto API of Workers (D35).
- Overwrite secret key material once it is no longer needed. Never log secrets, plaintext, request
  bodies, addresses, or client network addresses.
- Every decoder of untrusted bytes is strict (SPEC.md §6.1) and SHOULD have a fuzz test.
- Deterministic key generation, encapsulation, and signing are for test vectors only. Production
  code paths never use them.

## Coding Conventions

### C

Linux kernel coding style
([docs.kernel.org/process/coding-style.html](https://docs.kernel.org/process/coding-style.html)).
[.clang-format](.clang-format) is the upstream kernel `.clang-format` verbatim (minus its
`ForEachMacros` list). Run it. Do not hand-tune around it.

- C11 (`-std=c11 -pedantic`), POSIX.1-2008 where the platform is POSIX.
- Tabs, 8 columns wide. 80-column limit where sensible. No trailing whitespace.
- K&R braces. Function opening braces go on the next line. Omit braces for single-statement
  bodies.
- Comments follow the Comments rules below. Use `/* ... */`.
- Internal code uses short fixed-width aliases (`u8`, `u16`, `u32`, `u64`, `i8` ... `i64`,
  `usize`, `isize`, `f32`, `f64`, `uptr`), defined in an internal header. The public header keeps
  the `<stdint.h>` spellings.
- Banned: `strcpy`, `strcat`, `strncpy`, `sprintf`, `strtok`. Use `snprintf`, `memcpy` with an
  explicit length, and `strchr`-based scanning.
- Pass binary data as `(const u8 *buf, usize len)`, never as a bare `char *`.
- Parse, don't validate: cross a trust boundary once, at the edge, into a type that only the
  parser can produce. Do not re-check the same input deeper in the call chain.
- Library functions return an error code and record the reason for the caller to read. No
  printing, no `errno` smuggling.
- Not adopted: arena allocators (secrets need a defined zeroization point), C23 features (Termux
  and older toolchains), a length-carrying string type in the public API.

### Go

- Go 1.26+. No cgo. `gofmt` formatting, `go vet` clean.
- Lines are at most 100 columns, with a tab counted as 8 columns, as `gofmt` counts it. The limit
  holds for tests too, and `lll` in [.golangci.yml](.golangci.yml) checks it. Split a long string
  literal with `+` rather than exceed the limit.
- Shorten a long line before you break it. Move a value into a local variable, above all a value
  among aligned key-value pairs, where a break undoes the alignment that `gofmt` gives them.
- A call, signature, or composite literal that spans lines breaks after its opening bracket, ends
  its last element with a comma, and puts the closing bracket on a line of its own. One that hugs a
  single multi-line element stays as it is, as `t.Run(name, func(t *testing.T) {` does.
  [tools/golayout](tools/golayout) checks both rules, and `go -C tools/golayout run . -w <dir>`
  fixes the second.
- Comments follow the Comments rules below. Every exported identifier of lib/go has a doc comment,
  as Go convention expects.
- `golangci-lint run` is clean with the repository's [.golangci.yml](.golangci.yml).
- Errors are values: return them, wrap with `%w`, compare with `errors.Is`.
- Library packages never log. Servers log through the `*slog.Logger` they receive, and log the
  route pattern (`r.Pattern`), never paths, addresses, or bodies.

### TypeScript

- [Google TypeScript Style](https://google.github.io/styleguide/tsguide.html), enforced with
  [`gts`](https://github.com/google/gts): 2-space indentation, 80-column limit. The repository's
  [.prettierrc](.prettierrc) is the `gts` Prettier configuration. Do not change it by hand.
- Comments follow the Comments rules below.

### Comments

Code explains itself. A comment is allowed only for:

- A doc comment on the public API: an exported identifier of lib/go, or a declaration of lib/c's
  public header. One or two sentences, with the SPEC.md section it implements.
- The SPEC.md section that a function, type, or constant implements, as `SPEC.md §9.5.2`. The
  reference is the comment. It does not restate the section.
- A rule from outside the code that the code cannot show: the protocol, a platform, or a
  dependency. Name the source, for example `SPEC.md §6.5` or the library and version.

Everything else is not allowed:

- No comment that narrates what the code does. Outside the public API, no doc comment that only
  says again what the name and the signature say, such as `Unblock removes a block`.
- No comment in a test that says what the test checks. The name of the test, of the subtest, or of
  the case says it.
- No `TODO`, `FIXME`, `HACK`, or "temporary" comment. Fix the cause, or record the open question
  in [docs/SPEC-ISSUES.md](docs/SPEC-ISSUES.md).
- No comment that justifies a deviation from SPEC.md. A deviation is an issue, not a comment.
- No copy of a SPEC.md layout or table. Refer to the section. The conformance vectors keep the
  code correct, and a copy goes stale without failing.

Where a rule can be checked by a linter or a test, it is, and the check is the authority.

### General

- Read existing files before writing code. Prefer editing over rewriting whole files.
- Test changes before declaring them done. Each component documents its build and test commands in
  its own README.
- Keep solutions simple and direct. Simpler and more auditable wins when security is equal.
- Commit messages follow Conventional Commits (`feat:`, `fix:`, `docs:`, `test:`, `chore:`),
  imperative and lowercase.
- The only trailer is `Co-Authored-By`. Never add session URLs or other trailers to commit
  messages.

## Documentation

- SPEC.md and the docs under `docs/` are in English. Prose follows the style of SPEC.md: short
  declarative sentences, no semicolons, examples with project names (`salmon`, `flat_white`,
  `eee.coffee`) rather than `alice` and `bob`.
- Translations under `docs/i18n/` (zh-CN, ja) follow the English documents once those stabilize.
  The Japanese text uses だ・である調. CJK paragraphs are not hard-wrapped mid-sentence.
- Wording: all instances are peers. Avoid "official instance" and "third-party instance".
