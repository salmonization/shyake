# Workflow

How Shyake is built. AI agent sessions write the specification, the code, and the tests. One
person, the maintainer, decides. This file is for the sessions and for anyone who takes over the
work. [AGENTS.md](../AGENTS.md) holds the rules for the code itself.

## Sessions

**The design session** owns [SPEC.md](../SPEC.md), [DECISIONS.md](DECISIONS.md),
[SPEC-ISSUES.md](SPEC-ISSUES.md), this file, AGENTS.md, [PLAN.md](../PLAN.md), and CI. It writes
these and commits them to `refactor` directly. It drafts the options for each open question, writes
the prompts for the implementation sessions, reviews their work, and merges it. It changes
component code only for small fixes that a review finds, and names them in the merge report.

**An implementation session** owns one component and works on one branch:

| Component | Branch |
|---|---|
| `lib/go`, `conformance/vectors` | `refactor-go-lib` |
| `conformance/suite` | `refactor-conformance-suite` |
| `server/go` | `shyake-server-go-opus` |
| `server/worker` | `shyake-server-cf-opus` |
| `lib/c` | `refactor-c-lib-1`, and `refactor-c-lib-2` for its review |

A session for a new component gets a new branch. Implementation sessions do not edit SPEC.md or
DECISIONS.md. A question about SPEC.md goes into SPEC-ISSUES.md, and the session continues with the
work the question does not affect.

**The maintainer** relays prompts and reports between the sessions. Sessions do not talk to each
other. The maintainer decides each open question, pushes tags, and deletes branches. The agent
sessions cannot push tags. Pull requests are not used: the design session merges branches into
`refactor` itself.

The suite and the implementations it judges are written by sessions on different models where
possible. Two sessions on one model tend to read SPEC.md the same way, and a misreading in both a
test and an implementation passes.

## A Task

A prompt names:

- The base commit. The session merges it into its branch first.
- Numbered items, each with its SPEC.md section and what done means.
- What the report holds.

A report holds what changed, the test and suite results, the mutation results for new checks, the
CI link and its real result, and every choice a test or the code makes that SPEC.md does not state.
A choice SPEC.md does not state is an issue, not a guess.

The suite passes on small inputs, so a passing suite says nothing about the limits of a platform.
Before it reports, an implementation session also:

- Writes down the limits of its platform that the task touches, from the platform's documents:
  CPU time, memory, message and body sizes, quotas, and the defaults of logging and networking.
- Runs the largest input SPEC.md allows through the whole request, and an export larger than any
  one message the platform carries, and reports what it measured.
- Breaks each test of concurrency, logging, or a limit on purpose once, and checks that it fails.
- Injects a storage failure, and checks that nothing in memory or on disk is left half written.

## Review

A report is a claim. The design session checks it by running things, on a checkout that has the
branch merged into the latest `refactor`. The tools are in [tools/review](../tools/review).

1. Read the whole diff. SPEC.md and DECISIONS.md are unchanged, unless the design session made the
   change.
2. For each Go module: `gofmt`, `go vet`, `golangci-lint run`, and `go test -race`. Then
   [golayout](../tools/golayout) on the whole repository.
3. Run the suite against server/go with the race detector (`suite.sh`). It passes with no data
   race.
4. For each new check in a server, turn it off and run the suite (`mutate.sh`). A check that no
   test catches is a gap, and it goes into the suite's next task.
5. For each new vector, compute the expected value again with an independent implementation: a
   different language or library, never the generator.
6. For a change that claims to touch only layout, compare the tokens (`tokcmp`).
7. Read the CI run. Reports have called a failed run green.

Then merge with a merge commit, `Merge <branch>: <what it brings>`, push, and watch CI on
`refactor`. The merge report names what was checked, what was found, and the next prompt for each
session.

## Changing SPEC.md

1. A question arrives through SPEC-ISSUES.md, a report, or a review.
2. The design session writes the options, and what each one costs.
3. The maintainer decides.
4. The design session changes SPEC.md, adds a DECISIONS.md entry when the choice has alternatives
   worth recording, moves the issue to Resolved, and commits these on `refactor` on their own.
5. The next prompt for each affected session names that commit.

A vector changes only when SPEC.md changes.

## Comparing Two Implementations

A component with an objective judge and real design choices can be built twice, by sessions on
two models, to compare them. server/go was built this way. The judge is the suite.

lib/c was built twice for its first two steps, judged by the vectors, and the first version was
merged both times. From the mail step on, one session builds it and another reviews it. The public
API is set, and lib/go is the second implementation that the vectors and the differential tests
compare it with.

- Both sessions get the same prompt. Only the branch name differs.
- Both branch from the same commit, and neither sees the other's branch.
- Both use the same reasoning effort.
- The criteria are written before the work starts. For server/go they were the suite result,
  rerun by the design session on the latest `refactor`, the SPEC.md gaps each session found and
  reported, concurrency, the guard on outbound connections, logging, code size and dependencies,
  and documentation.
- One is merged. The other gets the tag `archive/<branch>`, and its branch is deleted.

The specification, DECISIONS.md, and the suite are not compared this way. The suite is the judge,
and the documents keep one voice.

## Corrections Become Checks

A rule that a review has to enforce twice becomes a check: a linter setting, a CI job, a suite
test, or a tool in `tools/`. The trailer check on commit messages, depguard on `lib/go`, the
outbound connection rules of server/go, golayout, and the log audit of the suite all started as
review comments.

## Taking Over

Everything a new session needs is in the repository: AGENTS.md, SPEC.md, the files in `docs/`,
PLAN.md, the branches, and their commit messages. Session transcripts are not a source. A
conclusion that matters lands in a commit, a document, or a check.

A new design session reads AGENTS.md, this file, PLAN.md (Next), and SPEC-ISSUES.md, then
`git log --oneline refactor` and the branches in the table above. A new implementation session
gets a prompt that names its component, its branch, and its base commit.
