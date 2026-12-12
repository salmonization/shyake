# review

The checks a reviewer runs before merging a branch into `refactor`, beyond what CI runs. A report
from a session is a claim, and these tools test it. [docs/WORKFLOW.md](../../docs/WORKFLOW.md) says
when to use each.

The examples run from the repository root, on a checkout that has the branch merged into
`refactor`.

## suite.sh

Runs the instance and federation suites as CI does: it builds server/go with the race detector,
runs the suite against it, and fails when the server writes a data race report.

```bash
tools/review/suite.sh . /tmp/suite
```

It prints one line, for example
`rc=0 time=88s pass=130 fail=0 skip=0 races=0 log=/tmp/suite/test.log`, and exits with status 0
only when the suite passes with no data race. Arguments after the output directory go to
`go test`, for example `-run TestFederation`. When `SHYAKE_SUITE_SERVER` is set, the script runs
that command instead of building server/go, so it tests any server, and `SHYAKE_SUITE_PEER` pairs
two of them.

Run one suite at a time on a machine. Each run takes free ports on `127.0.0.1`, and two runs at
once can take the same port and reach each other's instances. The failures then look real: an
address that is already taken, or a host that the policy refuses.

## mutate.sh

Turns off one check of server/go and runs the suite against the result. When no test fails, no
test covers the check.

```bash
tools/review/mutate.sh . "a block appears twice" TestInstance/InstanceDataExport
```

The second argument is text from one line of server/go, usually the error message of the check.
The check is the nearest `if ... {` line at or above it, and it becomes `if false && (...) {`. The
third argument is a `go test -run` pattern and defaults to the whole suite. The script prints the
changed line and then `KILLED` with the failed tests, or `SURVIVED`. It exits with status 0, 1, or
2 for killed, survived, or an error. It restores the file before the suite runs.

## tokcmp

Reports where two Go files differ in anything but layout: line breaks, trailing commas, string
literals split with `+`, and the wrapping of comments. Use it on a change that claims to touch
only layout.

```bash
git show refactor:lib/go/shyake/envelope.go > /tmp/old.go
go -C tools/review/tokcmp run . /tmp/old.go "$PWD/lib/go/shyake/envelope.go"
```

It prints each difference with its line numbers and the tokens on each side, and exits with
status 1 when it finds any. A new local variable shows as a difference. Read each one: a value
moved into a variable is fine, anything else is not a layout change.

## Test

```bash
go -C tools/review/tokcmp test ./...
```
