#!/usr/bin/env bash
# Runs the conformance suite as CI does: server/go built with the race detector, the instance and
# federation suites, and a data race report from the server failing the run.
# SHYAKE_SUITE_SERVER and SHYAKE_SUITE_PEER, when set, replace the server/go build.
set -u

if [ $# -lt 2 ]; then
	echo "usage: $0 <checkout> <outdir> [go test flags]" >&2
	exit 2
fi
checkout=$(cd "$1" && pwd) || exit 2
mkdir -p "$2" || exit 2
out=$(cd "$2" && pwd) || exit 2
shift 2

rm -rf "$out/race" && mkdir "$out/race" || exit 2
if [ -z "${SHYAKE_SUITE_SERVER:-}" ]; then
	(cd "$checkout/server/go" && go build -race -o "$out/shyake-server" ./cmd/shyake-server) || {
		echo "server/go: build failed" >&2
		exit 2
	}
	export SHYAKE_SUITE_SERVER=$out/shyake-server
fi

start=$(date +%s)
(cd "$checkout/conformance/suite" &&
	GORACE="log_path=$out/race/server" go test -count=1 -timeout 20m -v "$@" ./...) \
	>"$out/test.log" 2>&1
rc=$?

count() { grep -c -- "--- $1" "$out/test.log"; }
races=$(find "$out/race" -type f | wc -l)
echo "rc=$rc time=$(($(date +%s) - start))s pass=$(count PASS) fail=$(count FAIL)" \
	"skip=$(count SKIP) races=$races log=$out/test.log"
[ "$rc" -eq 0 ] && [ "$races" -eq 0 ]
