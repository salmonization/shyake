#!/usr/bin/env bash
# Turns off one check of server/go and runs the suite against the result. The check is the
# nearest "if ... {" line at or above the one line of server/go that holds <text>, and it becomes
# "if false && (...) {". The checkout is restored before the suite runs.
# Exit status: 0 when a test fails (the mutant is killed), 1 when none does, 2 on an error.
set -u

if [ $# -lt 2 ]; then
	echo "usage: $0 <checkout> <text> [go test -run pattern]" >&2
	exit 2
fi
checkout=$(cd "$1" && pwd) || exit 2
text=$2
run=${3:-.}
src=$checkout/server/go

mapfile -t files < <(grep -rlF --include='*.go' -- "$text" "$src" | grep -v '_test\.go$')
if [ "${#files[@]}" -ne 1 ]; then
	echo "\"$text\" is in ${#files[@]} files of server/go, want 1: ${files[*]}" >&2
	exit 2
fi
file=${files[0]}
mapfile -t hits < <(grep -nF -- "$text" "$file" | cut -d: -f1)
if [ "${#hits[@]}" -ne 1 ]; then
	echo "\"$text\" is on ${#hits[@]} lines of $file, want 1" >&2
	exit 2
fi

tmp=$(mktemp -d) || exit 2
cp "$file" "$tmp/orig"
trap 'cp "$tmp/orig" "$file"; rm -rf "$tmp"' EXIT

awk -v hit="${hits[0]}" '
	NR <= hit && /^[ \t]*([}] else )?if .* [{]$/ { at = NR }
	{ lines[NR] = $0 }
	END {
		if (!at) exit 1
		line = lines[at]
		match(line, /^[ \t]*([}] else )?if /)
		head = substr(line, 1, RLENGTH)
		cond = substr(line, RLENGTH + 1)
		sub(/ [{]$/, "", cond)
		init = ""
		if ((k = index(cond, "; ")) > 0) {
			init = substr(cond, 1, k + 1)
			cond = substr(cond, k + 2)
		}
		lines[at] = head init "false && (" cond ") {"
		for (i = 1; i <= NR; i++) print lines[i]
		print at ": " lines[at] > "/dev/stderr"
	}' "$tmp/orig" >"$file" 2>"$tmp/mutation" || {
	echo "no \"if ... {\" line above \"$text\" in $file" >&2
	exit 2
}
echo "${file#"$checkout"/}:$(cat "$tmp/mutation")"

(cd "$src" && go build -o "$tmp/server" ./cmd/shyake-server) || {
	echo "the mutant does not build" >&2
	exit 2
}
cp "$tmp/orig" "$file"

(cd "$checkout/conformance/suite" &&
	SHYAKE_SUITE_SERVER=$tmp/server go test -count=1 -timeout 20m -run "$run" ./...) \
	>"$tmp/test.log" 2>&1
if grep -q -- '--- FAIL' "$tmp/test.log"; then
	echo "KILLED by:"
	grep -- '--- FAIL' "$tmp/test.log" | sed 's/^ *//' | sort -u
	exit 0
fi
if ! grep -q '^ok' "$tmp/test.log"; then
	tail -20 "$tmp/test.log" >&2
	exit 2
fi
echo "SURVIVED"
exit 1
