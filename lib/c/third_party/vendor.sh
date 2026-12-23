#!/bin/sh
# Compares the vendored PQ Code Package sources with upstream, or replaces
# them. Usage: vendor.sh check | update. See ../README.md.
set -eu

TAG=v2.1.0
MLKEM_COMMIT=4d69d6b0358e678e3a694ea1bb8404a41770f68e
MLDSA_COMMIT=c9999d77599a9f0f0281ad745ad59a83f177b22c
UPSTREAM=https://github.com/pq-code-package

mode=${1:-}
case $mode in
check | update) ;;
*)
	echo "usage: vendor.sh check | update" >&2
	exit 2
	;;
esac

here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

# fetch <repository> <commit> <source directory>
fetch() {
	git init -q "$tmp/git/$1"
	git -C "$tmp/git/$1" fetch -q --depth 1 "$UPSTREAM/$1.git" \
		"refs/tags/$TAG"
	commit=$(git -C "$tmp/git/$1" rev-parse 'FETCH_HEAD^{commit}')
	if [ "$commit" != "$2" ]; then
		echo "$1: $TAG is $commit, not $2" >&2
		exit 1
	fi
	mkdir -p "$tmp/out/$1"
	git -C "$tmp/git/$1" archive "$2" LICENSE "$3" |
		tar -xf - -C "$tmp/out/$1"
	rm -rf "$tmp/out/$1/$3/src/native" "$tmp/out/$1/$3/src/fips202/native" \
		"$tmp/out/$1/$3/$(echo "$1" | tr - _)_asm.S"
}

fetch mlkem-native "$MLKEM_COMMIT" mlkem
fetch mldsa-native "$MLDSA_COMMIT" mldsa

for name in mlkem-native mldsa-native; do
	if [ "$mode" = update ]; then
		rm -rf "${here:?}/$name"
		cp -R "$tmp/out/$name" "$here/$name"
	fi
	diff -r "$tmp/out/$name" "$here/$name"
	echo "$name: same as $TAG, $(find "$here/$name" -type f | wc -l) files"
done
