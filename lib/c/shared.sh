#!/bin/sh
# Builds the shared library, or checks its names and exports. README.md has the
# rules for versions.
# Usage: shared.sh build <directory> <compiler arguments>...
#        shared.sh check <directory> <list of exports>
set -eu
export LC_ALL=C

here=$(cd "$(dirname "$0")" && pwd)
version=$(sed -n 's/^#define SHYAKE_VERSION "\(.*\)"$/\1/p' \
	"$here/include/shyake.h")
major=${version%%.*}
minor=${version%.*}

mode=$1
dir=$2
shift 2
system=$(uname -s)
case $system in
Darwin)
	file=libshyake.$version.dylib
	name=libshyake.$major.dylib
	link=libshyake.dylib
	;;
*)
	file=libshyake.so.$version
	name=libshyake.so.$major
	link=libshyake.so
	;;
esac

build() {
	case $system in
	Darwin)
		$CC -dynamiclib -install_name "@rpath/$name" \
			-compatibility_version "$minor.0" \
			-current_version "$version" -o "$dir/$file" "$@"
		;;
	*)
		$CC -shared -Wl,-soname,"$name" -Wl,-z,now -o "$dir/$file" "$@"
		;;
	esac
	ln -sf "$file" "$dir/$name"
	ln -sf "$name" "$dir/$link"
}

check() {
	case $system in
	Darwin)
		otool -L "$dir/$file" | grep -F "@rpath/$name (compatibility version $minor.0, current version $version)"
		$NM -P -g "$dir/$file" >"$dir/shared-symbols"
		;;
	*)
		readelf -d "$dir/$file" >"$dir/shared-dynamic"
		grep -F "soname: [$name]" "$dir/shared-dynamic"
		grep -E 'FLAGS.* NOW' "$dir/shared-dynamic"
		$NM -P -D "$dir/$file" >"$dir/shared-symbols"
		;;
	esac
	sed -n 's/^_\{0,1\}\([^ ]*\) [A-TV-Z] .*/\1/p' "$dir/shared-symbols" |
		sort | diff "$1" -
}

"$mode" "$@"
