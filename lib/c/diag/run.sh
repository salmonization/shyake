#!/bin/bash
# usage: run.sh; in lib/c
libs=$(pkg-config --cflags --libs libsodium)
make -j3 WERROR=-Werror all build/default/test_wipe >/dev/null 2>&1
cc --version | head -1; uname -mrs; pkg-config --modversion libsodium
[ "$(uname)" = Darwin ] && brew list --versions libsodium
O="-std=gnu11 -O2 -g -w -Iinclude -Isrc -Itest"
cc $O -o build/diag diag/diag.c build/default/libshyake.a $libs -pthread
echo "== default linking"; build/diag
if [ "$(uname)" = Darwin ]; then bind=-Wl,-bind_at_load; else bind=-Wl,-z,now; fi
cc $O $bind -o build/diag-now diag/diag.c build/default/libshyake.a $libs -pthread
echo "== $bind"; build/diag-now | grep "call"
echo "== test_wipe, default"; build/default/test_wipe
W="test/test_wipe.c test/check.c test/user.c build/default/fake_random.o"
cc $O $bind -o build/wipe-now $W build/default/libshyake.a $libs -pthread && { echo "== test_wipe $bind"; build/wipe-now; DYLD_BIND_AT_LAUNCH=1 build/wipe-now; }
echo "== test_wipe with sodium_stackzero(4096) after the AEAD"
sed '/^enum shy_err shy_aead_/,/^}/ s/^\(	return err;\)$/	sodium_stackzero(4096);\n\1/' src/sodium.c > build/sodium-clear.c
cc $O $libs -c -o build/sodium-clear.o build/sodium-clear.c
cc $O -o build/wipe-clear $W build/sodium-clear.o build/default/libshyake.a $libs -pthread && build/wipe-clear
