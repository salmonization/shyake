#!/bin/bash
# Every test program, then test-shared and check-symbols. With "clear", clears the stack after the AEAD.
if [ "$1" = clear ]; then
  sed '/^enum shy_err shy_aead_/,/^}/ s/^\(	return err;\)$/	sodium_stackzero(4096);\n\1/' src/sodium.c > build/s.c
  for f in shy_aead_seal shy_aead_open; do
    awk -v f=$f '$0 ~ "^enum shy_err " f "\\(" {on=1} on' build/s.c | sed -n '1,/^}/p' | grep -c stackzero
  done
  cp build/s.c src/sodium.c
fi
progs=$(make -n test | grep -o 'build/default/test_[a-z_]*' | sort -u)
make -j3 WERROR=-Werror all $progs > build/out.txt 2>&1 || tail -30 build/out.txt
make -n test | sed -n 's/^\(LD_BIND_NOW=1 \)\{0,1\}\(build.*\)/\1\2/p' | while read -r c; do
  echo "+ $c"; sh -c "$c" > build/out.txt 2>&1; r=$?; tail -7 build/out.txt | cut -c1-160; echo "  exit $r"
done
for t in test-shared check-symbols; do make WERROR=-Werror $t > build/out.txt 2>&1; r=$?; [ $r = 0 ] || tail -20 build/out.txt; echo "$t: exit $r"; done
[ "$1" != clear ] || { make -j3 WERROR=-Werror all test test-shared check-symbols > build/out.txt 2>&1; echo "the CI command with the stack cleared: exit $?"; }
