#!/bin/bash
# The write that leaves the bytes: one watchpoint per op, on the first word it leaves.
[ "$(uname)" = Darwin ] || exit 0
sudo DevToolsSecurity -enable || true
for op in 4 6 7; do
  off=$(build/diag | awk -v op=$op '$1==op && /call 2/ {on=1; next} on && /top-/ {sub(".*top-",""); print; exit} on {exit}')
  [ -z "$off" ] && { echo "op $op leaves nothing"; continue; }
  echo "== op $op offset $off"
  cat > build/l.txt <<L
breakpoint set -n ready
run watch $op $off
watchpoint set expression -w write -s 4 -- watched
watchpoint command add -o "bt 8" -o "register read pc" -o "disassemble -s \$pc-24 -c 8" -o "x/2wx watched" -o "continue"
breakpoint disable
continue
L
  perl -e 'alarm 100; exec @ARGV' lldb -b -s build/l.txt build/diag 2>&1 | tail -150
done
lib=$(pkg-config --variable=libdir libsodium)/libsodium.dylib
echo "== spills in the chacha20 functions of $lib"
nm $lib | grep -i chacha20 | head -40
otool -tvV $lib > build/dis.txt
awk '/^_?[A-Za-z_].*:$/ {f=$0} /chacha20_encrypt_bytes|stream_ietf_ext_ref|stream_ref|stream_ietf_ref/ && /:$/ {print}' build/dis.txt
awk '/^[A-Za-z_].*:$/ {on = /chacha20_encrypt_bytes/} on' build/dis.txt | head -140
