#!/bin/sh
# macOS cross-compile via zig cc (arm64 + x86_64). No Mac hardware: format
# verified with file(1) only, runtime UNVERIFIED.
# -Oz + dead_strip (was -O2 unstripped; 2026-12-26 optimize).
set -e
cd "$(dirname "$0")"
ZIG=${ZIG:-$HOME/workspace/tools/zig/zig-x86_64-linux-0.14.1/zig}
CORE="../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_store.c \
../../core/ipin_index.c ../../core/ipin_cap.c ../../core/ipin_join.c ../../core/ipin_keys.c ../common/ipin_classify.c ../common/ipin_backup.c ../../core/fe.c ../../core/ge.c ../../core/sc.c \
../../core/sha512.c ../../core/verify.c ../../core/sign.c ../../core/keypair.c \
../../core/add_scalar.c ../../core/key_exchange.c"
for t in aarch64-macos x86_64-macos; do
  out=ipin-$t
  # shellcheck disable=SC2086
  $ZIG cc -target $t -Oz -ffunction-sections -fdata-sections \
    -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident \
    -fvisibility=hidden -fmerge-all-constants \
    -Wl,-dead_strip -Wl,-x -Wl,-S -o $out-s ../linux/ipin.c $CORE -pthread
  cp $out-s $out
  file $out-s; ls -l $out-s
done
