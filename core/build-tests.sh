#!/bin/sh
# Build + run all 11 core C tests.
# Recipe fix (2026-12-27): ipin_backup_* and ipin_classify_text live in
# shell/common/, NOT core/. Omitting shell/common/ipin_backup.c and
# shell/common/ipin_classify.c breaks test_attack/test_keys/test_classify
# with undefined symbols. seed.c is also required (identity seed source).
# Usage:
#   sh core/build-tests.sh [outdir]          # native cc/gcc/clang
#   CC="zig cc -target x86_64-windows-gnu" sh core/build-tests.sh out-win
set -e
cd "$(dirname "$0")/.."
OUT="${1:-/tmp/ipin-core-tests}"
mkdir -p "$OUT"
CC="${CC:-cc}"
CORE="core/ipin_core.c core/ipin_proto.c core/ipin_keys.c core/ipin_store.c \
  core/ipin_index.c core/ipin_cap.c core/ipin_join.c \
  shell/common/ipin_classify.c shell/common/ipin_backup.c \
  core/fe.c core/ge.c core/sc.c core/sha512.c core/verify.c core/sign.c \
  core/keypair.c core/add_scalar.c core/key_exchange.c core/seed.c"
# Windows seed.c uses CryptGenRandom (advapi32); harmless to omit elsewhere.
case "$CC" in *windows*) EXTRA="-ladvapi32";; *) EXTRA="";; esac
for t in aead attack cap classify core fs join keys malformed_fuzz \
         property_fuzz proto; do
  # shellcheck disable=SC2086
  $CC -O1 -Wall -o "$OUT/test_$t" "core/test_$t.c" $CORE $EXTRA
  echo "BUILD_OK test_$t"
done
echo "ALL 11 BUILT -> $OUT"
