#!/bin/sh
# Generic mini core: multi-target compile verification with zig.
# Hosted targets link the POSIX example; bare-metal targets compile-only
# (-c) the mini core + trimmed core (identity+protocol, no store/index).
set -e
cd "$(dirname "$0")"
ZIG=${ZIG:-$HOME/workspace/tools/zig/zig-x86_64-linux-0.14.1/zig}
CORE="../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_cap.c ../../core/fe.c \
../../core/ge.c ../../core/sc.c ../../core/sha512.c ../../core/verify.c \
../../core/sign.c ../../core/keypair.c ../../core/add_scalar.c \
../../core/key_exchange.c"
mkdir -p build
for t in x86_64-linux-musl aarch64-linux-musl riscv64-linux-musl \
         arm-linux-musleabihf aarch64-macos x86_64-macos; do
  echo "== hosted $t"
  # shellcheck disable=SC2086
  $ZIG cc -target $t -O2 -o build/ipin-mini-$t example_posix.c ipin_mini.c $CORE
  file build/ipin-mini-$t | cut -c1-110
done
echo "== windows compile-only x86_64-windows-gnu (mini+core; winsock glue in shell/windows)"
for f in ipin_mini.c $CORE; do
  $ZIG cc -target x86_64-windows-gnu -O2 -c "$f" -o "build/$(basename $f .c)-windows.o"
done
ls build/*-windows.o | head -3
# Bare-metal: ESP32-C3/S3/H2 are riscv32; classic ESP32 is xtensa.
for t in riscv32-freestanding arm-freestanding thumb-freestanding; do
  echo "== bare-metal compile-only $t (mini+core)"
  # shellcheck disable=SC2086
  for f in ipin_mini.c freestanding/string.c $CORE; do
    $ZIG cc -target $t -O2 -I freestanding -ffreestanding -c "$f" -o "build/$(basename $f .c)-$t.o"
  done
  ls build/*-$t.o | head -3
done
echo "== xtensa (classic ESP32) attempt"
# shellcheck disable=SC2086
if  $ZIG cc -target xtensa-freestanding -O2 -I freestanding -ffreestanding -c ipin_mini.c -o build/ipin_mini-xtensa.o 2>build/xtensa.err; then
  echo "xtensa-freestanding: OK"
else
  echo "xtensa-freestanding: NOT supported by this zig; use esp-idf xtensa gcc"
  head -2 build/xtensa.err
fi
echo "mini size (x86_64 stripped):"
$ZIG objcopy --strip-all build/ipin-mini-x86_64-linux-musl build/ipin-mini-s
ls -l build/ipin-mini-s
