#!/bin/sh
# Low-flash mini sizing: -Os + LTO + --gc-sections, with IPIN_SMALL
# (core/ge.c drops the ~30KB precomp table, runtime base point instead;
# slower scalarmult, identical keys/signatures -- verified vs normal).
# Bare-metal numbers are text+data of a linked ELF (size_stub.c harness,
# platform snprintf/strtol stubbed out); bss is RAM, not flash.
set -e
cd "$(dirname "$0")"
export TMPDIR="$PWD/build/small"
mkdir -p build/small
ZIG=${ZIG:-$HOME/workspace/tools/zig/zig-x86_64-linux-0.14.1/zig}
CORE="../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_cap.c \
../../core/fe.c ../../core/ge.c ../../core/sc.c ../../core/sha512.c \
../../core/verify.c ../../core/sign.c ../../core/keypair.c \
../../core/add_scalar.c ../../core/key_exchange.c"
for t in thumb-freestanding arm-freestanding riscv32-freestanding; do
  for v in normal small; do
    def=""; [ $v = small ] && def=-DIPIN_SMALL
    # shellcheck disable=SC2086
    $ZIG cc -target $t -Os -flto -ffunction-sections -fdata-sections \
      -Wl,--gc-sections $def -I freestanding -ffreestanding -nostdlib \
      -Wl,-e,main -o build/small/$t-$v.elf \
      size_stub.c ipin_mini.c freestanding/string.c $CORE
    echo "== $t $v"
    size build/small/$t-$v.elf
  done
done
for v in normal small; do
  def=""; [ $v = small ] && def=-DIPIN_SMALL
  # shellcheck disable=SC2086
  $ZIG cc -target x86_64-linux-musl -Os -flto -ffunction-sections \
    -fdata-sections -Wl,--gc-sections $def \
    -o build/small/x86_64-musl-$v example_posix.c ipin_mini.c $CORE
  $ZIG objcopy --strip-all build/small/x86_64-musl-$v \
    build/small/x86_64-musl-$v-s
  echo "== x86_64-linux-musl $v stripped"
  ls -l build/small/x86_64-musl-$v-s
done
