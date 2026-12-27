#!/bin/sh
# Build *-opt variants only; never overwrites ipin / ipin-static.
# ipin-opt: clang+lld LTO/ICF when available, else gcc LTO.
# ipin-static-opt: zig musl static LTO (same form as ipin-static).
set -e
cd "$(dirname "$0")"
CORE="../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_keys.c \
../../core/ipin_store.c ../../core/ipin_index.c ../../shell/common/ipin_classify.c ../../shell/common/ipin_backup.c ../../core/ipin_cap.c ../../core/ipin_join.c \
../../core/fe.c ../../core/ge.c ../../core/sc.c ../../core/sha512.c \
../../core/verify.c ../../core/sign.c ../../core/keypair.c \
../../core/add_scalar.c ../../core/key_exchange.c"
BASE="-Oz -ffunction-sections -fdata-sections -fno-unwind-tables \
-fno-asynchronous-unwind-tables -fno-ident -fvisibility=hidden \
-fmerge-all-constants -pthread -Wl,--gc-sections -Wl,--build-id=none"
# shellcheck disable=SC2086
if command -v clang >/dev/null && command -v ld.lld >/dev/null; then
  clang $BASE -flto -fno-plt -fuse-ld=lld -Wl,--icf=all \
    -Wl,--hash-style=sysv -Wl,-O2 -o ipin-opt ipin.c $CORE
else
  gcc $BASE -flto -fno-plt -Wl,--hash-style=sysv -o ipin-opt ipin.c $CORE
fi
strip -R .comment -R .note.ABI-tag -R .note.gnu.property ipin-opt
ZIG=${ZIG:-$HOME/workspace/tools/zig/zig-x86_64-linux-0.14.1/zig}
if [ -x "$ZIG" ]; then
  # shellcheck disable=SC2086
  $ZIG cc -target x86_64-linux-musl -static $BASE -flto -fuse-ld=lld \
    -s -o ipin-static-opt ipin.c $CORE
  # shellcheck disable=SC2086
  $ZIG cc -target aarch64-linux-musl -static $BASE -flto -fuse-ld=lld \
    -s -o ../android/ipin-android-opt ipin.c $CORE
  # shellcheck disable=SC2086
  $ZIG cc -target aarch64-macos $BASE -Wl,-dead_strip -Wl,-x -Wl,-S \
    -o ../macos/ipin-aarch64-macos-opt ipin.c $CORE
  # shellcheck disable=SC2086
  $ZIG cc -target x86_64-macos $BASE -Wl,-dead_strip -Wl,-x -Wl,-S \
    -o ../macos/ipin-x86_64-macos-opt ipin.c $CORE
  # shellcheck disable=SC2086
  $ZIG cc -target x86_64-windows-gnu $BASE -s \
    -o ../windows/ipin-opt.exe ../windows/ipin_win.c $CORE \
    -lws2_32 -ladvapi32 -lcrypt32 -liphlpapi -lsetupapi
fi
ls -l ipin-opt ipin-static-opt ../android/ipin-android-opt \
  ../macos/ipin-aarch64-macos-opt ../macos/ipin-x86_64-macos-opt \
  ../windows/ipin-opt.exe 2>/dev/null || ls -l ipin-opt
