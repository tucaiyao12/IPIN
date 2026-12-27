#!/bin/sh
# Android arm64 static (musl) via zig cc; runs in /data/local/tmp, no root.
# -Oz + LTO + strip in one step (zig objcopy strip was unreliable).
set -e
cd "$(dirname "$0")"
ZIG=${ZIG:-$HOME/workspace/tools/zig/zig-x86_64-linux-0.14.1/zig}
$ZIG cc -target aarch64-linux-musl -Oz -ffunction-sections -fdata-sections \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident \
  -fvisibility=hidden -fmerge-all-constants -flto -static -s \
  -Wl,--gc-sections -Wl,--build-id=none -o ipin-android-s ../linux/ipin.c \
  ../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_keys.c ../../core/ipin_store.c ../../core/ipin_index.c ../../core/ipin_cap.c ../../core/ipin_join.c \
  ../common/ipin_classify.c ../common/ipin_backup.c \
  ../../core/fe.c ../../core/ge.c ../../core/sc.c ../../core/sha512.c \
  ../../core/verify.c ../../core/sign.c ../../core/keypair.c \
  ../../core/add_scalar.c ../../core/key_exchange.c -pthread
cp ipin-android-s ipin-android
ls -l ipin-android-s
