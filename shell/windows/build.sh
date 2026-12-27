#!/bin/sh
# Windows x86_64 exe via zig cc (Winsock shell generated from linux/ipin.c).
# -Oz + strip; LTO measured larger (190976B) so not used. Size is
# PE-section-alignment bound at 189440B (2026-12-26 optimize).
set -e
cd "$(dirname "$0")"
ZIG=${ZIG:-$HOME/workspace/tools/zig/zig-x86_64-linux-0.14.1/zig}
python3 gen_win.py
$ZIG cc -target x86_64-windows-gnu -Oz -ffunction-sections -fdata-sections \
  -fno-unwind-tables -fno-asynchronous-unwind-tables -fno-ident \
  -fvisibility=hidden -fmerge-all-constants -s -o ipin.exe ipin_win.c \
  ../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_keys.c ../../core/ipin_store.c ../../core/ipin_index.c ../../core/ipin_cap.c ../../core/ipin_join.c \
  ../../shell/common/ipin_classify.c ../../shell/common/ipin_backup.c \
  ../../core/fe.c ../../core/ge.c ../../core/sc.c ../../core/sha512.c \
  ../../core/verify.c ../../core/sign.c ../../core/keypair.c \
  ../../core/add_scalar.c ../../core/key_exchange.c \
  -Wl,--gc-sections -lws2_32 -ladvapi32 -lcrypt32 -liphlpapi -lsetupapi
ls -l ipin.exe
