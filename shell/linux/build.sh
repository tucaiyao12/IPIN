#!/bin/sh
# Build single-file ipin (Linux shell + native core, no third-party deps).
# Size-first (2026-12-26 optimize): clang+lld LTO/ICF when available
# (measured 146096 -> 137224B), else gcc LTO. -z norelro rejected
# (only -200B, weakens RELRO).
set -e
cd "$(dirname "$0")"
CORE="../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_keys.c \
  ../../core/ipin_store.c ../../core/ipin_index.c ../../core/ipin_cap.c ../../core/ipin_join.c \
  ../../shell/common/ipin_classify.c ../../shell/common/ipin_backup.c \
  ../../core/fe.c ../../core/ge.c ../../core/sc.c ../../core/sha512.c \
  ../../core/verify.c ../../core/sign.c ../../core/keypair.c \
  ../../core/add_scalar.c ../../core/key_exchange.c"
BASE="-Oz -ffunction-sections -fdata-sections -fno-unwind-tables \
  -fno-asynchronous-unwind-tables -fno-ident -fvisibility=hidden \
  -fmerge-all-constants -pthread -Wl,--gc-sections -Wl,--build-id=none"
# shellcheck disable=SC2086
if command -v clang >/dev/null && command -v ld.lld >/dev/null; then
  clang $BASE -flto -fno-plt -fuse-ld=lld -Wl,--icf=all \
    -Wl,--hash-style=sysv -Wl,-O2 -Wall -o ipin ipin.c $CORE
else
  gcc $BASE -flto -fno-plt -Wl,--hash-style=sysv -Wall -o ipin ipin.c $CORE
fi
strip -R .comment -R .note.ABI-tag -R .note.gnu.property ipin
ls -l ipin
