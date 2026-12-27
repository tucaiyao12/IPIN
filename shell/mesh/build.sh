#!/bin/sh
# Size-first (2026-12-26 optimize): clang+lld LTO/ICF when available
# (measured 104968 -> 88192B), else gcc LTO.
set -e
cd "$(dirname "$0")"
CORE="../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_cap.c ../../core/ipin_join.c \
  ../../core/fe.c ../../core/ge.c ../../core/sc.c ../../core/sha512.c \
  ../../core/verify.c ../../core/sign.c ../../core/keypair.c \
  ../../core/add_scalar.c ../../core/key_exchange.c"
BASE="-Oz -ffunction-sections -fdata-sections -fno-unwind-tables \
  -fno-asynchronous-unwind-tables -fno-ident -fvisibility=hidden \
  -fmerge-all-constants -pthread -Wl,--gc-sections -Wl,--build-id=none"
# shellcheck disable=SC2086
if command -v clang >/dev/null && command -v ld.lld >/dev/null; then
  clang $BASE -flto -fno-plt -fuse-ld=lld -Wl,--icf=all \
    -Wl,--hash-style=sysv -Wl,-O2 -Wall -o ipin-mesh ipin_mesh.c $CORE
else
  gcc $BASE -flto -fno-plt -Wl,--hash-style=sysv -Wall -o ipin-mesh ipin_mesh.c $CORE
fi
strip -R .comment -R .note.ABI-tag -R .note.gnu.property ipin-mesh
ls -l ipin-mesh
