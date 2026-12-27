#!/bin/sh
# IPIN WASM sandbox build (PARTIAL). No Emscripten needed:
# clang --target=wasm32 -nostdlib + wasm-ld, core is pure computation.
set -e
cd "$(dirname "$0")"
CORE="../../core/ipin_core.c ../../core/ipin_proto.c ../../core/ipin_keys.c \
../../core/ipin_store.c ../../core/ipin_index.c ../common/ipin_classify.c \
../../core/fe.c ../../core/ge.c ../../core/sc.c ../../core/sha512.c \
../../core/verify.c ../../core/sign.c ../../core/keypair.c \
../../core/add_scalar.c ../../core/key_exchange.c"
# shellcheck disable=SC2086
clang --target=wasm32 -nostdlib -Oz -fno-builtin -fvisibility=hidden \
  -ffunction-sections -fdata-sections \
  -I include -I ../../core \
  -Wl,--no-entry -Wl,--gc-sections -Wl,--strip-all \
  -Wl,--export=in_ptr -Wl,--export=out_ptr \
  -Wl,--export=in_cap -Wl,--export=out_cap \
  -Wl,--export=identity_new -Wl,--export=pack_frame \
  -Wl,--export=unpack_frame -Wl,--export=classify \
  -Wl,--export=sim_reset -Wl,--export=sim_register \
  -Wl,--export=sim_report -Wl,--export=sim_heartbeat \
  -Wl,--export=sim_search -Wl,--export=sim_stats \
  -o ipin.wasm ipin_wasm.c $CORE
ls -l ipin.wasm
