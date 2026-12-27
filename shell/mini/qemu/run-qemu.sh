#!/bin/sh
# QEMU bare-metal test of IPIN mini small (IPIN_SMALL, -Os/LTO/gc).
# thumb = STM32F405-class Cortex-M4 (netduinoplus2), riscv32 = virt.
# Loopback fake HQ in firmware; simulated light; NOT real hardware.
set -e
cd "$(dirname "$0")"
ZIG=${ZIG:-$HOME/workspace/tools/zig/zig-x86_64-linux-0.14.1/zig}
CORE="../../../core/ipin_core.c ../../../core/ipin_proto.c \
../../../core/ipin_cap.c ../../../core/fe.c ../../../core/ge.c \
../../../core/sc.c ../../../core/sha512.c ../../../core/verify.c \
../../../core/sign.c ../../../core/keypair.c \
../../../core/add_scalar.c ../../../core/key_exchange.c"
mkdir -p build
export TMPDIR="$PWD/build"
# shellcheck disable=SC2086
$ZIG cc -target thumb-freestanding -mcpu=cortex_m4 -Os -flto \
  -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -DIPIN_SMALL -I ../freestanding -ffreestanding -nostdlib \
  -Wl,-T,thumb.ld -o build/mini-thumb.elf \
  harness.c start_thumb.c ../ipin_mini.c ../freestanding/string.c $CORE
# shellcheck disable=SC2086
$ZIG cc -target riscv32-freestanding -mcpu=generic_rv32+m+a+c+zicsr \
  -Os -flto -ffunction-sections -fdata-sections -Wl,--gc-sections \
  -DIPIN_SMALL -I ../freestanding -ffreestanding -nostdlib \
  -Wl,-T,riscv32.ld -Wl,-e,_start_c -Wl,-u,_start_c -o build/mini-riscv32.elf \
  harness.c start_riscv32.c ../ipin_mini.c ../freestanding/string.c $CORE
echo "== sizes (text+data=flash image, bss=RAM excl. stack)"
size build/mini-thumb.elf build/mini-riscv32.elf
echo "== QEMU thumb STM32F405-class (netduinoplus2, Cortex-M4)"
timeout 120 qemu-system-arm -machine netduinoplus2 \
  -kernel build/mini-thumb.elf -nographic -monitor none \
  -semihosting-config enable=on,target=native -icount shift=0,sleep=off
echo "thumb exit=$?"
echo "== QEMU riscv32 virt"
timeout 30 qemu-system-riscv32 -machine virt -bios none \
  -kernel build/mini-riscv32.elf -nographic -monitor none \
  -icount shift=0,sleep=off
echo "riscv32 exit=$?"

