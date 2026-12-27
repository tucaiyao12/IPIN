/* riscv32 bare-metal startup for QEMU virt (ESP32-C3-class ISA,
 * not an ESP32 model: no ESP peripherals/WiFi). RAM 0x80000000,
 * NS16550 UART 0x10000000, SiFive test exit 0x00100000. */
#include <stddef.h>
extern char _sidata[], _sdata[], _edata[], _sbss[], _ebss[];
extern char _stack_bottom[], _stack_top[];
int main(void);

static volatile unsigned char *const UART = (unsigned char *)0x10000000;
void plat_putc(char c) {
  while (!(UART[5] & 0x20)) { } /* LSR THRE */
  UART[0] = (unsigned char)c;
}
void plat_exit(int code) {
  volatile unsigned *test = (unsigned *)0x00100000;
  *test = code ? (0x3333u | ((unsigned)code << 16)) : 0x5555u;
  for (;;) { }
}
unsigned long long plat_cycles(void) {
  unsigned lo, hi, hi2;
  __asm volatile("rdcycleh %0" : "=r"(hi));
  __asm volatile("rdcycle %0" : "=r"(lo));
  __asm volatile("rdcycleh %0" : "=r"(hi2));
  if (hi != hi2) { hi = hi2; __asm volatile("rdcycle %0" : "=r"(lo)); }
  return ((unsigned long long)hi << 32) | lo;
}
__attribute__((used)) void _run_all(void) {
  char *s = _sidata, *d = _sdata;
  while (d < _edata) *d++ = *s++;
  for (d = _sbss; d < _ebss; d++) *d = 0;
  for (d = _stack_bottom; d < _stack_top - 512; d++) *d = (char)0xA5;
  main();
  plat_exit(2);
}
/* entry: reset sp first (never returns), LTO gc drops a plain _start */
__attribute__((used, naked, section(".text._start"))) void _start_c(void) {
  __asm volatile(".option push\n .option norelax\n la gp, __global_pointer$\n .option pop\n la sp, _stack_top\n call _run_all\n 1: j 1b\n");
}
