/* STM32F405-class (Cortex-M4) startup for QEMU netduinoplus2.
 * Flash 0x08000000, RAM 0x20000000 (128K). USART1 TX polled.
 * Exit via ARM semihosting SYS_EXIT_EXTENDED. */
#include <stddef.h>
extern char _sidata[], _sdata[], _edata[], _sbss[], _ebss[];
extern char _stack_bottom[], _stack_top[];
int main(void);

static volatile unsigned *const USART1_SR = (unsigned *)0x40011000;
static volatile unsigned *const USART1_DR = (unsigned *)0x40011004;
static volatile unsigned *const DEMCR = (unsigned *)0xE000EDFC;
static volatile unsigned *const DWT_CTRL = (unsigned *)0xE0001000;
static volatile unsigned *const DWT_CYCCNT = (unsigned *)0xE0001004;
static volatile unsigned *const SYST_CTRL = (unsigned *)0xE000E010;
static volatile unsigned *const SYST_LOAD = (unsigned *)0xE000E014;
static volatile unsigned *const SYST_VAL = (unsigned *)0xE000E018;

void plat_putc(char c) {
  if (c == '\n') plat_putc('\r');
  while (!(*USART1_SR & 0x80)) { } /* TXE */
  *USART1_DR = (unsigned char)c;
}
void plat_exit(int code) {
  static unsigned block[2];
  block[0] = 0x20026; /* ADP_Stopped_ApplicationExit */
  block[1] = (unsigned)code;
  __asm volatile("mov r0, #0x20\n mov r1, %0\n bkpt 0xAB"
                 :: "r"(block) : "r0", "r1", "memory");
  for (;;) { }
}
static int dwt_ok;
static unsigned long syst_acc;
static unsigned syst_last;
unsigned long long plat_cycles(void) {
  if (dwt_ok) return *DWT_CYCCNT;
  { unsigned v = *SYST_VAL & 0xFFFFFF;
    if (v > syst_last) syst_acc += 0x1000000UL;
    syst_last = v;
    return syst_acc + (0xFFFFFF - v);
  }
}
void Reset_Handler(void) {
  char *s = _sidata, *d = _sdata;
  while (d < _edata) *d++ = *s++;
  for (d = _sbss; d < _ebss; d++) *d = 0;
  for (d = _stack_bottom; d < _stack_top - 512; d++) *d = (char)0xA5;
  *DEMCR |= (1u << 24);            /* TRCENA */
  *DWT_CYCCNT = 0;
  *DWT_CTRL |= 1u;                 /* CYCCNTENA */
  { volatile int i; for (i = 0; i < 1000; i++) { } }
  dwt_ok = *DWT_CYCCNT != 0;
  *SYST_LOAD = 0xFFFFFF;
  *SYST_VAL = 0;
  *SYST_CTRL = 0x5;                /* enable, processor clock, no irq */
  syst_last = 0xFFFFFF;
  main();
  plat_exit(2);
}
__attribute__((section(".isr_vector"), used))
static const void *const vectors[] = {
  _stack_top, Reset_Handler,
};
