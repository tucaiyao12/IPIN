/* IPIN mini on real FIT IoT-LAB M3, bridged via A8 serial to
 * production HQ. pf_send prints "F<hex>\n" on UART; A8 bridge
 * forwards bytes over TCP to HQ and writes replies back as
 * "R<hex>\n" lines which pf_recv consumes. Other printf lines
 * are logs the bridge ignores. PARTIAL: fixed test seed. */
#include <stdio.h>
#include <string.h>
#include "xtimer.h"
#include "led.h"
#include "periph/uart.h"
#include "ipin_mini.h"

static ipin_mini mini;
static int light_on;
static unsigned char rxbuf[4096];
static size_t rx_len, rx_pos;
/* UART RX ring (stdio getchar does not deliver RX on this board) */
static volatile unsigned char uring[2048];
static volatile unsigned uhead, utail;
static void uart_rx_cb(void *arg, uint8_t data) {
  unsigned next = (uhead + 1) % sizeof uring;
  (void)arg;
  if (next != utail) { uring[uhead] = data; uhead = next; }
}
static int uart_getchar(void) {
  int c;
  if (utail == uhead) return EOF;
  c = uring[utail];
  utail = (utail + 1) % sizeof uring;
  return c;
}

static int hexv(int c) {
  if (c >= '0' && c <= '9') return c - '0';
  if (c >= 'a' && c <= 'f') return c - 'a' + 10;
  if (c >= 'A' && c <= 'F') return c - 'A' + 10;
  return -1;
}
static int pf_send(void *ctx, const unsigned char *buf, size_t n) {
  size_t i; (void)ctx;
  putchar('F');
  for (i = 0; i < n; i++) printf("%02x", buf[i]);
  putchar('\n');
  fflush(stdout);
  return 1;
}
static int pf_recv(void *ctx, unsigned char *buf, size_t n) {
  (void)ctx;
  while (rx_len - rx_pos < n) {
    int c, hi = -1, in_reply = 0;
    /* compact */
    if (rx_pos) {
      memmove(rxbuf, rxbuf + rx_pos, rx_len - rx_pos);
      rx_len -= rx_pos; rx_pos = 0;
    }
    /* read one line; only R<hex> lines carry HQ bytes.
       RIOT stdio getchar is non-blocking (EOF = no data yet):
       poll up to ~60s for the line. */
    { int tries = 0;
    while (1) {
      c = uart_getchar();
      if (c == EOF) {
        if (++tries > 50000000) return 0;
        continue; /* busy poll: drain UART ring before overrun */
      }
      tries = 0;
      if (c == '\n') break;
      if (!in_reply) { if (c == 'R') in_reply = 1; continue; }
      { int v = hexv(c);
        if (v < 0) { in_reply = 0; hi = -1; continue; }
        if (hi < 0) hi = v;
        else {
          if (rx_len < sizeof rxbuf) rxbuf[rx_len++] = (unsigned char)(hi * 16 + v);
          hi = -1;
        }
      }
    }
    }
  }
  memcpy(buf, rxbuf + rx_pos, n); rx_pos += n;
  return 1;
}
static int pf_load_seed(void *ctx, unsigned char seed[32]) {
  int i; (void)ctx;
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0xA0 + i);
  return 1;
}
static int pf_save_seed(void *ctx, const unsigned char *seed) { (void)ctx; (void)seed; return 1; }
static void pf_random(void *ctx, unsigned char *buf, size_t n) {
  size_t i; (void)ctx;
  for (i = 0; i < n; i++) buf[i] = (unsigned char)(i * 37 + 11);
}
static int pf_connect(void *ctx, const char *h, int p) { (void)ctx; (void)h; (void)p; return 1; }
static void pf_close(void *ctx) { (void)ctx; }
static void pf_sleep(void *ctx, int ms) { (void)ctx; xtimer_usleep((uint32_t)ms * 1000); }
static void pf_log(void *ctx, const char *msg) { (void)ctx; printf("mini: %s\n", msg); fflush(stdout); }
static long pf_now(void *ctx) { (void)ctx; return 1767225600L; }
static int pf_exec(void *ctx, const char *cap, const char *args, char *out, size_t outcap) {
  (void)ctx;
  if (!strcmp(cap, "status")) {
    snprintf(out, outcap, "status ok fit-m3 light=%s", light_on ? "on" : "off");
    return 1;
  }
  if (!strcmp(cap, "light.sim")) {
    light_on = !strcmp(args, "on");
#ifdef LED0_ON
    if (light_on) LED0_ON; else LED0_OFF;
#endif
    snprintf(out, outcap, "light.sim=%s (board LED)", args);
    return 1;
  }
  snprintf(out, outcap, "unknown"); return 0;
}
static const ipin_mini_platform pf = {
  0, pf_load_seed, pf_save_seed, pf_random, pf_connect, pf_send,
  pf_recv, pf_close, pf_sleep, pf_log, pf_now, 0, pf_exec, 0
};

int main(void) {
  int run;
  xtimer_sleep(1);
  uart_init(UART_DEV(0), 500000, uart_rx_cb, 0);
  printf("\nIPIN mini REAL M3 via A8 bridge to production HQ\n");
  if (!ipin_mini_init(&mini, &pf, "fit-m3-node")) { printf("RESULT FAIL init\n"); return 0; }
  printf("mini_id=%s\n", mini.me.id); fflush(stdout);
  ipin_mini_add_cap(&mini, "status", 2, "s");
  ipin_mini_add_cap(&mini, "light.sim", 3, "l");
  run = ipin_mini_run(&mini, "bridge", 1,
    "fit-m3-real\tSTM32F103 Cortex-M3 FIT IoT-LAB exp466929 via A8 serial bridge, mini signed report\n"
    "fit-m3-chip\tSTM32F103 72MHz 64KB RAM mini 31KB text\n",
    -1, 3000);
  printf("RESULT run=%d mini_id=%s\n", run, mini.me.id);
  while (1) { xtimer_sleep(3); printf("IPIN-M3-BRIDGE alive run=%d\n", run); fflush(stdout); }
  return 0;
}
