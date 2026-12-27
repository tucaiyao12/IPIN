/* No-device harness: same mini core logic for ESP32-C3 QEMU / iOS / host.
   Host build: -DHOST_MAIN prints result. Bare build: _start sets result. */
#include "../mini/ipin_mini.h"
#include <string.h>
static unsigned char seed_[32];
static int have_;
static int load_seed(void *c, unsigned char s[32]) {
  (void)c; if (!have_) return 0; memcpy(s, seed_, 32); return 1;
}
static int save_seed(void *c, const unsigned char s[32]) {
  (void)c; memcpy(seed_, s, 32); have_ = 1; return 1;
}
static void fill_random(void *c, unsigned char *b, size_t n) {
  (void)c; for (size_t i = 0; i < n; i++) b[i] = (unsigned char)(i * 37 + 11);
}
static int no_connect(void *c, const char *h, int p) {
  (void)c; (void)h; (void)p; return 0;
}
static int no_send(void *c, const unsigned char *b, size_t n) {
  (void)c; (void)b; (void)n; return 0;
}
static int no_recv(void *c, unsigned char *b, size_t n) {
  (void)c; (void)b; (void)n; return 0;
}
static void no_close(void *c) { (void)c; }
static void no_sleep(void *c, int ms) { (void)c; (void)ms; }
volatile int ipin_harness_result;
static ipin_frame fr_;
static void harness_run(void) {
  static ipin_mini m;
  ipin_mini_platform pf = {0, load_seed, save_seed, fill_random, no_connect,
                           no_send, no_recv, no_close, no_sleep, 0};
  int ok = ipin_mini_init(&m, &pf, "no-device-sim");
  unsigned char frame[512];
  const char *msg = "hello-no-device";
  int fl = (int)ipin_pack(&m.me, IPIN_MSG_REPORT,
                          (const unsigned char *)msg, 15, frame, sizeof frame);
  ok = ok && fl > 0 && ipin_unpack(frame, (size_t)fl, &fr_) == 1;
  frame[fl - 1] ^= 1;
  ok = ok && ipin_unpack(frame, (size_t)fl, &fr_) == 0;
  ipin_harness_result = ok ? 42 : 7;
}
#ifdef HOST_MAIN
#include <stdio.h>
int main(void) {
  harness_run();
  printf("harness result=%d\n", ipin_harness_result);
  return ipin_harness_result == 42 ? 0 : 1;
}
#else
void _start(void) {
  harness_run();
  for (;;) {}
}
#endif
