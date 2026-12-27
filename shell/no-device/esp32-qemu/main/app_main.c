/* ESP32 QEMU entry: identity/frame self-test first (no Wi-Fi in QEMU),
   then the ESP32 mini task would need real Wi-Fi on hardware.
   QEMU does not emulate Wi-Fi/Bluetooth, so network report stays
   UNVERIFIED here; this proves boot + core logic on emulated SoC. */
#include <stdio.h>
#include "ipin_mini.h"
#include "esp_random.h"
#include "nvs_flash.h"

void ipin_mini_esp32_task(void *arg);

static int load_seed(void *c, unsigned char s[32]) { (void)c; (void)s; return 0; }
static int save_seed(void *c, const unsigned char s[32]) {
  (void)c; (void)s; return 1;
}
static void fill_random(void *c, unsigned char *b, size_t n) {
  (void)c; esp_fill_random(b, n);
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

void app_main(void) {
  esp_err_t err = nvs_flash_init();
  printf("ipin qemu nvs=%d\n", (int)err);
  static ipin_mini m;
  ipin_mini_platform pf = {0, load_seed, save_seed, fill_random, no_connect,
                           no_send, no_recv, no_close, no_sleep, 0};
  int ok = ipin_mini_init(&m, &pf, "esp32-qemu");
  unsigned char frame[512];
  const char *msg = "hello-esp32-qemu";
  int fl = (int)ipin_pack(&m.me, IPIN_MSG_REPORT,
                          (const unsigned char *)msg, 16, frame, sizeof frame);
  ipin_frame fr;
  ok = ok && fl > 0 && ipin_unpack(frame, (size_t)fl, &fr) == 1;
  frame[fl - 1] ^= 1;
  ok = ok && ipin_unpack(frame, (size_t)fl, &fr) == 0;
  printf("IPIN_QEMU_SELFTEST %s id=%s frame=%d\n", ok ? "PASS" : "FAIL",
         m.me.id, fl);
  /* Real hardware path (Wi-Fi + HQ report) is example_esp32.c task;
     not started in QEMU because Wi-Fi is not emulated. */
}
