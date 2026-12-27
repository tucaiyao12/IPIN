/* ESP32 example of the SAME generic mini core (one target among many).
   ESP-IDF: put ipin_mini.c + ../../core/{ipin_core,ipin_proto,fe,ge,sc,
   sha512,verify,sign,keypair,add_scalar,key_exchange}.c in your component,
   call ipin_mini_esp32_task() after Wi-Fi is connected.
   Status: compile-verified only via zig riscv32-freestanding for the mini
   core; this ESP-IDF glue is UNVERIFIED (no esp-idf / no hardware here). */
#ifdef ESP_PLATFORM
#include "ipin_mini.h"
#include "esp_random.h"
#include "nvs_flash.h"
#include "nvs.h"
#include "lwip/sockets.h"
#include "freertos/FreeRTOS.h"
#include "freertos/task.h"
#include <string.h>
#include <time.h>

static int s_sock = -1;
static int load_seed(void *c, unsigned char s[32]) {
  nvs_handle_t h; size_t n = 32; (void)c;
  if (nvs_open("ipin", NVS_READONLY, &h) != ESP_OK) return 0;
  esp_err_t e = nvs_get_blob(h, "seed", s, &n);
  nvs_close(h);
  return e == ESP_OK && n == 32;
}
static int save_seed(void *c, const unsigned char s[32]) {
  nvs_handle_t h; (void)c;
  if (nvs_open("ipin", NVS_READWRITE, &h) != ESP_OK) return 0;
  esp_err_t e = nvs_set_blob(h, "seed", s, 32);
  if (e == ESP_OK) e = nvs_commit(h);
  nvs_close(h);
  return e == ESP_OK;
}
static void fill_random(void *c, unsigned char *b, size_t n) {
  (void)c; esp_fill_random(b, n);
}
static int connect_hq(void *c, const char *host, int port) {
  struct sockaddr_in a; (void)c;
  s_sock = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
  memset(&a, 0, sizeof a); a.sin_family = AF_INET; a.sin_port = htons(port);
  inet_pton(AF_INET, host, &a.sin_addr);
  return connect(s_sock, (struct sockaddr *)&a, sizeof a) == 0;
}
static int send_all(void *c, const unsigned char *b, size_t n) {
  (void)c; while (n) { int w = send(s_sock, b, n, 0); if (w <= 0) return 0; b += w; n -= w; }
  return 1;
}
static int recv_all(void *c, unsigned char *b, size_t n) {
  (void)c; while (n) { int r = recv(s_sock, b, n, 0); if (r <= 0) return 0; b += r; n -= r; }
  return 1;
}
static void close_hq(void *c) { (void)c; if (s_sock >= 0) close(s_sock); s_sock = -1; }
static void sleep_ms(void *c, int ms) { (void)c; vTaskDelay(pdMS_TO_TICKS(ms)); }
static void mlog(void *c, const char *s) { (void)c; printf("mini: %s\n", s); }
static long now_unix(void *c) { (void)c; return (long)time(0); } /* needs SNTP sync for L3 proof */
static int wait_readable(void *c, int timeout_ms) {
  fd_set rf; struct timeval tv; (void)c;
  if (s_sock < 0) return -1;
  FD_ZERO(&rf); FD_SET(s_sock, &rf);
  tv.tv_sec = timeout_ms / 1000; tv.tv_usec = (timeout_ms % 1000) * 1000;
  int r = select(s_sock + 1, &rf, 0, 0, &tv);
  return r > 0 ? 1 : (r == 0 ? 0 : -1);
}
static int light_on_ = 0; /* TODO: map to a real GPIO relay/LED */
static int cap_exec(void *c, const char *cap, const char *args,
                    char *out, size_t outcap) {
  (void)c;
  if (!strcmp(cap, "status")) {
    snprintf(out, outcap, "esp32 mini light.sim=%s (simulated)",
             light_on_ ? "on" : "off");
    return 1;
  }
  if (!strcmp(cap, "light.sim")) {
    if (!strcmp(args, "on")) light_on_ = 1;
    else if (!strcmp(args, "off")) light_on_ = 0;
    else if (!strcmp(args, "toggle")) light_on_ = !light_on_;
    else if (strcmp(args, "status")) return 0;
    snprintf(out, outcap, "light.sim=%s (simulated)",
             light_on_ ? "on" : "off");
    return 1;
  }
  return 0;
}

void ipin_mini_esp32_task(void *arg) {
  static ipin_mini m;
  ipin_mini_platform pf = {0, load_seed, save_seed, fill_random, connect_hq,
                           send_all, recv_all, close_hq, sleep_ms, mlog,
                           now_unix, wait_readable, cap_exec, 0};
  (void)arg;
  if (ipin_mini_init(&m, &pf, "esp32-mini")) {
    ipin_mini_add_cap(&m, "status", 2, "esp32 mini status");
    ipin_mini_add_cap(&m, "light.sim", 3, "simulated light on off toggle");
    /* TODO: ipin_mini_set_owner(&m, "<owner ipin1 id>");
             ipin_mini_set_l3_enabled(&m, "light.sim", 1); */
    for (;;) { /* reconnect forever, heartbeat 30s */
      ipin_mini_run(&m, "hq.example.com" /* TODO: your HQ host */, 8093,
                    "device\tesp32 mini node\nnote\tgeneric mini core on esp32\n",
                    -1, 30000);
      vTaskDelay(pdMS_TO_TICKS(10000));
    }
  }
  vTaskDelete(NULL);
}
#endif /* ESP_PLATFORM */
