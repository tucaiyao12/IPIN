/* IPIN mini on real FIT IoT-LAB M3 (STM32F103, Cortex-M3 72MHz).
 * Real ipin_mini.c + core (IPIN_SMALL) under RIOT, loopback fake HQ
 * in firmware (M3 has no WiFi/IP to public HQ; 802.15.4 bridge is
 * future work). Exercises register/report/declare/heartbeat and
 * capability permission paths; light.sim drives the board LED.
 * Serial console prints results and repeats a heartbeat line so a
 * reader attaching at any time sees the outcome. PARTIAL: no
 * network to production HQ, seeds are fixed test seeds. */
#include <stdio.h>
#include <string.h>
#include "xtimer.h"
#include "led.h"
#include "ipin_mini.h"

static ipin_identity hq_id, owner_id, caller_id, stranger_id;
static ipin_mini mini;
static unsigned char rxq[4096]; static size_t rx_len, rx_pos;
static int n_register, n_report, n_declare, n_heartbeat, n_cap_result;
static int exec_status, exec_light, light_on;
static char report_seen[128];
static char results[6][160]; static int n_results;
#define NOW_UNIX 1767225600L

static void enqueue(const ipin_identity *from, int type, const char *payload) {
  unsigned char buf[2048];
  size_t n = ipin_pack(from, type, (const unsigned char *)payload,
                       strlen(payload), buf, sizeof buf);
  if (n && rx_len + n <= sizeof rxq) { memcpy(rxq + rx_len, buf, n); rx_len += n; }
}
static void enqueue_ok(void) { enqueue(&hq_id, IPIN_MSG_RESULT, "ok"); }

static void enqueue_call(const ipin_identity *caller, const char *cid,
                         const char *cap, int confirm, const char *args,
                         int with_proof) {
  char payload[1200], proof[IPIN_CAP_PROOF_MAX];
  size_t o = 0; const char *parts[3]; int i;
  parts[0] = cid; parts[1] = mini.me.id; parts[2] = cap;
  for (i = 0; i < 3; i++) {
    size_t l = strlen(parts[i]);
    memcpy(payload + o, parts[i], l); o += l; payload[o++] = '\n';
  }
  payload[o++] = (char)('0' + confirm); payload[o++] = '\n';
  { size_t l = strlen(args); memcpy(payload + o, args, l); o += l; }
  payload[o] = 0;
  if (with_proof && ipin_cap_proof_sign(&owner_id, confirm, cid, mini.me.id,
                                        cap, caller->id, args, NOW_UNIX + 600,
                                        proof, sizeof proof)) {
    payload[o++] = '\n';
    { size_t l = strlen(proof); memcpy(payload + o, proof, l); o += l; }
    payload[o] = 0;
  }
  enqueue(caller, IPIN_MSG_CAP_CALL, payload);
}

static int pf_send(void *ctx, const unsigned char *buf, size_t n) {
  ipin_frame fr; (void)ctx;
  if (!ipin_unpack(buf, n, &fr)) { printf("HQ bad-sig frame\n"); return 0; }
  switch (fr.type) {
  case IPIN_MSG_REGISTER: n_register++; enqueue_ok(); break;
  case IPIN_MSG_REPORT: {
    size_t c = fr.plen < sizeof report_seen - 1 ? fr.plen : sizeof report_seen - 1;
    memcpy(report_seen, fr.payload, c); report_seen[c] = 0;
    n_report++; enqueue_ok(); break;
  }
  case IPIN_MSG_CAP_DECLARE:
    n_declare++;
    enqueue_call(&caller_id, "call0001", "status", 0, "", 0);
    enqueue_ok(); break;
  case IPIN_MSG_HEARTBEAT:
    n_heartbeat++;
    if (n_heartbeat == 1) {
      enqueue_call(&stranger_id, "call0002", "status", 0, "", 0);
      enqueue_call(&owner_id, "call0003", "light.sim", 1, "on", 0);
    } else if (n_heartbeat == 2) {
      enqueue_call(&owner_id, "call0004", "light.sim", 1, "on", 1);
      enqueue_call(&owner_id, "call0004", "light.sim", 1, "on", 1);
    }
    enqueue_ok(); break;
  case IPIN_MSG_CAP_RESULT: {
    size_t c = fr.plen < sizeof results[0] - 1 ? fr.plen : sizeof results[0] - 1;
    if (n_results < 6) { memcpy(results[n_results], fr.payload, c); results[n_results][c] = 0; n_results++; }
    n_cap_result++; break;
  }
  default: enqueue_ok(); break;
  }
  return 1;
}
static int pf_recv(void *ctx, unsigned char *buf, size_t n) {
  (void)ctx;
  if (rx_pos + n > rx_len) return 0;
  memcpy(buf, rxq + rx_pos, n); rx_pos += n; return 1;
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
static void pf_log(void *ctx, const char *msg) { (void)ctx; printf("mini: %s\n", msg); }
static long pf_now(void *ctx) { (void)ctx; return NOW_UNIX; }
static int pf_exec(void *ctx, const char *cap, const char *args, char *out, size_t outcap) {
  (void)ctx;
  if (!strcmp(cap, "status")) {
    exec_status++;
    snprintf(out, outcap, "status ok light=%s", light_on ? "on" : "off");
    return 1;
  }
  if (!strcmp(cap, "light.sim")) {
    exec_light++;
    light_on = !strcmp(args, "on");
#ifdef LED0_ON
    if (light_on) LED0_ON; else LED0_OFF;
#endif
    snprintf(out, outcap, "light.sim=%s (board LED)", args);
    return 1;
  }
  snprintf(out, outcap, "unknown"); return 0;
}
static int pf_approved(void *ctx, const char *id) {
  (void)ctx;
  return !strcmp(id, caller_id.id) || !strcmp(id, owner_id.id);
}
static const ipin_mini_platform pf = {
  0, pf_load_seed, pf_save_seed, pf_random, pf_connect, pf_send,
  pf_recv, pf_close, pf_sleep, pf_log, pf_now, 0, pf_exec, pf_approved
};
static int check(const char *name, int ok) {
  printf("%s %s\n", ok ? "PASS" : "FAIL", name); return ok ? 0 : 1;
}
static int result_has(int i, const char *sub) {
  return i < n_results && strstr(results[i], sub) != 0;
}

int main(void) {
  int fails = 0, i, run, beat = 0;
  unsigned char seed[32], sig[IPIN_SIG_LEN];
  uint32_t t0, t1;
  ipin_identity tmp;
  xtimer_sleep(1);
  printf("\nIPIN mini REAL M3 (FIT IoT-LAB iotlab-m3, RIOT, loopback fake HQ)\n");

  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0x10 + i);
  t0 = xtimer_now_usec(); ipin_identity_from_seed(seed, &tmp); t1 = xtimer_now_usec();
  printf("usec_keypair=%lu\n", (unsigned long)(t1 - t0));
  t0 = xtimer_now_usec();
  for (i = 0; i < 10; i++) ipin_sign(&tmp, (const unsigned char *)"ipin-m3-test", 12, sig);
  t1 = xtimer_now_usec();
  printf("usec_sign_avg=%lu\n", (unsigned long)((t1 - t0) / 10));
  t0 = xtimer_now_usec();
  for (i = 0; i < 10; i++)
    if (!ipin_verify_id(tmp.id, (const unsigned char *)"ipin-m3-test", 12, sig)) fails++;
  t1 = xtimer_now_usec();
  printf("usec_verify_avg=%lu\n", (unsigned long)((t1 - t0) / 10));
  fails += check("sign_verify", fails == 0);

  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0x40 + i);
  ipin_identity_from_seed(seed, &hq_id);
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0x60 + i);
  ipin_identity_from_seed(seed, &owner_id);
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0x80 + i);
  ipin_identity_from_seed(seed, &caller_id);
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0xC0 + i);
  ipin_identity_from_seed(seed, &stranger_id);

  fails += check("mini_init", ipin_mini_init(&mini, &pf, "fit-m3-node"));
  printf("mini_id=%s\n", mini.me.id);
  fails += check("add_cap_status", ipin_mini_add_cap(&mini, "status", 2, "s"));
  fails += check("add_cap_light", ipin_mini_add_cap(&mini, "light.sim", 3, "l"));
  ipin_mini_set_owner(&mini, owner_id.id);
  fails += check("l3_enable", ipin_mini_set_l3_enabled(&mini, "light.sim", 1));

  t0 = xtimer_now_usec();
  run = ipin_mini_run(&mini, "loopback", 1, "temp\t21.5\nboard\tfit-m3\n", 2, 10);
  t1 = xtimer_now_usec();
  printf("usec_mini_run=%lu heartbeats=%d\n", (unsigned long)(t1 - t0), run);
  fails += check("run_heartbeats", run == 2);
  fails += check("register", n_register == 1);
  fails += check("report", n_report == 1 && strstr(report_seen, "temp\t21.5") != 0);
  fails += check("declare", n_declare == 1);
  printf("cap_results=%d\n", n_cap_result);
  for (i = 0; i < n_results; i++) {
    const char *p = results[i]; int nl = 0;
    printf("result%d=", i);
    while (*p && nl < 2) {
      if (*p == '\n') { nl++; if (nl == 2) break; putchar('/'); p++; }
      else putchar(*p++);
    }
    putchar('\n');
  }
  fails += check("l2_status_ok", result_has(0, "call0001\nok"));
  fails += check("stranger_refused", result_has(1, "call0002\nerror"));
  fails += check("l3_no_proof_refused", result_has(2, "call0003\nerror"));
  fails += check("l3_owner_proof_ok", result_has(3, "call0004\nok"));
  fails += check("replay_refused", result_has(4, "call0004\nerror"));
  fails += check("exec_counts", exec_status == 1 && exec_light == 1 && light_on == 1);
  printf("sizeof_ipin_mini=%lu\n", (unsigned long)sizeof(ipin_mini));
  printf(fails ? "RESULT FAIL\n" : "RESULT ALL PASS\n");
  while (1) {
    xtimer_sleep(3);
    printf("IPIN-M3 alive beat=%d result=%s mini_id=%s light=%s\n",
           ++beat, fails ? "FAIL" : "ALL PASS", mini.me.id, light_on ? "on" : "off");
  }
  return 0;
}
