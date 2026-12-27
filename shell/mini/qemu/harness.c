/* QEMU bare-metal harness for IPIN mini (IPIN_SMALL).
 * Runs the real ipin_mini.c + core on an emulated low-end MCU
 * (thumb/STM32-class or riscv32) against an in-firmware loopback
 * fake HQ: the transport callbacks hand signed frames to a small
 * HQ state machine in the same image, which verifies signatures
 * with ipin_unpack and forwards CAP_CALLs (approved caller,
 * stranger, owner without proof, owner with proof, replay).
 * This exercises mini's real register/report/declare/heartbeat/
 * cap-serve code paths on the emulated CPU. It is NOT a network
 * or real-hardware test: no NIC/UART-to-HQ, no GPIO, simulated
 * light only. QEMU timing is not cycle-accurate; cycle counts
 * are emulated-counter readings, labelled as such. */
#include "../ipin_mini.h"
#include <string.h>
#include <stdarg.h>

extern void plat_putc(char c);
extern void plat_exit(int code);
extern unsigned long long plat_cycles(void);
extern char _stack_bottom[], _stack_top[];

static void puts_(const char *s) { while (*s) plat_putc(*s++); }
static void putu(unsigned long v) {
  char b[20]; int i = 0;
  if (!v) { plat_putc('0'); return; }
  while (v) { b[i++] = (char)('0' + v % 10); v /= 10; }
  while (i) plat_putc(b[--i]);
}
static void putkv(const char *k, unsigned long v) {
  puts_(k); plat_putc('='); putu(v); plat_putc('\n');
}

/* minimal snprintf/strtol: platform libc on real targets
 * (newlib-nano/ESP-IDF); here only %s %d %ld %% are used */
int snprintf(char *s, size_t n, const char *f, ...) {
  va_list ap; size_t o = 0;
  va_start(ap, f);
  while (*f) {
    if (*f != '%') { if (o + 1 < n) s[o] = *f; o++; f++; continue; }
    f++;
    if (*f == '%') { if (o + 1 < n) s[o] = '%'; o++; f++; continue; }
    if (*f == 's') {
      const char *v = va_arg(ap, const char *);
      while (*v) { if (o + 1 < n) s[o] = *v; o++; v++; }
      f++; continue;
    }
    { long v; int neg = 0; char b[20]; int i = 0;
      if (*f == 'l') f++;
      if (*f == 'd' || *f == 'i') v = va_arg(ap, long);
      else { va_end(ap); if (n) s[o < n ? o : n - 1] = 0; return (int)o; }
      f++;
      if (v < 0) { neg = 1; v = -v; }
      if (!v) b[i++] = '0';
      while (v) { b[i++] = (char)('0' + v % 10); v /= 10; }
      if (neg) { if (o + 1 < n) s[o] = '-'; o++; }
      while (i) { if (o + 1 < n) s[o] = b[--i]; o++; }
    }
  }
  va_end(ap);
  if (n) s[o < n ? o : n - 1] = 0;
  return (int)o;
}
long strtol(const char *s, char **e, int base) {
  long v = 0; int neg = 0; (void)base;
  while (*s == ' ') s++;
  if (*s == '-') { neg = 1; s++; }
  if (!(*s >= '0' && *s <= '9')) { if (e) *e = (char *)s; return 0; }
  while (*s >= '0' && *s <= '9') v = v * 10 + (*s++ - '0');
  if (e) *e = (char *)s;
  return neg ? -v : v;
}

/* ---- loopback fake HQ ---- */
static ipin_identity hq_id, owner_id, caller_id, stranger_id;
static ipin_mini mini;
static unsigned char rxq[8192]; static size_t rx_len, rx_pos;
static int n_register, n_report, n_declare, n_heartbeat, n_cap_result;
static int exec_status, exec_light, light_on;
static char report_seen[128];
static char results[6][160]; static int n_results;
#define NOW_UNIX 1767225600L /* 2026-01-01 */

static void enqueue(const ipin_identity *from, int type,
                    const char *payload) {
  unsigned char buf[2048];
  size_t n = ipin_pack(from, type, (const unsigned char *)payload,
                       strlen(payload), buf, sizeof buf);
  if (n && rx_len + n <= sizeof rxq) {
    memcpy(rxq + rx_len, buf, n); rx_len += n;
  }
}
static void enqueue_result_ok(void) { enqueue(&hq_id, IPIN_MSG_RESULT, "ok"); }

static void enqueue_call(const ipin_identity *caller, const char *cid,
                         const char *cap, int confirm, const char *args,
                         int with_proof) {
  char payload[1200], proof[IPIN_CAP_PROOF_MAX];
  size_t o = 0;
  /* CAP_CALL payload: cid\ntarget\ncap\nconfirm\nargs[\nproof] */
  const char *parts[4];
  int i;
  parts[0] = cid; parts[1] = mini.me.id; parts[2] = cap;
  for (i = 0; i < 3; i++) {
    size_t l = strlen(parts[i]);
    memcpy(payload + o, parts[i], l); o += l; payload[o++] = '\n';
  }
  payload[o++] = (char)('0' + confirm); payload[o++] = '\n';
  { size_t l = strlen(args); memcpy(payload + o, args, l); o += l; }
  payload[o] = 0;
  if (with_proof) {
    if (ipin_cap_proof_sign(&owner_id, confirm, cid, mini.me.id, cap,
                            caller->id, args, NOW_UNIX + 600,
                            proof, sizeof proof)) {
      payload[o++] = '\n';
      { size_t l = strlen(proof); memcpy(payload + o, proof, l); o += l; }
      payload[o] = 0;
    }
  }
  enqueue(caller, IPIN_MSG_CAP_CALL, payload);
}

/* mini -> HQ direction */
static int pf_send(void *ctx, const unsigned char *buf, size_t n) {
  ipin_frame fr; (void)ctx;
  if (!ipin_unpack(buf, n, &fr)) { puts_("HQ bad-sig frame\n"); return 0; }
  switch (fr.type) {
  case IPIN_MSG_REGISTER: n_register++; enqueue_result_ok(); break;
  case IPIN_MSG_REPORT: {
    size_t c = fr.plen < sizeof report_seen - 1
             ? fr.plen : sizeof report_seen - 1;
    memcpy(report_seen, fr.payload, c); report_seen[c] = 0;
    n_report++; enqueue_result_ok(); break;
  }
  case IPIN_MSG_CAP_DECLARE:
    n_declare++;
    /* approved caller, level-2 status, before declare RESULT */
    enqueue_call(&caller_id, "call0001", "status", 0, "", 0);
    enqueue_result_ok(); break;
  case IPIN_MSG_HEARTBEAT:
    n_heartbeat++;
    if (n_heartbeat == 1) {
      enqueue_call(&stranger_id, "call0002", "status", 0, "", 0);
      enqueue_call(&owner_id, "call0003", "light.sim", 1, "on", 0);
    } else if (n_heartbeat == 2) {
      enqueue_call(&owner_id, "call0004", "light.sim", 1, "on", 1);
      enqueue_call(&owner_id, "call0004", "light.sim", 1, "on", 1);
    }
    enqueue_result_ok(); break;
  case IPIN_MSG_CAP_RESULT: {
    size_t c = fr.plen < sizeof results[0] - 1
             ? fr.plen : sizeof results[0] - 1;
    if (n_results < 6) {
      memcpy(results[n_results], fr.payload, c);
      results[n_results][c] = 0; n_results++;
    }
    n_cap_result++; break;
  }
  default: enqueue_result_ok(); break;
  }
  return 1;
}
static int pf_recv(void *ctx, unsigned char *buf, size_t n) {
  (void)ctx;
  if (rx_pos + n > rx_len) return 0;
  memcpy(buf, rxq + rx_pos, n); rx_pos += n;
  return 1;
}
static int pf_load_seed(void *ctx, unsigned char seed[32]) {
  int i; (void)ctx;
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0xA0 + i);
  return 1;
}
static int pf_save_seed(void *ctx, const unsigned char seed[32]) {
  (void)ctx; (void)seed; return 1;
}
static void pf_random(void *ctx, unsigned char *buf, size_t n) {
  size_t i; (void)ctx;
  for (i = 0; i < n; i++) buf[i] = (unsigned char)(i * 37 + 11);
}
static int pf_connect(void *ctx, const char *h, int p) {
  (void)ctx; (void)h; (void)p; return 1;
}
static void pf_close(void *ctx) { (void)ctx; }
static void pf_sleep(void *ctx, int ms) { (void)ctx; (void)ms; }
static void pf_log(void *ctx, const char *msg) {
  (void)ctx; puts_("mini: "); puts_(msg); plat_putc('\n');
}
static long pf_now(void *ctx) { (void)ctx; return NOW_UNIX; }
static int pf_exec(void *ctx, const char *cap, const char *args,
                   char *out, size_t outcap) {
  (void)ctx;
  if (!strcmp(cap, "status")) {
    exec_status++;
    snprintf(out, outcap, "status ok light=%s", light_on ? "on" : "off");
    return 1;
  }
  if (!strcmp(cap, "light.sim")) {
    exec_light++;
    light_on = !strcmp(args, "on");
    snprintf(out, outcap, "light.sim=%s (simulated)", args);
    return 1;
  }
  snprintf(out, outcap, "unknown");
  return 0;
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
  puts_(ok ? "PASS " : "FAIL "); puts_(name); plat_putc('\n');
  return ok ? 0 : 1;
}
static int result_has(int i, const char *sub) {
  return i < n_results && strstr(results[i], sub) != 0;
}

int main(void) {
  int fails = 0, i, run;
  unsigned char seed[32], sig[IPIN_SIG_LEN];
  unsigned long long t0, t1;
  ipin_identity tmp;

  puts_("IPIN mini QEMU harness (loopback fake HQ, simulated light)\n");

  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0x10 + i);
  t0 = plat_cycles();
  ipin_identity_from_seed(seed, &tmp);
  t1 = plat_cycles();
  putkv("cycles_keypair", (unsigned long)(t1 - t0));

  t0 = plat_cycles();
  for (i = 0; i < 10; i++)
    ipin_sign(&tmp, (const unsigned char *)"ipin-qemu-test", 14, sig);
  t1 = plat_cycles();
  putkv("cycles_sign_x10", (unsigned long)(t1 - t0));
  putkv("cycles_sign_avg", (unsigned long)((t1 - t0) / 10));

  t0 = plat_cycles();
  for (i = 0; i < 10; i++)
    if (!ipin_verify_id(tmp.id, (const unsigned char *)"ipin-qemu-test",
                        14, sig)) fails++;
  t1 = plat_cycles();
  putkv("cycles_verify_x10", (unsigned long)(t1 - t0));
  putkv("cycles_verify_avg", (unsigned long)((t1 - t0) / 10));
  fails += check("sign_verify", fails == 0);

  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0x40 + i);
  ipin_identity_from_seed(seed, &hq_id);
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0x60 + i);
  ipin_identity_from_seed(seed, &owner_id);
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0x80 + i);
  ipin_identity_from_seed(seed, &caller_id);
  for (i = 0; i < 32; i++) seed[i] = (unsigned char)(0xC0 + i);
  ipin_identity_from_seed(seed, &stranger_id);

  fails += check("mini_init", ipin_mini_init(&mini, &pf, "qemu-node"));
  puts_("mini_id="); puts_(mini.me.id); plat_putc('\n');
  fails += check("add_cap_status", ipin_mini_add_cap(&mini, "status", 2, "s"));
  fails += check("add_cap_light",
                 ipin_mini_add_cap(&mini, "light.sim", 3, "l"));
  ipin_mini_set_owner(&mini, owner_id.id);
  fails += check("l3_enable", ipin_mini_set_l3_enabled(&mini, "light.sim", 1));

  t0 = plat_cycles();
  run = ipin_mini_run(&mini, "loopback", 1,
                      "temp\t21.5\nlight\t(simulated)\n", 2, 10);
  t1 = plat_cycles();
  putkv("cycles_mini_run", (unsigned long)(t1 - t0));
  putkv("heartbeats", (unsigned long)run);
  fails += check("run_heartbeats", run == 2);
  fails += check("register", n_register == 1);
  fails += check("report", n_report == 1 &&
                 strstr(report_seen, "temp\t21.5") != 0);
  fails += check("declare", n_declare == 1);
  putkv("cap_results", (unsigned long)n_cap_result);
  for (i = 0; i < n_results; i++) {
    puts_("result"); putu((unsigned long)i); plat_putc('=');
    /* print first two lines only, keep log readable */
    { const char *p = results[i]; int nl = 0;
      while (*p && nl < 2) { if (*p == '\n') { nl++; if (nl == 2) break; plat_putc('/'); p++; } else plat_putc(*p++); } }
    plat_putc('\n');
  }
  fails += check("l2_status_ok", result_has(0, "call0001\nok"));
  fails += check("stranger_refused", result_has(1, "call0002\nerror"));
  fails += check("l3_no_proof_refused", result_has(2, "call0003\nerror"));
  fails += check("l3_owner_proof_ok", result_has(3, "call0004\nok"));
  fails += check("replay_refused", result_has(4, "call0004\nerror"));
  fails += check("exec_counts", exec_status == 1 && exec_light == 1 &&
                 light_on == 1);
  putkv("sizeof_ipin_mini", (unsigned long)sizeof(ipin_mini));
  { /* stack high-water: lowest untouched 0xA5 byte */
    char *p = _stack_bottom;
    while (p < _stack_top && (unsigned char)*p == 0xA5) p++;
    putkv("stack_used_bytes", (unsigned long)(_stack_top - p));
    putkv("stack_region_bytes",
          (unsigned long)(_stack_top - _stack_bottom));
  }
  puts_(fails ? "RESULT FAIL\n" : "RESULT ALL PASS\n");
  plat_exit(fails ? 1 : 0);
  return fails;
}
