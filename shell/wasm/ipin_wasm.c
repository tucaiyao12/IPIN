/* IPIN WASM sandbox glue (PARTIAL, 2026-12-26).
   Zero-install browser sandbox: the real IPIN core (identity, signed
   protocol frames, classification, store/index) compiled to wasm32.
   Everything runs in memory. No files, no network, no real device data:
   the "HQ" here is a simulated in-memory store so visitors can watch
   register/report/heartbeat/search behavior without installing.
   ABI: JS writes input bytes at in_ptr(), calls a function, reads the
   returned byte count from out_ptr(). Negative return = rejected. */
#include "ipin_core.h"
#include "ipin_proto.h"
#include "ipin_store.h"
#include "ipin_index.h"
#include "../common/ipin_classify.h"
#include <string.h>

#define IN_CAP 8192
#define OUT_CAP 16384
static unsigned char g_in[IN_CAP];
static unsigned char g_out[OUT_CAP];
static ipin_identity g_me;
static int g_have_id;
static ipin_store g_store; /* simulated HQ, memory only (~2.9MB BSS) */
static int g_store_ready;

#define EXPORT __attribute__((visibility("default")))

/* ---- minimal libc shims (core is pure computation) ---- */
void *memcpy(void *d, const void *s, size_t n) {
  unsigned char *dd = d; const unsigned char *ss = s;
  while (n--) *dd++ = *ss++;
  return d;
}
void *memmove(void *d, const void *s, size_t n) {
  unsigned char *dd = d; const unsigned char *ss = s;
  if (dd < ss) { while (n--) *dd++ = *ss++; }
  else { dd += n; ss += n; while (n--) *--dd = *--ss; }
  return d;
}
void *memset(void *d, int c, size_t n) {
  unsigned char *dd = d;
  while (n--) *dd++ = (unsigned char)c;
  return d;
}
int memcmp(const void *a, const void *b, size_t n) {
  const unsigned char *x = a, *y = b;
  while (n--) { if (*x != *y) return (int)*x - (int)*y; x++; y++; }
  return 0;
}
size_t strlen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }
int strcmp(const char *a, const char *b) {
  while (*a && *a == *b) { a++; b++; }
  return (unsigned char)*a - (unsigned char)*b;
}
int strncmp(const char *a, const char *b, size_t n) {
  while (n && *a && *a == *b) { a++; b++; n--; }
  if (!n) return 0;
  return (unsigned char)*a - (unsigned char)*b;
}
char *strchr(const char *s, int c) {
  while (*s && *s != (char)c) s++;
  return *s == (char)c ? (char *)s : 0;
}
char *strstr(const char *hay, const char *needle) {
  size_t hl = strlen(hay), nl = strlen(needle), i;
  if (!nl) return (char *)hay;
  if (nl > hl) return 0;
  for (i = 0; i + nl <= hl; i++)
    if (!memcmp(hay + i, needle, nl)) return (char *)(hay + i);
  return 0;
}

/* ---- tiny output writer ---- */
static int g_olen;
static void o_reset(void) { g_olen = 0; }
static void o_ch(char c) { if (g_olen < OUT_CAP - 1) g_out[g_olen++] = (unsigned char)c; }
static void o_str(const char *s) { while (*s) o_ch(*s++); }
static void o_mem(const unsigned char *p, int n) { while (n-- > 0) o_ch((char)*p++); }
static void o_int(long v) {
  char b[24]; int i = 0;
  if (v < 0) { o_ch('-'); v = -v; }
  if (!v) { o_ch('0'); return; }
  while (v) { b[i++] = (char)('0' + v % 10); v /= 10; }
  while (i) o_ch(b[--i]);
}
static int o_done(void) { g_out[g_olen] = 0; return g_olen; }

/* copy IN segment into a NUL-terminated local buffer */
static int grab(char *dst, int cap, int off, int len) {
  if (len < 0 || off < 0 || off + len > IN_CAP || len >= cap) return -1;
  memcpy(dst, g_in + off, (size_t)len);
  dst[len] = 0;
  return len;
}

EXPORT unsigned char *in_ptr(void) { return g_in; }
EXPORT unsigned char *out_ptr(void) { return g_out; }
EXPORT int in_cap(void) { return IN_CAP; }
EXPORT int out_cap(void) { return OUT_CAP; }

/* seed = IN[0..32). Same seed -> same identity, forever. Out: id text. */
EXPORT int identity_new(void) {
  if (!ipin_identity_from_seed(g_in, &g_me)) return -1; /* 1 = ok */
  g_have_id = 1;
  o_reset(); o_str(g_me.id);
  return o_done();
}

/* payload = IN[0..plen). Out: raw signed frame bytes. */
EXPORT int pack_frame(int type, int plen) {
  size_t n;
  if (!g_have_id || plen < 0 || plen > IN_CAP) return -1;
  n = ipin_pack(&g_me, type, g_in, (size_t)plen, g_out, OUT_CAP);
  return n ? (int)n : -1;
}

/* frame = IN[0..len). Verifies signature like a real receiver.
   Out: "type=<n> sender=<id>\n<payload>". -1 = forged/tampered. */
EXPORT int unpack_frame(int len) {
  ipin_frame f;
  if (len <= 0 || len > IN_CAP) return -1;
  if (!ipin_unpack(g_in, (size_t)len, &f)) return -1;
  o_reset();
  o_str("type="); o_int(f.type);
  o_str(" sender="); o_str(f.sender); o_ch('\n');
  o_mem(f.payload, (int)f.plen);
  return o_done();
}

/* IN = title bytes then text bytes. Out: "class=<name> scores=a,b,c,d,e,f" */
EXPORT int classify(int title_len, int text_len) {
  static char title[256], text[1024];
  int scores[IPIN_CLASS_COUNT], cls, i;
  if (grab(title, (int)sizeof title, 0, title_len) < 0) return -1;
  if (grab(text, (int)sizeof text, title_len, text_len) < 0) return -1;
  cls = ipin_classify_text(title, text, scores);
  o_reset();
  o_str("class="); o_str(ipin_class_name(cls)); o_str(" scores=");
  for (i = 0; i < IPIN_CLASS_COUNT; i++) {
    if (i) o_ch(',');
    o_int(scores[i]);
  }
  return o_done();
}

/* ---- simulated HQ (in-memory only; nothing leaves the page) ---- */
EXPORT int sim_reset(void) {
  ipin_store_init(&g_store);
  g_store_ready = 1;
  o_reset(); o_str("ok reset nodes=0 entries=0");
  return o_done();
}

/* name = IN[0..name_len). Registers current identity with simulated HQ. */
EXPORT int sim_register(int name_len) {
  char name[64];
  int idx;
  if (!g_have_id) return -1;
  if (!g_store_ready) sim_reset();
  if (grab(name, (int)sizeof name, 0, name_len) < 0) return -1;
  idx = ipin_store_register(&g_store, name, g_me.id, "sandbox", "wasm", 0);
  if (idx < 0) return -1;
  o_reset();
  o_str("ok registered nodes="); o_int(g_store.nnodes);
  o_str(" entries="); o_int(g_store.nentries);
  return o_done();
}

/* IN = title bytes then text bytes. Reports one entry to simulated HQ. */
EXPORT int sim_report(int title_len, int text_len) {
  static char title[256], text[1024];
  int before, idx, cls;
  if (!g_have_id || !g_store_ready) return -1;
  if (grab(title, (int)sizeof title, 0, title_len) < 0) return -1;
  if (grab(text, (int)sizeof text, title_len, text_len) < 0) return -1;
  before = g_store.nentries;
  idx = ipin_store_append(&g_store, g_me.id, title, text);
  if (idx < 0) return -1;
  cls = ipin_classify_text(title, text, 0);
  o_reset();
  o_str("ok reported entries="); o_int(g_store.nentries);
  o_str(" class="); o_str(ipin_class_name(cls));
  o_str(g_store.nentries == before ? " dedup=1" : " dedup=0");
  return o_done();
}

EXPORT int sim_heartbeat(void) {
  if (!g_have_id || !g_store_ready) return -1;
  if (ipin_store_heartbeat(&g_store, g_me.id, "sandbox", 0) < 0) return -1;
  o_reset(); o_str("ok alive nodes="); o_int(g_store.nnodes);
  return o_done();
}

/* query = IN[0..qlen). Out: hit lines, same shape as `ipin search`. */
EXPORT int sim_search(int qlen) {
  char q[256];
  ipin_hit hits[32];
  int n, i;
  if (!g_store_ready) return -1;
  if (grab(q, (int)sizeof q, 0, qlen) < 0) return -1;
  n = ipin_index_search(&g_store, q, hits, 32);
  o_reset();
  o_str("hits="); o_int(n);
  o_str(" nodes="); o_int(g_store.nnodes);
  o_str(" entries="); o_int(g_store.nentries);
  for (i = 0; i < n; i++) {
    const ipin_entry *e = &g_store.entries[hits[i].entry];
    const ipin_node_rec *nd = ipin_store_find_id(&g_store, e->node_id);
    o_ch('\n'); o_ch('['); o_str(nd ? nd->name : "?"); o_str("] ");
    o_str(e->title); o_str(": "); o_str(e->text);
    o_str(" (score "); o_int(hits[i].score); o_ch(')');
  }
  return o_done();
}

EXPORT int sim_stats(void) {
  static ipin_class_index ix;
  int i;
  if (!g_store_ready) sim_reset();
  ipin_class_index_build(&g_store, &ix);
  o_reset();
  o_str("nodes="); o_int(g_store.nnodes);
  o_str(" entries="); o_int(g_store.nentries);
  o_str(" classes:");
  for (i = 0; i < IPIN_CLASS_COUNT; i++) {
    o_ch(' '); o_str(ipin_class_name(i)); o_ch('='); o_int(ix.counts[i]);
  }
  return o_done();
}
