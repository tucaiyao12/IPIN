/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) -- capability policy, core C. */
#include "ipin_cap.h"
#include <string.h>
#include <limits.h>
/* no stdio/stdlib: snprintf/strtol would pull the printf family
   into every mini node that links cap policy; the proof format
   is fixed, so it is formatted/parsed by hand below (byte-
   identical output, canonical-decimal expiry on parse) */

const ipin_cap_def IPIN_CAPS[] = {
  {"code.list",1},{"status",2},{"files.list",2},{"code.read",2},
  {"light.sim",3},{"code.run",3},{"code.write",3},
};
const int IPIN_NCAPS = (int)(sizeof IPIN_CAPS / sizeof IPIN_CAPS[0]);

int ipin_cap_floor(const char *cap) {
  int i;
  if (!cap) return 0;
  for (i = 0; i < IPIN_NCAPS; i++)
    if (!strcmp(cap, IPIN_CAPS[i].name)) return IPIN_CAPS[i].floor;
  return 0;
}

int ipin_cap_level(const char *cap, const char *owner_levels) {
  int lvl = ipin_cap_floor(cap);
  size_t cl;
  if (!lvl || !owner_levels) return lvl;
  cl = strlen(cap);
  /* parse "name=level,..." without allocation */
  while (*owner_levels) {
    const char *comma = strchr(owner_levels, ',');
    size_t len = comma ? (size_t)(comma - owner_levels)
                       : strlen(owner_levels);
    const char *eq = memchr(owner_levels, '=', len);
    if (eq && (size_t)(eq - owner_levels) == cl
        && !memcmp(owner_levels, cap, cl)) {
      /* strict: one digit 1..3 then comma or end ("3abc"/" 3" no) */
      if (eq[1] >= '1' && eq[1] <= '3'
          && (eq[2] == ',' || eq[2] == 0)) {
        int v = eq[1] - '0';
        if (v > lvl) lvl = v; /* raise only, floor holds */
      }
    }
    if (!comma) break;
    owner_levels = comma + 1;
  }
  return lvl;
}

/* Never in the shared pool, whatever the owner or a tampered pool
   database says: executing code, modifying/deleting data (level-3
   data is never shared), changing permissions. A level-3 capability
   such as light.sim MAY be shared item by item. */
static int never_pool(const char *cap) {
  /* data.* / perm* prefixes cover data.write/delete/modify,
     perm.set, permission.set; the rest are named explicitly */
  if (!strncmp(cap, "data.", 5) || !strncmp(cap, "perm", 4)) return 1;
  return !strcmp(cap, "code.run") || !strcmp(cap, "code.write")
      || !strcmp(cap, "entry.write") || !strcmp(cap, "entry.delete")
      || !strcmp(cap, "pool.admin");
}

int ipin_cap_pool_eligible(const char *cap) {
  if (!cap || never_pool(cap)) return 0;
  return ipin_cap_floor(cap) != 0;
}

/* Parameter whitelist stays in core as the re-check interface
   (ipin_cap_decide calls it): shells mirror it for UX, but a shell
   that forgets cannot widen what core allows. Rules unchanged. */
static int in_blob(const char *s, const char *blob) {
  while (*blob) {
    if (!strcmp(s, blob)) return 1;
    blob += strlen(blob) + 1;
  }
  return 0;
}
static int code_name_ok(const char *n) {
  size_t i, len = strlen(n);
  const char *dot;
  if (!len || len > 96 || n[0] == '.' || strstr(n, "..")) return 0;
  for (i = 0; i < len; i++) {
    char c = n[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9') || strchr("._-", c))) return 0;
  }
  dot = strrchr(n, '.');
  return dot && in_blob(dot, ".c\0.h\0.py\0.js\0.md\0.txt\0");
}

int ipin_cap_args_ok(const char *cap, const char *args) {
  if (!cap) return 0;
  if (!args) args = "";
  if (strlen(args) > 512 || strchr(args, '\n') || strchr(args, '\r')) return 0;
  if (!strcmp(cap, "code.list") || !strcmp(cap, "status"))
    return args[0] == 0;
  if (!strcmp(cap, "files.list"))
    return args[0] == 0 || !strcmp(args, ".");
  if (!strcmp(cap, "light.sim"))
    return in_blob(args, "on\0off\0toggle\0status\0");
  if (!strcmp(cap, "code.read") || !strcmp(cap, "code.run"))
    return code_name_ok(args)
        && (strcmp(cap, "code.run")
            || !strcmp(args + strlen(args) - 3, ".py"));
  if (!strcmp(cap, "code.write")) {
    const char *sp = strchr(args, ' ');
    char name[128];
    if (!sp || !sp[1] || (size_t)(sp - args) >= sizeof name) return 0;
    memcpy(name, args, (size_t)(sp - args));
    name[sp - args] = 0;
    if (!code_name_ok(name)) return 0;
    /* content after the first space is constrained in core, not
       left to shell parsing: 1..400 bytes, no control characters
       (tab allowed), no DEL; UTF-8 bytes >=0x80 pass. A second
       leading space would blur name/content, refused. */
    { const char *c = sp + 1; size_t cl = strlen(c), i;
      if (!cl || cl > 400 || c[0] == ' ') return 0;
      for (i = 0; i < cl; i++) {
        unsigned char ch = (unsigned char)c[i];
        if ((ch < 0x20 && ch != '\t') || ch == 0x7f) return 0;
      } }
    return 1;
  }
  return 0;
}

int ipin_cap_list_has(const char *list, const char *cap) {
  size_t cl;
  if (!list || !cap) return 0;
  cl = strlen(cap);
  while (*list) {
    const char *comma = strchr(list, ',');
    size_t len = comma ? (size_t)(comma - list) : strlen(list);
    if (len == cl && !memcmp(list, cap, cl)) return 1;
    if (!comma) break;
    list = comma + 1;
  }
  return 0;
}

int ipin_cap_decide3(const char *cap, const char *owner_levels,
                     int caller_level, int mode, int allowlisted,
                     int shared, int l3_enabled, const char *args,
                     int owner_proof_verified,
                     int pool_proof_verified) {
  int req = ipin_cap_level(cap, owner_levels);
  if (!req) return IPIN_CAP_DENY_UNKNOWN;
  if (mode < 0 || mode > 2) return IPIN_CAP_DENY_LEVEL;
  /* strict booleans + strict level: garbage fails closed */
  if (caller_level < 1 || caller_level > 3) return IPIN_CAP_DENY_LEVEL;
  if ((allowlisted != 0 && allowlisted != 1)
      || (shared != 0 && shared != 1)
      || (l3_enabled != 0 && l3_enabled != 1)
      || (owner_proof_verified != 0 && owner_proof_verified != 1)
      || (pool_proof_verified != 0 && pool_proof_verified != 1))
    return IPIN_CAP_DENY_LEVEL;
  if (!ipin_cap_args_ok(cap, args)) return IPIN_CAP_DENY_ARGS;
  /* level-3 items are off until the owner switches that exact item
     on; sharing an item does not by itself enable execution */
  if (req == 3 && l3_enabled != 1) return IPIN_CAP_DENY_DISABLED;
  if (mode == 2) { /* shared pool: membership verified by the node,
                      never by the caller's confirm=2 flag */
    if (!ipin_cap_pool_eligible(cap)) return IPIN_CAP_DENY_POOL;
    if (shared != 1) return IPIN_CAP_DENY_POOL; /* not pooled /
                        revoked: allowlisted callers get no bypass */
    if (req <= 2) {
      /* pooled read is open only on locally verified membership;
         a pool proof, when presented as the membership evidence,
         is checked by the shell and reflected in shared=1. */
      return IPIN_CAP_ALLOW;
    }
    /* pooled level-3 item: still allowlist + owner proof */
    if (allowlisted != 1) return IPIN_CAP_DENY_ALLOWLIST;
    /* HQ/pool proof never substitutes for owner confirmation */
    if (owner_proof_verified != 1) return IPIN_CAP_DENY_CONFIRM;
    return IPIN_CAP_ALLOW;
  }
  if (caller_level < req) return IPIN_CAP_DENY_LEVEL;
  if (req == 3) {
    if (mode != 1) return IPIN_CAP_DENY_CONFIRM;
    if (allowlisted != 1) return IPIN_CAP_DENY_ALLOWLIST;
    /* confirm=1 in the payload is a self-report; execution needs
       a verified owner proof bound to this exact call */
    if (owner_proof_verified != 1) return IPIN_CAP_DENY_CONFIRM;
  }
  return IPIN_CAP_ALLOW;
}
int ipin_cap_decide2(const char *cap, const char *owner_levels,
                     int caller_level, int mode, int allowlisted,
                     int shared, int l3_enabled, const char *args,
                     int proof_verified) {
  /* Legacy ambiguous proof: it cannot distinguish owner from HQ,
     so it is accepted only as owner proof in mode 1 and never
     authorizes pooled level 3 in mode 2. Use decide3. */
  if (mode == 2)
    return ipin_cap_decide3(cap, owner_levels, caller_level, mode,
                            allowlisted, shared, l3_enabled, args,
                            0, proof_verified);
  return ipin_cap_decide3(cap, owner_levels, caller_level, mode,
                          allowlisted, shared, l3_enabled, args,
                          proof_verified, 0);
}

int ipin_cap_decide(const char *cap, const char *owner_levels,
                    int caller_level, int mode, int allowlisted,
                    int shared, int l3_enabled, const char *args) {
  /* legacy wrapper, see header: no proof can be presented
     through this signature, so proof_verified is forced to 0.
     A shell that mistakenly calls this on the node path gets
     DENY_CONFIRM for level 3, never a self-reported allow. */
  return ipin_cap_decide2(cap, owner_levels, caller_level, mode,
                          allowlisted, shared, l3_enabled, args, 0);
}

/* ---- owner/HQ proof tail field ---- */
static int proof_fields_ok(int mode, const char *call_id,
                           const char *target, const char *cap,
                           const char *caller_id, const char *args) {
  if (mode != 1 && mode != 2) return 0;
  if (!call_id || !target || !cap || !caller_id || !args) return 0;
  if (!call_id[0] || !target[0] || !cap[0] || !caller_id[0]) return 0;
  /* newline in any bound field would blur the canonical form */
  if (strchr(call_id, '\n') || strchr(target, '\n')
      || strchr(cap, '\n') || strchr(caller_id, '\n')
      || strchr(args, '\n') || strchr(call_id, '\r')
      || strchr(target, '\r') || strchr(cap, '\r')
      || strchr(caller_id, '\r') || strchr(args, '\r')) return 0;
  if (strlen(call_id) > 64 || strlen(target) > 63
      || strlen(cap) > 48 || strlen(caller_id) != 57
      || strlen(args) > 512) return 0;
  { unsigned char pub[32];
    if (!ipin_pub_from_id(caller_id, pub)) return 0; }
  return 1;
}
/* append helpers: return new length, or 0 on overflow */
static size_t app_str(char *buf, size_t cap, size_t o, const char *s) {
  size_t n = strlen(s);
  if (o + n >= cap) return 0;
  memcpy(buf + o, s, n);
  return o + n;
}
static size_t app_long(char *buf, size_t cap, size_t o, long v) {
  char rev[24]; int r = 0;
  unsigned long u = v < 0 ? (unsigned long)(-(v + 1)) + 1
                          : (unsigned long)v;
  if (v < 0) { if (!(o = app_str(buf, cap, o, "-"))) return 0; }
  if (!u) rev[r++] = '0';
  while (u) { rev[r++] = (char)('0' + u % 10); u /= 10; }
  if (o + (size_t)r >= cap) return 0;
  while (r) buf[o++] = rev[--r];
  return o;
}
static size_t proof_msg(char *buf, size_t cap, int mode,
                        const char *call_id, const char *target,
                        const char *capname, const char *caller_id,
                        const char *args, long expiry) {
  size_t o = 0;
  if (!(o = app_str(buf, cap, o, "IPIN-CAP-PROOF-1\n"))) return 0;
  if (!(o = app_long(buf, cap, o, mode))) return 0;
  if (!(o = app_str(buf, cap, o, "\n"))) return 0;
  if (!(o = app_str(buf, cap, o, call_id))) return 0;
  if (!(o = app_str(buf, cap, o, "\n"))) return 0;
  if (!(o = app_str(buf, cap, o, target))) return 0;
  if (!(o = app_str(buf, cap, o, "\n"))) return 0;
  if (!(o = app_str(buf, cap, o, capname))) return 0;
  if (!(o = app_str(buf, cap, o, "\n"))) return 0;
  if (!(o = app_str(buf, cap, o, caller_id))) return 0;
  if (!(o = app_str(buf, cap, o, "\n"))) return 0;
  if (!(o = app_long(buf, cap, o, expiry))) return 0;
  if (!(o = app_str(buf, cap, o, "\n"))) return 0;
  if (!(o = app_str(buf, cap, o, args))) return 0;
  buf[o] = 0;
  return o;
}
int ipin_cap_proof_sign(const ipin_identity *signer, int mode,
                        const char *call_id, const char *target,
                        const char *cap, const char *caller_id,
                        const char *args, long expiry,
                        char *out, size_t outcap) {
  char msg[1024]; size_t mn; unsigned char sig[64]; int i, n;
  static const char *hex = "0123456789abcdef";
  if (!signer || !out || expiry <= 0) return 0;
  { const char *z = memchr(signer->id, 0, IPIN_ID_MAX);
    if (!z || z - signer->id != 57) return 0; }
  if (!proof_fields_ok(mode, call_id, target, cap, caller_id, args))
    return 0;
  mn = proof_msg(msg, sizeof msg, mode, call_id, target, cap,
                 caller_id, args, expiry);
  if (!mn) return 0;
  if (!ipin_sign(signer, (const unsigned char *)msg, mn, sig))
    return 0;
  /* "proof1:" id ":" expiry ":" hex128 NUL; check fit before
     writing anything (a truncated proof in out invites misuse) */
  { size_t o = 0;
    if (!(o = app_str(out, outcap, o, "proof1:"))) return 0;
    if (!(o = app_str(out, outcap, o, signer->id))) return 0;
    if (!(o = app_str(out, outcap, o, ":"))) return 0;
    if (!(o = app_long(out, outcap, o, expiry))) return 0;
    if (!(o = app_str(out, outcap, o, ":"))) return 0;
    if (o + 128 + 1 > outcap) return 0;
    n = (int)o; }
  for (i = 0; i < 64; i++) {
    out[n + 2*i] = hex[sig[i] >> 4];
    out[n + 2*i + 1] = hex[sig[i] & 15];
  }
  out[n + 128] = 0;
  return 1;
}
int ipin_cap_proof_verify(const char *proof, int mode,
                          const char *call_id, const char *target,
                          const char *cap, const char *caller_id,
                          const char *args, long now,
                          char signer_out[64], long *expiry_out) {
  char signer[64], msg[1024];
  const char *p, *sig_hex, *end = 0;
  long expiry; size_t mn; unsigned char sig[64]; int i;
  if (signer_out) signer_out[0] = 0;
  if (expiry_out) *expiry_out = 0;
  if (!proof || !proof_fields_ok(mode, call_id, target, cap,
                                 caller_id, args)) return 0;
  if (strncmp(proof, "proof1:", 7)) return 0;
  p = proof + 7;
  if (strlen(p) < 57 + 1 + 1 + 1 + 128) return 0;
  memcpy(signer, p, 57); signer[57] = 0;
  if (p[57] != ':') return 0;
  { unsigned char pub[32];
    if (!ipin_pub_from_id(signer, pub)) return 0; }
  /* canonical decimal only: the signer emits plain digits with
     no sign/space/leading zero, so anything else is a malleated
     proof text, refused even if the value would parse (strtol
     accepted " 123", "+123", "0123") */
  { const char *q = p + 58; long v = 0;
    if (*q < '1' || *q > '9') return 0;
    for (; *q >= '0' && *q <= '9'; q++) {
      if (v > (LONG_MAX - 9) / 10) return 0; /* overflow */
      v = v * 10 + (*q - '0');
    }
    if (*q != ':') return 0;
    expiry = v; end = q; }
  /* expiry enforced in the verifier itself (see header):
     expired, far-future, or a non-positive clock all refuse,
     before any signature work is spent on a stale proof */
  if (now <= 0 || expiry <= now
      || expiry - now > IPIN_CAP_PROOF_MAX_TTL) return 0;
  sig_hex = end + 1;
  if (strlen(sig_hex) != 128) return 0; /* truncated/extra refused */
  for (i = 0; i < 64; i++) {
    int v[2], j;
    for (j = 0; j < 2; j++) {
      char ch = sig_hex[2*i + j];
      v[j] = (ch >= '0' && ch <= '9') ? ch - '0'
           : (ch >= 'a' && ch <= 'f') ? ch - 'a' + 10 : -1;
      if (v[j] < 0) return 0;
    }
    sig[i] = (unsigned char)(v[0] * 16 + v[1]);
  }
  mn = proof_msg(msg, sizeof msg, mode, call_id, target, cap,
                 caller_id, args, expiry);
  if (!mn) return 0;
  if (!ipin_verify_id(signer, (const unsigned char *)msg, mn, sig))
    return 0;
  if (signer_out) memcpy(signer_out, signer, 58);
  if (expiry_out) *expiry_out = expiry;
  return 1;
}

int ipin_cap_switch_decide(int kind, const char *cap, int value,
                           int owner_signed, int owner_confirmed,
                           int replay_fresh) {
  int floor = ipin_cap_floor(cap);
  if (!floor) return IPIN_CAP_DENY_UNKNOWN;
  /* strict booleans: only exactly 1 is true */
  if (owner_signed != 1) return IPIN_CAP_DENY_OWNER;
  if (replay_fresh != 1) return IPIN_CAP_DENY_REPLAY;
  switch (kind) {
    case IPIN_SW_L3_ON:
    case IPIN_SW_POOL_ON:
    case IPIN_SW_SET_LEVEL:
      /* dangerous direction: owner confirm on top of owner key,
         so a stray tap / forged confirm flag alone cannot open */
      if (owner_confirmed != 1) return IPIN_CAP_DENY_CONFIRM;
      break;
    case IPIN_SW_L3_OFF:
    case IPIN_SW_POOL_OFF:
      return IPIN_CAP_ALLOW; /* safe direction: never blocked */
    default:
      return IPIN_CAP_DENY_UNKNOWN;
  }
  if (kind == IPIN_SW_POOL_ON && !ipin_cap_pool_eligible(cap))
    return IPIN_CAP_DENY_POOL;
  if (kind == IPIN_SW_SET_LEVEL && (value < floor || value > 3))
    return IPIN_CAP_DENY_LEVEL; /* grading never below the floor */
  return IPIN_CAP_ALLOW;
}

void ipin_cap_gate_init(ipin_cap_gate *g, int limit, long window_sec,
                        long expires_at) {
  if (!g) return;
  g->window_start = 0;
  g->started = 0;
  /* no silent defaults: a non-positive limit/window is a disabled
     gate (fail closed), not an invitation to guess 30/60 */
  g->window_sec = window_sec;
  g->limit = limit;
  g->count = 0;
  g->expires_at = expires_at;
}

int ipin_cap_gate_check(ipin_cap_gate *g, long now) {
  if (!g) return 0;
  if (g->limit <= 0 || g->window_sec <= 0) return 0;
  if (now <= 0) return 0; /* now=0 reset the window every call */
  if (g->expires_at < 0) return 0;
  if (g->expires_at && now >= g->expires_at) return 0;
  if (g->count < 0) return 0; /* corrupted state: fail closed */
  if (g->started != 0 && g->started != 1) return 0; /* corrupt */
  if (g->started && g->window_start <= 0) return 0; /* window_start
     is only ever set from now>0; anything else is corrupt and
     now-window_start could overflow */
  if (!g->started) {
    g->window_start = now; g->count = 0; g->started = 1;
  } else if (now < g->window_start) {
    return 0; /* backwards clock must not reset the counter */
  } else if (now - g->window_start >= g->window_sec) {
    g->window_start = now;
    g->count = 0;
  }
  if (g->count >= g->limit) return 0;
  g->count++;
  return 1;
}

int ipin_cap_replay_check(ipin_cap_replay *r, const char *call_id) {
  size_t i, n;
  int k;
  if (!r || !call_id) return 0;
  if (r->n < 0 || r->n > IPIN_CAP_REPLAY_MAX
      || r->next < 0 || r->next >= IPIN_CAP_REPLAY_MAX)
    return 0; /* corrupted guard: fail closed, never OOB */
  n = strlen(call_id);
  if (n < 8 || n > 64) return 0;
  for (i = 0; i < n; i++) {
    char c = call_id[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9') || c == '_' || c == '-')) return 0;
  }
  for (k = 0; k < r->n; k++) {
    if (!memchr(r->ids[k], 0, 65)) return 0; /* corrupt guard */
    if (!strcmp(r->ids[k], call_id)) return 0;
  }
  memcpy(r->ids[r->next], call_id, n + 1);
  r->next = (r->next + 1) % IPIN_CAP_REPLAY_MAX;
  if (r->n < IPIN_CAP_REPLAY_MAX) r->n++;
  return 1;
}
size_t ipin_cap_replay_export(const ipin_cap_replay *r,
                              unsigned char *out, size_t cap) {
  int n, start, i;
  if (!r || !out || cap < IPIN_CAP_REPLAY_STATE_LEN) return 0;
  n = r->n;
  if (n < 0 || n > IPIN_CAP_REPLAY_MAX) return 0; /* corrupt */
  if (r->next < 0 || r->next >= IPIN_CAP_REPLAY_MAX) return 0;
  if (n < IPIN_CAP_REPLAY_MAX && r->next != n) return 0;
  memcpy(out, "IPIN-REPLAY-CAPCALL-1", 21);
  out[21] = (unsigned char)(n >> 8); out[22] = (unsigned char)n;
  /* full ring: write oldest-first (starting at next). Import
     sets next = n % MAX = 0, so without rotation the first ids
     evicted after a restart were the NEWEST, reopening replay
     of recent calls. Blob layout is unchanged. */
  start = (n == IPIN_CAP_REPLAY_MAX && r->next > 0
           && r->next < IPIN_CAP_REPLAY_MAX) ? r->next : 0;
  for (i = 0; i < IPIN_CAP_REPLAY_MAX; i++)
    memcpy(out + 23 + i * 65,
           r->ids[(start + i) % IPIN_CAP_REPLAY_MAX], 65);
  return IPIN_CAP_REPLAY_STATE_LEN;
}
int ipin_cap_replay_import(ipin_cap_replay *r,
                           const unsigned char *buf, size_t len) {
  int n, i;
  if (!r) return 0;
  memset(r, 0, sizeof *r);
  if (!buf || len != IPIN_CAP_REPLAY_STATE_LEN) return 0;
  if (memcmp(buf, "IPIN-REPLAY-CAPCALL-1", 21)) return 0;
  n = ((int)buf[21] << 8) | buf[22];
  if (n > IPIN_CAP_REPLAY_MAX) return 0;
  memcpy(r->ids, buf + 23, IPIN_CAP_REPLAY_MAX * 65);
  for (i = 0; i < IPIN_CAP_REPLAY_MAX; i++)
    if (!memchr(r->ids[i], 0, 65)) { memset(r, 0, sizeof *r); return 0; }
  r->n = n;
  r->next = n % IPIN_CAP_REPLAY_MAX;
  return 1;
}
