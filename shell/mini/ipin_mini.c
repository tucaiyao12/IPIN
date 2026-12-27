#include "ipin_mini.h"
#include <string.h>

static void mlog(ipin_mini *m, const char *s) {
  if (m && m->pf && m->pf->log) m->pf->log(m->pf->ctx, s);
}
/* corrupt-state guard (R3-1): counts/indexes are caller-writable
   struct fields; never trust them past the array bounds, and
   fixed fields must be NUL-terminated inside their buffers.
   Same fail-closed口径 as core gate/rate/store. */
static int term(const char *f, size_t cap) { return memchr(f, 0, cap) != 0; }
/* CAP_DECLARE desc hygiene (R4-1): desc rides a name:level:desc
   line, so ':'/LF/CR/tab would break the line format on the
   receiving shell parser. Sender-strict, same口径 as store
   name hygiene. */
static int desc_ok(const char *s) {
  return !strchr(s, ':') && !strchr(s, '\n')
      && !strchr(s, '\r') && !strchr(s, '\t');
}
/* node-name hygiene (R5-1), same口径 as store register (R2 Q2):
   name rides the first REGISTER line (name\naddr\ncaps), so LF
   would shift lines and shadow addr/caps; non-empty, no
   leading/trailing space/tab, no control bytes anywhere.
   Overlong is refused whole by init, never truncated. */
static int name_ok(const char *name) {
  size_t i, n;
  if (!name || !name[0]) return 0;
  n = strlen(name);
  if (name[0] == ' ' || name[0] == '\t'
      || name[n - 1] == ' ' || name[n - 1] == '\t') return 0;
  for (i = 0; i < n; i++) {
    unsigned char c = (unsigned char)name[i];
    if (c < 0x20 || c == 0x7f) return 0;
  }
  return 1;
}
/* canonical ipin1 id check (R6-2): length alone lets a 57-char
   garbage pin/owner pass the corrupt-state guard and only fail
   later as never-matching; verify decodability at the gate. */
static int id_canonical(const char *id) {
  unsigned char pub[32];
  return strlen(id) == IPIN_ID_LEN && ipin_pub_from_id(id, pub);
}
static int mini_state_ok(const ipin_mini *m) {
  int i;
  if (!m || !m->pf) return 0;
  if (m->ncaps < 0 || m->ncaps > IPIN_MINI_MAX_CAPS) return 0;
  if (m->replay_next < 0 || m->replay_next >= IPIN_MINI_REPLAY_MAX)
    return 0;
  if (!term(m->name, sizeof m->name) || !name_ok(m->name)
      || !term(m->hq_id, sizeof m->hq_id)
      || (m->hq_id[0] && !id_canonical(m->hq_id))
      || !term(m->owner_id, sizeof m->owner_id)
      || (m->owner_id[0] && !id_canonical(m->owner_id))
      || !term(m->l3_enabled, sizeof m->l3_enabled)
      || !term(m->me.id, sizeof m->me.id)) return 0;
  for (i = 0; i < m->ncaps; i++)
    if (!term(m->caps[i].name, sizeof m->caps[i].name)
        || !term(m->caps[i].desc, sizeof m->caps[i].desc)
        || !desc_ok(m->caps[i].desc)
        || m->caps[i].level < 1 || m->caps[i].level > 3) return 0;
  for (i = 0; i < IPIN_MINI_REPLAY_MAX; i++)
    if (!term(m->replay[i], sizeof m->replay[i])) return 0;
  return 1;
}

int ipin_mini_init(ipin_mini *m, const ipin_mini_platform *pf, const char *name) {
  unsigned char seed[32];
  size_t i;
  if (!m || !pf || !pf->load_seed || !pf->save_seed
      || !pf->fill_random) return 0;
  /* refuse bad/overlong name before any seed side effect (R5-1):
     never truncate into a shadow name (false-success) */
  if (!name_ok(name) || strlen(name) >= sizeof m->name) return 0;
  memset(m, 0, sizeof *m);
  m->pf = pf;
  for (i = 0; name[i]; i++) m->name[i] = name[i];
  m->name[i] = 0;
  if (!pf->load_seed(pf->ctx, seed)) {
    pf->fill_random(pf->ctx, seed, 32);
    if (!pf->save_seed(pf->ctx, seed)) { mlog(m, "seed save failed"); return 0; }
    mlog(m, "new identity created");
  }
  return ipin_identity_from_seed(seed, &m->me);
}

static int cap_name_ok(const char *s) {
  size_t i, n = strlen(s);
  if (!n || n > 48) return 0;
  for (i = 0; i < n; i++) {
    char c = s[i];
    if (!((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
          || c == '.' || c == '_' || c == '-')) return 0;
  }
  return 1;
}

int ipin_mini_add_cap(ipin_mini *m, const char *name, int level,
                      const char *desc) {
  int i, floor;
  if (!mini_state_ok(m) || !name || !desc
      || m->ncaps >= IPIN_MINI_MAX_CAPS) return 0;
  if (!cap_name_ok(name) || strlen(name) >= sizeof m->caps[0].name) return 0;
  floor = ipin_cap_floor(name);
  if (!floor || level < floor || level > 3) return 0;
  if (strlen(desc) >= sizeof m->caps[0].desc || !desc_ok(desc)) return 0;
  for (i = 0; i < m->ncaps; i++)
    if (!strcmp(m->caps[i].name, name)) return 0;
  strcpy(m->caps[m->ncaps].name, name);
  strcpy(m->caps[m->ncaps].desc, desc);
  m->caps[m->ncaps].level = level;
  m->ncaps++;
  return 1;
}

/* 1=ok 0=refused (R2 Q5): owner must be a canonical ipin1 id.
   Overlong/garbage is refused whole, never silently truncated
   into an owner that can never match (false-success). On
   refusal the previous owner is left unchanged; NULL/"" clears. */
int ipin_mini_set_owner(ipin_mini *m, const char *owner_id) {
  unsigned char pub[32];
  /* R6-1: refuse before init (pf unset); init memsets the whole
     struct, so a pre-init set would silently vanish. Call order:
     init first, then set_owner/set_hq_id/add_cap. Re-init wipes
     caps/pin/owner/replay ring too. */
  if (!m || !m->pf) return 0;
  if (!owner_id || !owner_id[0]) { m->owner_id[0] = 0; return 1; }
  if (strlen(owner_id) != IPIN_ID_LEN) return 0;
  if (!ipin_pub_from_id(owner_id, pub)) return 0;
  memcpy(m->owner_id, owner_id, IPIN_ID_LEN + 1);
  return 1;
}

/* 1=ok 0=refused (R5疑似): optional HQ identity pin. When set,
   wait_result only accepts RESULT frames signed by this id.
   When unset (default), the HQ connection itself is the trust
   boundary: host/port are deployer-configured and any validly
   signed RESULT on that connection is accepted (FREEZE 1.2).
   Canonical ipin1 id only, overlong/garbage refused whole and
   previous pin left unchanged; NULL/"" clears the pin. */
int ipin_mini_set_hq_id(ipin_mini *m, const char *hq_id) {
  unsigned char pub[32];
  if (!m || !m->pf) return 0; /* R6-1: init first, see set_owner */
  if (!hq_id || !hq_id[0]) { m->hq_id[0] = 0; return 1; }
  if (strlen(hq_id) != IPIN_ID_LEN) return 0;
  if (!ipin_pub_from_id(hq_id, pub)) return 0;
  memcpy(m->hq_id, hq_id, IPIN_ID_LEN + 1);
  return 1;
}

int ipin_mini_set_l3_enabled(ipin_mini *m, const char *cap, int on) {
  char out[128];
  size_t o = 0;
  const char *p;
  if (!m || !cap || !cap_name_ok(cap)
      || !term(m->l3_enabled, sizeof m->l3_enabled)) return 0;
  p = m->l3_enabled;
  out[0] = 0;
  while (*p) { /* rebuild list without cap, then append if on */
    const char *comma = strchr(p, ',');
    size_t len = comma ? (size_t)(comma - p) : strlen(p);
    if (!(len == strlen(cap) && !memcmp(p, cap, len))) {
      if (o + len + 2 >= sizeof out) return 0;
      if (o) out[o++] = ',';
      memcpy(out + o, p, len); o += len; out[o] = 0;
    }
    if (!comma) break;
    p = comma + 1;
  }
  if (on) {
    size_t len = strlen(cap);
    if (o + len + 2 >= sizeof out) return 0;
    if (o) out[o++] = ',';
    memcpy(out + o, cap, len); o += len; out[o] = 0;
  }
  strcpy(m->l3_enabled, out);
  return 1;
}

static int send_msg(ipin_mini *m, int type, const char *payload) {
  size_t n = ipin_pack(&m->me, type, (const unsigned char *)payload,
                       payload ? strlen(payload) : 0, m->buf, sizeof m->buf);
  return n && m->pf->send_all(m->pf->ctx, m->buf, n);
}

/* append s to dst (cap incl. NUL); returns new length, truncates */
static size_t app(char *dst, size_t cap, size_t o, const char *s) {
  while (*s && o + 1 < cap) dst[o++] = *s++;
  dst[o] = 0;
  return o;
}

static int send_result(ipin_mini *m, const char *cid, int ok,
                       const char *text) {
  size_t o = 0;
  o = app(m->result, sizeof m->result, o, cid);
  o = app(m->result, sizeof m->result, o, ok ? "\nok\n" : "\nerror\n");
  app(m->result, sizeof m->result, o, text ? text : "");
  return send_msg(m, IPIN_MSG_CAP_RESULT, m->result);
}

static int id_ok(const char *s) {
  size_t i, n = strlen(s);
  if (n < 8 || n > 64) return 0;
  for (i = 0; i < n; i++) {
    char c = s[i];
    if (!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
          || (c >= '0' && c <= '9') || c == '_' || c == '-')) return 0;
  }
  return 1;
}

/* serve one forwarded CAP_CALL; permission decided by core policy,
   execution only via platform callback. Always replies CAP_RESULT
   (HQ routes it to the pending caller). 1 = connection still good. */
static int handle_cap_call(ipin_mini *m, const ipin_frame *fr) {
  char *f[6], sender[IPIN_ID_LEN + 1];
  int nf = 0, i, req = 0, mode, allow, caller, verdict;
  char *cid, *target, *cap, *confirm, *args, *proof;
  char levels[64], out[IPIN_MINI_RESULT_MAX];
  size_t o;
  if (!mini_state_ok(m) || !fr || !term(fr->sender, sizeof fr->sender))
    return m && m->pf && m->pf->send_all
      ? send_result(m, "invalid", 0, "corrupt node state") : 0;
  if (fr->plen >= sizeof m->payload || memchr(fr->payload, 0, fr->plen))
    return send_result(m, "invalid", 0, "malformed call");
  memcpy(m->payload, fr->payload, fr->plen);
  m->payload[fr->plen] = 0;
  strcpy(sender, fr->sender);
  { char *p = m->payload;
    for (;;) {
      char *nl;
      if (nf >= 6) return send_result(m, "invalid", 0, "malformed call");
      f[nf++] = p;
      nl = strchr(p, '\n');
      if (!nl) break;
      *nl = 0; p = nl + 1;
    } }
  cid = nf > 0 ? f[0] : 0; target = nf > 1 ? f[1] : 0;
  cap = nf > 2 ? f[2] : 0; confirm = nf > 3 ? f[3] : 0;
  args = nf > 4 ? f[4] : (char *)""; proof = nf > 5 ? f[5] : 0;
  if (nf < 4 || !id_ok(cid) || !cap_name_ok(cap)
      || strlen(target) > 63 || strlen(args) > 512
      || (proof && strlen(proof) >= IPIN_CAP_PROOF_MAX)
      || (strcmp(confirm, "0") && strcmp(confirm, "1")
          && strcmp(confirm, "2")))
    return send_result(m, id_ok(cid) ? cid : "invalid", 0, "malformed call");
  if (strcmp(target, m->me.id) && strcmp(target, m->name))
    return send_result(m, cid, 0, "not this node");
  for (i = 0; i < IPIN_MINI_REPLAY_MAX; i++) /* replay ring:
       CHECK here, RECORD only after authorization below, so a
       stranger cannot poison a call_id to DoS the real call */
    if (!strcmp(m->replay[i], cid))
      return send_result(m, cid, 0, "duplicate call_id refused");
  for (i = 0; i < m->ncaps; i++)
    if (!strcmp(m->caps[i].name, cap)) req = m->caps[i].level;
  if (!req) return send_result(m, cid, 0, "unknown capability");
  mode = confirm[0] - '0';
  allow = !strcmp(sender, m->me.id)
       || (m->owner_id[0] && !strcmp(sender, m->owner_id));
  /* stranger refusal in mini itself when platform gives the list */
  if (!allow && m->pf->caller_approved
      && !m->pf->caller_approved(m->pf->ctx, sender))
    return send_result(m, cid, 0, "permission denied stranger");
  /* no approved-list callback = no level-2 trust: strangers
     default to level 1 (presence), never level 2 read. With a
     callback, unapproved callers were refused above and
     approved ones get level 2. Shared-pool mode stays 1. */
  caller = allow ? 3
         : (mode != 2 && m->pf->caller_approved) ? 2 : 1;
  /* declared level as owner grading (raise-only in core) */
  o = app(levels, sizeof levels, 0, cap);
  o = app(levels, sizeof levels, o, "=");
  levels[o++] = (char)('0' + req); levels[o] = 0;
  { char signer[64]; long pexp = 0, now = 0;
    int proof_sig = 0, proof_owner = 0;
    if (m->pf->now_unix) now = m->pf->now_unix(m->pf->ctx);
    if (proof && ipin_cap_proof_verify(proof, mode, cid, target, cap,
                                       sender, args, now, signer, &pexp)) {
      proof_sig = 1;
      proof_owner = !strcmp(signer, m->me.id)
        || (m->owner_id[0] && !strcmp(signer, m->owner_id));
    }
    /* shared pool is off on mini: shared=0, confirm=2 grants nothing */
    verdict = ipin_cap_decide2(cap, levels, caller, mode, allow, 0,
                               ipin_cap_list_has(m->l3_enabled, cap),
                               args, req == 3 ? proof_owner : proof_sig);
  }
  if (verdict != IPIN_CAP_ALLOW) {
    char msg[64]; size_t mo = app(msg, sizeof msg, 0,
                                  "permission denied verdict ");
    msg[mo++] = (char)('0' + (verdict % 10)); msg[mo] = 0;
    mlog(m, "cap call denied");
    return send_result(m, cid, 0, msg);
  }
  /* authorized: record call_id now (before exec, so a crash
     during exec cannot reopen replay of an acted-on call) */
  strcpy(m->replay[m->replay_next], cid);
  m->replay_next = (m->replay_next + 1) % IPIN_MINI_REPLAY_MAX;
  if (!m->pf->cap_exec)
    return send_result(m, cid, 0, "no capability executor");
  out[0] = 0;
  if (!m->pf->cap_exec(m->pf->ctx, cap, args, out, sizeof out))
    return send_result(m, cid, 0, out[0] ? out : "capability failed");
  mlog(m, "cap call ok");
  return send_result(m, cid, 1, out);
}

/* read one frame; 1 ok. Payload points into m->buf. */
static int read_frame(ipin_mini *m, ipin_frame *fr) {
  size_t plen, total;
  if (sizeof m->buf < IPIN_FRAME_HEAD + IPIN_SIG_LEN) return 0;
  if (!m->pf->recv_all(m->pf->ctx, m->buf, IPIN_FRAME_HEAD)) return 0;
  plen = ((size_t)m->buf[63] << 24) | ((size_t)m->buf[64] << 16) |
         ((size_t)m->buf[65] << 8) | m->buf[66];
  /* bound plen BEFORE adding head/sig: on 32-bit size_t (the mini
     targets) a plen near 2^32 wraps total back under the buffer */
  if (plen > sizeof m->buf - IPIN_FRAME_HEAD - IPIN_SIG_LEN) return 0;
  total = IPIN_FRAME_HEAD + plen + IPIN_SIG_LEN;
  if (!m->pf->recv_all(m->pf->ctx, m->buf + IPIN_FRAME_HEAD,
                       plen + IPIN_SIG_LEN)) return 0;
  if (!ipin_unpack(m->buf, total, fr)) { mlog(m, "bad HQ frame"); return 0; }
  return 1;
}

/* wait for the RESULT reply to our last request, serving any
   CAP_CALL HQ forwards meanwhile. Returns 1 ok, 0 error reply,
   2 pending-approval reply, -1 connection failure. */
static int wait_result(ipin_mini *m, char *reply_out, size_t reply_cap) {
  int i;
  for (i = 0; i < 16; i++) {
    ipin_frame fr;
    if (!read_frame(m, &fr)) return -1;
    if (fr.type == IPIN_MSG_CAP_CALL) {
      if (!handle_cap_call(m, &fr)) return -1;
      continue;
    }
    if (fr.type != IPIN_MSG_RESULT) continue; /* ignore others */
    /* HQ pin (R5疑似): pinned RESULT must be signed by the HQ id;
       unpinned = connection-is-trust boundary (FREEZE 1.2). A
       wrong-signer RESULT is ignored, not acted on. */
    if (m->hq_id[0] && strcmp(fr.sender, m->hq_id)) continue;
    if (reply_out && reply_cap) {
      size_t c = fr.plen < reply_cap - 1 ? fr.plen : reply_cap - 1;
      memcpy(reply_out, fr.payload, c); reply_out[c] = 0;
    }
    /* RESULT first-word grammar (R6-3, FREEZE 1.2): ok/pending
       must end at payload end or a space/tab/newline boundary;
       "okay ..." is not ok. */
    if (fr.plen >= 2 && fr.payload[0] == 'o' && fr.payload[1] == 'k'
        && (fr.plen == 2 || fr.payload[2] == ' '
            || fr.payload[2] == '\t' || fr.payload[2] == '\n'))
      return 1;
    if (fr.plen >= 7 && !memcmp(fr.payload, "pending", 7)
        && (fr.plen == 7 || fr.payload[7] == ' '
            || fr.payload[7] == '\t' || fr.payload[7] == '\n'))
      return 2;
    return 0;
  }
  return -1;
}

/* serve forwarded calls for interval_ms (or plain sleep) */
static int serve_interval(ipin_mini *m, int interval_ms) {
  int left = interval_ms;
  if (!m->pf->wait_readable) {
    m->pf->sleep_ms(m->pf->ctx, interval_ms);
    return 1;
  }
  while (left > 0) {
    int slice = left > 1000 ? 1000 : left;
    int r = m->pf->wait_readable(m->pf->ctx, slice);
    if (r < 0) return 0;
    if (r == 0) { left -= slice; continue; }
    { ipin_frame fr;
      if (!read_frame(m, &fr)) return 0;
      if (fr.type == IPIN_MSG_CAP_CALL && !handle_cap_call(m, &fr))
        return 0;
    }
  }
  return 1;
}

int ipin_mini_run(ipin_mini *m, const char *hq_host, int hq_port,
                  const char *report_payload, int heartbeats, int interval_ms) {
  char reg[160], reply[96];
  size_t o = 0;
  int done = 0, i, r;
  if (!mini_state_ok(m) || !m->pf->connect_hq || !m->pf->send_all
      || !m->pf->recv_all || !m->pf->close_hq || !m->pf->sleep_ms)
    return -1;
  if (interval_ms < 0) interval_ms = 0; /* R6疑似: never hand a
     negative sleep to the platform or spin heartbeats unpaced
     beyond caller intent; 0 = caller-chosen no pacing. */
  if (!m->pf->connect_hq(m->pf->ctx, hq_host, hq_port)) {
    mlog(m, "connect HQ failed"); return -1;
  }
  o = app(reg, sizeof reg, o, m->name);
  app(reg, sizeof reg, o, m->ncaps ? "\nmini\nstore,report,cap" :
                                     "\nmini\nstore,report");
  for (;;) { /* register; pending = wait for owner approval, retry */
    if (!send_msg(m, IPIN_MSG_REGISTER, reg)) goto fail;
    r = wait_result(m, reply, sizeof reply);
    if (r == 1) break;
    if (r != 2) goto fail;
    mlog(m, "pending join approval, retrying");
    if (!serve_interval(m, interval_ms > 1000 ? interval_ms : 1000))
      goto fail;
  }
  mlog(m, "registered");
  if (report_payload && report_payload[0]) {
    if (!send_msg(m, IPIN_MSG_REPORT, report_payload)
        || wait_result(m, 0, 0) != 1) goto fail;
    mlog(m, "reported");
  }
  if (m->ncaps) { /* CAP_DECLARE: cap1 then name:level:desc lines */
    char decl[640]; size_t d = app(decl, sizeof decl, 0, "cap1");
    for (i = 0; i < m->ncaps; i++) {
      d = app(decl, sizeof decl, d, "\n");
      d = app(decl, sizeof decl, d, m->caps[i].name);
      d = app(decl, sizeof decl, d, ":");
      if (d + 1 < sizeof decl) decl[d++] = (char)('0' + m->caps[i].level);
      decl[d] = 0;
      d = app(decl, sizeof decl, d, ":");
      d = app(decl, sizeof decl, d, m->caps[i].desc);
    }
    if (!send_msg(m, IPIN_MSG_CAP_DECLARE, decl)) goto fail;
    r = wait_result(m, reply, sizeof reply);
    mlog(m, r == 1 ? "capabilities declared" : "cap declare refused");
    if (r < 0) goto fail;
  }
  while (heartbeats < 0 || done < heartbeats) {
    if (!send_msg(m, IPIN_MSG_HEARTBEAT, "")
        || wait_result(m, 0, 0) != 1) goto fail;
    done++;
    mlog(m, "heartbeat ok");
    if (heartbeats >= 0 && done >= heartbeats) break;
    if (!serve_interval(m, interval_ms)) goto fail;
  }
  m->pf->close_hq(m->pf->ctx);
  return done;
fail:
  mlog(m, "run failed");
  m->pf->close_hq(m->pf->ctx);
  return done ? done : -1;
}
