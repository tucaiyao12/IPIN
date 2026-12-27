/* IPIN mini: generic tiny-device core (identity + protocol + report
 * + capability serving). Same source for ANY device: ESP32 / ESP32-C3 /
 * STM32 / router / old phone / PC. Platform supplies callbacks; mini
 * does no OS calls, no malloc, fixed buffers only. Excludes store/
 * index/keys (HQ-side features).
 *
 * Capability serving (2026-12-26): mini declares capabilities
 * (CAP_DECLARE 26), receives CAP_CALL (27) forwarded by HQ over the
 * same connection, decides permission with the native core policy
 * (ipin_cap_decide2: level 2 read, level 3 only owner-allowlisted +
 * owner proof + item enabled locally by the owner, shared pool off),
 * runs the platform cap_exec callback, replies CAP_RESULT (28).
 * Capability names must exist in the core registry (ipin_cap.h:
 * status, files.list, code.*, light.sim); HQ refuses unknown names
 * or a declared level below the core floor, so add_cap does too.
 * A sensor/actuator maps onto status/light.sim via the callback
 * until the core registry grows generic names. */
#ifndef IPIN_MINI_H
#define IPIN_MINI_H
#include <stddef.h>
#include "../../core/ipin_core.h"
#include "../../core/ipin_proto.h"
#include "../../core/ipin_cap.h"

/* Per-device caps, compile-time configurable for bigger hardware
   (-DIPIN_MINI_BUF=... etc.); defaults are unchanged, so a default
   mini build keeps exactly its previous RAM/code size. Mini is a
   leaf node: network scale never requires a bigger mini, only
   more minis + HQ shards. Raising IPIN_MINI_BUF only lets this
   device receive longer frames (still <= the core 1MiB frame
   payload safety cap, FREEZE 1.2; mini's own buffer is the
   tighter per-device bound);
   raising caps/result/replay grows ipin_mini by that many bytes
   (~88B/cap, 65B/replay slot) -- check the target's RAM first. */
#ifndef IPIN_MINI_BUF
#define IPIN_MINI_BUF 2048   /* max frame; payload must fit */
#endif
#ifndef IPIN_MINI_MAX_CAPS
#define IPIN_MINI_MAX_CAPS 8
#endif
#ifndef IPIN_MINI_RESULT_MAX
#define IPIN_MINI_RESULT_MAX 384 /* callback result text cap */
#endif
#ifndef IPIN_MINI_REPLAY_MAX
#define IPIN_MINI_REPLAY_MAX 8 /* recent call_ids, RAM ring only */
#endif

typedef struct {
  void *ctx;
  /* load 32-byte seed; return 1 if existed. If 0, mini asks fill_random
     then save_seed. Seed = identity forever; store it safely. */
  int  (*load_seed)(void *ctx, unsigned char seed[32]);
  int  (*save_seed)(void *ctx, const unsigned char seed[32]);
  void (*fill_random)(void *ctx, unsigned char *buf, size_t n);
  /* TCP stream to HQ: connect once, send/recv exact bytes. 1=ok 0=fail */
  int  (*connect_hq)(void *ctx, const char *host, int port);
  int  (*send_all)(void *ctx, const unsigned char *buf, size_t n);
  int  (*recv_all)(void *ctx, unsigned char *buf, size_t n);
  void (*close_hq)(void *ctx);
  void (*sleep_ms)(void *ctx, int ms);
  void (*log)(void *ctx, const char *msg); /* may be NULL */
  /* ---- appended 2026-12-26, all optional (NULL = feature off) ---- */
  /* wall-clock unix seconds; required for level-3 proof expiry
     checks. NULL/<=0 fails level 3 closed, level 2 unaffected. */
  long (*now_unix)(void *ctx);
  /* 1 = HQ connection readable within timeout_ms, 0 = timeout,
     -1 = error. Lets CAP_CALL be served between heartbeats;
     without it calls are served when the next heartbeat reply is
     read (latency up to the heartbeat interval). */
  int  (*wait_readable)(void *ctx, int timeout_ms);
  /* execute one allowed capability: write NUL-terminated result
     text into out (outcap bytes), return 1 ok / 0 error (out then
     holds the error text). Called only after core permission
     decision allows; never called for denied/stranger calls. */
  int  (*cap_exec)(void *ctx, const char *cap, const char *args,
                   char *out, size_t outcap);
  /* 1 = this caller id is owner-approved for level-2 access.
     When set, mini itself refuses unapproved callers (defense in
     depth) and approved callers get level 2. When NULL, NO
     non-owner caller gets level 2 from mini (strangers default
     to level 1 presence): mini does not trust that an upstream
     HQ join gate already filtered the call (audit P11). */
  int  (*caller_approved)(void *ctx, const char *caller_id);
} ipin_mini_platform;

typedef struct {
  char name[32];
  int level; /* 1..3, never below the core floor */
  char desc[48];
} ipin_mini_cap;

typedef struct {
  ipin_identity me;
  char name[48];
  const ipin_mini_platform *pf;
  unsigned char buf[IPIN_MINI_BUF];
  /* capability serving state (fixed, no malloc) */
  ipin_mini_cap caps[IPIN_MINI_MAX_CAPS];
  int ncaps;
  char hq_id[IPIN_ID_LEN + 1];    /* optional HQ RESULT signer pin */
  char owner_id[IPIN_ID_LEN + 1]; /* level-3 allowlist + proof signer */
  char l3_enabled[128];           /* comma list, owner-enabled items */
  char payload[1024];             /* CAP_CALL payload copy */
  char result[IPIN_MINI_RESULT_MAX + 128];
  char replay[IPIN_MINI_REPLAY_MAX][65]; /* recent call_ids, RAM only */
  int replay_next;
} ipin_mini;

/* CALL ORDER (R6-1): ipin_mini_init FIRST, then set_hq_id /
   set_owner / add_cap / set_l3_enabled. init memsets the whole
   struct; set_hq_id/set_owner before init are refused (pf unset)
   instead of silently vanishing. Re-init wipes caps, pin, owner
   and the replay ring.
   init identity (create+save seed on first run). 1=ok 0=refused.
   Name hygiene = store register口径 (R5-1): non-empty, <48 chars,
   no leading/trailing space/tab, no control bytes; bad/overlong
   refused whole before any seed side effect, never truncated. */
int ipin_mini_init(ipin_mini *m, const ipin_mini_platform *pf, const char *name);
/* optional HQ identity pin: when set, RESULT replies must be
   signed by this canonical ipin1 id. Unset (default) = the HQ
   connection itself is the trust boundary (deployer-configured
   host/port; FREEZE 1.2). NULL/"" clears. 1=ok 0=refused. */
int ipin_mini_set_hq_id(ipin_mini *m, const char *hq_id);
/* declare one capability served via cap_exec. level 1..3, at or
   above the core floor; unknown names refused. Call before run.
   1=ok 0=refused (bad name/level/desc, table full, duplicate). */
int ipin_mini_add_cap(ipin_mini *m, const char *name, int level,
                      const char *desc);
/* owner identity allowed level 3 (proof must be signed by it).
   Without an owner, level 3 is unreachable except self-calls. */
int ipin_mini_set_owner(ipin_mini *m, const char *owner_id); /* 1=ok 0=refused: canonical ipin1 id only, NULL/"" clears */
/* owner locally enables/disables one level-3 item (default off).
   This is the deploy-time owner switch; remote CAP_SWITCH (29)
   is not handled by mini yet. */
int ipin_mini_set_l3_enabled(ipin_mini *m, const char *cap, int on);
/* connect + register (retrying while join approval is pending) +
   report(info lines "title\ttext\n") + CAP_DECLARE + heartbeat
   loop serving CAP_CALL between heartbeats.
   heartbeats<0 = forever; interval_ms<0 is clamped to 0;
   returns count of ok heartbeats, -1 on failure. */
int ipin_mini_run(ipin_mini *m, const char *hq_host, int hq_port,
                  const char *report_payload, int heartbeats, int interval_ms);
#endif
