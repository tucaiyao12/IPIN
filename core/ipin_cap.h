/* IPIN by Tu Caiyao Ciallo~(∠・ω< )
   Capability policy in the native C core (owner decision 2026-12-26):
   security decisions live here, shells only execute. Every capability
   and every code/function capability is graded individually by the
   owner: level 1 list what exists, level 2 read data/code, level 3
   control / execute / modify with owner confirm + allowlist. Owner
   may raise a level, never lower the floor. Shared pool: default off,
   owner enables item by item; a level-3 capability may be shared
   item by item with parameter whitelist, rate limit and time window,
   revocation effective immediately. Executing code, modifying or
   deleting data, and changing permissions NEVER enter the pool;
   level-3 data is never shared. Level-3 capabilities are OFF by
   default; the owner enables each item with a signed switch command
   (owner key + platform confirm: device unlock / biometric / seed
   code / push approval, shell-adapted) and every switch is recorded
   by the shell. Daily level-2 use needs no repeated verification;
   enabling level 3, enabling sharing and changing a grading do.
   Pure logic: no OS, no allocation. */
#ifndef IPIN_CAP_H
#define IPIN_CAP_H
#include <stddef.h>
#include "ipin_core.h"

/* name+floor only: description text is shell display data, not base */
typedef struct { const char *name; int floor; } ipin_cap_def;
extern const ipin_cap_def IPIN_CAPS[];
extern const int IPIN_NCAPS;

/* floor level for a capability, 0 = unknown capability */
int ipin_cap_floor(const char *cap);
/* owner grading "status=3,code.read=3": raise only, clamp 1..3 */
int ipin_cap_level(const char *cap, const char *owner_levels);
/* may this capability ever enter the shared pool? */
int ipin_cap_pool_eligible(const char *cap);
/* parameter whitelist per capability; 1 = args acceptable */
int ipin_cap_args_ok(const char *cap, const char *args);

enum {
  IPIN_CAP_ALLOW = 0,
  IPIN_CAP_DENY_UNKNOWN = 1,
  IPIN_CAP_DENY_LEVEL = 2,     /* caller level below required */
  IPIN_CAP_DENY_CONFIRM = 3,   /* level 3 without owner confirm */
  IPIN_CAP_DENY_ALLOWLIST = 4, /* confirm/shared from non-allowlisted */
  IPIN_CAP_DENY_POOL = 5,      /* not shared / pool off / never-pool */
  IPIN_CAP_DENY_ARGS = 6,      /* parameter outside whitelist */
  IPIN_CAP_DENY_RATE = 7,      /* rate limit / outside time window */
  IPIN_CAP_DENY_REPLAY = 8,
  IPIN_CAP_DENY_DISABLED = 9,  /* level-3 switch off (default) */
  IPIN_CAP_DENY_OWNER = 10     /* switch not owner-signed */
};

/* 1 = cap is in a comma list "light.sim,code.run" (enabled set) */
int ipin_cap_list_has(const char *list, const char *cap);

/* mode: 0 normal call, 1 owner-confirmed, 2 shared-pool call.
   caller_level: exactly 1..3. Boolean inputs are STRICT: only
   exactly 1 is true; 2/-1/garbage fails closed (never "nonzero").
   allowlisted: caller id is owner-trusted for level 3.
   shared: LOCALLY VERIFIED pool membership for this exact item
   (node pool state, or a verified HQ/owner pool proof) -- never
   the caller's confirm=2 self-report. The shell must not pass
   the payload flag here.
   l3_enabled: owner has switched this exact level-3 item on
   (default off; pool sharing alone does not enable execution).
   proof_verified: an ipin_cap_proof_verify() proof by an
   authorized signer (owner for level 3; HQ/owner for pool) was
   checked by the node for this exact call. Required for any
   level-3 execution, in mode 1 and in mode 2 alike.
   Shared-pool surface: a stranger (caller_level 1, not
   allowlisted) may read level<=2 pooled items; confirm=2 on a
   non-pooled item is refused for everyone, allowlisted or not;
   level-3 pooled items additionally need allowlist + proof. */
int ipin_cap_decide3(const char *cap, const char *owner_levels,
                     int caller_level, int mode, int allowlisted,
                     int shared, int l3_enabled, const char *args,
                     int owner_proof_verified,
                     int pool_proof_verified);
/* Legacy ambiguous proof form: pooled level 3 always denied;
   use decide3 so HQ pool proof cannot pass as owner proof. */
int ipin_cap_decide2(const char *cap, const char *owner_levels,
                     int caller_level, int mode, int allowlisted,
                     int shared, int l3_enabled, const char *args,
                     int proof_verified);
/* Legacy entry point, kept only so old callers still link.
   It has NO proof parameter, so it can never authorize a
   level-3 execution: proof_verified is forced to 0 and any
   level-3 item is refused (DENY_CONFIRM) however allowlisted
   the caller claims to be. Level<=2 decisions are unchanged.
   Shells must use ipin_cap_decide2 with a real proof check
   for level 3 (audit P1, 2026-12-27). */
int ipin_cap_decide(const char *cap, const char *owner_levels,
                    int caller_level, int mode, int allowlisted,
                    int shared, int l3_enabled, const char *args);

/* ---- owner/HQ proof tail field for CAP_CALL (appended field,
   frozen payload fields untouched): a 6th payload line
     proof1:<signer_id>:<expiry_unix>:<sig_hex128>
   sig = signer identity signature over
     "IPIN-CAP-PROOF-1\n<mode>\n<call_id>\n<target>\n<cap>\n"
     "<caller_id>\n<expiry>\n<args>"
   Binding call_id+target+cap+caller+args+mode+expiry stops a
   proof being moved to another call, node, capability or caller.
   The node verifies the signature, that expiry is in the near
   future, and that signer_id is authorized for the purpose
   (owner ids for level 3; HQ/owner pool ids for shared pool).
   Old receivers ignore the extra line; new nodes refuse level-3
   / pooled calls whose proof is absent or invalid. */
/* SAFETY cap, not configurable: proof text is a fixed-format tail
   (signer id + expiry + 128 hex sig); anything longer is malformed,
   and every node/mini must accept exactly the same proofs. */
#define IPIN_CAP_PROOF_MAX 256
int ipin_cap_proof_sign(const ipin_identity *signer, int mode,
                        const char *call_id, const char *target,
                        const char *cap, const char *caller_id,
                        const char *args, long expiry,
                        char *out, size_t outcap);
/* 1 = signature valid for these exact fields AND expiry in
   (now, now+IPIN_CAP_PROOF_MAX_TTL]; an expired or far-future
   proof is refused here, inside the verifier, so a caller that
   forgets its own expiry check cannot accept a stale proof
   (Codex review round 3, 2026-12-26). now<=0 fails closed.
   signer_out and expiry_out are filled (zeroed first, also on
   failure). The caller still checks signer authorization. */
/* SAFETY cap, not configurable: an owner/HQ proof may live at most
   1h, bounding replay of a captured proof. Callers mint fresh
   proofs per call; scale never needs a longer-lived proof. */
#define IPIN_CAP_PROOF_MAX_TTL 3600
int ipin_cap_proof_verify(const char *proof, int mode,
                          const char *call_id, const char *target,
                          const char *cap, const char *caller_id,
                          const char *args, long now,
                          char signer_out[64], long *expiry_out);

/* ---- owner switch commands (signed + confirm + replay + record) ----
   Dangerous direction (enable level 3, enable sharing, change
   grading) requires owner signature AND platform owner confirmation
   (device unlock / biometric / seed code / push approval; the shell
   sets owner_confirmed only after that check). Safe direction
   (disable / revoke) requires owner signature only, so revocation
   is never blocked. Shell records every attempt. */
enum {
  IPIN_SW_L3_ON = 1, IPIN_SW_L3_OFF = 2,
  IPIN_SW_POOL_ON = 3, IPIN_SW_POOL_OFF = 4,
  IPIN_SW_SET_LEVEL = 5 /* value = new level, floor..3 */
};
int ipin_cap_switch_decide(int kind, const char *cap, int value,
                           int owner_signed, int owner_confirmed,
                           int replay_fresh);

/* rate limit + time window gate (fixed window counter).
   Fail closed: limit<=0 or window_sec<=0 disables the gate
   (every check refused, never silently defaulted open);
   now<=0 is refused (now=0 used to reset the window on every
   call, i.e. no limit at all); a backwards clock is refused
   rather than resetting the counter. expires_at is exclusive. */
typedef struct {
  long window_start; long window_sec; int limit; int count;
  long expires_at; /* 0 = no expiry */
  int started;     /* window_start is valid (0 is not a sentinel) */
} ipin_cap_gate;
void ipin_cap_gate_init(ipin_cap_gate *g, int limit, long window_sec,
                        long expires_at);
/* 1 = allowed (and counted), 0 = over rate / expired / bad input */
int ipin_cap_gate_check(ipin_cap_gate *g, long now);

/* replay guard: last IPIN_CAP_REPLAY_MAX call ids, duplicates
   refused. The ring WRAPS: after that many newer ids an old id is
   fresh again in memory, and a restart forgets everything. Shells
   that execute must persist ids (export/import below, or an
   append-only log checked exactly) and refuse when persistence
   fails. SAFETY cap, deliberately not configurable: the persisted
   state blob (u16 n + ids[MAX][65]) assumes exactly this size and
   mini-class RAM budgets it; raising needs a new state version. */
#define IPIN_CAP_REPLAY_MAX 128
typedef struct { char ids[IPIN_CAP_REPLAY_MAX][65]; int n; int next; }
  ipin_cap_replay;
/* 1 = fresh (recorded), 0 = duplicate/invalid/corrupt guard */
int ipin_cap_replay_check(ipin_cap_replay *r, const char *call_id);
#define IPIN_CAP_REPLAY_STATE_LEN (23 + IPIN_CAP_REPLAY_MAX*65)
size_t ipin_cap_replay_export(const ipin_cap_replay *r,
                              unsigned char *out, size_t cap);
int ipin_cap_replay_import(ipin_cap_replay *r,
                           const unsigned char *buf, size_t len);

#endif
