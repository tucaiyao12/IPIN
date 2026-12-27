/* IPIN by Tu Caiyao Ciallo~(∠・ω< )
   Layered join approval in the native C core (owner decision
   2026-12-26): a node joining a mid layer needs approval, a mid
   joining a high layer needs approval, and a node may also join a
   high layer directly (such a node has no mid-layer label index
   and must be marked as such, never claimed as indexed). Mid and
   high layers have similar capability; the role is chosen by the
   deployer in configuration, and the same program can run as mid
   or high -- the role is data, not a different binary.
   Approval decisions are signed frames (type 31): the frame
   signature is the approver's, replay of a decision is refused,
   an unapproved stranger reads no level-2 data, and the shared
   pool stays open read-only exactly as before (ipin_cap.h).
   Join approval grants the default level-2 read surface only;
   level 3 (modify / execute) still needs the ipin_cap_decide
   owner-confirm path -- approval alone never grants level 3.
   Pure logic: no OS, no allocation, no clock, no randomness.
   Boolean inputs are strict: only exactly 1 counts as true, so a
   garbage flag from a shell fails closed instead of granting. */
#ifndef IPIN_JOIN_H
#define IPIN_JOIN_H

/* Layer roles (deployer-configured; same program, any role). */
enum {
  IPIN_ROLE_NODE = 1, /* ordinary device node */
  IPIN_ROLE_MID  = 2, /* mid layer: label index for its nodes */
  IPIN_ROLE_HIGH = 3  /* high layer: queries mids, fetches live */
};

/* "node" -> 1, "mid" -> 2, "high" -> 3; anything else (NULL,
   empty, other case, surrounding space, numbers) -> 0. */
int ipin_join_role_parse(const char *s);
/* 1 -> "node", 2 -> "mid", 3 -> "high"; anything else -> NULL. */
const char *ipin_join_role_name(int role);

/* Legal joins, 1 = legal, 0 = refused:
     node -> mid    (normal: gets a mid label index)
     node -> high   (direct: NO mid index, mark honestly)
     mid  -> high   (normal upward join)
     mid  -> mid    (peer mids)
     high -> high   (peer highs)
   Everything else is refused, including node->node (nodes meet
   through a mid/high, presence is level 1), anything -> node,
   high -> mid (no downward join), and invalid role values. */
int ipin_join_legal(int from_role, int to_role);

/* Approval decision kinds (type 31 payload decision field). */
enum {
  IPIN_JOIN_APPROVE = 1,
  IPIN_JOIN_REJECT  = 2,
  IPIN_JOIN_REVOKE  = 3  /* withdraw a previous approval */
};

enum {
  IPIN_JOIN_ALLOW = 0,
  IPIN_JOIN_DENY_ROLE = 1,        /* illegal join pair / bad role */
  IPIN_JOIN_DENY_DECISION = 2,    /* decision not 1/2/3 */
  IPIN_JOIN_DENY_UNAUTHORIZED = 3,/* approver not authorized */
  IPIN_JOIN_DENY_CONFIRM = 4,     /* approve/revoke w/o owner confirm */
  IPIN_JOIN_DENY_REPLAY = 5,      /* decision id already seen */
  IPIN_JOIN_DENY_LEVEL = 6        /* access above granted level */
};

/* May this approval decision take effect? 0 = allow, else deny.
   from_role/to_role: the join pair being decided (must be legal).
   decision: IPIN_JOIN_APPROVE / REJECT / REVOKE.
   approver_authorized: shell verified the type-31 frame signature
     AND the signer is authorized for the target layer (its owner
     or allowlist). A stranger's signed decision counts for nothing.
   owner_confirmed: platform owner confirmation (device unlock /
     biometric / seed code / push approval) done by the approver's
     shell before signing; the payload confirm field is only the
     signer's attestation and is believed solely because the frame
     is signed by an authorized approver.
   replay_fresh: this decision not seen before (shell replay
     guard keyed by join_id+subject+from+to+decision, not join_id
     alone or a later revoke would be blocked; record the key when
     this returns allow, so a replayed old approve stays refused
     even after a revoke).
   Rules: approve and revoke need authorized + confirmed + fresh;
   reject of a PENDING request needs authorized + fresh (refusing
   entry is never blocked by a missing confirmation), but reject
   of an ALREADY-APPROVED subject is a removal in effect and
   needs confirmation exactly like revoke -- use the _state form
   with the subject's current approval state. The legacy form
   assumes pending and must not be used where the subject may
   already be approved. Strict booleans throughout. */
int ipin_join_approve_decide(int from_role, int to_role, int decision,
                             int approver_authorized,
                             int owner_confirmed, int replay_fresh);
int ipin_join_approve_decide_state(int from_role, int to_role,
                                   int decision,
                                   int approver_authorized,
                                   int owner_confirmed,
                                   int replay_fresh,
                                   int subject_approved);

/* May a member/stranger touch data at required_level? 0 = allow.
   approved: this identity's join to this layer is approved (and
     not revoked). Approval grants level 2 (read, the default).
   shared_pool: this exact item is currently in the shared pool
     (owner-enabled, not revoked, in window -- ipin_cap rules).
   required_level: 1 presence, 2 read, 3 modify.
   Unapproved: level 1 only, plus level 2 read-only for shared-pool
     items; a stranger's level-2 data access is refused. Approved:
     levels 1-2. Level 3 is never granted by join approval or by
     the pool through this gate; it stays on the ipin_cap_decide
     owner-confirm path. Invalid required_level is refused. */
int ipin_join_access(int approved, int shared_pool, int required_level);

#endif
