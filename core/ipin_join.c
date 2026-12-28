/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) -- layered join approval, core C. */
#include "ipin_join.h"
#include <string.h>

int ipin_join_role_parse(const char *s) {
  if (!s) return 0;
  if (!strcmp(s, "node")) return IPIN_ROLE_NODE;
  if (!strcmp(s, "mid")) return IPIN_ROLE_MID;
  if (!strcmp(s, "high")) return IPIN_ROLE_HIGH;
  return 0;
}

const char *ipin_join_role_name(int role) {
  switch (role) {
    case IPIN_ROLE_NODE: return "node";
    case IPIN_ROLE_MID: return "mid";
    case IPIN_ROLE_HIGH: return "high";
    default: return 0;
  }
}

int ipin_join_legal(int from_role, int to_role) {
  switch (from_role) {
    case IPIN_ROLE_NODE:
      /* to mid (indexed) or directly to high (no mid index) */
      return to_role == IPIN_ROLE_MID || to_role == IPIN_ROLE_HIGH;
    case IPIN_ROLE_MID:
      return to_role == IPIN_ROLE_MID || to_role == IPIN_ROLE_HIGH;
    case IPIN_ROLE_HIGH:
      return to_role == IPIN_ROLE_HIGH;
    default:
      return 0;
  }
}

int ipin_join_approve_decide_state(int from_role, int to_role,
                                   int decision,
                                   int approver_authorized,
                                   int owner_confirmed,
                                   int replay_fresh,
                                   int subject_approved) {
  if (!ipin_join_legal(from_role, to_role)) return IPIN_JOIN_DENY_ROLE;
  if (decision != IPIN_JOIN_APPROVE && decision != IPIN_JOIN_REJECT
      && decision != IPIN_JOIN_REVOKE)
    return IPIN_JOIN_DENY_DECISION;
  /* strict booleans: only exactly 1 is true (fail closed) */
  if (approver_authorized != 1) return IPIN_JOIN_DENY_UNAUTHORIZED;
  if (replay_fresh != 1) return IPIN_JOIN_DENY_REPLAY;
  if (subject_approved != 0 && subject_approved != 1)
    return IPIN_JOIN_DENY_CONFIRM;
  /* reject of an already-approved subject removes access: it
     needs owner confirmation like revoke, or a stray/forged-flag
     reject silently kicks a member out */
  if ((decision != IPIN_JOIN_REJECT || subject_approved == 1)
      && owner_confirmed != 1)
    return IPIN_JOIN_DENY_CONFIRM;
  return IPIN_JOIN_ALLOW;
}
int ipin_join_approve_decide(int from_role, int to_role, int decision,
                             int approver_authorized,
                             int owner_confirmed, int replay_fresh) {
  return ipin_join_approve_decide_state(from_role, to_role, decision,
                                        approver_authorized,
                                        owner_confirmed, replay_fresh,
                                        1); /* unknown state: assume
                                               approved, fail closed */
}

int ipin_join_access(int approved, int shared_pool, int required_level) {
  if (required_level < 1 || required_level > 3)
    return IPIN_JOIN_DENY_LEVEL;
  if (required_level == 1) return IPIN_JOIN_ALLOW; /* presence */
  if (required_level == 2) {
    /* read: approved members, or anyone for a shared-pool item;
       an unapproved stranger reads no other level-2 data */
    if (approved == 1 || shared_pool == 1) return IPIN_JOIN_ALLOW;
    return IPIN_JOIN_DENY_LEVEL;
  }
  /* level 3: join approval and the shared pool never grant modify;
     that stays on the ipin_cap_decide owner-confirm path */
  return IPIN_JOIN_DENY_LEVEL;
}
