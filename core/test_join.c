/* IPIN layered join approval tests (2026-12-26). */
#include "ipin_join.h"
#include "ipin_proto.h"
#include <stdio.h>
#include <string.h>
static int fails = 0, total = 0;
#define CHECK(name, cond) do { total++; \
  if (!(cond)) { fails++; printf("FAIL %s\n", name); } } while (0)
int main(void) {
  int f, t;
  /* frozen numbers: roles, decisions, appended types, old types */
  CHECK("role values", IPIN_ROLE_NODE == 1 && IPIN_ROLE_MID == 2
        && IPIN_ROLE_HIGH == 3);
  CHECK("decision values", IPIN_JOIN_APPROVE == 1
        && IPIN_JOIN_REJECT == 2 && IPIN_JOIN_REVOKE == 3);
  CHECK("type30/31 appended", IPIN_MSG_JOIN_REQUEST == 30
        && IPIN_MSG_JOIN_DECISION == 31);
  CHECK("old types untouched", IPIN_MSG_REGISTER == 1
        && IPIN_MSG_ENCRYPTED == 6 && IPIN_MSG_ENCRYPTED2 == 25
        && IPIN_MSG_CAP_SWITCH == 29);
  /* role parse/name roundtrip + strict rejection */
  CHECK("parse node", ipin_join_role_parse("node") == 1);
  CHECK("parse mid", ipin_join_role_parse("mid") == 2);
  CHECK("parse high", ipin_join_role_parse("high") == 3);
  CHECK("name node", !strcmp(ipin_join_role_name(1), "node"));
  CHECK("name mid", !strcmp(ipin_join_role_name(2), "mid"));
  CHECK("name high", !strcmp(ipin_join_role_name(3), "high"));
  CHECK("roundtrip", ipin_join_role_parse(ipin_join_role_name(2)) == 2);
  CHECK("parse NULL", ipin_join_role_parse(0) == 0);
  CHECK("parse empty", ipin_join_role_parse("") == 0);
  CHECK("parse case", ipin_join_role_parse("NODE") == 0
        && ipin_join_role_parse("Mid") == 0);
  CHECK("parse synonyms refused", ipin_join_role_parse("middle") == 0
        && ipin_join_role_parse("top") == 0
        && ipin_join_role_parse("hq") == 0);
  CHECK("parse space/number refused", ipin_join_role_parse(" node") == 0
        && ipin_join_role_parse("node ") == 0
        && ipin_join_role_parse("1") == 0
        && ipin_join_role_parse("node\nmid") == 0);
  CHECK("name invalid NULL", ipin_join_role_name(0) == 0
        && ipin_join_role_name(4) == 0 && ipin_join_role_name(-1) == 0);
  /* full 3x3 legal matrix: exactly the five legal pairs */
  {
    static const int legal[4][4] = { /* [from][to], index 0 unused */
      {0,0,0,0}, {0,0,1,1}, {0,0,1,1}, {0,0,0,1}
    };
    for (f = 1; f <= 3; f++)
      for (t = 1; t <= 3; t++) {
        char nm[32]; sprintf(nm, "legal %d->%d", f, t);
        CHECK(nm, ipin_join_legal(f, t) == legal[f][t]);
      }
  }
  CHECK("legal invalid roles", !ipin_join_legal(0, 2)
        && !ipin_join_legal(1, 0) && !ipin_join_legal(4, 3)
        && !ipin_join_legal(1, 4) && !ipin_join_legal(-1, 3)
        && !ipin_join_legal(0, 0));
  /* approve: every legal pair, all gates satisfied */
  CHECK("approve node->mid", ipin_join_approve_decide(1,2,1, 1,1,1) == 0);
  CHECK("approve node->high direct",
        ipin_join_approve_decide(1,3,1, 1,1,1) == 0);
  CHECK("approve mid->high", ipin_join_approve_decide(2,3,1, 1,1,1) == 0);
  CHECK("approve mid->mid", ipin_join_approve_decide(2,2,1, 1,1,1) == 0);
  CHECK("approve high->high", ipin_join_approve_decide(3,3,1, 1,1,1) == 0);
  /* illegal pairs refused even with every flag set */
  CHECK("approve node->node refused",
        ipin_join_approve_decide(1,1,1, 1,1,1) == IPIN_JOIN_DENY_ROLE);
  CHECK("approve mid->node refused",
        ipin_join_approve_decide(2,1,1, 1,1,1) == IPIN_JOIN_DENY_ROLE);
  CHECK("approve high->node refused",
        ipin_join_approve_decide(3,1,1, 1,1,1) == IPIN_JOIN_DENY_ROLE);
  CHECK("approve high->mid refused",
        ipin_join_approve_decide(3,2,1, 1,1,1) == IPIN_JOIN_DENY_ROLE);
  CHECK("approve bad role refused",
        ipin_join_approve_decide(0,2,1, 1,1,1) == IPIN_JOIN_DENY_ROLE
        && ipin_join_approve_decide(1,9,1, 1,1,1) == IPIN_JOIN_DENY_ROLE);
  /* approve gates: each one missing, and strict booleans */
  CHECK("approve unauthorized (stranger signer)",
        ipin_join_approve_decide(1,2,1, 0,1,1)
        == IPIN_JOIN_DENY_UNAUTHORIZED);
  CHECK("approve no owner confirm",
        ipin_join_approve_decide(1,2,1, 1,0,1) == IPIN_JOIN_DENY_CONFIRM);
  CHECK("approve replay",
        ipin_join_approve_decide(1,2,1, 1,1,0) == IPIN_JOIN_DENY_REPLAY);
  CHECK("approve garbage flags fail closed",
        ipin_join_approve_decide(1,2,1, 2,1,1)
        == IPIN_JOIN_DENY_UNAUTHORIZED
        && ipin_join_approve_decide(1,2,1, 1,2,1)
        == IPIN_JOIN_DENY_CONFIRM
        && ipin_join_approve_decide(1,2,1, 1,1,-1)
        == IPIN_JOIN_DENY_REPLAY);
  /* reject: authorized + fresh, confirmation not required */
  CHECK("legacy reject assumes approved, needs confirm",
        ipin_join_approve_decide(1,2,2, 1,0,1) == IPIN_JOIN_DENY_CONFIRM);
  CHECK("pending reject ok no confirm",
        ipin_join_approve_decide_state(1,2,2, 1,0,1,0) == 0);
  CHECK("reject ok with confirm",
        ipin_join_approve_decide(2,3,2, 1,1,1) == 0);
  CHECK("reject unauthorized",
        ipin_join_approve_decide(1,2,2, 0,0,1)
        == IPIN_JOIN_DENY_UNAUTHORIZED);
  CHECK("reject replay",
        ipin_join_approve_decide(1,2,2, 1,0,0) == IPIN_JOIN_DENY_REPLAY);
  CHECK("reject illegal pair",
        ipin_join_approve_decide(3,2,2, 1,0,1) == IPIN_JOIN_DENY_ROLE);
  /* revoke: same gates as approve (authorized + confirmed + fresh) */
  CHECK("revoke ok", ipin_join_approve_decide(1,3,3, 1,1,1) == 0);
  CHECK("revoke unauthorized",
        ipin_join_approve_decide(1,3,3, 0,1,1)
        == IPIN_JOIN_DENY_UNAUTHORIZED);
  CHECK("revoke no owner confirm",
        ipin_join_approve_decide(1,3,3, 1,0,1) == IPIN_JOIN_DENY_CONFIRM);
  CHECK("revoke replay (old approve cannot undo it)",
        ipin_join_approve_decide(1,3,1, 1,1,0) == IPIN_JOIN_DENY_REPLAY);
  /* invalid decision values */
  CHECK("decision invalid", ipin_join_approve_decide(1,2,0, 1,1,1)
        == IPIN_JOIN_DENY_DECISION
        && ipin_join_approve_decide(1,2,4, 1,1,1)
        == IPIN_JOIN_DENY_DECISION
        && ipin_join_approve_decide(1,2,-1, 1,1,1)
        == IPIN_JOIN_DENY_DECISION);
  /* access: unapproved stranger, no pool */
  CHECK("stranger L1 presence", ipin_join_access(0,0,1) == 0);
  CHECK("stranger L2 refused", ipin_join_access(0,0,2)
        == IPIN_JOIN_DENY_LEVEL);
  CHECK("stranger L3 refused", ipin_join_access(0,0,3)
        == IPIN_JOIN_DENY_LEVEL);
  /* access: unapproved, shared-pool item stays open read-only */
  CHECK("pool stranger L1", ipin_join_access(0,1,1) == 0);
  CHECK("pool stranger L2 read ok", ipin_join_access(0,1,2) == 0);
  CHECK("pool stranger L3 refused", ipin_join_access(0,1,3)
        == IPIN_JOIN_DENY_LEVEL);
  /* access: approved member reads by level, pool or not */
  CHECK("approved L1", ipin_join_access(1,0,1) == 0);
  CHECK("approved L2", ipin_join_access(1,0,2) == 0);
  CHECK("approved+pool L2", ipin_join_access(1,1,2) == 0);
  CHECK("approved L3 not by approval alone",
        ipin_join_access(1,0,3) == IPIN_JOIN_DENY_LEVEL
        && ipin_join_access(1,1,3) == IPIN_JOIN_DENY_LEVEL);
  /* access: invalid level and garbage flags fail closed */
  CHECK("access bad level", ipin_join_access(1,1,0)
        == IPIN_JOIN_DENY_LEVEL
        && ipin_join_access(1,1,4) == IPIN_JOIN_DENY_LEVEL
        && ipin_join_access(1,1,-1) == IPIN_JOIN_DENY_LEVEL);
  CHECK("access garbage flags", ipin_join_access(2,0,2)
        == IPIN_JOIN_DENY_LEVEL
        && ipin_join_access(0,2,2) == IPIN_JOIN_DENY_LEVEL);
  /* F1: reject of already-approved subject needs confirm */
  CHECK("reject approved no confirm denied",
        ipin_join_approve_decide_state(1,2,2, 1,0,1,1)
        == IPIN_JOIN_DENY_CONFIRM);
  CHECK("reject approved with confirm ok",
        ipin_join_approve_decide_state(1,2,2, 1,1,1,1) == 0);
  CHECK("reject pending no confirm ok (state form)",
        ipin_join_approve_decide_state(1,2,2, 1,0,1,0) == 0);
  CHECK("reject garbage subject_approved denied",
        ipin_join_approve_decide_state(1,2,2, 1,1,1,2)
        == IPIN_JOIN_DENY_CONFIRM);
  printf("join approval: %d/%d ok\n", total - fails, total);
  return fails ? 1 : 0;
}
