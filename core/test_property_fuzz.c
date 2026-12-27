/* IPIN by Tu Caiyao Ciallo~(∠・ω< )
   Property/fuzz invariants (2026-12-26 anti-omission layer):
   random frames / permission combos / approval state machine,
   100k rounds. Invariants:
   I1 unapproved never reads level-2 private data
   I2 level 3 never allowed without owner confirm (mode1+allowlist)
      or owner pre-authorization (shared item + l3 switch on)
   I3 shared pool never delete/modify/execute/permission-change
   I4 revocation denies on the very next call; replayed old approve
      after revoke stays denied
   I5 random/tampered frames never verify
   Deterministic PRNG (fixed seed) so failures reproduce. */
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "ipin_core.h"
#include "ipin_proto.h"
#include "ipin_cap.h"
#include "ipin_join.h"

static unsigned long long rng_state = 0x20261226ULL;
static unsigned rnd(void) {
  rng_state ^= rng_state << 13; rng_state ^= rng_state >> 7;
  rng_state ^= rng_state << 17;
  return (unsigned)(rng_state >> 32);
}
static int pick(const int *v, int n) { return v[rnd() % n]; }

static long viol[6];
#define CHECK(inv, cond) do { if (!(cond)) { viol[inv]++; \
  if (viol[inv] <= 3) printf("VIOL I%d line %d\n", inv, __LINE__); } } while (0)

int main(void) {
  static const char *caps[] = {
    "code.list","status","files.list","code.read","light.sim",
    "code.run","code.write","data.write","data.delete","data.modify",
    "perm.set","permission.set","entry.write","entry.delete",
    "pool.admin","unknown.cap","", "STATUS","status "," status",
    "light.sim\x00x","code.read/../etc", NULL
  };
  static const char *args_pool[] = {
    "", ".", "on","off","toggle","status","x.py","x.c","../etc/passwd",
    "a/b.py","x.py extra","on\n2","delete","..","x.txt","main.py", NULL
  };
  static const char *levels_pool[] = {
    NULL,"","status=3","status=1","light.sim=1","code.read=3",
    "status=9","status=3abc","status= 3","status=3,code.read=3",
    "garbage","status=","=3","status==3", NULL
  };
  static const int bools[] = {0,1,2,-1,3,100};
  static const int lvls[] = {-1,0,1,2,3,4,99};
  int ncaps = (int)(sizeof caps/sizeof caps[0])-1;
  int nargs = (int)(sizeof args_pool/sizeof args_pool[0])-1;
  int nlevels = (int)(sizeof levels_pool/sizeof levels_pool[0])-1;

  /* identity for frame fuzz */
  unsigned char seed[32]; ipin_identity me;
  memset(seed, 0x42, sizeof seed);
  if (!ipin_identity_from_seed(seed, &me)) { printf("id fail\n"); return 2; }
  unsigned char frame[1024];
  size_t flen = ipin_pack(&me, 4, (const unsigned char*)"hello", 5,
                          frame, sizeof frame);
  if (!flen) { printf("pack fail\n"); return 2; }

  /* approval state machine model */
  int approved = 0, shared = 0;
  long rounds = 0, allows = 0;
  for (long i = 0; i < 100000; i++) {
    rounds++;
    const char *cap = caps[rnd() % ncaps];
    const char *args = args_pool[rnd() % nargs];
    const char *ol = levels_pool[rnd() % nlevels];
    int caller = pick(lvls, 7);
    int mode = (int)(rnd() % 5) - 1;           /* -1..3 */
    int allowlisted = pick(bools, 6);
    int sh = pick(bools, 6);
    int l3en = pick(bools, 6);
    if ((i & 1) == 0) { /* bias half the rounds toward valid combos
                           so ALLOW paths are exercised heavily */
      static const char *vc[] = {"code.list","status","files.list",
        "code.read","light.sim","code.run","code.write"};
      static const char *va[] = {"","","","main.py","on","main.py",
        "main.py x"};
      int k = rnd() % 7; cap = vc[k]; args = va[k]; ol = NULL;
      caller = 1 + rnd() % 3; mode = rnd() % 3;
      allowlisted = rnd() % 4 ? 1 : pick(bools,6);
      sh = rnd() % 4 ? 1 : pick(bools,6);
      l3en = rnd() % 4 ? 1 : pick(bools,6);
    }
    int req = ipin_cap_level(cap, ol);
    int d = ipin_cap_decide(cap, ol, caller, mode, allowlisted, sh, l3en, args);
    if (d == IPIN_CAP_ALLOW) {
      allows++;
      /* I2: legacy decide has no proof parameter, so it must
         NEVER allow a level-3 item (audit P1) */
      if (req == 3) CHECK(2, 0);
      /* I3: pool allow implies eligible, never delete/modify/exec */
      if (mode == 2) {
        CHECK(3, ipin_cap_pool_eligible(cap) == 1);
        CHECK(3, strcmp(cap,"code.run") && strcmp(cap,"code.write"));
        CHECK(3, strncmp(cap,"data.",5) && strncmp(cap,"perm",4));
      }
      /* caller level respected outside pool */
      if (mode != 2) CHECK(2, caller >= req);
    }
    /* I3 direct: never-pool caps never eligible / never pool-on */
    if (!strcmp(cap,"code.run")||!strcmp(cap,"code.write")||
        !strncmp(cap,"data.",5)||!strncmp(cap,"perm",4)||
        !strcmp(cap,"entry.delete")||!strcmp(cap,"entry.write")) {
      CHECK(3, ipin_cap_pool_eligible(cap) == 0);
      CHECK(3, ipin_cap_decide(cap,ol,3,2,1,1,1,args) != IPIN_CAP_ALLOW);
      CHECK(3, ipin_cap_switch_decide(IPIN_SW_POOL_ON,cap,0,1,1,1)
               != IPIN_CAP_ALLOW);
    }
    /* I1 join gate, random flags incl. garbage booleans */
    int ap = pick(bools, 6), sp = pick(bools, 6), rl = pick(lvls, 7);
    int ja = ipin_join_access(ap, sp, rl);
    if (ja == IPIN_JOIN_ALLOW) {
      if (rl == 2) CHECK(1, ap == 1 || sp == 1);
      CHECK(1, rl == 1 || rl == 2); /* join never grants 3 */
    }
    /* combined gate as shells must apply: join AND cap */
    if (ap != 1 && sp != 1 && rl == 2)
      CHECK(1, ja != IPIN_JOIN_ALLOW);

    /* approval state machine: random decision events */
    int from = (int)(rnd() % 5), to = (int)(rnd() % 5);
    int decision = (int)(rnd() % 5);
    int auth = pick(bools, 6), conf = pick(bools, 6), fresh = pick(bools, 6);
    int jd = ipin_join_approve_decide(from, to, decision, auth, conf, fresh);
    if (jd == IPIN_JOIN_ALLOW) {
      CHECK(4, auth == 1 && fresh == 1);
      if (decision != IPIN_JOIN_REJECT) CHECK(4, conf == 1);
      if (decision == IPIN_JOIN_APPROVE) approved = 1;
      if (decision == IPIN_JOIN_REVOKE) {
        approved = 0;
        /* I4: very next access denied; replayed approve denied */
        CHECK(4, ipin_join_access(approved, 0, 2) != IPIN_JOIN_ALLOW);
        CHECK(4, ipin_join_approve_decide(1,2,IPIN_JOIN_APPROVE,1,1,0)
                 != IPIN_JOIN_ALLOW);
      }
      if (decision == IPIN_JOIN_REJECT) approved = 0;
    }
    /* pool share/revoke toggle via switch gate */
    int kind = 1 + (int)(rnd() % 6);
    int sd = ipin_cap_switch_decide(kind, cap, (int)(rnd()%5),
                                    pick(bools,6), pick(bools,6), pick(bools,6));
    if (sd == IPIN_CAP_ALLOW && kind == IPIN_SW_POOL_OFF) {
      shared = 0;
      /* I4 pool: next pool call denied */
      CHECK(4, ipin_cap_decide(cap,ol,2,2,1,shared,1,args)
               != IPIN_CAP_ALLOW || !ipin_cap_floor(cap));
    }
    if (sd == IPIN_CAP_ALLOW && kind == IPIN_SW_POOL_ON) shared = 1;

    /* I5 random frame / tampered frame */
    if ((i & 7) == 0) {
      unsigned char buf[512]; ipin_frame out;
      size_t n = rnd() % sizeof buf;
      for (size_t k = 0; k < n; k++) buf[k] = (unsigned char)rnd();
      if (ipin_unpack(buf, n, &out)) {
        /* astronomically unlikely; if it verifies it must re-verify */
        CHECK(5, ipin_unpack(buf, n, &out) == 1);
        printf("note: random frame verified (investigate)\n");
        viol[5]++;
      }
      unsigned char t[1024]; memcpy(t, frame, flen);
      size_t pos = rnd() % flen;
      t[pos] ^= (unsigned char)(1 + rnd() % 255);
      ipin_frame o2;
      CHECK(5, ipin_unpack(t, flen, &o2) == 0);
      /* truncated */
      CHECK(5, ipin_unpack(frame, flen - 1 - (rnd() % 64), &o2) == 0);
    }
  }
  long total = viol[1]+viol[2]+viol[3]+viol[4]+viol[5];
  printf("property_fuzz rounds=%ld allows=%ld violations I1=%ld I2=%ld "
         "I3=%ld I4=%ld I5=%ld total=%ld\n",
         rounds, allows, viol[1], viol[2], viol[3], viol[4], viol[5], total);
  printf(total ? "FAIL\n" : "OK 100000 rounds invariants hold\n");
  return total ? 1 : 0;
}
