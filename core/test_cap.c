/* IPIN capability policy attack tests (2026-12-26). */
#include "ipin_cap.h"
#include "ipin_core.h"
#include <stdio.h>
#include <string.h>
static int fails = 0, total = 0;
#define CHECK(name, cond) do { total++; \
  if (!(cond)) { fails++; printf("FAIL %s\n", name); } } while (0)
int main(void) {
  ipin_cap_gate g; ipin_cap_replay r; int i;
  /* grading: floors, owner raise only */
  CHECK("code.list floor1", ipin_cap_floor("code.list") == 1);
  CHECK("code.read floor2", ipin_cap_floor("code.read") == 2);
  CHECK("light floor3", ipin_cap_floor("light.sim") == 3);
  CHECK("owner raise", ipin_cap_level("status", "status=3") == 3);
  CHECK("owner cannot lower", ipin_cap_level("light.sim", "light.sim=1") == 3);
  CHECK("unknown cap", ipin_cap_floor("nope") == 0);
  /* normal calls */
  CHECK("L1 list ok", ipin_cap_decide("code.list", 0, 1, 0, 0, 0, 0, "") == 0);
  CHECK("L1 read denied", ipin_cap_decide("code.read", 0, 1, 0, 0, 0, 0, "a.py")
        == IPIN_CAP_DENY_LEVEL);
  CHECK("L2 read ok", ipin_cap_decide("code.read", 0, 2, 0, 0, 0, 0, "a.py") == 0);
  CHECK("L3 no confirm", ipin_cap_decide("light.sim", 0, 3, 0, 1, 0, 1, "on")
        == IPIN_CAP_DENY_CONFIRM);
  CHECK("forged confirm stranger",
        ipin_cap_decide("light.sim", 0, 3, 1, 0, 0, 1, "on")
        == IPIN_CAP_DENY_ALLOWLIST);
  CHECK("owner confirm+proof ok",
        ipin_cap_decide2("light.sim", 0, 3, 1, 1, 0, 1, "on", 1) == 0);
  CHECK("legacy decide never allows L3 (audit P1)",
        ipin_cap_decide("light.sim", 0, 3, 1, 1, 0, 1, "on")
        == IPIN_CAP_DENY_CONFIRM);
  CHECK("raised status needs L3",
        ipin_cap_decide("status", "status=3", 2, 0, 0, 0, 1, "")
        == IPIN_CAP_DENY_LEVEL);
  /* parameter whitelist */
  CHECK("light bad param", ipin_cap_decide("light.sim", 0, 3, 1, 1, 0, 1,
        "on;rm") == IPIN_CAP_DENY_ARGS);
  CHECK("code.read traversal", ipin_cap_decide("code.read", 0, 2, 0, 0, 0, 0,
        "../seed") == IPIN_CAP_DENY_ARGS);
  CHECK("code.run non-py", ipin_cap_decide("code.run", 0, 3, 1, 1, 0, 1,
        "a.sh") == IPIN_CAP_DENY_ARGS);
  /* shared pool: L3 capability item-by-item, never-pool set */
  CHECK("pool light shared+owner proof ok",
        ipin_cap_decide3("light.sim", 0, 2, 2, 1, 1, 1, "on", 1, 0) == 0);
  CHECK("pool light HQ proof alone denied",
        ipin_cap_decide3("light.sim", 0, 2, 2, 1, 1, 1, "on", 0, 1)
        == IPIN_CAP_DENY_CONFIRM);
  CHECK("legacy decide2 pooled L3 denied",
        ipin_cap_decide2("light.sim", 0, 2, 2, 1, 1, 1, "on", 1)
        == IPIN_CAP_DENY_CONFIRM);
  CHECK("args CR denied", !ipin_cap_args_ok("code.write", "a.py x\ry"));
  CHECK("legacy decide never allows pooled L3 (audit P1)",
        ipin_cap_decide("light.sim", 0, 2, 2, 1, 1, 1, "on")
        == IPIN_CAP_DENY_CONFIRM);
  CHECK("pool light not shared/revoked",
        ipin_cap_decide("light.sim", 0, 2, 2, 1, 0, 1, "on")
        == IPIN_CAP_DENY_POOL);
  CHECK("pool L3 stranger denied",
        ipin_cap_decide("light.sim", 0, 1, 2, 0, 1, 1, "on")
        == IPIN_CAP_DENY_ALLOWLIST);
  CHECK("pool L2 stranger open",
        ipin_cap_decide2("code.read", 0, 1, 2, 0, 1, 0, "a.py", 0) == 0);
  CHECK("pool L2 whitelist not pooled no bypass",
        ipin_cap_decide2("code.read", 0, 3, 2, 1, 0, 0, "a.py", 1)
        == IPIN_CAP_DENY_POOL);
  CHECK("pool L2 stranger not pooled denied",
        ipin_cap_decide2("code.read", 0, 1, 2, 0, 0, 0, "a.py", 0)
        == IPIN_CAP_DENY_POOL);
  CHECK("pool light bad param",
        ipin_cap_decide("light.sim", 0, 2, 2, 1, 1, 1, "on;rm")
        == IPIN_CAP_DENY_ARGS);
  CHECK("pool code.run never",
        ipin_cap_decide("code.run", 0, 2, 2, 1, 1, 1, "a.py")
        == IPIN_CAP_DENY_POOL);
  CHECK("pool code.write never",
        ipin_cap_decide("code.write", 0, 2, 2, 1, 1, 1, "a.py x")
        == IPIN_CAP_DENY_POOL);
  CHECK("pool data.delete never",
        ipin_cap_decide("data.delete", 0, 2, 2, 1, 1, 1, "")
        == IPIN_CAP_DENY_UNKNOWN);
  CHECK("pool eligibility", ipin_cap_pool_eligible("light.sim")
        && !ipin_cap_pool_eligible("code.run")
        && !ipin_cap_pool_eligible("code.write")
        && !ipin_cap_pool_eligible("data.delete")
        && !ipin_cap_pool_eligible("perm.set"));
  CHECK("pool code.read shared ok",
        ipin_cap_decide("code.read", 0, 2, 2, 1, 1, 0, "a.py") == 0);
  /* level-3 switch: default off, owner enables item by item */
  CHECK("L3 default off owner call denied",
        ipin_cap_decide("light.sim", 0, 3, 1, 1, 0, 0, "on")
        == IPIN_CAP_DENY_DISABLED);
  CHECK("L3 default off pool call denied",
        ipin_cap_decide("light.sim", 0, 2, 2, 1, 1, 0, "on")
        == IPIN_CAP_DENY_DISABLED);
  CHECK("enabled list", ipin_cap_list_has("light.sim,code.run", "code.run")
        && !ipin_cap_list_has("light.sim", "code.run")
        && !ipin_cap_list_has("", "light.sim")
        && !ipin_cap_list_has("light.simx", "light.sim"));
  /* switch commands: owner key + confirm + fresh, safe dir easy */
  CHECK("switch l3-on ok",
        ipin_cap_switch_decide(IPIN_SW_L3_ON, "light.sim", 0, 1, 1, 1) == 0);
  CHECK("switch l3-on no confirm (accidental tap)",
        ipin_cap_switch_decide(IPIN_SW_L3_ON, "light.sim", 0, 1, 0, 1)
        == IPIN_CAP_DENY_CONFIRM);
  CHECK("switch forged owner",
        ipin_cap_switch_decide(IPIN_SW_L3_ON, "light.sim", 0, 0, 1, 1)
        == IPIN_CAP_DENY_OWNER);
  CHECK("switch replay",
        ipin_cap_switch_decide(IPIN_SW_L3_ON, "light.sim", 0, 1, 1, 0)
        == IPIN_CAP_DENY_REPLAY);
  CHECK("switch pool-on code.run never",
        ipin_cap_switch_decide(IPIN_SW_POOL_ON, "code.run", 0, 1, 1, 1)
        == IPIN_CAP_DENY_POOL);
  CHECK("switch pool-on light ok",
        ipin_cap_switch_decide(IPIN_SW_POOL_ON, "light.sim", 0, 1, 1, 1) == 0);
  CHECK("switch set-level below floor",
        ipin_cap_switch_decide(IPIN_SW_SET_LEVEL, "light.sim", 1, 1, 1, 1)
        == IPIN_CAP_DENY_LEVEL);
  CHECK("switch set-level raise ok",
        ipin_cap_switch_decide(IPIN_SW_SET_LEVEL, "status", 3, 1, 1, 1) == 0);
  CHECK("switch set-level no confirm",
        ipin_cap_switch_decide(IPIN_SW_SET_LEVEL, "status", 3, 1, 0, 1)
        == IPIN_CAP_DENY_CONFIRM);
  CHECK("switch off no confirm needed",
        ipin_cap_switch_decide(IPIN_SW_L3_OFF, "light.sim", 0, 1, 0, 1) == 0);
  CHECK("switch off forged owner",
        ipin_cap_switch_decide(IPIN_SW_L3_OFF, "light.sim", 0, 0, 0, 1)
        == IPIN_CAP_DENY_OWNER);
  CHECK("switch unknown cap",
        ipin_cap_switch_decide(IPIN_SW_L3_ON, "nope", 0, 1, 1, 1)
        == IPIN_CAP_DENY_UNKNOWN);
  /* rate limit + time window */
  ipin_cap_gate_init(&g, 3, 60, 1000);
  CHECK("gate 1", ipin_cap_gate_check(&g, 100));
  CHECK("gate 2", ipin_cap_gate_check(&g, 101));
  CHECK("gate 3", ipin_cap_gate_check(&g, 102));
  CHECK("gate over rate", !ipin_cap_gate_check(&g, 103));
  CHECK("gate next window", ipin_cap_gate_check(&g, 200));
  CHECK("gate expired", !ipin_cap_gate_check(&g, 1001));
  /* replay */
  memset(&r, 0, sizeof r);
  CHECK("replay fresh", ipin_cap_replay_check(&r, "call-12345678"));
  CHECK("replay duplicate", !ipin_cap_replay_check(&r, "call-12345678"));
  CHECK("replay bad id", !ipin_cap_replay_check(&r, "x"));
  for (i = 0; i < 200; i++) {
    char id[32]; sprintf(id, "call-%08d", i);
    ipin_cap_replay_check(&r, id);
  }
  CHECK("replay ring bounded", r.n == 128);
  /* independent review 2026-12-26: mode/pool-caller/parse/dotfile */
  CHECK("unknown mode denied",
        ipin_cap_decide("status", 0, 2, 99, 0, 0, 0, "")
        == IPIN_CAP_DENY_LEVEL);
  CHECK("pool caller level0 denied",
        ipin_cap_decide("code.list", 0, 0, 2, 1, 1, 0, "")
        == IPIN_CAP_DENY_LEVEL);
  CHECK("level parse strict", ipin_cap_level("status", "status=3abc") == 2
        && ipin_cap_level("status", "status= 3") == 2
        && ipin_cap_level("status", "status=3,light.sim=3") == 3);
  CHECK("dotfile code name denied",
        !ipin_cap_args_ok("code.read", ".py")
        && !ipin_cap_args_ok("code.read", ".hidden.py"));
  /* F1: strict booleans / levels */
  CHECK("strict allowlisted=2 denied",
        ipin_cap_decide2("light.sim",0,3,1,2,0,1,"on",1)
        == IPIN_CAP_DENY_LEVEL);
  CHECK("strict shared=2 denied",
        ipin_cap_decide2("code.read",0,1,2,0,2,0,"a.py",0)
        == IPIN_CAP_DENY_LEVEL);
  CHECK("strict l3_enabled=-1 denied",
        ipin_cap_decide2("light.sim",0,3,1,1,0,-1,"on",1)
        == IPIN_CAP_DENY_LEVEL);
  CHECK("caller level 99 denied",
        ipin_cap_decide2("status",0,99,0,0,0,0,"",0)
        == IPIN_CAP_DENY_LEVEL);
  CHECK("caller level 0 denied",
        ipin_cap_decide2("code.list",0,0,0,0,0,0,"",0)
        == IPIN_CAP_DENY_LEVEL);
  CHECK("L3 confirm self-report no proof denied",
        ipin_cap_decide2("light.sim",0,3,1,1,0,1,"on",0)
        == IPIN_CAP_DENY_CONFIRM);
  CHECK("switch garbage booleans denied",
        ipin_cap_switch_decide(IPIN_SW_L3_ON,"light.sim",0,2,1,1)
        == IPIN_CAP_DENY_OWNER
        && ipin_cap_switch_decide(IPIN_SW_L3_ON,"light.sim",0,1,2,1)
           == IPIN_CAP_DENY_CONFIRM
        && ipin_cap_switch_decide(IPIN_SW_L3_OFF,"light.sim",0,1,0,2)
           == IPIN_CAP_DENY_REPLAY);
  /* F1: gate now=0 / limit<=0 / backwards clock */
  { ipin_cap_gate g2;
    ipin_cap_gate_init(&g2, 2, 60, 0);
    CHECK("gate now=0 denied, no window reset",
          !ipin_cap_gate_check(&g2,0) && !ipin_cap_gate_check(&g2,0)
          && ipin_cap_gate_check(&g2,100) && ipin_cap_gate_check(&g2,101)
          && !ipin_cap_gate_check(&g2,102));
    CHECK("gate backwards clock denied", !ipin_cap_gate_check(&g2,50));
    ipin_cap_gate_init(&g2, 0, 60, 0);
    CHECK("gate limit=0 disabled", !ipin_cap_gate_check(&g2,100));
    ipin_cap_gate_init(&g2, -5, 60, 0);
    CHECK("gate limit<0 disabled", !ipin_cap_gate_check(&g2,100));
    ipin_cap_gate_init(&g2, 5, 0, 0);
    CHECK("gate window=0 disabled", !ipin_cap_gate_check(&g2,100));
    ipin_cap_gate_init(&g2, 5, 60, 1000);
    CHECK("gate expiry exclusive",
          ipin_cap_gate_check(&g2,999) && !ipin_cap_gate_check(&g2,1000));
    CHECK("gate NULL denied", !ipin_cap_gate_check(0,100));
    ipin_cap_gate_init(&g2, 5, 60, 0); g2.started = 99;
    CHECK("gate corrupt started denied (audit P8)",
          !ipin_cap_gate_check(&g2,100));
  }
  /* F1: owner proof binding */
  { unsigned char seed[32]; ipin_identity owner, other;
    char proof[IPIN_CAP_PROOF_MAX], signer[64]; long exp=0;
    memset(seed,7,32); ipin_identity_from_seed(seed,&owner);
    memset(seed,9,32); ipin_identity_from_seed(seed,&other);
    CHECK("proof sign",
          ipin_cap_proof_sign(&owner,1,"call-12345678","node1",
                              "light.sim",other.id,"on",2000,
                              proof,sizeof proof));
    CHECK("proof verify",
          ipin_cap_proof_verify(proof,1,"call-12345678","node1",
                                "light.sim",other.id,"on",1000,
                                signer,&exp)
          && !strcmp(signer,owner.id) && exp==2000);
    CHECK("proof wrong args denied",
          !ipin_cap_proof_verify(proof,1,"call-12345678","node1",
                                 "light.sim",other.id,"off",1000,
                                 signer,&exp) && signer[0]==0);
    CHECK("proof wrong caller denied",
          !ipin_cap_proof_verify(proof,1,"call-12345678","node1",
                                 "light.sim",owner.id,"on",1000,
                                 signer,&exp));
    CHECK("proof wrong mode denied",
          !ipin_cap_proof_verify(proof,2,"call-12345678","node1",
                                 "light.sim",other.id,"on",1000,
                                 signer,&exp));
    /* expiry lives in the verifier: same valid signature is
       refused once expired, before its window, far-future,
       or with a non-positive clock -- no caller check needed */
    CHECK("proof expired denied in verifier",
          !ipin_cap_proof_verify(proof,1,"call-12345678","node1",
                                 "light.sim",other.id,"on",2000,
                                 signer,&exp) && signer[0]==0
          && exp==0);
    CHECK("proof far-future denied in verifier",
          !ipin_cap_proof_verify(proof,1,"call-12345678","node1",
                                 "light.sim",other.id,"on",
                                 2000-IPIN_CAP_PROOF_MAX_TTL-1,
                                 signer,&exp));
    CHECK("proof now<=0 denied in verifier",
          !ipin_cap_proof_verify(proof,1,"call-12345678","node1",
                                 "light.sim",other.id,"on",0,
                                 signer,&exp)
          && !ipin_cap_proof_verify(proof,1,"call-12345678",
                                    "node1","light.sim",other.id,
                                    "on",-5,signer,&exp));
    { char t[IPIN_CAP_PROOF_MAX]; strcpy(t,proof);
      t[strlen(t)-1]=0;
      CHECK("proof truncated denied",
            !ipin_cap_proof_verify(t,1,"call-12345678","node1",
                                   "light.sim",other.id,"on",1000,
                                   signer,&exp)); }
  }
  /* F1: replay export/import + corrupt guard */
  { static unsigned char state[IPIN_CAP_REPLAY_STATE_LEN];
    ipin_cap_replay r2;
    memset(&r,0,sizeof r);
    ipin_cap_replay_check(&r,"call-aaaaaaaa");
    CHECK("replay export", ipin_cap_replay_export(&r,state,sizeof state)
          == IPIN_CAP_REPLAY_STATE_LEN);
    CHECK("replay import keeps duplicate",
          ipin_cap_replay_import(&r2,state,sizeof state)
          && !ipin_cap_replay_check(&r2,"call-aaaaaaaa")
          && ipin_cap_replay_check(&r2,"call-bbbbbbbb"));
    state[21]=0; state[22]=200;
    CHECK("replay import overcount denied",
          !ipin_cap_replay_import(&r2,state,sizeof state));
    r.n=1; r.next=0;
    CHECK("replay export corrupt next denied",
          ipin_cap_replay_export(&r,state,sizeof state)==0);
    r.n=9999;
    CHECK("replay corrupt guard denied",
          !ipin_cap_replay_check(&r,"call-cccccccc"));
  }
  /* shell-chain hardening: code.write content + sign consistency */
  CHECK("code.write content ok",
        ipin_cap_args_ok("code.write","a.py hello world"));
  CHECK("code.write leading space denied",
        !ipin_cap_args_ok("code.write","a.py  hello"));
  CHECK("code.write control denied",
        !ipin_cap_args_ok("code.write","a.py hi\x01there"));
  { char big[600]; int i; strcpy(big,"a.py ");
    for(i=0;i<401;i++) strcat(big,"x");
    CHECK("code.write overlong content denied",
          !ipin_cap_args_ok("code.write",big)); }
  { ipin_identity a,b; unsigned char seed[32]={1},sig[64];
    ipin_identity_from_seed(seed,&a);
    seed[0]=2; ipin_identity_from_seed(seed,&b);
    CHECK("sign consistent ok",
          ipin_sign(&a,(const unsigned char*)"m",1,sig));
    { ipin_identity bad=a; memcpy(bad.pub,b.pub,32);
      CHECK("sign pub mismatch denied",
            !ipin_sign(&bad,(const unsigned char*)"m",1,sig)); }
    { ipin_identity bad=a; strcpy(bad.id,b.id);
      CHECK("sign id mismatch denied",
            !ipin_sign(&bad,(const unsigned char*)"m",1,sig)); }
    { ipin_identity bad=a; bad.priv[0]^=8;
      CHECK("sign priv mismatch denied",
            !ipin_sign(&bad,(const unsigned char*)"m",1,sig)); }
  }
  printf("cap policy: %d/%d ok\n", total - fails, total);
  return fails ? 1 : 0;
}
