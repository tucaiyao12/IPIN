/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
/* Forward-secrecy session-key rotation tests (types 32/33,
   2026-12-26, isolated, PARTIAL). Core only: shell/HQ wiring,
   rotation cadence and CSPRNG feeding are NOT covered here.
   Exit 0 = all checks passed. */
#include "ipin_core.h"
#include "ipin_proto.h"
#include <stdio.h>
#include <string.h>
static int fails=0,total=0;
#define CHECK(name,cond) do{ int _c=(cond); total++; \
  printf("%s %s\n",_c?"ok  ":"FAIL",name); if(!_c) fails++; }while(0)
static void fill(unsigned char *p,size_t n,int base){
  size_t i; for(i=0;i<n;i++) p[i]=(unsigned char)(base+(int)i*7+1);
}
int main(void){
  unsigned char s_sender[32],s_owner[32],s_atk[32];
  unsigned char seed1[32],seed2[32],seed3[32],eseed[32],nonce[24];
  ipin_identity sender,owner,atk;
  ipin_fs_session sess;
  ipin_fs_peer_key peer;
  unsigned char announce[512],frame_old[1024],frame_new[1024];
  unsigned char plain[1024];
  size_t n_ann,n_old,n_new;
  ipin_frame fr;
  ipin_enc_guard guard;
  const char *msg_old="epoch1 secret before rotation";
  const char *msg_new="epoch2 secret after rotation";
  const unsigned long long NOW=1800000000ULL;
  fill(s_sender,32,11); fill(s_owner,32,41); fill(s_atk,32,71);
  fill(seed1,32,101); fill(seed2,32,131); fill(seed3,32,161);
  fill(eseed,32,191); fill(nonce,24,221);
  ipin_identity_from_seed(s_sender,&sender);
  ipin_identity_from_seed(s_owner,&owner);
  ipin_identity_from_seed(s_atk,&atk);

  /* ---- announce (type 32) ---- */
  CHECK("session init epoch1",
    ipin_fs_session_init(&owner,1,seed1,NOW-60,NOW+3600,&sess));
  CHECK("session pub differs from identity pub",
    memcmp(sess.pub,owner.pub,32)!=0);
  n_ann=ipin_pack_session_key(&owner,&sess,announce,sizeof announce);
  CHECK("pack type32 announce",n_ann>0);
  CHECK("announce frame is v1 type32",
    announce[4]==1&&announce[5]==32);
  CHECK("announce payload len 56",
    n_ann==IPIN_FRAME_HEAD+IPIN_FS_ANNOUNCE_LEN+IPIN_SIG_LEN);
  CHECK("sender verifies announce (pinned owner, epoch>0)",
    ipin_unpack_session_key(announce,n_ann,owner.id,NOW,0,&peer)
    &&peer.epoch==1&&!memcmp(peer.pub,sess.pub,32));
  CHECK("announce pinned to wrong owner rejected",
    !ipin_unpack_session_key(announce,n_ann,atk.id,NOW,0,&peer));
  CHECK("announce expired rejected",
    !ipin_unpack_session_key(announce,n_ann,owner.id,NOW+3600,0,&peer));
  CHECK("announce not-yet-valid rejected",
    !ipin_unpack_session_key(announce,n_ann,owner.id,NOW-61,0,&peer));
  CHECK("announce rollback epoch<=last rejected",
    !ipin_unpack_session_key(announce,n_ann,owner.id,NOW,1,&peer));
  { /* attacker signs own session key, claims owner's slot: pin fails */
    ipin_fs_session evil; unsigned char ea[512]; size_t en;
    ipin_fs_session_init(&atk,99,seed3,NOW-60,NOW+3600,&evil);
    en=ipin_pack_session_key(&atk,&evil,ea,sizeof ea);
    CHECK("attacker announce rejected by owner pin",
      en>0&&!ipin_unpack_session_key(ea,en,owner.id,NOW,0,&peer));
    ipin_fs_session_wipe(&evil);
  }
  { /* tampered announce payload: outer sig catches it */
    unsigned char t[512]; memcpy(t,announce,n_ann);
    t[IPIN_FRAME_HEAD+10]^=1;
    CHECK("tampered announce rejected",
      !ipin_unpack_session_key(t,n_ann,owner.id,NOW,0,&peer));
  }
  /* restore peer (rejected calls may have clobbered it) */
  ipin_unpack_session_key(announce,n_ann,owner.id,NOW,0,&peer);

  /* ---- epoch1 ciphertext (type 33) ---- */
  n_old=ipin_pack_encrypted3(&sender,&peer,IPIN_MSG_QUERY,
      (const unsigned char*)msg_old,strlen(msg_old),
      eseed,nonce,frame_old,sizeof frame_old);
  CHECK("pack type33 epoch1",n_old>0);
  CHECK("frame is v1 type33",frame_old[4]==1&&frame_old[5]==33);
  CHECK("type33 overhead 80 (epoch8+eph32+nonce24+tag16)",
    n_old==IPIN_FRAME_HEAD+IPIN_ENC3_OVERHEAD+1+strlen(msg_old)
           +IPIN_SIG_LEN);
  ipin_enc_guard_init(&guard);
  CHECK("owner decrypts epoch1 (guarded)",
    ipin_unpack_encrypted3_g(&sess,frame_old,n_old,
                             plain,sizeof plain,&fr,&guard));
  CHECK("epoch1 inner type+payload+sender",
    fr.type==IPIN_MSG_QUERY&&fr.plen==strlen(msg_old)
    &&!memcmp(fr.payload,msg_old,fr.plen)
    &&!strcmp(fr.sender,sender.id));
  CHECK("epoch1 replay rejected by guard",
    !ipin_unpack_encrypted3_g(&sess,frame_old,n_old,
                              plain,sizeof plain,&fr,&guard));

  /* identity key alone cannot decrypt type33 (FS core claim):
     build a fake session out of the identity keypair itself */
  { ipin_fs_session fake; memset(&fake,0,sizeof fake);
    fake.epoch=1; memcpy(fake.pub,owner.pub,32);
    memcpy(fake.priv,owner.priv,64);
    memcpy(fake.owner_id,owner.id,IPIN_ID_LEN+1);
    CHECK("identity key cannot decrypt type33 epoch1",
      !ipin_unpack_encrypted3(&fake,frame_old,n_old,
                              plain,sizeof plain,&fr));
    ipin_fs_session_wipe(&fake);
  }
  /* legacy entry points reject type33, type33 rejects legacy */
  CHECK("type25 entry rejects type33",
    !ipin_unpack_encrypted2(&owner,frame_old,n_old,
                            plain,sizeof plain,&fr));
  CHECK("type6 entry rejects type33",
    !ipin_unpack_encrypted(&owner,frame_old,n_old,
                           plain,sizeof plain,&fr));
  { unsigned char f25[1024]; size_t n25;
    n25=ipin_pack_encrypted2(&sender,owner.id,IPIN_MSG_QUERY,
        (const unsigned char*)"legacy",6,eseed,nonce,
        f25,sizeof f25);
    CHECK("legacy type25 still packs (old frame untouched)",n25>0);
    CHECK("type33 entry rejects type25",
      !ipin_unpack_encrypted3(&sess,f25,n25,plain,sizeof plain,&fr));
    CHECK("legacy type25 still decrypts with identity (no FS, known)",
      ipin_unpack_encrypted2(&owner,f25,n25,plain,sizeof plain,&fr));
  }

  /* ---- rotation: epoch1 -> epoch2, old private wiped ---- */
  { unsigned char old_priv[64]; memcpy(old_priv,sess.priv,64);
    CHECK("rotate epoch1->2",
      ipin_fs_session_rotate(&owner,&sess,2,seed2,
                             NOW-60,NOW+7200));
    CHECK("rotated session has new epoch+pub, old priv gone",
      sess.epoch==2&&memcmp(sess.priv,old_priv,64)!=0);
    memset(old_priv,0,sizeof old_priv);
  }
  CHECK("rotate rollback epoch rejected",
    !ipin_fs_session_rotate(&owner,&sess,2,seed3,NOW,NOW+3600)
    &&!ipin_fs_session_rotate(&owner,&sess,1,seed3,NOW,NOW+3600));
  CHECK("failed rollback left current session intact",sess.epoch==2);

  /* KEY FS CHECK: old ciphertext, new key -> cannot decrypt */
  CHECK("old epoch1 ciphertext undecryptable after rotation",
    !ipin_unpack_encrypted3(&sess,frame_old,n_old,
                            plain,sizeof plain,&fr));
  CHECK("old ciphertext also rejected via guarded path",
    !ipin_unpack_encrypted3_g(&sess,frame_old,n_old,
                              plain,sizeof plain,&fr,&guard));
  /* even relabelling epoch bytes to 2 (re-signed by sender) fails AEAD */
  { unsigned char env[1024],f2[1024]; size_t envlen,n2;
    envlen=n_old-IPIN_FRAME_HEAD-IPIN_SIG_LEN;
    memcpy(env,frame_old+IPIN_FRAME_HEAD,envlen);
    env[7]=2; /* epoch 1 -> 2 */
    n2=ipin_pack(&sender,IPIN_MSG_ENCRYPTED3,env,envlen,f2,sizeof f2);
    CHECK("epoch-relabelled old ciphertext rejected (AEAD binds epoch)",
      n2>0&&!ipin_unpack_encrypted3(&sess,f2,n2,
                                    plain,sizeof plain,&fr));
  }

  /* ---- epoch2: new announce + new ciphertext works ---- */
  n_ann=ipin_pack_session_key(&owner,&sess,announce,sizeof announce);
  CHECK("pack type32 epoch2",n_ann>0);
  CHECK("sender accepts epoch2 announce (last=1)",
    ipin_unpack_session_key(announce,n_ann,owner.id,NOW,1,&peer)
    &&peer.epoch==2);
  { unsigned char eseed2[32],nonce2[24];
    fill(eseed2,32,17); fill(nonce2,24,53);
    n_new=ipin_pack_encrypted3(&sender,&peer,IPIN_MSG_REPORT,
        (const unsigned char*)msg_new,strlen(msg_new),
        eseed2,nonce2,frame_new,sizeof frame_new);
  }
  CHECK("pack type33 epoch2",n_new>0);
  CHECK("owner decrypts epoch2 new ciphertext",
    ipin_unpack_encrypted3_g(&sess,frame_new,n_new,
                             plain,sizeof plain,&fr,&guard));
  CHECK("epoch2 inner type+payload",
    fr.type==IPIN_MSG_REPORT&&fr.plen==strlen(msg_new)
    &&!memcmp(fr.payload,msg_new,fr.plen));
  CHECK("epoch2 replay rejected",
    !ipin_unpack_encrypted3_g(&sess,frame_new,n_new,
                              plain,sizeof plain,&fr,&guard));

  /* ---- tamper each region, re-signed so only AEAD/epoch can catch ---- */
  { static const int offs[]={7,8,20,40,55,64,70,-1};
    int k,allrej=1;
    for(k=0;offs[k]>=0;k++){
      unsigned char env[1024],f2[1024]; size_t envlen,n2;
      envlen=n_new-IPIN_FRAME_HEAD-IPIN_SIG_LEN;
      memcpy(env,frame_new+IPIN_FRAME_HEAD,envlen);
      env[offs[k]]^=1;
      n2=ipin_pack(&sender,IPIN_MSG_ENCRYPTED3,env,envlen,
                   f2,sizeof f2);
      if(!n2||ipin_unpack_encrypted3(&sess,f2,n2,
                                     plain,sizeof plain,&fr))
        allrej=0;
    }
    { unsigned char env[1024],f2[1024]; size_t envlen,n2;
      envlen=n_new-IPIN_FRAME_HEAD-IPIN_SIG_LEN;
      memcpy(env,frame_new+IPIN_FRAME_HEAD,envlen);
      env[envlen-1]^=1; /* tag */
      n2=ipin_pack(&sender,IPIN_MSG_ENCRYPTED3,env,envlen,
                   f2,sizeof f2);
      if(!n2||ipin_unpack_encrypted3(&sess,f2,n2,
                                     plain,sizeof plain,&fr))
        allrej=0;
    }
    CHECK("tampered epoch/eph/nonce/ct/tag rejected (valid outer sig)",
      allrej);
  }
  { /* raw tamper without re-signing: outer sig catches */
    unsigned char t[1024]; memcpy(t,frame_new,n_new);
    t[IPIN_FRAME_HEAD+70]^=1;
    CHECK("raw tampered frame rejected (outer sig)",
      !ipin_unpack_encrypted3(&sess,t,n_new,plain,sizeof plain,&fr));
  }
  { /* rewrap under attacker identity: sender binding catches */
    unsigned char f2[1024]; size_t envlen=n_new-IPIN_FRAME_HEAD-IPIN_SIG_LEN,n2;
    n2=ipin_pack(&atk,IPIN_MSG_ENCRYPTED3,
                 frame_new+IPIN_FRAME_HEAD,envlen,f2,sizeof f2);
    CHECK("rewrap under another identity rejected",
      n2>0&&!ipin_unpack_encrypted3(&sess,f2,n2,
                                    plain,sizeof plain,&fr));
  }
  CHECK("truncated type33 rejected",
    !ipin_unpack_encrypted3(&sess,frame_new,n_new-1,
                            plain,sizeof plain,&fr));

  /* ---- misuse guards ---- */
  { unsigned char z[32]={0},zn[24]={0};
    CHECK("zero session seed rejected",
      !ipin_fs_session_init(&owner,5,z,NOW,NOW+60,&sess)||sess.epoch==2);
    /* init failure must not have replaced live session semantics:
       re-init properly to epoch2 state for cleanliness below */
    CHECK("zero eph_seed/nonce rejected (type33 pack)",
      ipin_pack_encrypted3(&sender,&peer,IPIN_MSG_QUERY,
          (const unsigned char*)"x",1,z,nonce,
          frame_new,sizeof frame_new)==0
      &&ipin_pack_encrypted3(&sender,&peer,IPIN_MSG_QUERY,
          (const unsigned char*)"x",1,eseed,zn,
          frame_new,sizeof frame_new)==0);
    CHECK("inner type 32/33/6/25/0 rejected (no nesting)",
      ipin_pack_encrypted3(&sender,&peer,32,
          (const unsigned char*)"x",1,eseed,nonce,
          frame_new,sizeof frame_new)==0
      &&ipin_pack_encrypted3(&sender,&peer,33,
          (const unsigned char*)"x",1,eseed,nonce,
          frame_new,sizeof frame_new)==0
      &&ipin_pack_encrypted3(&sender,&peer,6,
          (const unsigned char*)"x",1,eseed,nonce,
          frame_new,sizeof frame_new)==0
      &&ipin_pack_encrypted3(&sender,&peer,25,
          (const unsigned char*)"x",1,eseed,nonce,
          frame_new,sizeof frame_new)==0
      &&ipin_pack_encrypted3(&sender,&peer,0,
          (const unsigned char*)"x",1,eseed,nonce,
          frame_new,sizeof frame_new)==0);
  }
  { /* small-order session pub (identity point y=1): shared=0 rejected */
    ipin_fs_peer_key bad=peer; memset(bad.pub,0,32); bad.pub[0]=1;
    CHECK("pack to small-order session pub rejected",
      ipin_pack_encrypted3(&sender,&bad,IPIN_MSG_QUERY,
          (const unsigned char*)"x",1,eseed,nonce,
          frame_new,sizeof frame_new)==0);
  }
  /* F1 FS guardrails: identity seed, same-seed rotate, windows,
     uninitialised peer key */
  { ipin_fs_session s2; ipin_fs_peer_key bad;
    CHECK("identity seed as session seed refused",
          !ipin_fs_session_init(&owner,7,s_owner,NOW-60,NOW+3600,&s2));
    CHECK("window not_before=0 refused",
          !ipin_fs_session_init(&owner,7,seed3,0,NOW+3600,&s2));
    CHECK("oversized window refused",
          !ipin_fs_session_init(&owner,7,seed3,NOW-60,
                                NOW+400ULL*86400,&s2));
    CHECK("init_at outside window refused",
          !ipin_fs_session_init_at(&owner,7,seed3,NOW-60,NOW+60,
                                   NOW+3600,&s2));
    CHECK("init_at inside window ok",
          ipin_fs_session_init_at(&owner,7,seed3,NOW-60,NOW+3600,
                                  NOW,&s2));
    CHECK("same-seed rotate refused, session intact",
          !ipin_fs_session_rotate(&owner,&s2,8,seed3,NOW-60,NOW+3600)
          && s2.epoch==7);
    CHECK("rotate to identity seed refused",
          !ipin_fs_session_rotate(&owner,&s2,8,s_owner,NOW-60,NOW+3600)
          && s2.epoch==7);
    ipin_fs_session_wipe(&s2);
    memset(&bad,0,sizeof bad);
    CHECK("pack to uninitialised pk refused",
          ipin_pack_encrypted3(&sender,&bad,IPIN_MSG_QUERY,
              (const unsigned char*)"x",1,eseed,nonce,
              frame_new,sizeof frame_new)==0);
    bad=peer; memset(bad.pub,0,32);
    CHECK("pack to zero-pub pk refused",
          ipin_pack_encrypted3(&sender,&bad,IPIN_MSG_QUERY,
              (const unsigned char*)"x",1,eseed,nonce,
              frame_new,sizeof frame_new)==0);
    bad=peer; bad.not_after=bad.not_before;
    CHECK("pack to empty-window pk refused",
          ipin_pack_encrypted3(&sender,&bad,IPIN_MSG_QUERY,
              (const unsigned char*)"x",1,eseed,nonce,
              frame_new,sizeof frame_new)==0);
    CHECK("init_at now=0 refused",
          !ipin_fs_session_init_at(&owner,7,seed3,NOW-60,NOW+3600,0,&s2));
    CHECK("pack_at now=0 refused",
          ipin_pack_encrypted3_at(&sender,&peer,IPIN_MSG_QUERY,
              (const unsigned char*)"x",1,eseed,nonce,0,
              frame_new,sizeof frame_new)==0);
    CHECK("unpack3_at expired refused",
          !ipin_unpack_encrypted3_at(&sess,peer.not_after,frame_new,n_new,
                                     plain,sizeof plain,&fr));
    CHECK("unpack3_at now=0 refused",
          !ipin_unpack_encrypted3_at(&sess,0,frame_new,n_new,
                                     plain,sizeof plain,&fr));
    CHECK("pack_at expired peer refused",
          ipin_pack_encrypted3_at(&sender,&peer,IPIN_MSG_QUERY,
              (const unsigned char*)"x",1,eseed,nonce,
              peer.not_after,frame_new,sizeof frame_new)==0);
    memset(&bad,0xAA,sizeof bad);
    CHECK("failed unpack zeroes pk",
          !ipin_unpack_session_key(announce,n_ann,atk.id,NOW,0,&bad)
          && bad.epoch==0 && bad.owner_id[0]==0);
  }
  ipin_fs_session_wipe(&sess);
  CHECK("wiped session decrypts nothing",
    !ipin_unpack_encrypted3(&sess,frame_new,n_new,
                            plain,sizeof plain,&fr));

  printf("test_fs %d/%d %s\n",total-fails,total,
         fails?"FAILURES":"ok");
  return fails?1:0;
}
