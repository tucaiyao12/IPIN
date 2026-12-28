/* IPIN core tests: three-layer keys, seed backup, store dedup, encryption.
   Exit 0 = all checks passed. Prints one line per check. */
#include "ipin_core.h"
#include "ipin_keys.h"
#include "../shell/common/ipin_backup.h"
#include "ipin_proto.h"
#include "ipin_store.h"
#include <stdio.h>
#include <string.h>
static int fails=0;
#define CHECK(name,cond) do{ int _c=(cond); \
  printf("%s %s\n",_c?"ok  ":"FAIL",name); if(!_c) fails++; }while(0)
int main(void){
  unsigned char seed[32],seed2[32],tseed[32],sseed[32],eseed[32];
  ipin_identity me,other,timekey,sesskey;
  ipin_cert cert; unsigned char nonce[8]={1,2,3,4,5,6,7,8};
  unsigned char sig[64]; const char *msg="hello ipin";
  int i;
  for(i=0;i<32;i++){ seed[i]=(unsigned char)(i*7+1); seed2[i]=(unsigned char)(i*3+9);
                     tseed[i]=(unsigned char)(i+40); sseed[i]=(unsigned char)(i+90);
                     eseed[i]=(unsigned char)(i+140); }
  ipin_identity_from_seed(seed,&me);
  ipin_identity_from_seed(seed2,&other);
  ipin_identity_from_seed(tseed,&timekey);
  ipin_identity_from_seed(sseed,&sesskey);
  printf("identity id: %s\n",me.id);

  /* ---- 1. three-layer keys ---- */
  CHECK("time cert issue",
    ipin_cert_issue(&me,IPIN_CERT_TIME,timekey.pub,1000,2000,nonce,&cert));
  CHECK("time cert valid in window",
    ipin_cert_verify(cert.raw,IPIN_CERT_LEN,1500,IPIN_CERT_TIME,&cert));
  CHECK("time cert issuer is identity",!strcmp(cert.issuer,me.id));
  CHECK("time cert expired rejected",
    !ipin_cert_verify(cert.raw,IPIN_CERT_LEN,2000,IPIN_CERT_TIME,0));
  CHECK("time cert not-yet-valid rejected",
    !ipin_cert_verify(cert.raw,IPIN_CERT_LEN,999,IPIN_CERT_TIME,0));
  CHECK("time cert wrong purpose rejected",
    !ipin_cert_verify(cert.raw,IPIN_CERT_LEN,1500,IPIN_CERT_SESSION,0));
  { unsigned char bad[IPIN_CERT_LEN]; memcpy(bad,cert.raw,IPIN_CERT_LEN);
    bad[12+57+32+15]^=0xff; /* tamper not_after low byte: extend expiry */
    CHECK("forged expiry extension rejected",
      !ipin_cert_verify(bad,IPIN_CERT_LEN,1500,IPIN_CERT_TIME,0));
    memcpy(bad,cert.raw,IPIN_CERT_LEN); bad[12+57]^=1; /* swap subject pub */
    CHECK("forged subject pub rejected",
      !ipin_cert_verify(bad,IPIN_CERT_LEN,1500,IPIN_CERT_TIME,0));
    /* attacker self-issues cert claiming me as issuer: sign with other key
       but issuer field = me.id -> signature must fail */
    { ipin_cert fake; ipin_cert_issue(&other,IPIN_CERT_TIME,other.pub,
        1000,9999,nonce,&fake);
      memcpy(fake.raw+12,me.id,57);
      CHECK("attacker cert with stolen issuer id rejected",
        !ipin_cert_verify(fake.raw,IPIN_CERT_LEN,1500,IPIN_CERT_TIME,0)); }
  }
  ipin_sign(&timekey,(const unsigned char*)msg,strlen(msg),sig);
  CHECK("time-key signed msg verifies via cert",
    ipin_cert_verify_msg_from(cert.raw,IPIN_CERT_LEN,1500,IPIN_CERT_TIME,me.id,
                         (const unsigned char*)msg,strlen(msg),sig));
  CHECK("time-key msg after expiry rejected",
    !ipin_cert_verify_msg_from(cert.raw,IPIN_CERT_LEN,5000,IPIN_CERT_TIME,me.id,
                          (const unsigned char*)msg,strlen(msg),sig));
  /* session key: one-time */
  { ipin_cert sc; ipin_session_guard g;
    CHECK("session cert issue",
      ipin_cert_issue(&me,IPIN_CERT_SESSION,sesskey.pub,1000,1600,nonce,&sc));
    ipin_session_guard_init(&g);
    CHECK("session first use accepted",
      ipin_session_consume_from(&g,sc.raw,IPIN_CERT_LEN,1500,me.id));
    CHECK("session replay rejected",
      !ipin_session_consume_from(&g,sc.raw,IPIN_CERT_LEN,1500,me.id));
    CHECK("expired session rejected",
      !ipin_session_consume_from(&g,sc.raw,IPIN_CERT_LEN,9999,me.id));
    ipin_sign(&sesskey,(const unsigned char*)msg,strlen(msg),sig);
    CHECK("session-key signed msg verifies via cert",
      ipin_cert_verify_msg_from(sc.raw,IPIN_CERT_LEN,1500,IPIN_CERT_SESSION,me.id,
                           (const unsigned char*)msg,strlen(msg),sig));
    /* persistent guard state: export -> wipe (restart) -> import
       must still reject the consumed cert; corrupt blob refused */
    { static unsigned char blob[IPIN_SESSION_STATE_LEN];
      ipin_session_guard g2; size_t bn;
      bn=ipin_session_guard_export(&g,blob,sizeof blob);
      CHECK("session guard export",bn==IPIN_SESSION_STATE_LEN);
      ipin_session_guard_init(&g2);
      CHECK("session guard import after restart",
        ipin_session_guard_import(&g2,blob,bn)&&g2.n==g.n);
      CHECK("session replay rejected after restart",
        !ipin_session_consume_from(&g2,sc.raw,IPIN_CERT_LEN,1500,me.id));
      blob[0]^=1;
      CHECK("session guard corrupt blob refused",
        !ipin_session_guard_import(&g2,blob,bn)&&g2.n==0);
      CHECK("session guard truncated blob refused",
        !ipin_session_guard_import(&g2,blob,bn-1));
    }
  }

  /* ---- 2. seed backup / recovery ---- */
  { char bak[IPIN_BACKUP_MAX]; size_t n;
    unsigned char rseed[32]; char rname[64]; ipin_identity rid;
    n=ipin_backup_export(seed,"tutu-pc",bak,sizeof bak);
    CHECK("backup export",n>0);
    printf("--- backup sample ---\n%.*s---------------------\n",(int)n,bak);
    CHECK("backup import",ipin_backup_import(bak,n,rseed,rname,&rid));
    CHECK("recovered same id",!strcmp(rid.id,me.id));
    CHECK("recovered same seed",!memcmp(rseed,seed,32));
    CHECK("recovered name",!strcmp(rname,"tutu-pc"));
    { char bad[IPIN_BACKUP_MAX]; char *p;
      memcpy(bad,bak,n+1); p=strstr(bad,"seed="); p[5]=(p[5]=='0'?'1':'0');
      CHECK("corrupted seed backup rejected",
        !ipin_backup_import(bad,n,rseed,rname,&rid));
      memcpy(bad,bak,n+1); p=strstr(bad,"check="); p[6]=(p[6]=='0'?'1':'0');
      CHECK("corrupted check backup rejected",
        !ipin_backup_import(bad,n,rseed,rname,&rid));
    }
  }

  /* ---- 5. store dedup ---- */
  { static ipin_store s,s2; char buf[8192]; size_t n; int a,b,c;
    ipin_store_init(&s);
    a=ipin_store_append(&s,me.id,"device","pc linux x86_64");
    b=ipin_store_append(&s,me.id,"device","pc linux x86_64");
    c=ipin_store_append(&s,me.id,"device","pc linux x86_64");
    CHECK("duplicate report same index",a==b&&b==c);
    CHECK("duplicate report count stays 1",s.nentries==1);
    ipin_store_append(&s,me.id,"device","pc linux arm64");
    CHECK("changed content adds entry",s.nentries==2);
    ipin_store_append(&s,other.id,"device","pc linux x86_64");
    CHECK("same content other node adds entry",s.nentries==3);
    n=ipin_store_serialize(&s,buf,sizeof buf);
    CHECK("serialize",n>0);
    ipin_store_deserialize(&s2,buf,n);
    CHECK("roundtrip count stable",s2.nentries==3);
    ipin_store_append(&s2,me.id,"device","pc linux x86_64");
    CHECK("dedup still works after reload",s2.nentries==3);
    /* legacy file with duplicated lines */
    { char legacy[4096]; size_t o=0; int k;
      for(k=0;k<3;k++)
        o+=(size_t)snprintf(legacy+o,sizeof legacy-o,"E\t%s\tdevice\tpc linux x86_64\n",me.id);
      ipin_store_deserialize(&s2,legacy,o);
      CHECK("legacy duplicated lines deduped on load",s2.nentries==1);
    }
  }

  /* ---- 6. encrypted frame ---- */
  { unsigned char frame[1024],plain[1024]; size_t n; ipin_frame fr;
    const char *secret="SECRET-REPORT health.txt weight=81.8";
    n=ipin_pack_encrypted(&me,other.id,IPIN_MSG_REPORT,
        (const unsigned char*)secret,strlen(secret),eseed,42,
        frame,sizeof frame);
    CHECK("encrypted pack",n>0);
    CHECK("outer frame is v1 type6",frame[4]==1&&frame[5]==IPIN_MSG_ENCRYPTED);
    /* ciphertext must not contain plaintext (check several substrings) */
    { int found=0; size_t k;
      const char *subs[]={"SECRET","health","81.8","weight"};
      for(k=0;k<4;k++){ size_t j,sl=strlen(subs[k]);
        for(j=0;j+sl<=n;j++) if(!memcmp(frame+j,subs[k],sl)) found=1; }
      CHECK("ciphertext hides plaintext substrings",!found);
    }
    CHECK("recipient decrypts",
      ipin_unpack_encrypted(&other,frame,n,plain,sizeof plain,&fr));
    CHECK("decrypted inner type",fr.type==IPIN_MSG_REPORT);
    CHECK("decrypted payload restored",
      fr.plen==strlen(secret)&&!memcmp(fr.payload,secret,fr.plen));
    CHECK("decrypted sender is me",!strcmp(fr.sender,me.id));
    CHECK("non-recipient cannot decrypt",
      !ipin_unpack_encrypted(&me,frame,n,plain,sizeof plain,&fr));
    { unsigned char bad[1024]; memcpy(bad,frame,n);
      bad[IPIN_FRAME_HEAD+45]^=1; /* flip ciphertext byte */
      CHECK("tampered ciphertext rejected (outer sig)",
        !ipin_unpack_encrypted(&other,bad,n,plain,sizeof plain,&fr));
      /* stronger: attacker re-signs tampered envelope with own key is
         impossible for me; simulate sender-side tamper: take envelope,
         flip ct, wrap in a VALID signed frame from me -> MAC must reject */
      { unsigned char env[1024]; size_t envlen=n-IPIN_FRAME_HEAD-IPIN_SIG_LEN;
        unsigned char f2[1024]; size_t n2;
        memcpy(env,frame+IPIN_FRAME_HEAD,envlen);
        env[45]^=1;
        n2=ipin_pack(&me,IPIN_MSG_ENCRYPTED,env,envlen,f2,sizeof f2);
        CHECK("tampered ct with valid outer sig rejected (MAC)",
          n2>0&&!ipin_unpack_encrypted(&other,f2,n2,plain,sizeof plain,&fr));
        memcpy(env,frame+IPIN_FRAME_HEAD,envlen);
        env[40+ (strlen(secret)+1) ]^=1; /* flip tag byte */
        n2=ipin_pack(&me,IPIN_MSG_ENCRYPTED,env,envlen,f2,sizeof f2);
        CHECK("tampered tag rejected (MAC)",
          n2>0&&!ipin_unpack_encrypted(&other,f2,n2,plain,sizeof plain,&fr));
      }
    }
    /* old plain v1 frame still works (compat) */
    { unsigned char f3[512]; size_t n3; ipin_frame fr3;
      n3=ipin_pack(&me,IPIN_MSG_HEARTBEAT,(const unsigned char*)"",0,f3,sizeof f3);
      CHECK("old v1 plain frame still unpacks",
        n3>0&&ipin_unpack(f3,n3,&fr3)&&fr3.type==IPIN_MSG_HEARTBEAT);
    }
  }
  { /* R2 Q3: small-order subject pub cannot be certified */
    unsigned char idpub[32]={0}; ipin_cert c2;
    idpub[0]=1; /* identity point y=1 */
    CHECK("R2Q3 cert issue small-order subject rejected",
      !ipin_cert_issue(&me,IPIN_CERT_TIME,idpub,1000,2000,nonce,&c2));
    { unsigned char z[32]={0};
      CHECK("R2Q3 cert issue zero subject rejected",
        !ipin_cert_issue(&me,IPIN_CERT_TIME,z,1000,2000,nonce,&c2)); }
  }
  printf(fails?"RESULT: %d FAILURES\n":"RESULT: ALL CHECKS PASSED\n",fails);
  return fails?1:0;
}
