/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#include "ipin_keys.h"
#include "ed25519.h"
#include "sha512.h"
#include "ge.h"
#include <string.h>
static void wipe(void *p,size_t n){ volatile unsigned char *v=(volatile unsigned char*)p; while(n--) *v++=0; }
static void put64(unsigned char *p, unsigned long long v){
  int i; for(i=7;i>=0;i--){ p[i]=(unsigned char)(v&255); v>>=8; }
}
static unsigned long long get64(const unsigned char *p){
  unsigned long long v=0; int i;
  for(i=0;i<8;i++) v=(v<<8)|p[i];
  return v;
}
/* offsets in raw */
#define O_PURPOSE 11
#define O_ISSUER  12
#define O_SUBJECT (12+57)
#define O_NB      (12+57+32)
#define O_NA      (O_NB+8)
#define O_NONCE   (O_NA+8)
#define O_SIG     (O_NONCE+8)

/* small-order subject pub ([8]A == identity, same test as
   verify.c): such a key is forgeable/unusable, so issue and
   verify reject it with one rule (R2 Q3). Also rejects
   non-decodable points. */
static int subject_pub_ok(const unsigned char pub[32]){
  ge_p3 A; ge_p2 p; ge_p1p1 t; unsigned char enc[32]; int i,is_id;
  if(ge_frombytes_negate_vartime(&A,pub)!=0) return 0;
  ge_p3_to_p2(&p,&A);
  for(i=0;i<3;i++){ ge_p2_dbl(&t,&p); ge_p1p1_to_p2(&p,&t); }
  ge_tobytes(enc,&p);
  is_id=(enc[0]==1);
  for(i=1;i<32;i++) is_id&=(enc[i]==0);
  return !is_id;
}
int ipin_cert_issue(const ipin_identity *issuer,int purpose,
                    const unsigned char subject_pub[32],
                    unsigned long long nb,unsigned long long na,
                    const unsigned char nonce[8],ipin_cert *out){
  if(!issuer||!subject_pub||!nonce||!out) return 0;
  if(purpose!=IPIN_CERT_TIME&&purpose!=IPIN_CERT_SESSION) return 0;
  if(nb==0||na<=nb||na-nb>IPIN_CERT_MAX_WINDOW_SEC) return 0;
  { const char *z=memchr(issuer->id,0,IPIN_ID_MAX);
    if(!z||z-issuer->id!=57) return 0; }
  if(!subject_pub_ok(subject_pub)) return 0; /* zero/small-order */
  memset(out,0,sizeof *out);
  memcpy(out->raw,"IPIN-CERT-1",11);
  out->raw[O_PURPOSE]=(unsigned char)purpose;
  memcpy(out->raw+O_ISSUER,issuer->id,57);
  memcpy(out->raw+O_SUBJECT,subject_pub,32);
  put64(out->raw+O_NB,nb);
  put64(out->raw+O_NA,na);
  memcpy(out->raw+O_NONCE,nonce,8);
  if(!ipin_sign(issuer,out->raw,O_SIG,out->raw+O_SIG)) return 0;
  out->purpose=purpose;
  memcpy(out->issuer,issuer->id,58);
  memcpy(out->subject_pub,subject_pub,32);
  out->not_before=nb; out->not_after=na;
  memcpy(out->nonce,nonce,8);
  return 1;
}
int ipin_cert_verify(const unsigned char *raw,size_t len,
                     unsigned long long now,int expected_purpose,
                     ipin_cert *out){
  ipin_cert c;
  if(!raw||len!=IPIN_CERT_LEN) return 0;
  if(memcmp(raw,"IPIN-CERT-1",11)!=0) return 0;
  memset(&c,0,sizeof c);
  c.purpose=raw[O_PURPOSE];
  if(c.purpose!=IPIN_CERT_TIME&&c.purpose!=IPIN_CERT_SESSION) return 0;
  if(expected_purpose&&c.purpose!=expected_purpose) return 0;
  memcpy(c.issuer,raw+O_ISSUER,57); c.issuer[57]=0;
  memcpy(c.subject_pub,raw+O_SUBJECT,32);
  c.not_before=get64(raw+O_NB);
  c.not_after=get64(raw+O_NA);
  memcpy(c.nonce,raw+O_NONCE,8);
  memcpy(c.raw,raw,IPIN_CERT_LEN);
  if(c.not_before==0||c.not_after<=c.not_before
     ||c.not_after-c.not_before>IPIN_CERT_MAX_WINDOW_SEC) return 0;
  if(now==0||now<c.not_before||now>=c.not_after) return 0;
  if(!subject_pub_ok(c.subject_pub)) return 0;
  if(!ipin_verify_id(c.issuer,raw,O_SIG,raw+O_SIG)) return 0; /* forged */
  if(out) *out=c;
  return 1;
}
int ipin_cert_verify_msg_from(const unsigned char *cert_raw,size_t cert_len,
                         unsigned long long now,int expected_purpose,
                         const char *expected_issuer,
                         const unsigned char *msg,size_t msg_len,
                         const unsigned char sig[64]){
  ipin_cert c;
  if(!sig||(msg_len&&!msg)) return 0;
  if(!ipin_cert_verify(cert_raw,cert_len,now,expected_purpose,&c)) return 0;
  /* a cert from ANY issuer verifies without this: the caller must
     pin the issuer it trusts (audit 2026-12-26) */
  if(expected_issuer&&strcmp(c.issuer,expected_issuer)) return 0;
  return ed25519_verify(sig,msg,msg_len,c.subject_pub);
}
int ipin_cert_verify_msg(const unsigned char *cert_raw,size_t cert_len,
                         unsigned long long now,int expected_purpose,
                         const unsigned char *msg,size_t msg_len,
                         const unsigned char sig[64]){
  (void)cert_raw; (void)cert_len; (void)now; (void)expected_purpose;
  (void)msg; (void)msg_len; (void)sig;
  return 0; /* unpinned issuer: fail closed, use _from */
}
void ipin_session_guard_init(ipin_session_guard *g){ if(g) memset(g,0,sizeof *g); }
int ipin_session_consume_from(ipin_session_guard *g,
                         const unsigned char *cert_raw,size_t cert_len,
                         unsigned long long now,
                         const char *expected_issuer){
  ipin_cert c; unsigned char key[40],dig[64]; sha512_context h; int i;
  if(!g) return 0;
  if(g->n<0||g->n>IPIN_SESSION_GUARD_MAX) return 0; /* corrupted guard */
  if(!ipin_cert_verify(cert_raw,cert_len,now,IPIN_CERT_SESSION,&c)) return 0;
  if(expected_issuer&&strcmp(c.issuer,expected_issuer)) return 0;
  /* key binds issuer+subject+nonce: the same subject+nonce under a
     different issuer is a different session, not a replay, and a
     replay under the same issuer still collides (audit 2026-12-26).
     Stored as a hash so the guard entry stays 40 bytes. */
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)"IPIN-SESSION-1",14);
  sha512_update(&h,(const unsigned char*)c.issuer,57);
  sha512_update(&h,c.subject_pub,32);
  sha512_update(&h,c.nonce,8);
  sha512_final(&h,dig); memcpy(key,dig,40); wipe(dig,sizeof dig); wipe(&h,sizeof h);
  for(i=0;i<g->n;i++) if(!memcmp(g->seen[i],key,40)) return 0; /* replay */
  if(g->n>=IPIN_SESSION_GUARD_MAX) return 0;  /* full: fail closed */
  memcpy(g->seen[g->n++],key,40);
  return 1;
}
int ipin_session_consume(ipin_session_guard *g,
                         const unsigned char *cert_raw,size_t cert_len,
                         unsigned long long now){
  (void)g; (void)cert_raw; (void)cert_len; (void)now;
  return 0; /* unpinned issuer: fail closed, use _from */
}
size_t ipin_session_guard_export(const ipin_session_guard *g,
                                 unsigned char *out,size_t cap){
  int n;
  if(!g||!out||cap<IPIN_SESSION_STATE_LEN) return 0;
  n=g->n;
  if(n<0||n>IPIN_SESSION_GUARD_MAX) return 0; /* corrupt guard */
  memcpy(out,"IPIN-REPLAY-SESSION-1",21);
  out[21]=(unsigned char)(n>>8); out[22]=(unsigned char)n;
  memcpy(out+23,g->seen,IPIN_SESSION_GUARD_MAX*40);
  return IPIN_SESSION_STATE_LEN;
}
int ipin_session_guard_import(ipin_session_guard *g,
                              const unsigned char *buf,size_t len){
  int n;
  if(!g) return 0;
  memset(g,0,sizeof *g);
  if(!buf||len!=IPIN_SESSION_STATE_LEN) return 0;
  if(memcmp(buf,"IPIN-REPLAY-SESSION-1",21)) return 0;
  n=((int)buf[21]<<8)|buf[22];
  if(n>IPIN_SESSION_GUARD_MAX) return 0;
  memcpy(g->seen,buf+23,IPIN_SESSION_GUARD_MAX*40);
  g->n=n;
  return 1;
}
