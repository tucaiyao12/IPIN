/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#include "ipin_proto.h"
#include "ge.h"
#include <string.h>
#include <stdint.h>
/* Wipe secrets so they do not linger on the stack. volatile store
   loop: the compiler must not optimise it away. */
static void wipe(void *p,size_t n){
  volatile unsigned char *v=(volatile unsigned char*)p;
  while(n--) *v++=0;
}
static int all_zero(const unsigned char *p,size_t n){
  unsigned char d=0; size_t i;
  for(i=0;i<n;i++) d|=p[i];
  return d==0;
}
/* id fields are fixed-size arrays: require the NUL inside the
   field at exactly 57, never strlen past a corrupt struct */
static int id57(const char *s,size_t cap){
  const char *z=(const char*)memchr(s,0,cap);
  return z&&(size_t)(z-s)==IPIN_ID_LEN;
}
/* frame header (frozen v1 layout), shared by every pack path */
static void write_head(unsigned char *out,int type,const char *id,
                       size_t plen){
  memcpy(out,"IPIN",4);
  out[4]=IPIN_PROTO_VER;
  out[5]=(unsigned char)type;
  memcpy(out+6,id,IPIN_ID_LEN);
  out[6+IPIN_ID_LEN+0]=(unsigned char)(plen>>24);
  out[6+IPIN_ID_LEN+1]=(unsigned char)(plen>>16);
  out[6+IPIN_ID_LEN+2]=(unsigned char)(plen>>8);
  out[6+IPIN_ID_LEN+3]=(unsigned char)plen;
}
size_t ipin_pack(const ipin_identity *me, int type,
                 const unsigned char *payload, size_t plen,
                 unsigned char *out, size_t outcap) {
  size_t total;
  /* payload_len is a u32 on the wire; reject anything that would
     truncate it or overflow size_t (32-bit targets included). */
  if ((unsigned long long)plen > 0xFFFFFFFFULL) return 0;
  if (plen > (size_t)-1 - IPIN_FRAME_HEAD - IPIN_SIG_LEN) return 0;
  if (type < 1 || type > IPIN_MSG_MAX) return 0; /* unallocated
     types are never sent (FREEZE: sender strict) */
  if (plen > IPIN_FRAME_PAYLOAD_MAX) return 0;
  total = IPIN_FRAME_HEAD + plen + IPIN_SIG_LEN;
  if (!me || !out || outcap < total) return 0;
  if (!id57(me->id, IPIN_ID_MAX)) return 0;
  if (plen > 0 && !payload) return 0;
  write_head(out, type, me->id, plen);
  if (plen) memmove(out + IPIN_FRAME_HEAD, payload, plen);
  if (!ipin_sign(me, out, IPIN_FRAME_HEAD + plen,
                 out + IPIN_FRAME_HEAD + plen)) return 0;
  return total;
}
int ipin_unpack(const unsigned char *buf, size_t len, ipin_frame *out) {
  size_t plen;
  if (!out) return 0;
  out->type = 0; out->sender[0] = 0; out->payload = 0; out->plen = 0;
  if (!buf || len < IPIN_FRAME_HEAD + IPIN_SIG_LEN) return 0;
  if (memcmp(buf, "IPIN", 4) != 0) return 0;
  if (buf[4] != IPIN_PROTO_VER) return 0;
  if (buf[5] == 0) return 0; /* type 0 is never valid (see ipin_pack) */
  plen = ((size_t)buf[6+IPIN_ID_LEN] << 24) | ((size_t)buf[7+IPIN_ID_LEN] << 16) |
         ((size_t)buf[8+IPIN_ID_LEN] << 8) | buf[9+IPIN_ID_LEN];
  /* compare without adding: HEAD+plen+SIG can wrap on 32-bit size_t
     for a forged plen near 4 GiB, which used to be checked only
     after the addition. */
  if (plen > IPIN_FRAME_PAYLOAD_MAX) return 0; /* safety cap,
     checked before any signature work on a giant frame */
  if (plen != len - IPIN_FRAME_HEAD - IPIN_SIG_LEN) return 0;
  memcpy(out->sender, buf + 6, IPIN_ID_LEN);
  out->sender[IPIN_ID_LEN] = 0;
  if (!ipin_verify_id(out->sender, buf, IPIN_FRAME_HEAD + plen,
                      buf + IPIN_FRAME_HEAD + plen)) return 0;
  out->type = buf[5];
  out->payload = buf + IPIN_FRAME_HEAD;
  out->plen = plen;
  return 1;
}

/* ---- encrypted envelope (type 6, deprecated for sending) ---- */
#include "ed25519.h"
#include "sha512.h"
static void enc_keys(const unsigned char shared[32],
                     const unsigned char eph_pub[32],
                     const unsigned char recip_pub[32],
                     unsigned char enc_key[64], unsigned char mac_key[64]){
  sha512_context h;
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)"IPIN-ENC-1",10);
  sha512_update(&h,shared,32); sha512_update(&h,eph_pub,32);
  sha512_update(&h,recip_pub,32); sha512_final(&h,enc_key);
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)"IPIN-MAC-1",10);
  sha512_update(&h,shared,32); sha512_update(&h,eph_pub,32);
  sha512_update(&h,recip_pub,32); sha512_final(&h,mac_key);
  wipe(&h,sizeof h);
}
static void enc_xor(const unsigned char enc_key[64],
                    unsigned long long counter,
                    const unsigned char *in, unsigned char *out, size_t n){
  size_t off=0; unsigned long long blk=0;
  while(off<n){
    sha512_context h; unsigned char ks[64],cb[16]; size_t i,take;
    for(i=0;i<8;i++){ cb[i]=(unsigned char)(counter>>(56-8*i));
                      cb[8+i]=(unsigned char)(blk>>(56-8*i)); }
    sha512_init(&h);
    sha512_update(&h,enc_key,64); sha512_update(&h,cb,16);
    sha512_final(&h,ks);
    take=n-off; if(take>64) take=64;
    for(i=0;i<take;i++) out[off+i]=(unsigned char)(in[off+i]^ks[i]);
    off+=take; blk++;
    wipe(ks,sizeof ks); wipe(&h,sizeof h);
  }
}
static void enc_tag(const unsigned char mac_key[64],
                    const unsigned char eph_pub[32],
                    unsigned long long counter,
                    const unsigned char *ct,size_t n,unsigned char tag[16]){
  sha512_context h; unsigned char dig[64],cb[8]; int i;
  for(i=0;i<8;i++) cb[i]=(unsigned char)(counter>>(56-8*i));
  sha512_init(&h);
  sha512_update(&h,mac_key,64); sha512_update(&h,eph_pub,32);
  sha512_update(&h,cb,8); sha512_update(&h,ct,n);
  sha512_final(&h,dig);
  memcpy(tag,dig,16);
  wipe(dig,sizeof dig); wipe(&h,sizeof h);
}
/* sender strict (FREEZE 1.2): inner type must be allocated
   1..IPIN_MSG_MAX and not an envelope/session type (no nesting).
   Unallocated inner types are never packed; receivers reject
   them too, so a future type needs IPIN_MSG_MAX raised first
   (only-add). R2 audit Q1. */
static int inner_type_ok(int t){
  return t>=1 && t<=IPIN_MSG_MAX && t!=IPIN_MSG_ENCRYPTED
         && t!=IPIN_MSG_ENCRYPTED2 && t!=IPIN_MSG_SESSION_KEY
         && t!=IPIN_MSG_ENCRYPTED3;
}
/* encrypted envelope is the frame payload: it must fit the same
   per-frame safety cap ipin_unpack enforces, else the sender
   builds a frame every receiver must refuse (R2 Q1). Cap is a
   configurable safety bound, not a network scale limit. */
static int env_fits_cap(size_t overhead,size_t plen){
  return (unsigned long long)plen + overhead + 1
         <= (unsigned long long)IPIN_FRAME_PAYLOAD_MAX;
}
size_t ipin_pack_encrypted(const ipin_identity *me,const char *recipient_id,
                           int inner_type,
                           const unsigned char *payload,size_t plen,
                           const unsigned char eph_seed[32],
                           unsigned long long counter,
                           unsigned char *out,size_t outcap){
  unsigned char recip_pub[32],eph_pub[32],eph_priv[64],shared[32];
  unsigned char enc_key[64],mac_key[64];
  size_t env_len;
  unsigned char *env;
  size_t frame_len;
  if(!me||!recipient_id||!eph_seed||!out) return 0;
  if(plen&&!payload) return 0;
  if(!inner_type_ok(inner_type)) return 0;
  if(!id57(me->id,IPIN_ID_MAX)) return 0;
  if(all_zero(eph_seed,32)) return 0; /* caller-bug tripwire */
  if((unsigned long long)plen >
     0xFFFFFFFFULL-IPIN_ENC_OVERHEAD-1) return 0;
  if(!env_fits_cap(IPIN_ENC_OVERHEAD,plen)) return 0;
  env_len=IPIN_ENC_OVERHEAD+1+plen;
  if(!ipin_pub_from_id(recipient_id,recip_pub)) return 0;
  if(outcap<IPIN_FRAME_HEAD+env_len+IPIN_SIG_LEN) return 0;
  ed25519_create_keypair(eph_pub,eph_priv,eph_seed);
  ed25519_key_exchange(shared,recip_pub,eph_priv);
  /* small-order recipient pub -> shared=0, anyone could decrypt */
  if(all_zero(shared,32)){
    wipe(eph_priv,sizeof eph_priv); wipe(shared,sizeof shared);
    return 0;
  }
  enc_keys(shared,eph_pub,recip_pub,enc_key,mac_key);
  env=out+IPIN_FRAME_HEAD;
  memcpy(env,eph_pub,32);
  { int i; for(i=0;i<8;i++) env[32+i]=(unsigned char)(counter>>(56-8*i)); }
  /* plaintext = inner_type|payload, encrypted in place into env+40 */
  env[40]=(unsigned char)inner_type;
  if(plen) memmove(env+41,payload,plen);
  enc_xor(enc_key,counter,env+40,env+40,1+plen);
  enc_tag(mac_key,eph_pub,counter,env+40,1+plen,env+40+1+plen);
  /* wrap as signed v1 frame type 6 without copying envelope:
     header + sig around env already in place */
  write_head(out,IPIN_MSG_ENCRYPTED,me->id,env_len);
  frame_len=IPIN_FRAME_HEAD+env_len+IPIN_SIG_LEN;
  wipe(eph_priv,sizeof eph_priv); wipe(shared,sizeof shared);
  wipe(enc_key,sizeof enc_key); wipe(mac_key,sizeof mac_key);
  if(!ipin_sign(me,out,IPIN_FRAME_HEAD+env_len,
                out+IPIN_FRAME_HEAD+env_len)) return 0;
  return frame_len;
}
/* shared envelope tail: inner-type gate + out fill */
static int finish_plain(const ipin_frame *fr,unsigned char *plain_buf,
                        size_t ct_len,ipin_frame *out){
  if(!inner_type_ok(plain_buf[0])){
    wipe(plain_buf,ct_len); return 0;
  }
  out->type=plain_buf[0];
  memcpy(out->sender,fr->sender,sizeof out->sender);
  out->payload=plain_buf+1;
  out->plen=ct_len-1;
  return 1;
}
static int unpack_encrypted6(const ipin_identity *me,
                             const ipin_frame *fr,
                             unsigned char *plain_buf,size_t plain_cap,
                             ipin_frame *out){
  const unsigned char *env; size_t ct_len;
  unsigned char shared[32],enc_key[64],mac_key[64],tag[16];
  unsigned long long counter=0; int i,diff=0;
  if(fr->plen<IPIN_ENC_OVERHEAD+1) return 0;
  env=fr->payload; ct_len=fr->plen-IPIN_ENC_OVERHEAD;
  if(ct_len>plain_cap) return 0;
  for(i=0;i<8;i++) counter=(counter<<8)|env[32+i];
  ed25519_key_exchange(shared,env,me->priv);       /* env[0..32)=eph_pub */
  /* small-order eph_pub -> shared=0, envelope forgeable by anyone */
  if(all_zero(shared,32)){ wipe(shared,sizeof shared); return 0; }
  enc_keys(shared,env,me->pub,enc_key,mac_key);
  enc_tag(mac_key,env,counter,env+40,ct_len,tag);
  for(i=0;i<16;i++) diff|=tag[i]^env[40+ct_len+(size_t)i]; /* constant-time cmp */
  wipe(shared,sizeof shared); wipe(mac_key,sizeof mac_key);
  if(diff){ wipe(enc_key,sizeof enc_key); return 0; }
  enc_xor(enc_key,counter,env+40,plain_buf,ct_len);
  wipe(enc_key,sizeof enc_key);
  return finish_plain(fr,plain_buf,ct_len,out);
}
int ipin_unpack_encrypted(const ipin_identity *me,
                          const unsigned char *buf,size_t len,
                          unsigned char *plain_buf,size_t plain_cap,
                          ipin_frame *out){
  ipin_frame fr;
  if(!me||!plain_buf||!out) return 0;
  if(!ipin_unpack(buf,len,&fr)) return 0;          /* outer signature */
  if(fr.type!=IPIN_MSG_ENCRYPTED) return 0;
  return unpack_encrypted6(me,&fr,plain_buf,plain_cap,out);
}

/* ---- XChaCha20-Poly1305 AEAD (RFC 8439 + HChaCha20 extension) ----
   Written for this core: no tables, no allocation, uint64 only, so
   it runs on the same tiny targets as the rest of core/. Verified
   against the RFC 8439 test vectors and an independent Python
   implementation (core/test_aead.c, notes/security-audit-2026-12-26.md). */
static uint32_t ld32(const unsigned char *p){
  return (uint32_t)p[0]|((uint32_t)p[1]<<8)|((uint32_t)p[2]<<16)
         |((uint32_t)p[3]<<24);
}
static void st32(unsigned char *p,uint32_t v){
  p[0]=(unsigned char)v; p[1]=(unsigned char)(v>>8);
  p[2]=(unsigned char)(v>>16); p[3]=(unsigned char)(v>>24);
}
static uint32_t rotl32(uint32_t v,int n){ return (v<<n)|(v>>(32-n)); }
#define QR(s,a,b,c,d) do{ \
  s[a]+=s[b]; s[d]^=s[a]; s[d]=rotl32(s[d],16); \
  s[c]+=s[d]; s[b]^=s[c]; s[b]=rotl32(s[b],12); \
  s[a]+=s[b]; s[d]^=s[a]; s[d]=rotl32(s[d],8); \
  s[c]+=s[d]; s[b]^=s[c]; s[b]=rotl32(s[b],7); }while(0)
static void chacha_rounds(uint32_t s[16]){
  int i;
  for(i=0;i<10;i++){
    QR(s,0,4,8,12); QR(s,1,5,9,13); QR(s,2,6,10,14); QR(s,3,7,11,15);
    QR(s,0,5,10,15); QR(s,1,6,11,12); QR(s,2,7,8,13); QR(s,3,4,9,14);
  }
}
static void hchacha20(const unsigned char key[32],
                      const unsigned char nonce16[16],
                      unsigned char subkey[32]){
  uint32_t s[16]; int i;
  s[0]=0x61707865u; s[1]=0x3320646eu; s[2]=0x79622d32u; s[3]=0x6b206574u;
  for(i=0;i<8;i++) s[4+i]=ld32(key+4*i);
  for(i=0;i<4;i++) s[12+i]=ld32(nonce16+4*i);
  chacha_rounds(s);
  st32(subkey+0,s[0]); st32(subkey+4,s[1]);
  st32(subkey+8,s[2]); st32(subkey+12,s[3]);
  st32(subkey+16,s[12]); st32(subkey+20,s[13]);
  st32(subkey+24,s[14]); st32(subkey+28,s[15]);
  wipe(s,sizeof s);
}
static void chacha20_block(const unsigned char key[32],
                           const unsigned char nonce12[12],
                           uint32_t counter,unsigned char out[64]){
  uint32_t s[16],w[16]; int i;
  s[0]=0x61707865u; s[1]=0x3320646eu; s[2]=0x79622d32u; s[3]=0x6b206574u;
  for(i=0;i<8;i++) s[4+i]=ld32(key+4*i);
  s[12]=counter;
  for(i=0;i<3;i++) s[13+i]=ld32(nonce12+4*i);
  for(i=0;i<16;i++) w[i]=s[i];
  chacha_rounds(w);
  for(i=0;i<16;i++) st32(out+4*i,w[i]+s[i]);
  wipe(s,sizeof s); wipe(w,sizeof w);
}
static void chacha20_xor(const unsigned char key[32],
                         const unsigned char nonce12[12],
                         uint32_t counter,
                         const unsigned char *in,unsigned char *out,
                         size_t len){
  unsigned char ks[64]; size_t off=0;
  while(off<len){
    size_t i,take=len-off; if(take>64) take=64;
    chacha20_block(key,nonce12,counter++,ks);
    for(i=0;i<take;i++) out[off+i]=(unsigned char)(in[off+i]^ks[i]);
    off+=take;
  }
  wipe(ks,sizeof ks);
}
/* Poly1305, 26-bit limbs (the poly1305-donna-32 structure). */
typedef struct { uint32_t r[5],h[5],pad[4]; } poly1305_ctx;
static void poly1305_init(poly1305_ctx *c,const unsigned char key[32]){
  uint32_t t0=ld32(key),t1=ld32(key+4),t2=ld32(key+8),t3=ld32(key+12);
  /* r = le128(key[0..16)) clamped: r &= 0x0ffffffc0ffffffc0ffffffc0fffffff */
  c->r[0]= t0                    & 0x3ffffffu;
  c->r[1]=((t0>>26)|(t1<< 6))    & 0x3ffff03u;
  c->r[2]=((t1>>20)|(t2<<12))    & 0x3ffc0ffu;
  c->r[3]=((t2>>14)|(t3<<18))    & 0x3f03fffu;
  c->r[4]= (t3>>8)               & 0x00fffffu;
  c->h[0]=c->h[1]=c->h[2]=c->h[3]=c->h[4]=0;
  c->pad[0]=ld32(key+16); c->pad[1]=ld32(key+20);
  c->pad[2]=ld32(key+24); c->pad[3]=ld32(key+28);
}
static void poly1305_block(poly1305_ctx *c,const unsigned char *m,
                           size_t len,int final){
  uint32_t t0,t1,t2,t3; unsigned char buf[16];
  uint64_t d0,d1,d2,d3,d4;
  uint32_t r0=c->r[0],r1=c->r[1],r2=c->r[2],r3=c->r[3],r4=c->r[4];
  uint32_t s1=r1*5,s2=r2*5,s3=r3*5,s4=r4*5;
  uint64_t c0;
  (void)final; /* partial-block framing is by len, see below */
  if(len<16){ memset(buf,0,16); memcpy(buf,m,len); buf[len]=1; m=buf; }
  t0=ld32(m); t1=ld32(m+4); t2=ld32(m+8); t3=ld32(m+12);
  c->h[0]+= t0                    & 0x3ffffffu;
  c->h[1]+=((t0>>26)|(t1<< 6))    & 0x3ffffffu;
  c->h[2]+=((t1>>20)|(t2<<12))    & 0x3ffffffu;
  c->h[3]+=((t2>>14)|(t3<<18))    & 0x3ffffffu;
  /* full block: add 2^128 via hibit; final partial block already
     carries its appended 0x01 byte in buf, so no hibit */
  c->h[4]+= (t3>>8) | (len<16 ? 0u : (1u<<24));
  d0=(uint64_t)c->h[0]*r0 + (uint64_t)c->h[1]*s4 + (uint64_t)c->h[2]*s3
     + (uint64_t)c->h[3]*s2 + (uint64_t)c->h[4]*s1;
  d1=(uint64_t)c->h[0]*r1 + (uint64_t)c->h[1]*r0 + (uint64_t)c->h[2]*s4
     + (uint64_t)c->h[3]*s3 + (uint64_t)c->h[4]*s2;
  d2=(uint64_t)c->h[0]*r2 + (uint64_t)c->h[1]*r1 + (uint64_t)c->h[2]*r0
     + (uint64_t)c->h[3]*s4 + (uint64_t)c->h[4]*s3;
  d3=(uint64_t)c->h[0]*r3 + (uint64_t)c->h[1]*r2 + (uint64_t)c->h[2]*r1
     + (uint64_t)c->h[3]*r0 + (uint64_t)c->h[4]*s4;
  d4=(uint64_t)c->h[0]*r4 + (uint64_t)c->h[1]*r3 + (uint64_t)c->h[2]*r2
     + (uint64_t)c->h[3]*r1 + (uint64_t)c->h[4]*r0;
  c0=d0>>26; c->h[0]=(uint32_t)d0 & 0x3ffffffu;
  d1+=c0;    c0=d1>>26; c->h[1]=(uint32_t)d1 & 0x3ffffffu;
  d2+=c0;    c0=d2>>26; c->h[2]=(uint32_t)d2 & 0x3ffffffu;
  d3+=c0;    c0=d3>>26; c->h[3]=(uint32_t)d3 & 0x3ffffffu;
  d4+=c0;    c0=d4>>26; c->h[4]=(uint32_t)d4 & 0x3ffffffu;
  c->h[0]+=(uint32_t)c0*5;
  c0=c->h[0]>>26; c->h[0]&=0x3ffffffu; c->h[1]+=(uint32_t)c0;
}
static void poly1305_update(poly1305_ctx *c,const unsigned char *m,
                            size_t len){
  while(len>=16){ poly1305_block(c,m,16,0); m+=16; len-=16; }
  if(len) poly1305_block(c,m,len,1);
}
static void poly1305_final(poly1305_ctx *c,unsigned char tag[16]){
  uint32_t h0=c->h[0],h1=c->h[1],h2=c->h[2],h3=c->h[3],h4=c->h[4];
  uint64_t c0;
  uint32_t g0,g1,g2,g3,g4,mask;
  uint64_t f0,f1,f2,f3;
  /* full carry propagation */
  c0=h1>>26; h1&=0x3ffffffu; h2+=(uint32_t)c0;
  c0=h2>>26; h2&=0x3ffffffu; h3+=(uint32_t)c0;
  c0=h3>>26; h3&=0x3ffffffu; h4+=(uint32_t)c0;
  c0=h4>>26; h4&=0x3ffffffu; h0+=(uint32_t)c0*5;
  c0=h0>>26; h0&=0x3ffffffu; h1+=(uint32_t)c0;
  /* g = h + 5 - 2^130; select h if h < p, else g (constant time) */
  g0=h0+5; c0=g0>>26; g0&=0x3ffffffu;
  g1=h1+(uint32_t)c0; c0=g1>>26; g1&=0x3ffffffu;
  g2=h2+(uint32_t)c0; c0=g2>>26; g2&=0x3ffffffu;
  g3=h3+(uint32_t)c0; c0=g3>>26; g3&=0x3ffffffu;
  g4=h4+(uint32_t)c0-(1u<<26);
  mask=(g4>>31)-1; /* h>=p: g4 not negative, mask=all ones */
  g0&=mask; g1&=mask; g2&=mask; g3&=mask; g4&=mask;
  mask=~mask;
  h0=(h0&mask)|g0; h1=(h1&mask)|g1; h2=(h2&mask)|g2;
  h3=(h3&mask)|g3; h4=(h4&mask)|g4;
  /* serialise h mod 2^128, add pad */
  f0=(uint64_t)(h0 | (h1<<26)) + c->pad[0];
  f1=(uint64_t)((h1>>6) | (h2<<20)) + c->pad[1] + (f0>>32);
  f2=(uint64_t)((h2>>12) | (h3<<14)) + c->pad[2] + (f1>>32);
  f3=(uint64_t)((h3>>18) | (h4<<8)) + c->pad[3] + (f2>>32);
  st32(tag,(uint32_t)f0); st32(tag+4,(uint32_t)f1);
  st32(tag+8,(uint32_t)f2); st32(tag+12,(uint32_t)f3);
  wipe(c,sizeof *c);
}
/* AEAD tag over aad||pad16||ct||pad16||len(aad) u64le||len(ct) u64le,
   Poly1305 key = ChaCha20 block 0 first 32 bytes (RFC 8439 2.8). */
static void poly1305_padded(poly1305_ctx *c,const unsigned char *m,
                            size_t len){
  /* feed m plus zero padding to a 16-byte boundary as full blocks */
  size_t full=len/16*16, rem=len-full;
  if(full) poly1305_update(c,m,full);
  if(rem){
    unsigned char tail[16]; memset(tail,0,16);
    memcpy(tail,m+full,rem);
    poly1305_block(c,tail,16,0);
    wipe(tail,sizeof tail);
  }
}
static void aead_tag(const unsigned char subkey[32],
                     const unsigned char nonce12[12],
                     const unsigned char *aad,size_t aad_len,
                     const unsigned char *ct,size_t len,
                     unsigned char tag[16]){
  unsigned char block[64],lens[16]; poly1305_ctx c; int i;
  chacha20_block(subkey,nonce12,0,block);
  poly1305_init(&c,block);
  wipe(block,sizeof block);
  if(aad_len) poly1305_padded(&c,aad,aad_len);
  if(len) poly1305_padded(&c,ct,len);
  for(i=0;i<8;i++){
    lens[i]=(unsigned char)((uint64_t)aad_len>>(8*i));
    lens[8+i]=(unsigned char)((uint64_t)len>>(8*i));
  }
  poly1305_update(&c,lens,16);
  poly1305_final(&c,tag);
}
static void aead_setup(const unsigned char key[32],
                       const unsigned char nonce[24],
                       unsigned char subkey[32],
                       unsigned char nonce12[12]){
  hchacha20(key,nonce,subkey);
  nonce12[0]=nonce12[1]=nonce12[2]=nonce12[3]=0;
  memcpy(nonce12+4,nonce+16,8);
}
int ipin_aead_encrypt(const unsigned char key[32],
                      const unsigned char nonce[24],
                      const unsigned char *aad,size_t aad_len,
                      const unsigned char *pt,size_t len,
                      unsigned char *ct,unsigned char tag[16]){
  unsigned char subkey[32],nonce12[12];
  if(!key||!nonce||!tag) return 0;
  if(len&&(!pt||!ct)) return 0;
  if(aad_len&&!aad) return 0;
  if(len/64 > 0xFFFFFFFEu) return 0; /* ChaCha block counter would wrap */
  aead_setup(key,nonce,subkey,nonce12);
  chacha20_xor(subkey,nonce12,1,pt,ct,len);
  aead_tag(subkey,nonce12,aad,aad_len,ct,len,tag);
  wipe(subkey,sizeof subkey);
  return 1;
}
int ipin_aead_decrypt(const unsigned char key[32],
                      const unsigned char nonce[24],
                      const unsigned char *aad,size_t aad_len,
                      const unsigned char *ct,size_t len,
                      const unsigned char tag[16],
                      unsigned char *pt){
  unsigned char subkey[32],nonce12[12],want[16];
  int i,diff=0;
  if(!key||!nonce||!tag) return 0;
  if(len&&(!ct||!pt)) return 0;
  if(aad_len&&!aad) return 0;
  if(len/64 > 0xFFFFFFFEu) return 0; /* ChaCha block counter would wrap */
  aead_setup(key,nonce,subkey,nonce12);
  aead_tag(subkey,nonce12,aad,aad_len,ct,len,want);
  for(i=0;i<16;i++) diff|=want[i]^tag[i]; /* constant time */
  wipe(want,sizeof want);
  if(diff){ wipe(subkey,sizeof subkey); return 0; }
  chacha20_xor(subkey,nonce12,1,ct,pt,len);
  wipe(subkey,sizeof subkey);
  return 1;
}

/* ---- encrypted envelope v2 (type 25) ---- */
static void enc2_key(const unsigned char shared[32],
                     const unsigned char eph_pub[32],
                     const unsigned char recip_pub[32],
                     const unsigned char sender_pub[32],
                     unsigned char key[32]){
  sha512_context h; unsigned char dig[64];
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)"IPIN-AEAD2-KEY",14);
  sha512_update(&h,shared,32); sha512_update(&h,eph_pub,32);
  sha512_update(&h,recip_pub,32); sha512_update(&h,sender_pub,32);
  sha512_final(&h,dig);
  memcpy(key,dig,32);
  wipe(dig,sizeof dig); wipe(&h,sizeof h);
}
#define ENC2_AAD_LEN (15+IPIN_ID_LEN+32+32+24)
static void enc2_aad(const char sender_id[IPIN_ID_LEN],
                     const unsigned char recip_pub[32],
                     const unsigned char eph_pub[32],
                     const unsigned char nonce[24],
                     unsigned char aad[ENC2_AAD_LEN]){
  unsigned char *p=aad;
  memcpy(p,"IPIN-ENCRYPTED2",15); p+=15;
  memcpy(p,sender_id,IPIN_ID_LEN); p+=IPIN_ID_LEN;
  memcpy(p,recip_pub,32); p+=32;
  memcpy(p,eph_pub,32); p+=32;
  memcpy(p,nonce,24);
}
size_t ipin_pack_encrypted2(const ipin_identity *me,const char *recipient_id,
                            int inner_type,
                            const unsigned char *payload,size_t plen,
                            const unsigned char eph_seed[32],
                            const unsigned char nonce[24],
                            unsigned char *out,size_t outcap){
  unsigned char recip_pub[32],eph_pub[32],eph_priv[64],shared[32];
  unsigned char key[32],aad[ENC2_AAD_LEN];
  size_t env_len,frame_len;
  unsigned char *env;
  if(!me||!recipient_id||!eph_seed||!nonce||!out) return 0;
  if(plen&&!payload) return 0;
  if(!inner_type_ok(inner_type)) return 0;
  if(all_zero(eph_seed,32)||all_zero(nonce,24)) return 0;
  if(!id57(me->id,IPIN_ID_MAX)) return 0;
  if((unsigned long long)plen >
     0xFFFFFFFFULL-IPIN_ENC2_OVERHEAD-1) return 0;
  if(!env_fits_cap(IPIN_ENC2_OVERHEAD,plen)) return 0;
  env_len=IPIN_ENC2_OVERHEAD+1+plen;
  if(!ipin_pub_from_id(recipient_id,recip_pub)) return 0;
  if(outcap<IPIN_FRAME_HEAD+env_len+IPIN_SIG_LEN) return 0;
  ed25519_create_keypair(eph_pub,eph_priv,eph_seed);
  ed25519_key_exchange(shared,recip_pub,eph_priv);
  if(all_zero(shared,32)){ /* small-order recipient pub */
    wipe(eph_priv,sizeof eph_priv); wipe(shared,sizeof shared);
    return 0;
  }
  enc2_key(shared,eph_pub,recip_pub,me->pub,key);
  env=out+IPIN_FRAME_HEAD;
  memcpy(env,eph_pub,32);
  memcpy(env+32,nonce,24);
  env[56]=(unsigned char)inner_type;
  if(plen) memmove(env+57,payload,plen);
  enc2_aad(me->id,recip_pub,eph_pub,nonce,aad);
  if(!ipin_aead_encrypt(key,nonce,aad,sizeof aad,env+56,1+plen,env+56,
                    env+56+1+plen)){
    wipe(out,outcap); wipe(eph_priv,sizeof eph_priv);
    wipe(shared,sizeof shared); wipe(key,sizeof key); return 0;
  }
  write_head(out,IPIN_MSG_ENCRYPTED2,me->id,env_len);
  frame_len=IPIN_FRAME_HEAD+env_len+IPIN_SIG_LEN;
  wipe(eph_priv,sizeof eph_priv); wipe(shared,sizeof shared);
  wipe(key,sizeof key);
  if(!ipin_sign(me,out,IPIN_FRAME_HEAD+env_len,
                out+IPIN_FRAME_HEAD+env_len)) return 0;
  return frame_len;
}
static int unpack_encrypted25(const ipin_identity *me,
                              const ipin_frame *fr,
                              unsigned char *plain_buf,size_t plain_cap,
                              ipin_frame *out){
  const unsigned char *env; size_t ct_len;
  unsigned char shared[32],key[32],aad[ENC2_AAD_LEN],sender_pub[32];
  if(fr->plen<IPIN_ENC2_OVERHEAD+1) return 0;
  env=fr->payload; ct_len=fr->plen-IPIN_ENC2_OVERHEAD;
  if(ct_len>plain_cap) return 0;
  if(!ipin_pub_from_id(fr->sender,sender_pub)) return 0;
  ed25519_key_exchange(shared,env,me->priv);
  if(all_zero(shared,32)){ wipe(shared,sizeof shared); return 0; }
  enc2_key(shared,env,me->pub,sender_pub,key);
  enc2_aad(fr->sender,me->pub,env,env+32,aad);
  if(!ipin_aead_decrypt(key,env+32,aad,sizeof aad,env+56,ct_len,
                        env+56+ct_len,plain_buf)){
    wipe(shared,sizeof shared); wipe(key,sizeof key);
    return 0;
  }
  wipe(shared,sizeof shared); wipe(key,sizeof key);
  return finish_plain(fr,plain_buf,ct_len,out);
}
int ipin_unpack_encrypted2(const ipin_identity *me,
                           const unsigned char *buf,size_t len,
                           unsigned char *plain_buf,size_t plain_cap,
                           ipin_frame *out){
  ipin_frame fr;
  if(!me||!plain_buf||!out) return 0;
  if(!ipin_unpack(buf,len,&fr)) return 0;
  if(fr.type!=IPIN_MSG_ENCRYPTED2) return 0;
  return unpack_encrypted25(me,&fr,plain_buf,plain_cap,out);
}

/* ---- replay guard ---- */
void ipin_enc_guard_init(ipin_enc_guard *g){
  if(g) memset(g,0,sizeof *g);
}
static void guard_key(const ipin_frame *fr,unsigned char key[16]){
  sha512_context h; unsigned char dig[64],t=(unsigned char)fr->type;
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)"IPIN-ENC-GUARD",14);
  sha512_update(&h,(const unsigned char*)fr->sender,IPIN_ID_LEN);
  /* type 33 payload starts epoch(8)|eph_pub(32); types 6/25 start
     with eph_pub(32). Hashing 40 bytes for type 33 binds epoch too. */
  { size_t take=fr->type==IPIN_MSG_ENCRYPTED3?40:32;
    if(fr->plen<take) take=fr->plen; /* callers pass decrypted
                                       frames; stay bounded anyway */
    sha512_update(&h,fr->payload,take); }
  sha512_update(&h,&t,1);
  sha512_final(&h,dig);
  memcpy(key,dig,16);
  wipe(dig,sizeof dig); wipe(&h,sizeof h);
}
/* record only after authentication succeeded (see header);
   corrupt next/count are clamped, never trusted as indices */
static int guard_record(ipin_enc_guard *guard,const ipin_frame *fr,
                        unsigned char *plain_buf,ipin_frame *out){
  size_t i,slot,bucket,base; unsigned char key[16]; unsigned h=2166136261u;
  if(guard->next>=IPIN_ENC_GUARD_MAX) guard->next=0;
  if(guard->count>IPIN_ENC_GUARD_MAX) guard->count=IPIN_ENC_GUARD_MAX;
  guard_key(fr,key);
  for(i=0;i<IPIN_ENC_GUARD_MAX;i++){
    if(!memcmp(guard->seen[i],key,16)){
      wipe(plain_buf,out->plen+1);
      return 0; /* replay */
    }
  }
  /* Per-sender buckets (16x16): one sender flooding valid frames
     evicts only its own bucket, not every other sender's replay
     records. Sybil senders can still collide into a bucket, so
     this bounds but does not close the wrap window. */
  for(i=0;fr->sender[i];i++){ h^=(unsigned char)fr->sender[i]; h*=16777619u; }
  bucket=h%16; base=bucket*16; slot=base+16;
  for(i=base;i<base+16;i++){
    size_t k; int empty=1;
    for(k=0;k<16;k++) if(guard->seen[i][k]){ empty=0; break; }
    if(empty){ slot=i; break; }
  }
  if(slot>=base+16) slot=base+(key[0]%16); /* bucket full: evict own */
  else if(guard->count<IPIN_ENC_GUARD_MAX) guard->count++;
  memcpy(guard->seen[slot],key,16);
  guard->next=(slot+1)%IPIN_ENC_GUARD_MAX;
  return 1;
}
int ipin_unpack_encrypted_g(const ipin_identity *me,
                            const unsigned char *buf,size_t len,
                            unsigned char *plain_buf,size_t plain_cap,
                            ipin_frame *out,ipin_enc_guard *guard){
  ipin_frame fr; int ok;
  if(!me||!plain_buf||!out) return 0;
  if(!ipin_unpack(buf,len,&fr)) return 0;
  if(fr.type==IPIN_MSG_ENCRYPTED)
    ok=unpack_encrypted6(me,&fr,plain_buf,plain_cap,out);
  else if(fr.type==IPIN_MSG_ENCRYPTED2)
    ok=unpack_encrypted25(me,&fr,plain_buf,plain_cap,out);
  else return 0;
  if(!ok||!guard) return ok;
  return guard_record(guard,&fr,plain_buf,out);
}

/* ---- forward-secrecy session keys (types 32/33) ---- */
static void put_u64be(unsigned char *p,unsigned long long v){
  int i; for(i=0;i<8;i++) p[i]=(unsigned char)(v>>(56-8*i));
}
static unsigned long long get_u64be(const unsigned char *p){
  unsigned long long v=0; int i;
  for(i=0;i<8;i++) v=(v<<8)|p[i];
  return v;
}
static int fs_window_ok(unsigned long long nb,unsigned long long na){
  return nb>0&&na>nb&&na-nb<=IPIN_FS_MAX_WINDOW_SEC;
}
/* small-order / non-decodable session pub ([8]A == identity, same
   test as cert subject_pub_ok): enc33 to such a key always fails
   the zero-shared check, so announcing/caching it is a false
   success that can also block the real announce (R3-3). */
static int session_pub_ok(const unsigned char pub[32]){
  ge_p3 A; ge_p2 pp; ge_p1p1 t; unsigned char enc[32]; int i,is_id;
  if(ge_frombytes_negate_vartime(&A,pub)!=0) return 0;
  ge_p3_to_p2(&pp,&A);
  for(i=0;i<3;i++){ ge_p2_dbl(&t,&pp); ge_p1p1_to_p2(&pp,&t); }
  ge_tobytes(enc,&pp);
  is_id=(enc[0]==1);
  for(i=1;i<32;i++) is_id&=(enc[i]==0);
  return !is_id;
}
static int fs_peer_key_ok(const ipin_fs_peer_key *peer){
  unsigned char pub[32];
  if(!peer||peer->epoch==0) return 0;
  if(!id57(peer->owner_id,IPIN_ID_LEN+1)) return 0;
  if(!ipin_pub_from_id(peer->owner_id,pub)) return 0;
  if(!session_pub_ok(peer->pub)) return 0; /* zero/small-order pk */
  if(!fs_window_ok(peer->not_before,peer->not_after)) return 0;
  return 1;
}
static int fs_session_init_impl(const ipin_identity *owner,
                            unsigned long long epoch,
                            const unsigned char seed[32],
                            unsigned long long not_before,
                            unsigned long long not_after,
                            unsigned long long now, int check_now,
                            ipin_fs_session *out){
  ipin_fs_session tmp;
  if(!owner||!seed||!out) return 0;
  if(epoch==0||!fs_window_ok(not_before,not_after)) return 0;
  if(check_now&&(now==0||now<not_before||now>=not_after)) return 0;
  if(!id57(owner->id,IPIN_ID_MAX)) return 0;
  if(all_zero(seed,32)) return 0; /* caller-bug tripwire */
  memset(&tmp,0,sizeof tmp);
  tmp.epoch=epoch; tmp.not_before=not_before; tmp.not_after=not_after;
  memcpy(tmp.owner_id,owner->id,IPIN_ID_LEN+1);
  ed25519_create_keypair(tmp.pub,tmp.priv,seed);
  /* identity seed as session seed destroys forward secrecy:
     identity leak would recompute the session key. Its pub is
     the owner pub, so refuse that exact keypair. */
  if(!memcmp(tmp.pub,owner->pub,32)){
    wipe(&tmp,sizeof tmp); return 0;
  }
  *out=tmp;
  wipe(&tmp,sizeof tmp);
  return 1;
}
int ipin_fs_session_init_at(const ipin_identity *owner,
                            unsigned long long epoch,
                            const unsigned char seed[32],
                            unsigned long long not_before,
                            unsigned long long not_after,
                            unsigned long long now,
                            ipin_fs_session *out){
  return fs_session_init_impl(owner,epoch,seed,not_before,not_after,
                              now,1,out);
}
int ipin_fs_session_init(const ipin_identity *owner,
                         unsigned long long epoch,
                         const unsigned char seed[32],
                         unsigned long long not_before,
                         unsigned long long not_after,
                         ipin_fs_session *out){
  return fs_session_init_impl(owner,epoch,seed,not_before,
                              not_after,0,0,out);
}
void ipin_fs_session_wipe(ipin_fs_session *s){
  if(s) wipe(s,sizeof *s);
}
int ipin_fs_session_rotate(const ipin_identity *owner,
                           ipin_fs_session *s,
                           unsigned long long new_epoch,
                           const unsigned char seed[32],
                           unsigned long long not_before,
                           unsigned long long not_after){
  if(!owner||!s||!seed) return 0;
  if(s->epoch==0||new_epoch<=s->epoch) return 0; /* no rollback */
  if(!id57(s->owner_id,IPIN_ID_LEN+1)||!id57(owner->id,IPIN_ID_MAX)
     ||memcmp(s->owner_id,owner->id,IPIN_ID_LEN)!=0) return 0;
  /* validate new params before destroying the old key, so a caller
     bug does not strand the node; then wipe old first (FS point).
     Same seed again = same pub = no rotation at all: refuse and
     leave the current session intact. */
  if(!fs_window_ok(not_before,not_after)||all_zero(seed,32)) return 0;
  { unsigned char npub[32],npriv[64];
    ed25519_create_keypair(npub,npriv,seed);
    wipe(npriv,sizeof npriv);
    if(!memcmp(npub,s->pub,32)||!memcmp(npub,owner->pub,32))
      return 0;
  }
  ipin_fs_session_wipe(s);
  return ipin_fs_session_init(owner,new_epoch,seed,
                              not_before,not_after,s);
}
size_t ipin_pack_session_key(const ipin_identity *owner,
                             const ipin_fs_session *s,
                             unsigned char *out,size_t outcap){
  unsigned char payload[IPIN_FS_ANNOUNCE_LEN];
  if(!owner||!s||!out) return 0;
  if(!id57(s->owner_id,IPIN_ID_LEN+1)||!id57(owner->id,IPIN_ID_MAX)
     ||memcmp(s->owner_id,owner->id,IPIN_ID_LEN)!=0||s->epoch==0) return 0;
  if(!session_pub_ok(s->pub)||!memcmp(s->pub,owner->pub,32)) return 0;
  if(!fs_window_ok(s->not_before,s->not_after)) return 0;
  put_u64be(payload,s->epoch);
  memcpy(payload+8,s->pub,32);
  put_u64be(payload+40,s->not_before);
  put_u64be(payload+48,s->not_after);
  return ipin_pack(owner,IPIN_MSG_SESSION_KEY,payload,sizeof payload,
                   out,outcap);
}
int ipin_unpack_session_key(const unsigned char *buf,size_t len,
                            const char *expected_owner_id,
                            unsigned long long now,
                            unsigned long long last_epoch,
                            ipin_fs_peer_key *out){
  ipin_frame fr; ipin_fs_peer_key tmp;
  if(out) memset(out,0,sizeof *out); /* never leave a stale pk */
  if(!buf||!expected_owner_id||!out) return 0;
  if(strlen(expected_owner_id)!=IPIN_ID_LEN) return 0;
  if(now==0) return 0;
  if(!ipin_unpack(buf,len,&fr)) return 0; /* outer signature */
  if(fr.type!=IPIN_MSG_SESSION_KEY) return 0;
  if(strcmp(fr.sender,expected_owner_id)!=0) return 0; /* pin owner */
  if(fr.plen!=IPIN_FS_ANNOUNCE_LEN) return 0;
  memset(&tmp,0,sizeof tmp);
  memcpy(tmp.owner_id,fr.sender,IPIN_ID_LEN+1);
  tmp.epoch=get_u64be(fr.payload);
  memcpy(tmp.pub,fr.payload+8,32);
  tmp.not_before=get_u64be(fr.payload+40);
  tmp.not_after=get_u64be(fr.payload+48);
  if(tmp.epoch==0||tmp.epoch<=last_epoch) return 0; /* rollback */
  if(!fs_peer_key_ok(&tmp)) return 0;
  if(now<tmp.not_before||now>=tmp.not_after) return 0;
  { unsigned char owner_pub[32];
    /* session pub == identity pub means identity-seed session */
    if(ipin_pub_from_id(fr.sender,owner_pub)
       &&!memcmp(tmp.pub,owner_pub,32)) return 0; }
  *out=tmp;
  return 1;
}
static void enc3_key(const unsigned char shared[32],
                     const unsigned char eph_pub[32],
                     const ipin_fs_peer_key *peer,
                     const unsigned char sender_pub[32],
                     unsigned char key[32]){
  sha512_context h; unsigned char dig[64],eb[8];
  put_u64be(eb,peer->epoch);
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)"IPIN-AEAD3-KEY",14);
  sha512_update(&h,shared,32); sha512_update(&h,eph_pub,32);
  sha512_update(&h,peer->pub,32); sha512_update(&h,sender_pub,32);
  sha512_update(&h,(const unsigned char*)peer->owner_id,IPIN_ID_LEN);
  sha512_update(&h,eb,8);
  sha512_final(&h,dig);
  memcpy(key,dig,32);
  wipe(dig,sizeof dig); wipe(&h,sizeof h);
}
#define ENC3_AAD_LEN (15+IPIN_ID_LEN+IPIN_ID_LEN+8+32+32+24)
static void enc3_aad(const char sender_id[IPIN_ID_LEN],
                     const char owner_id[IPIN_ID_LEN],
                     unsigned long long epoch,
                     const unsigned char session_pub[32],
                     const unsigned char eph_pub[32],
                     const unsigned char nonce[24],
                     unsigned char aad[ENC3_AAD_LEN]){
  unsigned char *p=aad;
  memcpy(p,"IPIN-ENCRYPTED3",15); p+=15;
  memcpy(p,sender_id,IPIN_ID_LEN); p+=IPIN_ID_LEN;
  memcpy(p,owner_id,IPIN_ID_LEN); p+=IPIN_ID_LEN;
  put_u64be(p,epoch); p+=8;
  memcpy(p,session_pub,32); p+=32;
  memcpy(p,eph_pub,32); p+=32;
  memcpy(p,nonce,24);
}
static size_t pack_encrypted3_impl(const ipin_identity *me,
                               const ipin_fs_peer_key *peer,
                               int inner_type,
                               const unsigned char *payload,size_t plen,
                               const unsigned char eph_seed[32],
                               const unsigned char nonce[24],
                               unsigned long long now, int check_now,
                               unsigned char *out,size_t outcap){
  unsigned char eph_pub[32],eph_priv[64],shared[32];
  unsigned char key[32],aad[ENC3_AAD_LEN];
  size_t env_len,frame_len;
  unsigned char *env;
  if(!me||!peer||!eph_seed||!nonce||!out) return 0;
  if(plen&&!payload) return 0;
  if(!inner_type_ok(inner_type)) return 0;
  if(!fs_peer_key_ok(peer)) return 0; /* uninitialised/partial pk */
  if(check_now&&(now==0||now<peer->not_before||now>=peer->not_after))
    return 0;
  if(all_zero(eph_seed,32)||all_zero(nonce,24)) return 0;
  if(!id57(me->id,IPIN_ID_MAX)) return 0;
  if((unsigned long long)plen >
     0xFFFFFFFFULL-IPIN_ENC3_OVERHEAD-1) return 0;
  if(!env_fits_cap(IPIN_ENC3_OVERHEAD,plen)) return 0;
  env_len=IPIN_ENC3_OVERHEAD+1+plen;
  if(outcap<IPIN_FRAME_HEAD+env_len+IPIN_SIG_LEN) return 0;
  ed25519_create_keypair(eph_pub,eph_priv,eph_seed);
  ed25519_key_exchange(shared,peer->pub,eph_priv);
  if(all_zero(shared,32)){ /* small-order session pub */
    wipe(eph_priv,sizeof eph_priv); wipe(shared,sizeof shared);
    return 0;
  }
  enc3_key(shared,eph_pub,peer,me->pub,key);
  env=out+IPIN_FRAME_HEAD;
  put_u64be(env,peer->epoch);
  memcpy(env+8,eph_pub,32);
  memcpy(env+40,nonce,24);
  env[64]=(unsigned char)inner_type;
  if(plen) memmove(env+65,payload,plen);
  enc3_aad(me->id,peer->owner_id,peer->epoch,peer->pub,eph_pub,
           nonce,aad);
  if(!ipin_aead_encrypt(key,nonce,aad,sizeof aad,env+64,1+plen,env+64,
                    env+64+1+plen)){
    wipe(out,outcap); wipe(eph_priv,sizeof eph_priv);
    wipe(shared,sizeof shared); wipe(key,sizeof key); return 0;
  }
  write_head(out,IPIN_MSG_ENCRYPTED3,me->id,env_len);
  frame_len=IPIN_FRAME_HEAD+env_len+IPIN_SIG_LEN;
  wipe(eph_priv,sizeof eph_priv); wipe(shared,sizeof shared);
  wipe(key,sizeof key);
  if(!ipin_sign(me,out,IPIN_FRAME_HEAD+env_len,
                out+IPIN_FRAME_HEAD+env_len)) return 0;
  return frame_len;
}
size_t ipin_pack_encrypted3_at(const ipin_identity *me,
                               const ipin_fs_peer_key *peer,
                               int inner_type,
                               const unsigned char *payload,size_t plen,
                               const unsigned char eph_seed[32],
                               const unsigned char nonce[24],
                               unsigned long long now,
                               unsigned char *out,size_t outcap){
  return pack_encrypted3_impl(me,peer,inner_type,payload,plen,
                              eph_seed,nonce,now,1,out,outcap);
}
size_t ipin_pack_encrypted3(const ipin_identity *me,
                            const ipin_fs_peer_key *peer,
                            int inner_type,
                            const unsigned char *payload,size_t plen,
                            const unsigned char eph_seed[32],
                            const unsigned char nonce[24],
                            unsigned char *out,size_t outcap){
  return pack_encrypted3_impl(me,peer,inner_type,payload,plen,
                              eph_seed,nonce,0,0,out,outcap);
}
static int unpack_encrypted33_at(const ipin_fs_session *s,
                              unsigned long long now, int check_now,
                              const ipin_frame *fr,
                              unsigned char *plain_buf,size_t plain_cap,
                              ipin_frame *out){
  const unsigned char *env; size_t ct_len;
  unsigned char shared[32],key[32],aad[ENC3_AAD_LEN],sender_pub[32];
  ipin_fs_peer_key self_as_peer;
  if(!s||s->epoch==0) return 0;
  if(all_zero(s->pub,32)||all_zero(s->priv,64)) return 0;
  if(!id57(s->owner_id,IPIN_ID_LEN+1)) return 0;
  if(!fs_window_ok(s->not_before,s->not_after)) return 0;
  if(check_now&&(now==0||now<s->not_before||now>=s->not_after))
    return 0; /* expired epoch must not decrypt */
  if(fr->plen<IPIN_ENC3_OVERHEAD+1) return 0;
  env=fr->payload; ct_len=fr->plen-IPIN_ENC3_OVERHEAD;
  if(ct_len>plain_cap) return 0;
  if(get_u64be(env)!=s->epoch) return 0; /* old epoch: rotated away */
  if(!ipin_pub_from_id(fr->sender,sender_pub)) return 0;
  ed25519_key_exchange(shared,env+8,s->priv); /* env+8 = eph_pub */
  if(all_zero(shared,32)){ wipe(shared,sizeof shared); return 0; }
  memset(&self_as_peer,0,sizeof self_as_peer);
  memcpy(self_as_peer.owner_id,s->owner_id,IPIN_ID_LEN+1);
  self_as_peer.epoch=s->epoch;
  memcpy(self_as_peer.pub,s->pub,32);
  enc3_key(shared,env+8,&self_as_peer,sender_pub,key);
  enc3_aad(fr->sender,s->owner_id,s->epoch,s->pub,env+8,env+40,aad);
  if(!ipin_aead_decrypt(key,env+40,aad,sizeof aad,env+64,ct_len,
                        env+64+ct_len,plain_buf)){
    wipe(shared,sizeof shared); wipe(key,sizeof key);
    return 0;
  }
  wipe(shared,sizeof shared); wipe(key,sizeof key);
  return finish_plain(fr,plain_buf,ct_len,out);
}
int ipin_unpack_encrypted3(const ipin_fs_session *s,
                           const unsigned char *buf,size_t len,
                           unsigned char *plain_buf,size_t plain_cap,
                           ipin_frame *out){
  ipin_frame fr;
  if(!s||!plain_buf||!out) return 0;
  if(!ipin_unpack(buf,len,&fr)) return 0;
  if(fr.type!=IPIN_MSG_ENCRYPTED3) return 0;
  return unpack_encrypted33_at(s,0,0,&fr,plain_buf,plain_cap,out);
}
int ipin_unpack_encrypted3_at(const ipin_fs_session *s,
                           unsigned long long now,
                           const unsigned char *buf,size_t len,
                           unsigned char *plain_buf,size_t plain_cap,
                           ipin_frame *out){
  ipin_frame fr;
  if(!s||!plain_buf||!out) return 0;
  if(!ipin_unpack(buf,len,&fr)) return 0;
  if(fr.type!=IPIN_MSG_ENCRYPTED3) return 0;
  return unpack_encrypted33_at(s,now,1,&fr,plain_buf,plain_cap,out);
}
int ipin_unpack_encrypted3_g(const ipin_fs_session *s,
                             const unsigned char *buf,size_t len,
                             unsigned char *plain_buf,size_t plain_cap,
                             ipin_frame *out,ipin_enc_guard *guard){
  ipin_frame fr; int ok;
  if(!s||!plain_buf||!out) return 0;
  if(!ipin_unpack(buf,len,&fr)) return 0;
  if(fr.type!=IPIN_MSG_ENCRYPTED3) return 0;
  ok=unpack_encrypted33_at(s,0,0,&fr,plain_buf,plain_cap,out);
  if(!ok||!guard) return ok;
  return guard_record(guard,&fr,plain_buf,out);
}
int ipin_unpack_encrypted3_g_at(const ipin_fs_session *s,
                             unsigned long long now,
                             const unsigned char *buf,size_t len,
                             unsigned char *plain_buf,size_t plain_cap,
                             ipin_frame *out,ipin_enc_guard *guard){
  ipin_frame fr; int ok;
  if(!s||!plain_buf||!out||!guard) return 0;
  if(!ipin_unpack(buf,len,&fr)) return 0;
  if(fr.type!=IPIN_MSG_ENCRYPTED3) return 0;
  ok=unpack_encrypted33_at(s,now,1,&fr,plain_buf,plain_cap,out);
  if(!ok) return ok;
  return guard_record(guard,&fr,plain_buf,out);
}
