/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
/* Persistent anti-replay state for the AEAD envelope guard
   (shell layer: core stays pure computation, files live here).
   The in-memory ipin_enc_guard ring alone reopens the replay
   window on every process restart (security audit 2026-12-26
   section 5). This header serialises the guard to a small state
   file so a frame consumed before a restart is still rejected
   after it. Format (fixed size, versioned):
     "IPIN-REPLAY-ENC-1" (17) | next u16 BE | count u16 BE
     | seen[IPIN_ENC_GUARD_MAX][16]
   Only hashes of (sender|eph_pub|type) are stored, never
   plaintext or keys. Writes are atomic (tmp + rename, 0600,
   fsync before rename on POSIX): a crash mid-write leaves the
   previous state, never a torn one. Load is fail-closed:
   a present-but-corrupt state file returns -1 and the caller
   must refuse to run rather than start with an empty guard.
   The ring is still bounded (256 entries): a replay older than
   the ring, or evicted by 256 newer valid envelopes, is not
   caught. Persistence closes the restart window, not the
   ring-size window. */
#ifndef IPIN_REPLAY_STATE_H
#define IPIN_REPLAY_STATE_H
#include <stdio.h>
#include <string.h>
#ifndef _WIN32
#include <unistd.h>
#include <sys/stat.h>
#endif
#include "../../core/ipin_proto.h"

#define IPIN_REPLAY_STATE_MAGIC "IPIN-REPLAY-ENC-1"
#define IPIN_REPLAY_STATE_MAGIC_LEN 17
#define IPIN_REPLAY_STATE_LEN \
  (IPIN_REPLAY_STATE_MAGIC_LEN + 4 + IPIN_ENC_GUARD_MAX * 16)

/* Serialise guard into out[IPIN_REPLAY_STATE_LEN]. Returns length. */
static size_t ipin_enc_guard_export(const ipin_enc_guard *g,
                                    unsigned char *out, size_t cap){
  size_t next, count;
  if(!g||!out||cap<IPIN_REPLAY_STATE_LEN) return 0;
  next=g->next<IPIN_ENC_GUARD_MAX?g->next:0;
  count=g->count<IPIN_ENC_GUARD_MAX?g->count:IPIN_ENC_GUARD_MAX;
  memcpy(out,IPIN_REPLAY_STATE_MAGIC,IPIN_REPLAY_STATE_MAGIC_LEN);
  out[17]=(unsigned char)(next>>8); out[18]=(unsigned char)next;
  out[19]=(unsigned char)(count>>8); out[20]=(unsigned char)count;
  memcpy(out+21,g->seen,IPIN_ENC_GUARD_MAX*16);
  return IPIN_REPLAY_STATE_LEN;
}
/* Parse a state blob. 1=ok, 0=corrupt (guard zeroed). */
static int ipin_enc_guard_import(ipin_enc_guard *g,
                                 const unsigned char *buf, size_t len){
  size_t next,count;
  if(!g) return 0;
  memset(g,0,sizeof *g);
  if(!buf||len!=IPIN_REPLAY_STATE_LEN) return 0;
  if(memcmp(buf,IPIN_REPLAY_STATE_MAGIC,IPIN_REPLAY_STATE_MAGIC_LEN))
    return 0;
  next=((size_t)buf[17]<<8)|buf[18];
  count=((size_t)buf[19]<<8)|buf[20];
  if(next>=IPIN_ENC_GUARD_MAX||count>IPIN_ENC_GUARD_MAX) return 0;
  memcpy(g->seen,buf+21,IPIN_ENC_GUARD_MAX*16);
  g->next=next; g->count=count;
  return 1;
}
/* Load guard from path. 1=loaded, 0=no file yet (fresh guard),
   -1=file present but corrupt/unreadable (fail closed). */
static int ipin_enc_guard_load(ipin_enc_guard *g,const char *path){
  unsigned char buf[IPIN_REPLAY_STATE_LEN+1]; FILE *f; size_t n;
  ipin_enc_guard_init(g);
  f=fopen(path,"rb"); if(!f) return 0;
  n=fread(buf,1,sizeof buf,f);
  if(ferror(f)){ fclose(f); return -1; }
  fclose(f);
  return ipin_enc_guard_import(g,buf,n)?1:-1;
}
/* Atomically persist guard to path (0600). 1=ok, 0=failed;
   on failure the previous state file is left untouched and the
   caller must fail closed (not deliver the plaintext), or the
   replay window reopens for the frame just consumed. */
static int ipin_enc_guard_save(const ipin_enc_guard *g,const char *path){
  unsigned char buf[IPIN_REPLAY_STATE_LEN]; char tmp[1100]; FILE *f;
  size_t n=ipin_enc_guard_export(g,buf,sizeof buf);
  if(!n) return 0;
  if(snprintf(tmp,sizeof tmp,"%s.tmp",path)>=(int)sizeof tmp) return 0;
  f=fopen(tmp,"wb"); if(!f) return 0;
#ifndef _WIN32
  chmod(tmp,0600);
#endif
  if(fwrite(buf,1,n,f)!=n){ fclose(f); remove(tmp); return 0; }
  if(fflush(f)!=0){ fclose(f); remove(tmp); return 0; }
#ifndef _WIN32
  if(fsync(fileno(f))!=0){ fclose(f); remove(tmp); return 0; }
#endif
  if(fclose(f)!=0){ remove(tmp); return 0; }
#ifdef _WIN32
  remove(path); /* Windows rename cannot replace */
#endif
  if(rename(tmp,path)!=0){ remove(tmp); return 0; }
#ifndef _WIN32
  chmod(path,0600);
#endif
  return 1;
}
#endif
