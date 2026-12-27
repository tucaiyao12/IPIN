/* IPIN node mesh (Node Mesh), shell layer, PARTIAL.
   Decided 2026-12-26: after install a node announces itself to the
   whole area (identity + capability only, never data), nodes discover
   the devices around them, and a node the AI / middle layer cannot
   reach directly is reached by hop-by-hop relay through other nodes.
   Bluetooth / infrared / radio-only devices ride the same relay.
   Permission is the existing three levels, no new tier:
     1 = presence only (announce/discover), 2 = read (default),
     3 = modify. Owner is above 3.
   Relay forwards the inner encrypted frame (type 25, legacy type 6
   still decrypted at the destination) byte for byte;
   a relay node cannot read the plaintext and any tampering is
   rejected by the destination (signature + MAC). Relay work is
   metered (count + bytes) so contribution can be credited later.
   Frame types appended per core/FREEZE.md (old types untouched):
     23 ANNOUNCE    payload: name\ncaps\nlinks\nport
     24 MESH_RELAY  payload: dst_id(57)|src_id(57)|ttl(1)|msg_id(8)
                    | inner encrypted frame bytes
   Transport here: TCP unicast between radio neighbours, plus a UDP
   broadcast announce attempt (loopback announce fallback when
   broadcast is unavailable, so same-host nodes still discover). Radio adjacency (--adjacent names)
   models which devices can hear each other; real BLE/IR/radio
   transports are adapters that carry the same frames (unverified).
   All output English. */
#define _DEFAULT_SOURCE 1
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <stdatomic.h>
#include <pthread.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>
#include "../../core/ipin_core.h"
#include "../../core/ipin_proto.h"
#include "../../core/ipin_cap.h"
#include "../common/ipin_replay_state.h"

#define MSG_ANNOUNCE 23
#define MSG_MESH_RELAY 24
/* Per-node table caps (2026-12-26 scale pass): these bound ONE
   mesh node's local view, never the mesh. All compile-time
   configurable (-DIPIN_MESH_..._MAX=...); defaults are the previous
   hard-coded values. A dense area scales by more relay nodes /
   shards, each seeing its neighbourhood -- no node needs the
   whole network in RAM. RAM per slot roughly: neighbor ~560B,
   entry ~1.2KB, grant ~64B, peer 64B, seen 96B. When a table is
   full the existing behaviour stands (new neighbor/entry/grant
   not recorded; relay dedup falls back to TTL expiry). */
#ifndef IPIN_MESH_NEIGHBOR_MAX
#define IPIN_MESH_NEIGHBOR_MAX 64
#endif
#ifndef IPIN_MESH_ENTRY_MAX
#define IPIN_MESH_ENTRY_MAX 256
#endif
#ifndef IPIN_MESH_GRANT_MAX
#define IPIN_MESH_GRANT_MAX 64
#endif
#ifndef IPIN_MESH_PEER_MAX
#define IPIN_MESH_PEER_MAX 16
#endif
#ifndef IPIN_MESH_SEEN_MAX
#define IPIN_MESH_SEEN_MAX 512
#endif
#define MAX_NEIGHBORS IPIN_MESH_NEIGHBOR_MAX
#define MAX_ENTRIES IPIN_MESH_ENTRY_MAX
#define MAX_GRANTS IPIN_MESH_GRANT_MAX
#define MAX_PEERS IPIN_MESH_PEER_MAX
#define MAX_SEEN IPIN_MESH_SEEN_MAX
/* SAFETY frame cap, not configurable: one 64KiB frame buffer per
   connection, same as every other shell; relay TTL (1 byte in the
   frozen payload) likewise bounds hop count, not network size. */
#define FRAME_CAP 65536

static ipin_identity ME;
static char NAME[64] = "node";
static char CAPS[256] = "mesh";
static char LINKS[128] = "wifi";
static int MY_PORT = 0;
static int ANNOUNCE_PORT = 4799;
static int DEFAULT_LEVEL = 2;
static char ADJACENT[512] = "";       /* comma names; empty = all */
static char PEERS[MAX_PEERS][64];     /* ip:port announce/relay seeds */
static int NPEERS = 0;
static char DATA_FILE[512] = "";
static ipin_enc_guard ENC_GUARD;
static char REPLAY_PATH[600] = "";
static char STATS_FILE[512] = "";
static volatile int RUNNING = 1;

typedef struct { char id[58]; char name[64]; char caps[256];
                 char links[128]; char ip[64]; int port; long seen; }
  Neighbor;
static Neighbor NEIGH[MAX_NEIGHBORS]; static int NNEIGH = 0;
static pthread_mutex_t LOCK = PTHREAD_MUTEX_INITIALIZER;

typedef struct { int min_level; char title[128]; char text[1024]; } Entry;
static Entry ENTRIES[MAX_ENTRIES]; static int NENTRIES = 0;
typedef struct { char id[58]; int level; } Grant;
static Grant GRANTS[MAX_GRANTS]; static int NGRANTS = 0;

/* atomics: TCP connection threads + UDP thread + announce loop
   all bump these (plain ++ raced once connections went threaded) */
static _Atomic unsigned long long RELAY_COUNT = 0, RELAY_BYTES = 0;
static _Atomic unsigned long long ANNOUNCE_SENT = 0, DISCOVERED = 0;
static _Atomic unsigned long long REJECTED = 0;
static pthread_mutex_t DATA_LOCK = PTHREAD_MUTEX_INITIALIZER;
static pthread_mutex_t STATS_LOCK = PTHREAD_MUTEX_INITIALIZER;
static char SEEN[MAX_SEEN][96]; static int NSEEN = 0;

static void logline(const char *s){ printf("%s\n", s); fflush(stdout); }

static int load_identity(const char *seed_file){
  unsigned char seed[32]; FILE *f = fopen(seed_file, "rb");
  if(!f){
    f = fopen("/dev/urandom", "rb");
    if(!f || fread(seed,1,32,f)!=32) return 0;
    fclose(f);
    int fd = open(seed_file, O_WRONLY|O_CREAT|O_EXCL, 0600);
    if(fd < 0) return 0;
    if(write(fd, seed, 32) != 32){ close(fd); return 0; }
    close(fd);
  } else {
    if(fread(seed,1,32,f)!=32){ fclose(f); return 0; }
    fclose(f);
  }
  return ipin_identity_from_seed(seed, &ME);
}
static void random_bytes(unsigned char *b, size_t n){
  /* fail closed: ephemeral seeds/nonces must never fall back to
     uninitialised stack bytes (security audit 2026-12-26) */
  FILE *f = fopen("/dev/urandom","rb");
  if(!f || fread(b,1,n,f)!=n){
    fprintf(stderr,"fatal: no randomness from /dev/urandom\n");
    exit(2);
  }
  fclose(f);
}
static int adjacent_ok(const char *name){
  if(!ADJACENT[0]) return 1;
  char buf[512]; snprintf(buf,sizeof buf,",%s,",ADJACENT);
  char needle[80]; snprintf(needle,sizeof needle,",%s,",name);
  return strstr(buf, needle) != NULL;
}
static void write_stats(void){
  if(!STATS_FILE[0]) return;
  pthread_mutex_lock(&STATS_LOCK);
  FILE *f = fopen(STATS_FILE, "w");
  if(f){
    int nn; pthread_mutex_lock(&LOCK); nn = NNEIGH;
    pthread_mutex_unlock(&LOCK);
    fprintf(f, "name=%s\nid=%s\nrelay_count=%llu\nrelay_bytes=%llu\n"
               "announce_sent=%llu\ndiscovered=%llu\nrejected=%llu\n"
               "neighbors=%d\n",
            NAME, ME.id, (unsigned long long)RELAY_COUNT,
            (unsigned long long)RELAY_BYTES,
            (unsigned long long)ANNOUNCE_SENT,
            (unsigned long long)DISCOVERED,
            (unsigned long long)REJECTED, nn);
    fclose(f);
  }
  pthread_mutex_unlock(&STATS_LOCK);
}
/* length-prefixed frame over a connected TCP socket */
static int send_frame_tcp(const char *ip, int port,
                          const unsigned char *frame, size_t n){
  int fd = socket(AF_INET, SOCK_STREAM, 0); if(fd < 0) return 0;
  struct timeval tv = {3,0};
  setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
  setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  struct sockaddr_in a; memset(&a,0,sizeof a);
  a.sin_family = AF_INET; a.sin_port = htons((unsigned short)port);
  if(inet_pton(AF_INET, ip, &a.sin_addr) != 1){ close(fd); return 0; }
  { int one = 1;
    setsockopt(fd, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
    /* bounded connect (2s): SO_SNDTIMEO does not bound connect()
       on Linux, so one dead neighbour stalled the whole relay
       chain for the OS connect timeout */
    int fl = fcntl(fd, F_GETFL, 0);
    fcntl(fd, F_SETFL, fl | O_NONBLOCK);
    int rc = connect(fd,(struct sockaddr*)&a,sizeof a);
    if(rc < 0 && errno == EINPROGRESS){
      fd_set wf; struct timeval ctv = {2,0};
      FD_ZERO(&wf); FD_SET(fd, &wf);
      if(select(fd+1, NULL, &wf, NULL, &ctv) <= 0){ close(fd); return 0; }
      int err = 0; socklen_t el = sizeof err;
      if(getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &el) < 0 || err){
        close(fd); return 0; }
    } else if(rc < 0){ close(fd); return 0; }
    fcntl(fd, F_SETFL, fl);
  }
  unsigned char hdr[4] = {(unsigned char)(n>>24),(unsigned char)(n>>16),
                          (unsigned char)(n>>8),(unsigned char)n};
  int ok = send(fd,hdr,4,0)==4 && send(fd,frame,n,0)==(ssize_t)n;
  close(fd); return ok;
}
static int recv_exact(int fd, unsigned char *b, size_t n){
  size_t got = 0;
  while(got < n){ ssize_t r = recv(fd,b+got,n-got,0);
    if(r <= 0) return 0; got += (size_t)r; }
  return 1;
}
static void note_neighbor(const ipin_frame *fr, const char *ip){
  char payload[1024];
  /* truncated/NUL announce refused, never partially recorded */
  if(fr->plen >= sizeof payload || memchr(fr->payload,0,fr->plen)){
    REJECTED++; return;
  }
  memcpy(payload, fr->payload, fr->plen); payload[fr->plen] = 0;
  char name[64]="", caps[256]="", links[128]=""; int port = 0;
  char *save = NULL;
  char *l1 = strtok_r(payload,"\n",&save);
  char *l2 = strtok_r(NULL,"\n",&save);
  char *l3 = strtok_r(NULL,"\n",&save);
  char *l4 = strtok_r(NULL,"\n",&save);
  if((l1&&strlen(l1)>=sizeof name)||(l2&&strlen(l2)>=sizeof caps)
     ||(l3&&strlen(l3)>=sizeof links)) { REJECTED++; return; }
  if(l1) snprintf(name,sizeof name,"%s",l1);
  if(l2) snprintf(caps,sizeof caps,"%s",l2);
  if(l3) snprintf(links,sizeof links,"%s",l3);
  if(l4){ char *end=0; long pv=strtol(l4,&end,10);
    if(!end||*end||pv<=0||pv>65535){ REJECTED++; return; }
    port=(int)pv; }
  if(!name[0] || port <= 0) return;
  if(!strcmp(fr->sender, ME.id)) return;
  if(!adjacent_ok(name)){
    /* log once per name: loopback fallback copies would
       otherwise spam this line every announce round */
    static char ignored[64][64]; static int nignored = 0;
    pthread_mutex_lock(&LOCK);
    int seen = 0;
    for(int i=0;i<nignored;i++)
      if(!strcmp(ignored[i],name)) seen = 1;
    if(!seen && nignored < 64)
      snprintf(ignored[nignored++],64,"%s",name);
    pthread_mutex_unlock(&LOCK);
    if(!seen){
      char s[256]; snprintf(s,sizeof s,
        "announce ignored (out of radio range) name=%s", name);
      logline(s);
    }
    return;
  }
  pthread_mutex_lock(&LOCK);
  int i; for(i=0;i<NNEIGH;i++) if(!strcmp(NEIGH[i].id,fr->sender)) break;
  int is_new = (i == NNEIGH);
  if(is_new && NNEIGH < MAX_NEIGHBORS) NNEIGH++;
  if(i < MAX_NEIGHBORS){
    snprintf(NEIGH[i].id,sizeof NEIGH[i].id,"%s",fr->sender);
    snprintf(NEIGH[i].name,sizeof NEIGH[i].name,"%s",name);
    snprintf(NEIGH[i].caps,sizeof NEIGH[i].caps,"%s",caps);
    snprintf(NEIGH[i].links,sizeof NEIGH[i].links,"%s",links);
    snprintf(NEIGH[i].ip,sizeof NEIGH[i].ip,"%s",ip);
    NEIGH[i].port = port; NEIGH[i].seen = (long)time(NULL);
  }
  pthread_mutex_unlock(&LOCK);
  if(is_new){
    DISCOVERED++;
    char s[512]; snprintf(s,sizeof s,
      "discovered name=%s id=%s caps=%s links=%s addr=%s:%d",
      name, fr->sender, caps, links, ip, port);
    logline(s); write_stats();
  }
}
static Neighbor *find_neighbor(const char *id){
  for(int i=0;i<NNEIGH;i++) if(!strcmp(NEIGH[i].id,id)) return &NEIGH[i];
  return NULL;
}
static int level_for(const char *id){
  if(!strcmp(id, ME.id)) return 9; /* owner */
  for(int i=0;i<NGRANTS;i++) if(!strcmp(GRANTS[i].id,id))
    return GRANTS[i].level;
  return DEFAULT_LEVEL;
}
static void save_entries(void){
  if(!DATA_FILE[0]) return;
  FILE *f = fopen(DATA_FILE,"w"); if(!f) return;
  for(int i=0;i<NENTRIES;i++)
    fprintf(f,"%d\t%s\t%s\n",ENTRIES[i].min_level,ENTRIES[i].title,
            ENTRIES[i].text);
  fclose(f);
}
static void load_entries(void){
  if(!DATA_FILE[0]) return;
  FILE *f = fopen(DATA_FILE,"r"); if(!f) return;
  char line[1400];
  while(fgets(line,sizeof line,f) && NENTRIES < MAX_ENTRIES){
    char *t1 = strchr(line,'\t'); if(!t1) continue;
    char *t2 = strchr(t1+1,'\t'); if(!t2) continue;
    *t1 = 0; *t2 = 0;
    char *nl = strchr(t2+1,'\n'); if(nl) *nl = 0;
    ENTRIES[NENTRIES].min_level = atoi(line);
    snprintf(ENTRIES[NENTRIES].title,128,"%s",t1+1);
    snprintf(ENTRIES[NENTRIES].text,1024,"%s",t2+1);
    NENTRIES++;
  }
  fclose(f);
}
/* destination side: decrypt inner frame, apply three levels, reply */
static void handle_at_destination(const unsigned char *inner, size_t n,
                                  const char *src_id){
  unsigned char *plain = malloc(FRAME_CAP); ipin_frame fr;
  /* destination replay guard: a captured request frame (e.g.
     delete) must not execute twice, including after a restart.
     State persists beside --data-file (replay-enc.state) and is
     saved before the request executes; save failure rejects.
     Without --data-file the guard is memory-only (logged once).
     Ring stays bounded at 256, see ipin_proto.h. */
  pthread_mutex_lock(&DATA_LOCK);
  if(!ipin_unpack_encrypted_g(&ME, inner, n, plain, FRAME_CAP, &fr,
                              &ENC_GUARD)){
    pthread_mutex_unlock(&DATA_LOCK);
    REJECTED++; logline("reject inner frame (tampered, replay, or not for me)");
    write_stats(); free(plain); return;
  }
  if(REPLAY_PATH[0]&&!ipin_enc_guard_save(&ENC_GUARD,REPLAY_PATH)){
    pthread_mutex_unlock(&DATA_LOCK);
    REJECTED++; logline("reject inner frame (replay state not persisted)");
    write_stats(); free(plain); return;
  }
  char req[1200];
  /* truncated request refused: a cut title must not delete/get a
     different entry than the sender named */
  if(fr.plen >= sizeof req || memchr(fr.payload,0,fr.plen)){
    REJECTED++; logline("reject truncated inner request");
    pthread_mutex_unlock(&DATA_LOCK); free(plain); return;
  }
  memcpy(req, fr.payload, fr.plen); req[fr.plen] = 0;
  char *tab = strchr(req,'\t');
  char op[32] = ""; char title[128] = "";
  if(tab){ size_t ol = (size_t)(tab-req);
    if(ol>31 || strlen(tab+1)>=sizeof title){
      REJECTED++; logline("reject overlong inner request field");
      pthread_mutex_unlock(&DATA_LOCK); free(plain); return;
    }
    memcpy(op,req,ol); op[ol]=0; snprintf(title,sizeof title,"%s",tab+1); }
  int level = level_for(fr.sender);
  char reply[1200];
  if(!strcmp(op,"get")){
    if(level < 2) snprintf(reply,sizeof reply,
      "denied\tlevel=%d presence only, read needs level 2", level);
    else {
      int found = -1;
      for(int i=0;i<NENTRIES;i++)
        if(!strcmp(ENTRIES[i].title,title)) found = i;
      if(found < 0) snprintf(reply,sizeof reply,"notfound\t%s",title);
      else if(ENTRIES[found].min_level > level)
        snprintf(reply,sizeof reply,
          "denied\tentry needs level %d, caller level %d",
          ENTRIES[found].min_level, level);
      else snprintf(reply,sizeof reply,"ok\t%s",ENTRIES[found].text);
    }
  } else if(!strcmp(op,"delete")){
    /* level-3 control, default OFF (core policy): owner enables
       this exact item via IPIN_CAP_L3_ENABLED=data.delete on the
       node; deleting data never enters any shared pool */
    if(level < 3) snprintf(reply,sizeof reply,
      "denied\tlevel=%d read only, modify needs level 3", level);
    else if(!ipin_cap_list_has(getenv("IPIN_CAP_L3_ENABLED"),
                               "data.delete"))
      snprintf(reply,sizeof reply,
        "denied\tlevel3 switch off: owner must enable data.delete");
    else {
      int found = -1;
      for(int i=0;i<NENTRIES;i++)
        if(!strcmp(ENTRIES[i].title,title)) found = i;
      if(found < 0) snprintf(reply,sizeof reply,"notfound\t%s",title);
      else { memmove(&ENTRIES[found],&ENTRIES[found+1],
               (size_t)(NENTRIES-found-1)*sizeof(Entry));
             NENTRIES--; save_entries();
             snprintf(reply,sizeof reply,"ok\tdeleted %s",title); }
    }
  } else snprintf(reply,sizeof reply,"denied\tunknown op");
  pthread_mutex_unlock(&DATA_LOCK);
  char s[512]; snprintf(s,sizeof s,
    "request op=%s title=%s from=%s level=%d result=%.40s",
    op, title, fr.sender, level, reply);
  logline(s);
  /* encrypted reply back to requester, relayed hop by hop */
  unsigned char seed[32],nonce[24];
  random_bytes(seed,32); random_bytes(nonce,24);
  unsigned char *enc = malloc(FRAME_CAP);
  size_t en = ipin_pack_encrypted2(&ME, fr.sender, IPIN_MSG_RESULT,
    (const unsigned char*)reply, strlen(reply), seed, nonce,
    enc, FRAME_CAP);
  if(en){
    unsigned char *payload = malloc(57+57+1+8+en);
    memcpy(payload, fr.sender, 57); memcpy(payload+57, ME.id, 57);
    payload[114] = 8; random_bytes(payload+115, 8);
    memcpy(payload+123, enc, en);
    unsigned char *frame = malloc(FRAME_CAP);
    size_t fn = ipin_pack(&ME, MSG_MESH_RELAY, payload, 123+en,
                          frame, FRAME_CAP);
    /* send to any neighbour that can carry it back (src route:
       the neighbour we know; flood adjacent except none) */
    pthread_mutex_lock(&LOCK);
    Neighbor *nb = find_neighbor(fr.sender);
    char ip[64]=""; int port=0;
    if(nb){ snprintf(ip,sizeof ip,"%s",nb->ip); port = nb->port; }
    pthread_mutex_unlock(&LOCK);
    if(fn && port) send_frame_tcp(ip, port, frame, fn);
    else if(fn){ /* flood neighbours */
      pthread_mutex_lock(&LOCK);
      Neighbor copy[MAX_NEIGHBORS]; int nc = NNEIGH;
      memcpy(copy, NEIGH, sizeof(Neighbor)*(size_t)nc);
      pthread_mutex_unlock(&LOCK);
      for(int i=0;i<nc;i++) send_frame_tcp(copy[i].ip, copy[i].port,
                                           frame, fn);
    }
    free(payload); free(frame);
  }
  free(enc); free(plain);
  (void)src_id;
}
static void handle_relay(const ipin_frame *fr, const char *from_ip){
  if(fr->plen < 123) { REJECTED++; return; }
  char dst[58], src[58];
  memcpy(dst, fr->payload, 57); dst[57]=0;
  memcpy(src, fr->payload+57, 57); src[57]=0;
  int ttl = fr->payload[114];
  const unsigned char *inner = fr->payload+123;
  size_t inner_n = fr->plen-123;
  if(!strcmp(dst, ME.id)){ handle_at_destination(inner, inner_n, src);
    return; }
  /* dedup */
  char key[96]; snprintf(key,sizeof key,"%s:",src);
  for(int i=0;i<8;i++) snprintf(key+strlen(key),4,"%02x",fr->payload[115+i]);
  pthread_mutex_lock(&LOCK);
  for(int i=0;i<NSEEN;i++) if(!strcmp(SEEN[i],key)){
    pthread_mutex_unlock(&LOCK);
    logline("relay duplicate dropped"); return; }
  if(NSEEN < MAX_SEEN) snprintf(SEEN[NSEEN++],96,"%s",key);
  pthread_mutex_unlock(&LOCK);
  if(ttl <= 0){ logline("relay ttl exhausted, dropped"); return; }
  /* forward: rebuild outer frame signed by me, inner bytes untouched */
  unsigned char *payload = malloc(fr->plen);
  memcpy(payload, fr->payload, fr->plen); payload[114] = (unsigned char)(ttl-1);
  unsigned char *frame = malloc(FRAME_CAP);
  size_t fn = ipin_pack(&ME, MSG_MESH_RELAY, payload, fr->plen,
                        frame, FRAME_CAP);
  int sent = 0;
  pthread_mutex_lock(&LOCK);
  Neighbor *nb = find_neighbor(dst);
  char ip[64]=""; int port=0;
  Neighbor copy[MAX_NEIGHBORS]; int nc = NNEIGH;
  memcpy(copy, NEIGH, sizeof(Neighbor)*(size_t)nc);
  if(nb){ snprintf(ip,sizeof ip,"%s",nb->ip); port = nb->port; }
  pthread_mutex_unlock(&LOCK);
  if(fn && port){ sent = send_frame_tcp(ip, port, frame, fn); }
  if(fn && !sent){ /* flood adjacent neighbours except the sender */
    for(int i=0;i<nc;i++){
      if(!strcmp(copy[i].id, fr->sender)) continue;
      if(send_frame_tcp(copy[i].ip, copy[i].port, frame, fn)) sent++;
    }
  }
  if(sent){
    RELAY_COUNT++; RELAY_BYTES += fr->plen;
    char s[512]; snprintf(s,sizeof s,
      "relayed src=%s dst=%s bytes=%zu hops_left=%d "
      "relay_count=%llu relay_bytes=%llu",
      src, dst, fr->plen, ttl-1, (unsigned long long)RELAY_COUNT,
      (unsigned long long)RELAY_BYTES);
    logline(s); write_stats();
  } else logline("relay no route, dropped");
  free(payload); free(frame);
  (void)from_ip;
}
/* fetch client result */
static char FETCH_REPLY[1200] = "";
static volatile int FETCH_DONE = 0;
static void handle_frame(const unsigned char *buf, size_t n,
                         const char *from_ip){
  ipin_frame fr;
  if(!ipin_unpack(buf, n, &fr)){
    REJECTED++; logline("reject invalid frame (bad signature)");
    write_stats(); return;
  }
  if(fr.type == MSG_ANNOUNCE) note_neighbor(&fr, from_ip);
  else if(fr.type == MSG_MESH_RELAY){
    if(fr.plen >= 123){
      char dst[58]; memcpy(dst, fr.payload, 57); dst[57]=0;
      if(!strcmp(dst, ME.id)){
        /* could be a reply to my fetch, or a request to me:
           try decrypt; RESULT inner type means reply */
        unsigned char *plain = malloc(FRAME_CAP); ipin_frame in;
        /* peek only (no guard): if this is a request, the guarded
           destination path below consumes it exactly once */
        if(ipin_unpack_encrypted_g(&ME, fr.payload+123, fr.plen-123,
                                 plain, FRAME_CAP, &in, NULL)
           && in.type == IPIN_MSG_RESULT){
          if(in.plen >= sizeof FETCH_REPLY){
            snprintf(FETCH_REPLY,sizeof FETCH_REPLY,
                     "error\treply truncated");
          } else {
            memcpy(FETCH_REPLY, in.payload, in.plen);
            FETCH_REPLY[in.plen]=0;
          }
          FETCH_DONE = 1; free(plain); return;
        }
        free(plain);
      }
    }
    handle_relay(&fr, from_ip);
  }
}
typedef struct { int fd; char ip[64]; } ConnArg;
static void *conn_thread(void *argp){
  ConnArg *arg = argp; int c = arg->fd;
  struct timeval tv = {3,0};
  int one = 1;
  setsockopt(c, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  setsockopt(c, IPPROTO_TCP, TCP_NODELAY, &one, sizeof one);
  unsigned char hdr[4];
  if(recv_exact(c,hdr,4)){
    size_t n = ((size_t)hdr[0]<<24)|((size_t)hdr[1]<<16)|
               ((size_t)hdr[2]<<8)|hdr[3];
    if(n > 0 && n <= FRAME_CAP){
      unsigned char *buf = malloc(n);
      if(buf && recv_exact(c,buf,n)) handle_frame(buf,n,arg->ip);
      free(buf);
    }
  }
  close(c); free(arg);
  return NULL;
}
static void *server_thread(void *arg){
  int port = *(int*)arg;
  int fd = socket(AF_INET, SOCK_STREAM, 0);
  int one = 1; setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
  struct sockaddr_in a; memset(&a,0,sizeof a);
  a.sin_family = AF_INET; a.sin_addr.s_addr = INADDR_ANY;
  a.sin_port = htons((unsigned short)port);
  if(bind(fd,(struct sockaddr*)&a,sizeof a) < 0 || listen(fd,128) < 0){
    fprintf(stderr,"bind %d failed: %s\n", port, strerror(errno));
    exit(2);
  }
  char s[256]; snprintf(s,sizeof s,"node %s id=%s listening %d links=%s",
                        NAME, ME.id, port, LINKS);
  logline(s);
  while(RUNNING){
    struct sockaddr_in ca; socklen_t cl = sizeof ca;
    int c = accept(fd,(struct sockaddr*)&ca,&cl);
    if(c < 0) continue;
    /* Thread per connection: handling inline meant one slow/dead
       neighbour (forward connect, flood) stalled every other
       relay and announce behind it. Shared state is locked:
       NEIGH/SEEN under LOCK, ENTRIES/enc_guard under DATA_LOCK,
       counters atomic, stats file under STATS_LOCK. */
    ConnArg *arg = malloc(sizeof *arg);
    if(!arg){ close(c); continue; }
    arg->fd = c;
    inet_ntop(AF_INET,&ca.sin_addr,arg->ip,sizeof arg->ip);
    pthread_t th;
    if(pthread_create(&th,NULL,conn_thread,arg) == 0)
      pthread_detach(th);
    else { close(c); free(arg); }
  }
  return NULL;
}
/* UDP broadcast announce listener: area-wide shout is heard here.
   Same signed ANNOUNCE frame as TCP unicast; sender IP from recvfrom. */
static void *udp_thread(void *arg){
  (void)arg;
  int fd = socket(AF_INET, SOCK_DGRAM, 0);
  if(fd < 0){ logline("udp announce listen socket failed"); return NULL; }
  int one = 1;
  setsockopt(fd, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one);
#ifdef SO_REUSEPORT
  setsockopt(fd, SOL_SOCKET, SO_REUSEPORT, &one, sizeof one);
#endif
  struct sockaddr_in a; memset(&a,0,sizeof a);
  a.sin_family = AF_INET; a.sin_addr.s_addr = INADDR_ANY;
  a.sin_port = htons((unsigned short)ANNOUNCE_PORT);
  if(bind(fd,(struct sockaddr*)&a,sizeof a) < 0){
    char s[256]; snprintf(s,sizeof s,
      "udp announce listen bind %d failed: %s",
      ANNOUNCE_PORT, strerror(errno));
    logline(s); close(fd); return NULL;
  }
  char s[256]; snprintf(s,sizeof s,
    "udp announce listening %d (broadcast shout)", ANNOUNCE_PORT);
  logline(s);
  while(RUNNING){
    unsigned char buf[FRAME_CAP];
    struct sockaddr_in ca; socklen_t cl = sizeof ca;
    ssize_t n = recvfrom(fd, buf, sizeof buf, 0,
                         (struct sockaddr*)&ca, &cl);
    if(n <= 0) continue;
    char ip[64]; inet_ntop(AF_INET,&ca.sin_addr,ip,sizeof ip);
    handle_frame(buf,(size_t)n,ip);
  }
  close(fd); return NULL;
}
static void announce_once(void){
  char payload[640];
  snprintf(payload,sizeof payload,"%s\n%s\n%s\n%d",
           NAME, CAPS, LINKS, MY_PORT);
  unsigned char *frame = malloc(FRAME_CAP);
  size_t fn = ipin_pack(&ME, MSG_ANNOUNCE,
    (const unsigned char*)payload, strlen(payload), frame, FRAME_CAP);
  if(!fn){ free(frame); return; }
  /* area-wide broadcast shout (real LAN): limited broadcast plus
     directed broadcast on every IPv4 interface, so the shout leaves
     via Wi-Fi even when the default route is mobile/VPN. */
  int u = socket(AF_INET, SOCK_DGRAM, 0);
  if(u >= 0){
    int one = 1; setsockopt(u,SOL_SOCKET,SO_BROADCAST,&one,sizeof one);
    int sent_ok = 0, sent_fail = 0;
    struct sockaddr_in a; memset(&a,0,sizeof a);
    a.sin_family = AF_INET; a.sin_port = htons((unsigned short)ANNOUNCE_PORT);
    a.sin_addr.s_addr = htonl(INADDR_BROADCAST);
    if(sendto(u,frame,fn,0,(struct sockaddr*)&a,sizeof a) == (ssize_t)fn)
      sent_ok++; else sent_fail++;
    struct ifaddrs *ifs = NULL;
    if(getifaddrs(&ifs) == 0){
      for(struct ifaddrs *p = ifs; p; p = p->ifa_next){
        if(!p->ifa_addr || p->ifa_addr->sa_family != AF_INET) continue;
        if(!(p->ifa_flags & IFF_BROADCAST) || !p->ifa_broadaddr) continue;
        struct sockaddr_in b = *(struct sockaddr_in*)p->ifa_broadaddr;
        b.sin_port = htons((unsigned short)ANNOUNCE_PORT);
        if(sendto(u,frame,fn,0,(struct sockaddr*)&b,sizeof b)
             == (ssize_t)fn){
          sent_ok++;
          static int said_if = 0;
          if(!said_if){ said_if = 1;
            char ip[64]; inet_ntop(AF_INET,&b.sin_addr,ip,sizeof ip);
            char s[256]; snprintf(s,sizeof s,
              "announce broadcast sent %s:%d via %s bytes=%zu",
              ip, ANNOUNCE_PORT, p->ifa_name, fn);
            logline(s);
          }
        } else sent_fail++;
      }
      freeifaddrs(ifs);
    }
    if(sent_ok){
      static int said = 0;
      if(!said){ said = 1;
        char s[256]; snprintf(s,sizeof s,
          "announce broadcast sent 255.255.255.255:%d bytes=%zu",
          ANNOUNCE_PORT, fn);
        logline(s);
      }
    } else if(sent_fail){
      /* No broadcast path here (sandbox / no broadcast-capable
         interface / broadcast refused): fall back to loopback
         announce so same-host nodes still discover each other.
         Several copies from fresh source ports: SO_REUSEPORT
         delivers a unicast datagram to only one of the sockets
         sharing the announce port, so one copy would often land
         on our own listener instead of a neighbour's. */
      struct sockaddr_in lo; memset(&lo,0,sizeof lo);
      lo.sin_family = AF_INET;
      lo.sin_port = htons((unsigned short)ANNOUNCE_PORT);
      lo.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
      int lo_ok = 0;
      for(int i=0;i<4;i++){
        int v = socket(AF_INET, SOCK_DGRAM, 0);
        if(v < 0) continue;
        /* connected UDP: some sandboxes refuse unconnected
           sendto outright but allow connect+send */
        if(connect(v,(struct sockaddr*)&lo,sizeof lo) == 0
           && send(v,frame,fn,0) == (ssize_t)fn) lo_ok++;
        close(v);
      }
      static int warned = 0;
      if(!warned){ warned = 1;
        char s[256]; snprintf(s,sizeof s,
          "announce broadcast refused here, loopback fallback "
          "sent 127.0.0.1:%d copies=%d bytes=%zu",
          ANNOUNCE_PORT, lo_ok, fn);
        logline(s);
      }
    }
    close(u);
  }
  /* unicast announce to seed peers + known neighbours */
  for(int i=0;i<NPEERS;i++){
    char ip[64]; int port=0;
    const char *colon = strrchr(PEERS[i],':');
    if(!colon) continue;
    size_t il = (size_t)(colon-PEERS[i]); if(il>63) il=63;
    memcpy(ip,PEERS[i],il); ip[il]=0; port = atoi(colon+1);
    if(port) send_frame_tcp(ip, port, frame, fn);
  }
  pthread_mutex_lock(&LOCK);
  Neighbor copy[MAX_NEIGHBORS]; int nc = NNEIGH;
  memcpy(copy, NEIGH, sizeof(Neighbor)*(size_t)nc);
  pthread_mutex_unlock(&LOCK);
  for(int i=0;i<nc;i++) send_frame_tcp(copy[i].ip, copy[i].port, frame, fn);
  ANNOUNCE_SENT++; write_stats();
  free(frame);
}
static const char *opt(int argc,char**argv,const char*name,const char*def){
  for(int i=1;i+1<argc;i++) if(!strcmp(argv[i],name)) return argv[i+1];
  return def;
}
static int has_flag(int argc,char**argv,const char*name){
  for(int i=1;i<argc;i++) if(!strcmp(argv[i],name)) return 1;
  return 0;
}
static void parse_common(int argc,char**argv){
  snprintf(NAME,sizeof NAME,"%s",opt(argc,argv,"--name","node"));
  snprintf(CAPS,sizeof CAPS,"%s",opt(argc,argv,"--caps","mesh"));
  snprintf(LINKS,sizeof LINKS,"%s",opt(argc,argv,"--links","wifi"));
  MY_PORT = atoi(opt(argc,argv,"--port","0"));
  ANNOUNCE_PORT = atoi(opt(argc,argv,"--announce-port","4799"));
  DEFAULT_LEVEL = atoi(opt(argc,argv,"--default-level","2"));
  snprintf(ADJACENT,sizeof ADJACENT,"%s",opt(argc,argv,"--adjacent",""));
  snprintf(DATA_FILE,sizeof DATA_FILE,"%s",opt(argc,argv,"--data-file",""));
  snprintf(STATS_FILE,sizeof STATS_FILE,"%s",opt(argc,argv,"--stats-file",""));
  for(int i=1;i+1<argc;i++) if(!strcmp(argv[i],"--peer") && NPEERS<MAX_PEERS)
    snprintf(PEERS[NPEERS++],64,"%s",argv[i+1]);
  const char *g = opt(argc,argv,"--grants-file","");
  if(g[0]){ FILE *f=fopen(g,"r"); if(f){ char id[58]; int lv;
    while(fscanf(f,"%57s %d",id,&lv)==2 && NGRANTS<MAX_GRANTS){
      snprintf(GRANTS[NGRANTS].id,58,"%s",id);
      GRANTS[NGRANTS].level=lv; NGRANTS++; } fclose(f); } }
}
int main(int argc,char**argv){
  signal(SIGPIPE, SIG_IGN);
  if(argc < 2){
    printf("ipin-mesh id|node|fetch|wipe --name N --seed-file F --port P "
           "[--peer ip:port] [--adjacent a,b] [--links wifi,ble,ir] "
           "[--data-file F] [--grants-file F] [--default-level 2] "
           "[--stats-file F]\n"
           "fetch adds: --via ip:port --target-id ID --op get|delete "
           "--title T [--tamper] [--timeout SEC]\n");
    return 0;
  }
  parse_common(argc,argv);
  const char *seed_file = opt(argc,argv,"--seed-file","");
  if(!seed_file[0] || !load_identity(seed_file)){
    fprintf(stderr,"seed file required\n"); return 2; }
  if(!strcmp(argv[1],"id")){ printf("%s\n", ME.id); return 0; }
  if(!strcmp(argv[1],"wipe")){
    /* owner wipe, double confirmation; no normal uninstall and no
       backdoor for a forgotten seed: erase + new identity only */
    char line[128];
    printf("wipe mesh node %s seed=%s data=%s\n", ME.id, seed_file,
           DATA_FILE[0]?DATA_FILE:"-");
    printf("Type CONFIRM to continue: "); fflush(stdout);
    if(!fgets(line,sizeof line,stdin)||strcmp(line,"CONFIRM\n")){
      printf("wipe aborted\n"); return 2; }
    printf("Second confirmation: type WIPE %s : ", NAME);
    fflush(stdout);
    if(!fgets(line,sizeof line,stdin)){ printf("wipe aborted\n"); return 2; }
    line[strcspn(line,"\n")]=0;
    char want[96]; snprintf(want,sizeof want,"WIPE %s",NAME);
    if(strcmp(line,want)){ printf("wipe aborted\n"); return 2; }
    const char *targets[3]={seed_file,DATA_FILE,STATS_FILE};
    int removed=0;
    for(int i=0;i<3;i++){
      if(!targets[i][0]) continue;
      FILE *f=fopen(targets[i],"r+b");
      if(f){ for(int j=0;j<65536;j++) fputc(0,f); fclose(f); }
      if(!remove(targets[i])) removed++;
    }
    printf("wiped: %d files removed; identity invalid, "
           "reinstall creates a new identity\n", removed);
    return 0;
  }
  if(MY_PORT <= 0){ fprintf(stderr,"--port required\n"); return 2; }
  load_entries();
  if(DATA_FILE[0]){
    snprintf(REPLAY_PATH,sizeof REPLAY_PATH,"%s.replay-enc.state",
             DATA_FILE);
    if(ipin_enc_guard_load(&ENC_GUARD,REPLAY_PATH)<0){
      fprintf(stderr,"replay state corrupt: refusing to run with "
                     "an empty guard (fail closed)\n");
      return 2; }
  }else{
    ipin_enc_guard_init(&ENC_GUARD);
    logline("warning: no --data-file, replay guard is memory-only");
  }
  pthread_t th; pthread_create(&th,NULL,server_thread,&MY_PORT);
  pthread_t uth; pthread_create(&uth,NULL,udp_thread,NULL);
  usleep(200000);
  if(!strcmp(argv[1],"node")){
    int secs = atoi(opt(argc,argv,"--run-sec","0"));
    long end = secs ? (long)time(NULL)+secs : 0;
    while(RUNNING && (!end || time(NULL) < end)){
      announce_once(); sleep(1);
    }
    write_stats(); return 0;
  }
  if(!strcmp(argv[1],"fetch")){
    const char *via = opt(argc,argv,"--via","");
    const char *target = opt(argc,argv,"--target-id","");
    const char *op = opt(argc,argv,"--op","get");
    const char *title = opt(argc,argv,"--title","");
    int timeout = atoi(opt(argc,argv,"--timeout","8"));
    /* announce first so the relay path knows me */
    for(int i=0;i<3;i++){ announce_once(); usleep(400000); }
    char req[256]; snprintf(req,sizeof req,"%s\t%s",op,title);
    unsigned char seed[32],nonce[24];
    random_bytes(seed,32); random_bytes(nonce,24);
    unsigned char *enc = malloc(FRAME_CAP);
    size_t en = ipin_pack_encrypted2(&ME, target, IPIN_MSG_QUERY,
      (const unsigned char*)req, strlen(req), seed, nonce,
      enc, FRAME_CAP);
    if(!en){ fprintf(stderr,"encrypt failed (bad target id?)\n"); return 2; }
    if(has_flag(argc,argv,"--tamper")) enc[IPIN_FRAME_HEAD+56] ^= 1;
    unsigned char *payload = malloc(123+en);
    memcpy(payload, target, 57); memcpy(payload+57, ME.id, 57);
    payload[114] = 8; random_bytes(payload+115,8);
    memcpy(payload+123, enc, en);
    unsigned char *frame = malloc(FRAME_CAP);
    size_t fn = ipin_pack(&ME, MSG_MESH_RELAY, payload, 123+en,
                          frame, FRAME_CAP);
    char ip[64]; int port=0; const char *colon = strrchr(via,':');
    if(!colon){ fprintf(stderr,"--via ip:port required\n"); return 2; }
    size_t il=(size_t)(colon-via); if(il>63)il=63;
    memcpy(ip,via,il); ip[il]=0; port=atoi(colon+1);
    if(!send_frame_tcp(ip,port,frame,fn)){
      printf("fetch send failed via=%s\n", via); return 1; }
    printf("fetch sent op=%s title=%s via=%s target=%s\n",
           op,title,via,target); fflush(stdout);
    long end = (long)time(NULL)+timeout;
    while(!FETCH_DONE && time(NULL) < end){
      announce_once(); usleep(500000);
    }
    if(!FETCH_DONE){ printf("fetch timeout\n"); return 1; }
    printf("fetch reply %s\n", FETCH_REPLY);
    return strncmp(FETCH_REPLY,"ok\t",3)==0 ? 0 :
           strncmp(FETCH_REPLY,"denied\t",7)==0 ? 3 : 4;
  }
  fprintf(stderr,"unknown command\n"); return 2;
}
