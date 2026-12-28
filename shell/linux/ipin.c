/* IPIN Linux shell: thin platform layer over native C core.
   Core computes; shell does sockets, files, clock, randomness. */
#define _POSIX_C_SOURCE 200809L
#define _DARWIN_C_SOURCE 1 /* macOS: expose struct ip_mreq */
#define _DEFAULT_SOURCE 1
#ifdef __APPLE__
#define fdatasync fsync /* macOS has no fdatasync */
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <time.h>
#include <dirent.h>
#include <sys/stat.h>
#include <sys/socket.h>
#include <sys/utsname.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <arpa/inet.h>
#ifndef _WIN32
#include <sys/select.h>
#include <ifaddrs.h>
#include <net/if.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <sys/resource.h>
#include <fcntl.h>
#include <sys/file.h>
#endif
#include <pthread.h>
#include <errno.h>
#ifndef _WIN32
#include <signal.h>
#endif
#include "../../core/ipin_core.h"
#include "../../core/ipin_proto.h"
#include "../../core/ipin_store.h"
#include "../../core/ipin_index.h"
#include "../common/ipin_classify.h"
#include "../common/ipin_backup.h"
#include "../common/ipin_replay_state.h"
#include "../../core/ipin_keys.h"
#include "../../core/ipin_cap.h"
#include "../../core/ipin_join.h"
#include "../../core/sha512.h"
#ifdef _WIN32
#define rmdir _rmdir
#include <io.h>
#include <fcntl.h>
#endif

static char HOME_DIR[512];
static ipin_identity ME;
static char MY_NAME[64];
static unsigned char MY_SEED[32]; static int HAVE_SEED=0;

static int HOME_OK=0;   /* home dir verified: ours, not a link, 0700/ACL */
static int HOME_ACL_OK=0;
/* Create/verify a private dir. Pre-existing loose dirs owned by us
   are tightened (0700 / ACL); a symlink/junction, a non-dir, or a
   dir owned by someone else is refused (return 0) -- never write a
   seed into a directory another user controls. */
static int secure_dir(const char *path){
#ifdef _WIN32
  DWORD attr;
  _mkdir(path);
  attr=GetFileAttributesA(path);
  if(attr==INVALID_FILE_ATTRIBUTES) return 0;
  if(!(attr&FILE_ATTRIBUTE_DIRECTORY)) return 0;
  if(attr&FILE_ATTRIBUTE_REPARSE_POINT) return 0; /* junction/symlink */
  return 1; /* Windows ACL deferred (owner decision 2026-12-27) */
#else
  struct stat st;
  if(mkdir(path,0700)!=0&&errno!=EEXIST) return 0;
  if(lstat(path,&st)!=0) return 0;
  if(S_ISLNK(st.st_mode)||!S_ISDIR(st.st_mode)) return 0;
  if(st.st_uid!=getuid()) return 0;
  if((st.st_mode&0777)!=0700&&chmod(path,0700)!=0) return 0;
  if(lstat(path,&st)!=0||(st.st_mode&077)!=0) return 0;
  return 1;
#endif
}
static void home_init(void){
  const char *h=getenv("IPIN_HOME");
  if(h&&h[0]) snprintf(HOME_DIR,sizeof HOME_DIR,"%s",h);
  else snprintf(HOME_DIR,sizeof HOME_DIR,"%s/.ipin",getenv("HOME")?getenv("HOME"):".");
  HOME_ACL_OK=secure_dir(HOME_DIR);
  HOME_OK=HOME_ACL_OK;
  if(!HOME_OK)
    fprintf(stderr,"ipin: home %s is not a private dir owned by "
            "this user (symlink/loose/foreign); refusing\n",HOME_DIR);
}
/* Random-name O_EXCL tmp next to target: a pre-planted symlink at
   "<path>.tmp" can no longer redirect seed/store writes. */
static FILE *open_tmp_excl(const char *path,char *tmp,size_t cap){
  int i;
  for(i=0;i<16;i++){
    unsigned char r[8]; int j; char hex[17];
#ifdef _WIN32
    HCRYPTPROV hp;
    if(!CryptAcquireContextA(&hp,0,0,PROV_RSA_FULL,
                             CRYPT_VERIFYCONTEXT)) return 0;
    if(!CryptGenRandom(hp,8,r)){ CryptReleaseContext(hp,0); return 0; }
    CryptReleaseContext(hp,0);
#else
    FILE *u=fopen("/dev/urandom","rb");
    if(!u||fread(r,1,8,u)!=8){ if(u) fclose(u); return 0; }
    fclose(u);
#endif
    for(j=0;j<8;j++) snprintf(hex+j*2,3,"%02x",r[j]);
    if(snprintf(tmp,cap,"%s.tmp-%s-%ld",path,hex,
#ifdef _WIN32
                (long)GetCurrentProcessId()
#else
                (long)getpid()
#endif
               )>=(int)cap) return 0;
#ifdef _WIN32
    { HANDLE fh=CreateFileA(tmp,GENERIC_WRITE,0,0,CREATE_NEW,
                            FILE_ATTRIBUTE_NORMAL,0);
      int fd; FILE *f;
      if(fh==INVALID_HANDLE_VALUE) continue;
      fd=_open_osfhandle((intptr_t)fh,0);
      if(fd<0){ CloseHandle(fh); remove(tmp); return 0; }
      f=_fdopen(fd,"wb");
      if(!f){ _close(fd); remove(tmp); return 0; }
      return f; }
#else
    { int fd=open(tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW,0600);
      FILE *f;
      if(fd<0){ if(errno==EEXIST) continue; return 0; }
      f=fdopen(fd,"wb");
      if(!f){ close(fd); remove(tmp); return 0; }
      return f; }
#endif
  }
  return 0;
}
static int fsync_file(FILE *f){
  if(fflush(f)!=0) return 0;
#ifdef _WIN32
  return _commit(_fileno(f))==0;
#elif defined(__APPLE__)
  return fsync(fileno(f))==0;
#else
  return fdatasync(fileno(f))==0;
#endif
}
static int fsync_parent_dir(const char *path){
#ifdef _WIN32
  (void)path; return 1; /* MoveFileEx+WRITE_THROUGH used instead */
#else
  char dir[700]; const char *slash=strrchr(path,'/'); int dfd,ok;
  if(slash&&slash!=path)
    snprintf(dir,sizeof dir,"%.*s",(int)(slash-path),path);
  else snprintf(dir,sizeof dir,"%s",slash?"/":".");
  dfd=open(dir,O_RDONLY);
  if(dfd<0) return 0;
  ok=fsync(dfd)==0; close(dfd); return ok;
#endif
}
static int rename_replace(const char *tmp,const char *path){
#ifdef _WIN32
  return MoveFileExA(tmp,path,MOVEFILE_REPLACE_EXISTING
                     |MOVEFILE_WRITE_THROUGH)?1:0;
#else
  if(rename(tmp,path)!=0) return 0;
  return fsync_parent_dir(path);
#endif
}
static void path_of(char *out,size_t cap,const char *file){
  snprintf(out,cap,"%s/%s",HOME_DIR,file);
}

/* ---- seed file custody (Grid, 2026-12-27) ----
   Windows: seed file is DPAPI-protected (current-user scope,
   magic IPINSEED-DPAPI1\0, same format as shell/deploy
   ipin_deploy.py) so copying the file elsewhere yields
   ciphertext. Legacy 32-byte plaintext is still read (migration
   path) but never written on Windows. POSIX: 0600 plaintext
   file (T1; Secret Service/Keychain not wired yet, PARTIAL). */
#define SEED_DPAPI_MAGIC "IPINSEED-DPAPI1"
#define SEED_DPAPI_MAGIC_LEN 16 /* incl. NUL */
static int seed_file_read(const char *path,unsigned char seed[32]){
  FILE *f; unsigned char buf[4096]; size_t n; int extra;
#ifndef _WIN32
  { int fd=open(path,O_RDONLY|O_NOFOLLOW); struct stat st;
    if(fd<0) return 0;
    if(fstat(fd,&st)!=0||!S_ISREG(st.st_mode)||st.st_uid!=getuid()){
      close(fd); return 0; }
    if((st.st_mode&077)!=0) fchmod(fd,0600); /* tighten loose seed */
    f=fdopen(fd,"rb"); if(!f){ close(fd); return 0; } }
#else
  f=fopen(path,"rb");
#endif
  if(!f) return 0;
  n=fread(buf,1,sizeof buf,f); extra=fgetc(f); fclose(f);
  if(extra!=EOF) return 0; /* oversize: corrupt, never truncate */
  /* Magic FIRST: a DPAPI file truncated to 32 bytes still starts
     with the magic and must fail explicitly, never be read as a
     plaintext seed (that would silently change identity). */
  if(n>=SEED_DPAPI_MAGIC_LEN&&!memcmp(buf,SEED_DPAPI_MAGIC,SEED_DPAPI_MAGIC_LEN)){
#ifdef _WIN32
    DATA_BLOB in,out;
    if(n<=SEED_DPAPI_MAGIC_LEN) return 0;
    in.cbData=(DWORD)(n-SEED_DPAPI_MAGIC_LEN);
    in.pbData=buf+SEED_DPAPI_MAGIC_LEN;
    if(!CryptUnprotectData(&in,NULL,NULL,NULL,NULL,
                           CRYPTPROTECT_UI_FORBIDDEN,&out)) return 0;
    if(out.cbData!=32){ LocalFree(out.pbData); return 0; }
    memcpy(seed,out.pbData,32); LocalFree(out.pbData);
    return 1;
#else
    return 0; /* DPAPI seed on non-Windows: explicit failure */
#endif
  }
  if(n==32){ memcpy(seed,buf,32); return 1; } /* legacy plaintext */
  return 0;
}
static int seed_file_write(const char *path,const unsigned char seed[32]){
  char tmp[700]; FILE *f; int ok=1;
  f=open_tmp_excl(path,tmp,sizeof tmp);
  if(!f) return 0;
#ifdef _WIN32
  { DATA_BLOB in,out;
    in.cbData=32; in.pbData=(BYTE*)seed;
    if(!CryptProtectData(&in,NULL,NULL,NULL,NULL,
                         CRYPTPROTECT_UI_FORBIDDEN,&out)){
      fclose(f); remove(tmp); return 0; }
    if(fwrite(SEED_DPAPI_MAGIC,1,SEED_DPAPI_MAGIC_LEN,f)
       !=SEED_DPAPI_MAGIC_LEN) ok=0;
    if(ok&&fwrite(out.pbData,1,out.cbData,f)!=out.cbData) ok=0;
    LocalFree(out.pbData); }
#else
  if(fwrite(seed,1,32,f)!=32) ok=0;
#endif
  if(ok&&!fsync_file(f)) ok=0;
  if(fclose(f)!=0) ok=0;
  if(!ok){ remove(tmp); return 0; }
#ifndef _WIN32
  chmod(tmp,0600);
#endif
  if(!rename_replace(tmp,path)){ remove(tmp); return 0; }
#ifndef _WIN32
  chmod(path,0600);
#endif
  return 1;
}
/* Custody/host-trust declaration (spec 23.3): honest, self-reported.
   dpapi/keystore custody = T2, private-dir plaintext = T1,
   anything else/missing = T0. Never claim above evidence. */
static const char *seed_custody_str(void){
  char p[600]; FILE *f; unsigned char head[16]; size_t n; long size;
  path_of(p,sizeof p,"seed");
  f=fopen(p,"rb"); if(!f) return "missing";
  n=fread(head,1,sizeof head,f);
  fseek(f,0,SEEK_END); size=ftell(f); fclose(f);
  if(n==16&&!memcmp(head,SEED_DPAPI_MAGIC,16))
    return size>16&&size<=4096?"dpapi":"dpapi-invalid";
  if(size==32) return "plaintext";
  return "unknown";
}
static const char *host_trust_str(void){
  const char *c=seed_custody_str();
  if(!strcmp(c,"dpapi")) return "T2";
  if(!strcmp(c,"plaintext")&&HOME_OK) return "T1";
  return "T0";
}
static int load_identity(void);
static int cmd_status(void){
  home_init();
  printf("home=%s home_private=%d seed_custody=%s host_trust=%s "
         "(self-reported, unverified)\n",
         HOME_DIR,HOME_OK,seed_custody_str(),host_trust_str());
  if(load_identity()) printf("name=%s id=%s\n",MY_NAME,ME.id);
  else printf("identity=none-or-unreadable\n");
  return HOME_OK?0:1;
}
static int load_identity(void){
  char p[600]; unsigned char seed[32]; FILE *f;
  if(!HOME_OK) return 0;
  path_of(p,sizeof p,"seed");
  if(!seed_file_read(p,seed)) return 0;
  path_of(p,sizeof p,"name");
  f=fopen(p,"r"); MY_NAME[0]=0;
  if(f){ if(!fgets(MY_NAME,sizeof MY_NAME,f)) MY_NAME[0]=0; fclose(f);
         MY_NAME[strcspn(MY_NAME,"\n")]=0; }
  memcpy(MY_SEED,seed,32); HAVE_SEED=1;
  return ipin_identity_from_seed(seed,&ME);
}
/* ---- uninstall / wipe (owner decision 2026-12-26) ----
   No normal uninstall: deleting identity files under a running
   node/HQ is refused by guardian restore (identity rewritten from
   memory, within platform limits -- a stopped process or OS-level
   removal cannot be prevented and is not claimed). The only exit
   is the owner-verified wipe tool below: double confirmation, stop
   the daemon via tombstone+pid, then erase identity keys, private
   store, shared-pool copies, switch state/logs and deployment
   state under HOME_DIR, like reinstalling a phone OS. */
static int file_exists(const char *p){ FILE *f=fopen(p,"rb");
  if(f){ fclose(f); return 1; } return 0; }
/* 1 = keep running, 0 = wipe tombstone seen, exit now */
static int guardian_check(void){
  char p[600]; FILE *f;
  path_of(p,sizeof p,".wiping");
  if(file_exists(p)){ printf("wipe tombstone: exiting, no restore\n");
    fflush(stdout); return 0; }
  if(!HAVE_SEED) return 1;
  path_of(p,sizeof p,"seed");
  { unsigned char chk[32];
    if(file_exists(p)&&(!seed_file_read(p,chk)
                        ||memcmp(chk,MY_SEED,32)!=0)){
      /* Corrupt OR replaced-by-another-valid-seed while running:
         rewrite the SAME in-memory identity; never silently adopt
         a swapped identity on restart. */
      if(seed_file_write(p,MY_SEED))
        printf("guardian: seed file corrupt/replaced, restored "
               "same identity\n");
      else
        printf("guardian: seed mismatch and restore FAILED\n");
      fflush(stdout);
    }
    memset(chk,0,sizeof chk); }
  if(!file_exists(p)){
    seed_file_write(p,MY_SEED);
    path_of(p,sizeof p,"name");
    if(!file_exists(p)){ f=fopen(p,"w");
      if(f){ fprintf(f,"%s\n",MY_NAME); fclose(f); } }
    printf("guardian: identity files deleted externally, restored "
           "(normal uninstall refused; use: ipin wipe)\n");
    fflush(stdout);
  }
  return 1;
}
static void write_pidfile(void){
  char p[600],tmp[700]; FILE *f; path_of(p,sizeof p,"ipin.pid");
  f=open_tmp_excl(p,tmp,sizeof tmp); if(!f) return;
#ifdef _WIN32
  fprintf(f,"%lu\n",(unsigned long)GetCurrentProcessId());
#else
  fprintf(f,"%ld\n",(long)getpid());
#endif
  if(fsync_file(f)&&fclose(f)==0) rename_replace(tmp,p);
  else { fclose(f); remove(tmp); }
}
static int WIPE_RESIDUAL=0;
static int wipe_tree(const char *dir,int depth){
  DIR *d; struct dirent *de; int removed=0;
  if(depth>32){ WIPE_RESIDUAL++; return 0; }
  d=opendir(dir); if(!d){ WIPE_RESIDUAL++; return 0; }
  while((de=readdir(d))){
    char fp[1100]; struct stat st;
    if(!strcmp(de->d_name,".")||!strcmp(de->d_name,"..")) continue;
    if(snprintf(fp,sizeof fp,"%s/%s",dir,de->d_name)>=(int)sizeof fp){
      WIPE_RESIDUAL++; continue; }
#ifdef _WIN32
    { DWORD attr=GetFileAttributesA(fp);
      if(attr==INVALID_FILE_ATTRIBUTES){ WIPE_RESIDUAL++; continue; }
      if(attr&FILE_ATTRIBUTE_REPARSE_POINT){
        /* junction/symlink: remove the link only, never follow */
        if((attr&FILE_ATTRIBUTE_DIRECTORY)?RemoveDirectoryA(fp)
                                          :DeleteFileA(fp)) removed++;
        else WIPE_RESIDUAL++;
        continue; } }
    if(stat(fp,&st)){ WIPE_RESIDUAL++; continue; }
#else
    if(lstat(fp,&st)){ WIPE_RESIDUAL++; continue; }
    if(S_ISLNK(st.st_mode)){
      if(!remove(fp)) removed++; else WIPE_RESIDUAL++;
      continue; }
#endif
    if(S_ISDIR(st.st_mode)){ removed+=wipe_tree(fp,depth+1);
      if(!rmdir(fp)) removed++; else WIPE_RESIDUAL++; }
    else if(S_ISREG(st.st_mode)){
      /* overwrite the WHOLE file (not just 64KiB), fsync, unlink;
         any failure is residual, reported as incomplete wipe */
      FILE *f=fopen(fp,"r+b"); int ok=1;
      if(f){ static const unsigned char zeros[8192]={0};
        long left=st.st_size;
        while(left>0){ size_t chunk=left>8192?8192:(size_t)left;
          if(fwrite(zeros,1,chunk,f)!=chunk){ ok=0; break; }
          left-=(long)chunk; }
        if(ok&&!fsync_file(f)) ok=0;
        if(fclose(f)!=0) ok=0;
      } else ok=0;
      if(!remove(fp)) removed++; else WIPE_RESIDUAL++;
      if(!ok) WIPE_RESIDUAL++;
    } else { /* fifo/device/socket: unlink only */
      if(!remove(fp)) removed++; else WIPE_RESIDUAL++; }
  }
  closedir(d);
  return removed;
}
static int wipe_home_too_broad(void){
  char h[512]; size_t n; const char *home=getenv("HOME"); int comp=0;
  const char *c;
  snprintf(h,sizeof h,"%s",HOME_DIR); n=strlen(h);
  while(n>1&&h[n-1]=='/') h[--n]=0;
  if(!strcmp(h,"/")||!strcmp(h,".")||!strcmp(h,"..")||!strcmp(h,"~"))
    return 1;
  if(home&&home[0]&&!strcmp(h,home)) return 1;
  if(h[0]=='/'){ for(c=h+1;*c;c++) if(*c=='/'&&c[1]) comp++;
    return comp<1; } /* /opt, /tmp alone are too broad; /opt/ipin ok */
  return !strchr(h,'/')&&strcmp(h,".ipin")&&!strstr(h,"ipin");
}
static int cmd_wipe(void){
  char line[128],p[600]; int removed; long pid=0; FILE *f;
  home_init();
  if(!HOME_OK){ printf("wipe refused: home is not a verified "
    "private dir (symlink/foreign/loose): %s\n",HOME_DIR); return 2; }
  if(wipe_home_too_broad()){
    printf("wipe refused: IPIN_HOME %s is too broad\n",HOME_DIR);
    return 2; }
  if(!load_identity()){
    /* still allow erasing a half-deleted home, but say so */
    printf("no identity in %s (already wiped?)\n",HOME_DIR);
    MY_NAME[0]=0;
  } else printf("wipe target: %s %s home=%s\n",MY_NAME,ME.id,HOME_DIR);
  printf("This erases identity keys, private store, shared pool, "
         "switch state and daemon state. Irreversible.\n"
         "Type CONFIRM to continue: "); fflush(stdout);
  if(!fgets(line,sizeof line,stdin)
     ||strcmp(line,"CONFIRM\n")){ printf("wipe aborted\n"); return 2; }
  printf("Second confirmation: type WIPE %s : ",
         MY_NAME[0]?MY_NAME:"ipin"); fflush(stdout);
  if(!fgets(line,sizeof line,stdin)){ printf("wipe aborted\n"); return 2; }
  line[strcspn(line,"\n")]=0;
  { char want[96]; snprintf(want,sizeof want,"WIPE %s",
      MY_NAME[0]?MY_NAME:"ipin");
    if(strcmp(line,want)){ printf("wipe aborted\n"); return 2; } }
  /* stop daemon first so guardian cannot restore: tombstone makes
     a running node/HQ exit itself; pid kill is the backstop */
  path_of(p,sizeof p,".wiping"); f=fopen(p,"w");
  if(f){ fprintf(f,"wipe\n"); fclose(f); }
  path_of(p,sizeof p,"ipin.pid"); f=fopen(p,"r");
  if(f){ if(fscanf(f,"%ld",&pid)!=1) pid=0; fclose(f); }
  if(pid>0&&pid!=(long)getpid()){
    /* stale pidfile must not kill an unrelated reused pid: only
       terminate a process whose image/cmdline says ipin */
#ifdef _WIN32
    HANDLE h=OpenProcess(PROCESS_TERMINATE|PROCESS_QUERY_LIMITED_INFORMATION,
                         0,(DWORD)pid);
    if(h){ char img[512]; DWORD il=sizeof img;
      if(QueryFullProcessImageNameA(h,0,img,&il)&&strstr(img,"ipin")){
        TerminateProcess(h,0);
        if(WaitForSingleObject(h,3000)!=WAIT_OBJECT_0){
          CloseHandle(h);
          printf("wipe aborted: daemon still alive\n"); return 1; } }
      CloseHandle(h); }
#else
    char cp[64],cmd[256]=""; FILE *cf;
    snprintf(cp,sizeof cp,"/proc/%ld/cmdline",pid);
    cf=fopen(cp,"r");
    if(cf){ size_t r=fread(cmd,1,sizeof cmd-1,cf); cmd[r]=0; fclose(cf); }
    if(strstr(cmd,"ipin")){
      int i,dead=0;
      kill((pid_t)pid,SIGTERM);
      for(i=0;i<30;i++){ /* verify death, escalate once */
        if(kill((pid_t)pid,0)!=0&&errno==ESRCH){ dead=1; break; }
        { struct timespec ts={0,100000000}; nanosleep(&ts,0); }
        if(i==19) kill((pid_t)pid,SIGKILL);
      }
      if(!dead&&kill((pid_t)pid,0)!=0&&errno==ESRCH) dead=1;
      if(!dead){ printf("wipe aborted: daemon pid %ld still alive; "
        "nothing erased\n",pid); return 1; }
    }
#endif
  }
  WIPE_RESIDUAL=0;
  removed=wipe_tree(HOME_DIR,0);
  if(rmdir(HOME_DIR)!=0) WIPE_RESIDUAL++;
  path_of(p,sizeof p,"seed");
  if(WIPE_RESIDUAL||file_exists(p)){
    printf("wipe INCOMPLETE: %d entries removed, residual=%d "
           "seed exists=%d home=%s (NOT fully wiped)\n",
           removed,WIPE_RESIDUAL,file_exists(p),HOME_DIR);
    return 1;
  }
  printf("wiped: %d entries removed, residual=0 seed exists=0 "
         "home=%s\n",removed,HOME_DIR);
  printf("identity invalid; reinstall with: ipin init <name>\n");
  return 0;
}
static int cmd_init(const char *name){
  char p[600]; unsigned char seed[32]; FILE *f;
  home_init();
  if(!HOME_OK){ fprintf(stderr,"init refused: home not private\n");
    return 1; }
  path_of(p,sizeof p,"seed");
  f=fopen(p,"rb");
  if(f){ fclose(f);
    if(!load_identity()){
      fprintf(stderr,"seed file exists but is corrupt/truncated; "
                     "refusing to overwrite identity\n");
      return 1; }
    printf("already initialized: %s %s\n",MY_NAME,ME.id); return 0; }
  f=fopen("/dev/urandom","rb");
  if(!f||fread(seed,1,32,f)!=32){ fprintf(stderr,"no randomness\n"); return 1; }
  fclose(f);
  if(!seed_file_write(p,seed)){ fprintf(stderr,"seed write failed\n"); return 1; }
  path_of(p,sizeof p,"name");
  f=fopen(p,"w");
  if(!f||fprintf(f,"%s\n",name)<0||fclose(f)!=0){
    fprintf(stderr,"name write failed\n"); return 1; }
  ipin_identity_from_seed(seed,&ME);
  printf("name: %s\nid: %s\n",name,ME.id);
  return 0;
}
static void set_nodelay(int fd){
  int one=1;
  setsockopt(fd,IPPROTO_TCP,TCP_NODELAY,(const char*)&one,sizeof one);
}
static int send_all(int fd,const unsigned char *b,size_t n){
  while(n){ ssize_t w=send(fd,b,n,0); if(w<=0) return 0; b+=w; n-=w; }
  return 1;
}
static int recv_all(int fd,unsigned char *b,size_t n){
  while(n){ ssize_t r=recv(fd,b,n,0); if(r<=0) return 0; b+=r; n-=r; }
  return 1;
}
/* read one frame; returns length or 0 */
static size_t recv_frame(int fd,unsigned char *buf,size_t cap){
  size_t plen,total;
  if(cap<IPIN_FRAME_HEAD+IPIN_SIG_LEN) return 0;
  if(!recv_all(fd,buf,IPIN_FRAME_HEAD)) return 0;
  plen=((size_t)buf[63]<<24)|((size_t)buf[64]<<16)|((size_t)buf[65]<<8)|buf[66];
  /* bound plen BEFORE adding head/sig: on 32-bit size_t a plen
     near 2^32 wraps total (and plen+sig) back under cap */
  if(plen>cap-IPIN_FRAME_HEAD-IPIN_SIG_LEN) return 0;
  total=IPIN_FRAME_HEAD+plen+IPIN_SIG_LEN;
  if(!recv_all(fd,buf+IPIN_FRAME_HEAD,plen+IPIN_SIG_LEN)) return 0;
  return total;
}
static void set_timeout(int fd,int sec){
#ifdef _WIN32
  DWORD t=(DWORD)sec*1000;
  setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,(const char*)&t,sizeof t);
  setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,(const char*)&t,sizeof t);
#else
  struct timeval t; t.tv_sec=sec; t.tv_usec=0;
  setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&t,sizeof t);
  setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&t,sizeof t);
#endif
}
static int connect_to(const char *addrport){
  char host[128]; int port,fd; struct sockaddr_in a;
  const char *colon=strrchr(addrport,':');
  if(!colon) return -1;
  snprintf(host,sizeof host,"%.*s",(int)(colon-addrport),addrport);
  port=atoi(colon+1);
  fd=socket(AF_INET,SOCK_STREAM,0); if(fd<0) return -1;
  memset(&a,0,sizeof a); a.sin_family=AF_INET; a.sin_port=htons(port);
  if(inet_pton(AF_INET,host,&a.sin_addr)!=1){ close(fd); return -1; }
  if(connect(fd,(struct sockaddr*)&a,sizeof a)<0){ close(fd); return -1; }
  set_nodelay(fd); /* small request/response frames: Nagle adds ~40ms */
  /* never hang forever on a silent HQ: 10s recv/send timeout.
     HQ replies to register/report/heartbeat/search immediately,
     and node sleeps 30s between heartbeats with no recv pending,
     so 10s only fires on a dead/silent peer (2026-12-26 hang fix). */
  set_timeout(fd,10);
  return fd;
}
static int send_msg(int fd,int type,const char *payload){
  unsigned char *buf=malloc(65536); size_t n; int r;
  if(!buf) return 0;
  n=ipin_pack(&ME,type,(const unsigned char*)payload,
              payload?strlen(payload):0,buf,65536);
  r=n&&send_all(fd,buf,n); free(buf); return r;
}


/* ---- outbox: offline report queue (2026-12-26) ----
   Entry id = hex(SHA512(node_id\0title\0text)[0..16)) -- the same
   key core store dedups by (title/text truncated as stored), so the
   id is stable across restarts, offline queueing and resends.
   Node writes each entry to IPIN_HOME/outbox/<eid>.txt BEFORE
   connecting; flush sends type14 REPORT_EID one entry per frame
   and deletes the file only after HQ acks that eid. Offline,
   crash or lost ack => file stays, next start resends; HQ dedups
   by eid (seen.txt) plus store content hash, so a resend never
   duplicates. Old HQ ignores unknown type14 (no ack): the first
   ack probe is 3s, then node falls back to type2 REPORT for the
   rest of the flush (old HQ store dedup still prevents dupes). */
static void eid_hex(const char *node_id,const char *title,
                    const char *text,char out[33]){
  sha512_context h; unsigned char dig[64],z=0; int i;
  char tit[IPIN_TITLE_MAX],txt[IPIN_TEXT_MAX];
  snprintf(tit,sizeof tit,"%s",title);
  snprintf(txt,sizeof txt,"%s",text);
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)node_id,strlen(node_id));
  sha512_update(&h,&z,1);
  sha512_update(&h,(const unsigned char*)tit,strlen(tit));
  sha512_update(&h,&z,1);
  sha512_update(&h,(const unsigned char*)txt,strlen(txt));
  sha512_final(&h,dig);
  for(i=0;i<16;i++) snprintf(out+i*2,3,"%02x",dig[i]);
}
static void outbox_dir(char *out,size_t cap){
  path_of(out,cap,"outbox"); secure_dir(out);
}
static int outbox_enqueue(const char *title,const char *text){
  char eid[33],dir[600],p[700],tmp[720]; FILE *f;
  eid_hex(ME.id,title,text,eid);
  outbox_dir(dir,sizeof dir);
  snprintf(p,sizeof p,"%s/%s.txt",dir,eid);
  f=fopen(p,"r"); if(f){ fclose(f); return 1; } /* queued already */
  f=open_tmp_excl(p,tmp,sizeof tmp); if(!f) return 0;
  fprintf(f,"%s\t%s\n",title,text);
  if(!fsync_file(f)||fclose(f)!=0){ remove(tmp); return 0; }
  if(!rename_replace(tmp,p)){ /* lost a race: same eid = same */
    remove(tmp); f=fopen(p,"r");
    if(f){ fclose(f); return 1; } return 0; }
  return 1;
}
static int outbox_count(void){
  char dir[600]; DIR *d; struct dirent *de; int n=0;
  outbox_dir(dir,sizeof dir); d=opendir(dir); if(!d) return 0;
  while((de=readdir(d)))
    if(strlen(de->d_name)==36&&!strcmp(de->d_name+32,".txt")) n++;
  closedir(d); return n;
}
/* wait for the RESULT ack of one eid; stale acks (other eid, from a
   late type14 reply) and relayed frames are skipped. legacy=1 also
   accepts an old-HQ ack that carries no eid. */
static int wait_ack(int fd,const char *eid,int legacy){
  int i;
  for(i=0;i<16;i++){
    static unsigned char b[65536]; size_t n=recv_frame(fd,b,sizeof b);
    ipin_frame fr; char pl[512]; size_t c;
    if(!n||!ipin_unpack(b,n,&fr)) return 0;
    if(fr.type==IPIN_MSG_RELAY){
      printf("relay from=%s payload=%.*s\n",
             fr.sender,(int)fr.plen,fr.payload);
      continue;
    }
    if(fr.type!=IPIN_MSG_RESULT) continue;
    c=fr.plen<sizeof pl-1?fr.plen:sizeof pl-1;
    memcpy(pl,fr.payload,c); pl[c]=0;
    printf("hq: %s\n",pl);
    if(strncmp(pl,"ok",2)) return 0;
    if(strstr(pl,eid)) return 1;
    if(legacy&&!strstr(pl,"eid=")) return 1;
  }
  return 0;
}
/* send every queued entry; delete each file only on its ack.
   Returns 1 when the queue is empty, 0 when entries remain. */
static int outbox_flush(int fd){
  char dir[600]; int sent=0,legacy=0,first=1;
  outbox_dir(dir,sizeof dir);
  for(;;){
    static char names[256][40]; int nn=0,i,progress=0;
    DIR *d=opendir(dir); struct dirent *de;
    if(!d) return 1;
    while((de=readdir(d))&&nn<256)
      if(strlen(de->d_name)==36&&!strcmp(de->d_name+32,".txt"))
        snprintf(names[nn++],40,"%s",de->d_name);
    closedir(d);
    if(!nn) break;
    for(i=0;i<nn;i++){
      char p[700],line[1024],eid[33],payload[1200];
      FILE *f; size_t r;
      snprintf(eid,sizeof eid,"%.32s",names[i]);
      snprintf(p,sizeof p,"%s/%s",dir,names[i]);
      f=fopen(p,"r"); if(!f) continue;
      r=fread(line,1,sizeof line-1,f); fclose(f); line[r]=0;
      line[strcspn(line,"\n")]=0;
      if(!strchr(line,'\t')){ remove(p); progress=1; continue; }
      if(!legacy){
        snprintf(payload,sizeof payload,"@eid %s\n%s\n",eid,line);
        set_timeout(fd,first?3:10);
        if(send_msg(fd,IPIN_MSG_REPORT_EID,payload)
           &&wait_ack(fd,eid,0)){
          remove(p); sent++; first=0; progress=1; continue;
        }
        printf("outbox: no type14 ack (old HQ?), "
               "falling back to REPORT\n");
        legacy=1;
      }
      set_timeout(fd,10);
      snprintf(payload,sizeof payload,"%s\n",line);
      if(send_msg(fd,IPIN_MSG_REPORT,payload)&&wait_ack(fd,eid,1)){
        remove(p); sent++; first=0; progress=1;
      } else {
        printf("outbox: flush stopped, %d sent, %d kept\n",
               sent,outbox_count());
        set_timeout(fd,10);
        return 0;
      }
    }
    if(!progress) break;
  }
  set_timeout(fd,10);
  if(sent) printf("outbox: flushed %d entr%s%s, pending %d\n",
                  sent,sent==1?"y":"ies",
                  legacy?" (legacy REPORT)":"",outbox_count());
  return outbox_count()==0;
}

static int parse_addr(const char *addrport, struct sockaddr_in *a){
  char host[128]; const char *colon=strrchr(addrport,':');
  if(!colon) return 0;
  snprintf(host,sizeof host,"%.*s",(int)(colon-addrport),addrport);
  memset(a,0,sizeof *a); a->sin_family=AF_INET;
  a->sin_port=htons((unsigned short)atoi(colon+1));
  return inet_pton(AF_INET,host,&a->sin_addr)==1;
}
static void addr_str(const struct sockaddr_in *a,char *out,size_t cap){
  char ip[64]; inet_ntop(AF_INET,&a->sin_addr,ip,sizeof ip);
  snprintf(out,cap,"%s:%d",ip,ntohs(a->sin_port));
}
static int udp_socket(void){
  int fd=socket(AF_INET,SOCK_DGRAM,0),one=1;
  if(fd>=0) setsockopt(fd,SOL_SOCKET,SO_BROADCAST,(const char*)&one,sizeof one);
  return fd;
}
static int udp_send_frame(int fd,const struct sockaddr_in *dst,int type,const char *payload){
  unsigned char *buf=malloc(65536); size_t n; int r;
  if(!buf) return 0;
  n=ipin_pack(&ME,type,(const unsigned char*)payload,payload?strlen(payload):0,buf,65536);
  r=n&&(sendto(fd,buf,(int)n,0,(const struct sockaddr*)dst,sizeof *dst)==(int)n);
  free(buf); return r;
}
/* wait up to ms for a verified UDP frame; 1=got */
static int udp_recv_frame(int fd,int ms,unsigned char *buf,size_t cap,
                          ipin_frame *fr,struct sockaddr_in *src){
  fd_set rf; struct timeval tv; int len;
  FD_ZERO(&rf); FD_SET(fd,&rf);
  tv.tv_sec=ms/1000; tv.tv_usec=(ms%1000)*1000;
  if(select(fd+1,&rf,0,0,&tv)<=0) return 0;
  { int alen=sizeof *src;
    len=recvfrom(fd,buf,(int)cap,0,(struct sockaddr*)src,(socklen_t*)&alen); }
  if(len<=0) return 0;
  return ipin_unpack(buf,(size_t)len,fr);
}

/* LAN discovery: broadcast+multicast signed DISCOVER to HQ_PORT+1,
   HQ replies signed RESULT "hq <tcpport> <name>". Returns "ip:port" or empty. */
static int discover_hq(char *out,size_t cap,int seconds){
  int fd=udp_socket(),i,tries=seconds*2; char fallback[128]="";
  struct sockaddr_in dst,src; unsigned char *buf=malloc(65536);
  if(fd<0||!buf) return 0;
  for(i=0;i<tries;i++){
    ipin_frame fr; char payload[256];
    memset(&dst,0,sizeof dst); dst.sin_family=AF_INET; dst.sin_port=htons(4712);
    dst.sin_addr.s_addr=htonl(0xffffffffu);
    udp_send_frame(fd,&dst,IPIN_MSG_DISCOVER,"discover");
    inet_pton(AF_INET,"239.255.71.71",&dst.sin_addr);
    udp_send_frame(fd,&dst,IPIN_MSG_DISCOVER,"discover");
#ifndef _WIN32
    { struct ifaddrs *ifs=0,*it;
      if(getifaddrs(&ifs)==0){
        for(it=ifs;it;it=it->ifa_next){
          if(it->ifa_addr&&it->ifa_addr->sa_family==AF_INET&&
             (it->ifa_flags&IFF_BROADCAST)&&it->ifa_broadaddr){
            struct sockaddr_in b=*(struct sockaddr_in*)it->ifa_broadaddr;
            b.sin_port=htons(4712);
            udp_send_frame(fd,&b,IPIN_MSG_DISCOVER,"discover");
          }
        }
        freeifaddrs(ifs);
      } }
#endif
    if(udp_recv_frame(fd,500,buf,65536,&fr,&src)&&fr.type==IPIN_MSG_RESULT){
      int port=0; char nm[64]="",role[32]="primary";
      size_t pl=fr.plen<sizeof payload-1?fr.plen:sizeof payload-1;
      memcpy(payload,fr.payload,pl); payload[pl]=0;
      if(sscanf(payload,"hq %d %63s %31s",&port,nm,role)>=2&&port>0){
        char ip[64],cand[128]; inet_ntop(AF_INET,&src.sin_addr,ip,sizeof ip);
        snprintf(cand,sizeof cand,"%s:%d",ip,port);
        printf("discovery candidate hq %s name=%s role=%s id=%s verified=1\n",
               cand,nm,role,fr.sender); fflush(stdout);
        if(!strcmp(role,"primary")){
          snprintf(out,cap,"%s",cand);
          printf("discovered hq %s (primary)\n",out); fflush(stdout);
          free(buf); close(fd); return 1;
        }
        if(!fallback[0]) snprintf(fallback,sizeof fallback,"%s",cand);
      }
    }
  }
  free(buf); close(fd);
  if(fallback[0]){ snprintf(out,cap,"%s",fallback);
    printf("discovered hq %s (standby, no primary replied)\n",out);
    fflush(stdout); return 1; }
  return 0;
}
static const char *resolve_hq(const char *hq,char *buf,size_t cap){
  if(strcmp(hq,"auto")) return hq;
  if(discover_hq(buf,cap,4)) return buf;
  fprintf(stderr,"discover: no HQ found on LAN\n");
  return 0;
}

/* ---------- HQ ---------- */
static ipin_store STORE;
/* Serialized worst case per record is <1536B (every field full and
   escaped). The old 1MB buffer made serialize return 0 at ~1600
   average entries and store_save then truncated store.txt to empty
   -- silent data loss at scale (2026-12-26 full-chain bench).
   Scale: buffer follows the compile-time shard caps
   (IPIN_MAX_NODES/IPIN_MAX_ENTRIES, core/ipin_store.h) with an 8MiB
   floor, so enlarging one shard cannot silently outgrow it; or
   pin it with -DIPIN_STORE_BUF_CAP=... (must stay above the
   serialized worst case or saves fail closed, never truncate).
   Network scale is more shards, not one giant store file. */
#ifndef IPIN_STORE_BUF_CAP
#define IPIN_STORE_BUF_CAP \
  (((size_t)IPIN_MAX_NODES+(size_t)IPIN_MAX_ENTRIES)*1536u+65536u \
   > (size_t)(8<<20) \
   ? ((size_t)IPIN_MAX_NODES+(size_t)IPIN_MAX_ENTRIES)*1536u+65536u \
   : (size_t)(8<<20))
#endif
#define STORE_BUF_CAP IPIN_STORE_BUF_CAP
static long LAST_SAVE=0;
static int SAVE_DIRTY=0;
static long HEARTBEAT_SAVE_SEC=30;
/* ---- HQ private store encryption at rest (2026-12-26) ----
   Spec: local DB strictly sealed, encrypted on disk + 0600, other
   programs see ciphertext (notes/spec-final-2026-12-26.md).
   store.enc format:
     "IPIN-STORE-ENC-1" (16) | nonce(24) | ciphertext | tag(16)
   AEAD is the core XChaCha20-Poly1305 (ipin_aead_*). The key is
   derived from the owner identity seed held by the owner
   (SHA512("IPIN-STORE-ENC-KEY" || seed || owner_id)[0..32));
   no key material is stored in the file, and the AAD binds the
   owner id, so a store.enc copied under another identity does
   not decrypt. Fresh random nonce per save; randomness failure
   keeps the old file (fail closed, never a predictable nonce).
   Modes: store.enc present -> encrypted mode, authoritative.
   Only store.txt -> legacy plaintext mode (gateway/midlayer read
   it directly today; see store-migrate). IPIN_STORE_ENC=1 forces
   encrypted saves for a fresh HQ. Migration is explicit
   (ipin store-migrate / store-rollback) so production is never
   switched silently under the gateway. Wrong seed or tampered
   store.enc: HQ refuses to start instead of starting empty and
   overwriting the private store. */
#define STORE_ENC_MAGIC "IPIN-STORE-ENC-1"
#define STORE_ENC_HEAD (16+24)
#define STORE_ENC_OVERHEAD (STORE_ENC_HEAD+16)
static int STORE_ENC_MODE=0;
static int shell_random(unsigned char *b,size_t n){
#ifdef _WIN32
  HCRYPTPROV hp;
  if(!CryptAcquireContextA(&hp,0,0,PROV_RSA_FULL,CRYPT_VERIFYCONTEXT))
    return 0;
  if(!CryptGenRandom(hp,(DWORD)n,b)){ CryptReleaseContext(hp,0); return 0; }
  CryptReleaseContext(hp,0); return 1;
#else
  FILE *f=fopen("/dev/urandom","rb");
  if(!f) return 0;
  if(fread(b,1,n,f)!=n){ fclose(f); return 0; }
  fclose(f); return 1;
#endif
}
/* REGISTER with freshness tail (F1): name\naddr\ncaps\nts\nnonce.
   The signed frame alone is replayable forever; ts+nonce let HQ
   refuse a captured REGISTER re-sent to hijack the online route.
   Legacy 3-field REGISTER is still parsed by HQ but may not
   overwrite an existing online route. */
static int send_register(int fd,const char *payload){
  unsigned char rnd[16]; char full[1024],nonce[33]; int i;
  if(!shell_random(rnd,sizeof rnd)) return 0;
  for(i=0;i<16;i++) snprintf(nonce+i*2,3,"%02x",rnd[i]);
  if(snprintf(full,sizeof full,"%s\n%ld\n%s",payload,
              (long)time(0),nonce)>=(int)sizeof full) return 0;
  return send_msg(fd,IPIN_MSG_REGISTER,full);
}
static void store_key(unsigned char key[32]){
  sha512_context h; unsigned char dig[64];
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)"IPIN-STORE-ENC-KEY",18);
  sha512_update(&h,MY_SEED,32);
  sha512_update(&h,(const unsigned char*)ME.id,strlen(ME.id));
  sha512_final(&h,dig); memcpy(key,dig,32);
  memset(dig,0,sizeof dig); memset(&h,0,sizeof h);
}
static size_t store_aad(unsigned char *aad,size_t cap){
  size_t idn=strlen(ME.id);
  if(cap<16+idn) return 0;
  memcpy(aad,STORE_ENC_MAGIC,16); memcpy(aad+16,ME.id,idn);
  return 16+idn;
}
/* Seal plaintext into out (cap >= n+STORE_ENC_OVERHEAD).
   Returns total bytes, 0 on failure (no randomness / no seed). */
static size_t store_seal(const unsigned char *pt,size_t n,
                         unsigned char *out,size_t cap){
  unsigned char key[32],aad[128]; size_t aadn;
  if(!HAVE_SEED||cap<n+STORE_ENC_OVERHEAD) return 0;
  memcpy(out,STORE_ENC_MAGIC,16);
  if(!shell_random(out+16,24)) return 0;
  store_key(key); aadn=store_aad(aad,sizeof aad);
  if(!aadn||!ipin_aead_encrypt(key,out+16,aad,aadn,pt,n,
                               out+STORE_ENC_HEAD,
                               out+STORE_ENC_HEAD+n)){
    memset(key,0,sizeof key); return 0; }
  memset(key,0,sizeof key);
  return n+STORE_ENC_OVERHEAD;
}
/* Open a sealed store. Returns plaintext length, or (size_t)-1 on
   wrong key / tamper / bad format. Plaintext buffer untouched on
   AEAD failure (core guarantee). */
static size_t store_unseal(const unsigned char *in,size_t n,
                           unsigned char *pt,size_t cap){
  unsigned char key[32],aad[128]; size_t aadn,ctn; int ok;
  if(!HAVE_SEED||n<STORE_ENC_OVERHEAD) return (size_t)-1;
  if(memcmp(in,STORE_ENC_MAGIC,16)) return (size_t)-1;
  ctn=n-STORE_ENC_OVERHEAD;
  if(ctn>cap) return (size_t)-1;
  store_key(key); aadn=store_aad(aad,sizeof aad);
  ok=aadn&&ipin_aead_decrypt(key,in+16,aad,aadn,in+STORE_ENC_HEAD,ctn,
                             in+STORE_ENC_HEAD+ctn,pt);
  memset(key,0,sizeof key);
  return ok?ctn:(size_t)-1;
}
/* Atomic 0600 write (random O_EXCL tmp + fsync + rename +
   parent-dir fsync). 1=ok. */
static int write_file_atomic(const char *p,const unsigned char *data,
                             size_t n){
  char tmp[700]; FILE *f=open_tmp_excl(p,tmp,sizeof tmp);
  if(!f) return 0;
  if(n&&fwrite(data,1,n,f)!=n){ fclose(f); remove(tmp); return 0; }
  if(!fsync_file(f)){ fclose(f); remove(tmp); return 0; }
  if(fclose(f)!=0){ remove(tmp); return 0; }
#ifndef _WIN32
  chmod(tmp,0600);
#endif
  if(!rename_replace(tmp,p)){ remove(tmp); return 0; }
#ifndef _WIN32
  chmod(p,0600);
#endif
  return 1;
}
/* err: 0=ok, 1=absent (ENOENT only), 2=oversized/unreadable/other.
   Callers that would start fresh on NULL must distinguish 1 from 2:
   an oversized store is not a fresh store. */
static unsigned char *read_whole_ex(const char *p,size_t *out_n,
                                    size_t cap,int *err){
  FILE *f; unsigned char *buf; size_t n;
  *err=2;
  errno=0; f=fopen(p,"rb");
  if(!f){ if(errno==ENOENT) *err=1; return 0; }
  buf=malloc(cap+1); if(!buf){ fclose(f); return 0; }
  n=fread(buf,1,cap+1,f);
  if(ferror(f)||n>cap){ fclose(f); free(buf); return 0; }
  fclose(f); *out_n=n; *err=0; return buf;
}
static unsigned char *read_whole(const char *p,size_t *out_n,size_t cap){
  int err; return read_whole_ex(p,out_n,cap,&err);
}
static int store_save(void){
  static char *buf=0; char p[600]; size_t n;
  if(!buf) buf=malloc(STORE_BUF_CAP);
  if(!buf){ SAVE_DIRTY=1; return 0; }
  n=ipin_store_serialize(&STORE,buf,STORE_BUF_CAP);
  if(!n){ printf("store_save: serialize failed, keeping old store\n");
    fflush(stdout); SAVE_DIRTY=1; return 0; }
  if(STORE_ENC_MODE){
    unsigned char *sealed=malloc(n+STORE_ENC_OVERHEAD); size_t sn;
    if(!sealed){ SAVE_DIRTY=1; return 0; }
    sn=store_seal((unsigned char*)buf,n,sealed,n+STORE_ENC_OVERHEAD);
    if(!sn){ printf("store_save: seal failed (randomness/seed), "
                    "keeping old store.enc\n"); fflush(stdout);
      free(sealed); SAVE_DIRTY=1; return 0; }
    path_of(p,sizeof p,"store.enc");
    if(!write_file_atomic(p,sealed,sn)){
      printf("store_save: store.enc write failed, old file kept\n");
      fflush(stdout); free(sealed); SAVE_DIRTY=1; return 0; }
    free(sealed);
  }else{
    path_of(p,sizeof p,"store.txt");
    if(!write_file_atomic(p,(unsigned char*)buf,n)){
      printf("store_save: store.txt write failed, old file kept\n");
      fflush(stdout); SAVE_DIRTY=1; return 0; }
  }
  LAST_SAVE=time(0); SAVE_DIRTY=0; return 1;
}
/* Heartbeats only move last_seen/status. Rewriting the whole store
   (and invalidating every reader cache keyed on its stat) on every
   beat was the HQ hot path at 50 nodes: save at most every
   HEARTBEAT_SAVE_SEC; entries/register/delete always save at once.
   last_seen in the file lags <=30s, online window is 300s. A crash
   loses only that lag, never entries. */
static void store_save_maybe(void){
  /* batched heartbeat-only saves: one fsync per interval;
     failed save stays dirty, retries next beat */
  if(SAVE_DIRTY||time(0)-LAST_SAVE>=HEARTBEAT_SAVE_SEC) store_save();
  else SAVE_DIRTY=1;
}
/* 1=loaded (or fresh empty), 0=refuse to start: store.enc present
   but undecryptable with this identity (wrong seed / tampered).
   Starting empty would let the next save destroy the private
   store, so this fails closed and leaves the file untouched. */
static int store_load(void){
  char penc[600],ptxt[600]; size_t n=0,pn; unsigned char *raw,*pt;
  ipin_store_init(&STORE);
  path_of(penc,sizeof penc,"store.enc");
  path_of(ptxt,sizeof ptxt,"store.txt");
  if(file_exists(penc)){
    int rerr=0;
    STORE_ENC_MODE=1;
    raw=read_whole_ex(penc,&n,STORE_BUF_CAP+STORE_ENC_OVERHEAD,&rerr);
    if(!raw){ printf("store.enc unreadable/oversized (err=%d): "
                     "refusing to start, file untouched\n",rerr);
      fflush(stdout); return 0; }
    pt=malloc(STORE_BUF_CAP);
    if(!pt){ free(raw); return 0; }
    pn=store_unseal(raw,n,pt,STORE_BUF_CAP-1);
    free(raw);
    if(pn==(size_t)-1){ free(pt);
      printf("store.enc decrypt failed (wrong owner seed or "
             "tampered): refusing to start, file untouched\n");
      fflush(stdout); return 0; }
    if(!ipin_store_deserialize(&STORE,(char*)pt,pn)){
      memset(pt,0,pn); free(pt);
      printf("store.enc content invalid/over caps (nodes<=%d "
             "entries<=%d): refusing to start, file untouched\n",
             IPIN_MAX_NODES,IPIN_MAX_ENTRIES);
      fflush(stdout); return 0; }
    memset(pt,0,pn); free(pt);
    if(file_exists(ptxt))
      printf("warning: store.txt also present and ignored "
             "(store.enc is authoritative); run store-rollback "
             "or remove the stale plaintext\n");
    printf("store: encrypted store.enc loaded nodes=%d entries=%d\n",
           STORE.nnodes,STORE.nentries); fflush(stdout);
    return 1;
  }
  { const char *e=getenv("IPIN_STORE_ENC");
    if(e&&!strcmp(e,"1")) STORE_ENC_MODE=1; }
  { int rerr=0;
    raw=read_whole_ex(ptxt,&n,STORE_BUF_CAP-1,&rerr);
    if(!raw&&rerr!=1){
      /* oversized/unreadable is NOT fresh: starting empty would
         let the next save overwrite the whole store */
      printf("store.txt unreadable/oversized (>%zu bytes or IO "
             "error): refusing to start, file untouched\n",
             STORE_BUF_CAP-1);
      fflush(stdout); return 0; } }
  if(!raw){ /* fresh HQ, nothing stored yet */
    if(!STORE_ENC_MODE)
      printf("store: WARNING legacy plaintext mode "
             "(run: ipin store-migrate, or IPIN_STORE_ENC=1)\n");
    fflush(stdout); return 1; }
  if(!ipin_store_deserialize(&STORE,(char*)raw,n)){
    free(raw);
    printf("store.txt content invalid/over caps (nodes<=%d "
           "entries<=%d): refusing to start, file untouched\n",
           IPIN_MAX_NODES,IPIN_MAX_ENTRIES);
    fflush(stdout); return 0; }
  free(raw);
  if(STORE_ENC_MODE)
    printf("store: legacy store.txt loaded, next save seals to "
           "store.enc (IPIN_STORE_ENC=1); plaintext file remains "
           "until store-migrate removes it\n");
  else
    printf("store: WARNING legacy plaintext store.txt "
           "(run: ipin store-migrate)\n");
  fflush(stdout);
  return 1;
}

/* HQ dedup by entry id: IPIN_HOME/seen.txt, one eid per line,
   loaded at HQ start, appended as entries arrive (under
   STORE_LOCK). Survives HQ restart; also stops a resent entry
   resurrecting after DELETE. Store content-hash dedup is the
   second line of defence (seen.txt lost, or a backup HQ that
   only received a SYNC snapshot). Cap: beyond SEEN_MAX new eids
   are not recorded and store dedup alone applies. */
/* Scale caps for ONE HQ shard, compile-time configurable
   (-DIPIN_SEEN_MAX=... -DIPIN_SEEN_TAB=...): beyond SEEN_MAX new
   eids are not recorded (store dedup still applies; a deleted
   entry resent after that may resurrect -- known bound). Raise
   both together for a bigger shard, or shard entries across HQs.
   SEEN_TAB must stay a power of two >= 2*SEEN_MAX (open addressing
   would loop forever on a full table); checked at compile time. */
#ifndef IPIN_SEEN_MAX
#define IPIN_SEEN_MAX 8192
#endif
#ifndef IPIN_SEEN_TAB
#define IPIN_SEEN_TAB 16384
#endif
#if IPIN_SEEN_TAB < 2*IPIN_SEEN_MAX || (IPIN_SEEN_TAB & (IPIN_SEEN_TAB-1))
#error "IPIN_SEEN_TAB must be a power of two >= 2*IPIN_SEEN_MAX"
#endif
#define SEEN_MAX IPIN_SEEN_MAX
/* open-addressing hash set: linear scan was O(NSEEN) per reported
   entry under STORE_LOCK (8192 strcmp worst case per entry) */
#define SEEN_TAB IPIN_SEEN_TAB
static char SEEN[SEEN_TAB][33]; static int NSEEN=0;
static unsigned seen_hash(const char *eid){
  unsigned h=2166136261u; int i;
  for(i=0;i<32&&eid[i];i++){ h^=(unsigned char)eid[i]; h*=16777619u; }
  return h&(SEEN_TAB-1);
}
static int seen_has(const char *eid){
  unsigned i=seen_hash(eid);
  while(SEEN[i][0]){ if(!strcmp(SEEN[i],eid)) return 1;
    i=(i+1)&(SEEN_TAB-1); }
  return 0;
}
static void seen_insert(const char *eid){
  unsigned i;
  if(NSEEN>=SEEN_MAX||seen_has(eid)) return;
  i=seen_hash(eid);
  while(SEEN[i][0]) i=(i+1)&(SEEN_TAB-1);
  snprintf(SEEN[i],33,"%s",eid); NSEEN++;
}
static void seen_load(void){
  char p[600],line[64]; FILE *f;
  path_of(p,sizeof p,"seen.txt"); f=fopen(p,"r"); if(!f) return;
  while(NSEEN<SEEN_MAX&&fgets(line,sizeof line,f)){
    line[strcspn(line,"\n")]=0;
    if(strlen(line)==32) seen_insert(line);
  }
  fclose(f);
}
/* 1=recorded durably (or already present), 0=seen table full:
   entry may still be stored, caller reports seen_full=1; store
   content-hash dedup remains as the second line of defence.
   -1=seen.txt append/flush/sync failed: NOT inserted in memory
   either, so a client resend retries the append instead of
   deduping against a record that never reached disk; caller
   replies err, never ok. */
static int seen_add(const char *eid){
  static FILE *f=0; char p[600]; int bad=0,err=0;
  if(seen_has(eid)) return 1;
  if(NSEEN>=SEEN_MAX) return 0;
  if(!f){ path_of(p,sizeof p,"seen.txt"); errno=0; f=fopen(p,"a");
          if(!f) err=errno; }
  if(!f) bad=1;
  else {
    errno=0;
    if(fprintf(f,"%s\n",eid)<0||fflush(f)!=0) bad=1;
#ifndef _WIN32
    else if(fdatasync(fileno(f))!=0) bad=1;
#endif
    if(bad){ err=errno; fclose(f); f=0; /* reopen on retry */ }
  }
  if(bad){
    printf("seen_add: seen.txt append failed eid=%s errno=%d\n",
           eid,err); fflush(stdout);
    return -1;
  }
  seen_insert(eid);
  return 1;
}

/* ---- forward-secrecy session shell wiring (types 32/33) ----
   State: IPIN_HOME/fs.state, 0600, atomic replace (write_file_atomic),
   guarded in-process by FS_LOCK and across processes by flock on
   fs.state.lock (POSIX; Windows builds rely on FS_LOCK only).
   Contents: own epoch / created / rotate_at / announce window /
   current session seed (hex) / type-32 announce frame (hex), plus
   one peer line per owner with the highest epoch seen, its
   session_pub, window and announce frame (HQ re-serves cached
   announces; senders pin highest epoch so a replayed old announce
   is a rollback and is refused).
   Seed storage assessment (honest): the session seed is fresh
   CSPRNG bytes, never derived from the identity seed, and only the
   CURRENT epoch's seed is persisted -- rotation atomically
   overwrites fs.state, so retired seeds are not kept by this shell
   (filesystem/journal remnants are outside its control). Persisting
   the current seed is what lets separate CLI processes
   (fs-announce -> enc-send -> enc-listen) share one epoch and lets
   queued type-33 relay frames survive a listener restart; the cost
   is that copying fs.state compromises the current epoch only.
   It is deliberately NOT encrypted under an identity-derived key:
   that would let a later identity-seed leak decrypt every retained
   fs.state copy and defeat the point. After rotation+overwrite,
   captured old-epoch type-33 ciphertext does not decrypt with the
   new session key nor with the identity key (core test_fs + shell
   test_overflow_fs). Type 25 remains legacy with no forward
   secrecy; enc-send prefers type 33 when a valid peer announce is
   known (persisted or fetched from HQ cache) and says so when it
   falls back. Corrupt / owner-mismatched / deleted fs.state fails
   closed instead of silently restarting at epoch 1 (rollback).
   Rotation: IPIN_FS_ROTATE_SEC (default 3600, 0=disabled) checked
   at startup and periodically by HQ (thread), node and enc-listen
   loops; fs-rotate forces one. PARTIAL: HQ rotates/announces and
   caches peer announces but does not itself decrypt relayed
   type-33 mail; the resident node loop announces/rotates but
   decryption is enc-listen's job. */
/* Scale cap for ONE node/HQ: cached peer session announces.
   Compile-time configurable (-DIPIN_FS_PEER_MAX=...); each slot is
   ~900B RAM. A hub serving many owners raises it or shards owners
   across HQs; ordinary nodes only cache owners they talk to. */
#ifndef IPIN_FS_PEER_MAX
#define IPIN_FS_PEER_MAX 128
#endif
#define FS_PEER_MAX IPIN_FS_PEER_MAX
static pthread_mutex_t FS_LOCK=PTHREAD_MUTEX_INITIALIZER;
static int FS_LOADED=0;
static ipin_fs_session FS_SESSION;
static unsigned char FS_SEED[32];
static unsigned long long FS_CREATED=0,FS_ROTATE_AT=0;
static struct { ipin_fs_peer_key key; char announce_hex[800]; }
  FS_PEERS[FS_PEER_MAX];
static int FS_NPEERS=0;
static long fs_rotate_sec(void){
  const char *e=getenv("IPIN_FS_ROTATE_SEC");
  if(!e||!e[0]) return 3600;
  return atol(e); /* <=0: explicit disable */
}
static void fs_hex(const unsigned char *in,size_t n,char *out){
  static const char *h="0123456789abcdef"; size_t i;
  for(i=0;i<n;i++){ out[2*i]=h[in[i]>>4]; out[2*i+1]=h[in[i]&15]; }
  out[2*n]=0;
}
static int fs_unhex(const char *in,unsigned char *out,size_t n){
  size_t i;
  if(strlen(in)!=2*n) return 0;
  for(i=0;i<n;i++){ int v[2],j;
    for(j=0;j<2;j++){ char c=in[2*i+j];
      v[j]=(c>='0'&&c<='9')?c-'0':(c>='a'&&c<='f')?c-'a'+10
          :(c>='A'&&c<='F')?c-'A'+10:-1;
      if(v[j]<0) return 0; }
    out[i]=(unsigned char)(v[0]*16+v[1]); }
  return 1;
}
#ifndef _WIN32
static int fs_flock(void){ /* fd to close, or -1 (proceed unlocked) */
  char p[600]; int fd;
  path_of(p,sizeof p,"fs.state.lock");
  fd=open(p,O_CREAT|O_RDWR,0600);
  if(fd<0) return -1;
  if(flock(fd,LOCK_EX)!=0){ close(fd); return -1; }
  return fd;
}
#else
static int fs_flock(void){ return -1; }
#endif
static size_t fs_announce_frame_locked(unsigned char *out,size_t cap){
  if(!FS_LOADED) return 0;
  return ipin_pack_session_key(&ME,&FS_SESSION,out,cap);
}
/* caller holds FS_LOCK + flock. 1=ok */
static int fs_save_locked(void){
  char p[600],seed_hex[65],pub_hex[65];
  unsigned char ann[512]; char ann_hex[1025];
  size_t cap=4096+(size_t)FS_NPEERS*1024,o=0,an; char *buf; int i,ok;
  buf=malloc(cap); if(!buf) return 0;
  fs_hex(FS_SEED,32,seed_hex); fs_hex(FS_SESSION.pub,32,pub_hex);
  an=fs_announce_frame_locked(ann,sizeof ann);
  if(!an){ free(buf); return 0; }
  fs_hex(ann,an,ann_hex);
  o+=(size_t)snprintf(buf+o,cap-o,
    "v1\nowner=%s\nepoch=%llu\nseed=%s\npub=%s\nnot_before=%llu\n"
    "not_after=%llu\ncreated=%llu\nrotate_at=%llu\nannounce=%s\n",
    ME.id,FS_SESSION.epoch,seed_hex,pub_hex,FS_SESSION.not_before,
    FS_SESSION.not_after,FS_CREATED,FS_ROTATE_AT,ann_hex);
  for(i=0;i<FS_NPEERS;i++){ char ph[65];
    if(o>=cap-1024){ free(buf); return 0; }
    fs_hex(FS_PEERS[i].key.pub,32,ph);
    o+=(size_t)snprintf(buf+o,cap-o,"peer\t%s\t%llu\t%s\t%llu\t%llu\t%s\n",
      FS_PEERS[i].key.owner_id,FS_PEERS[i].key.epoch,ph,
      FS_PEERS[i].key.not_before,FS_PEERS[i].key.not_after,
      FS_PEERS[i].announce_hex);
    if(o>=cap-1024){ free(buf); return 0; } }
  path_of(p,sizeof p,"fs.state");
  ok=write_file_atomic(p,(unsigned char*)buf,o);
  memset(buf,0,o); free(buf);
  return ok;
}
/* install a fresh session (epoch, seed) and persist BEFORE use;
   on persist failure the old session stays installed. Caller holds
   FS_LOCK + flock. 1=ok */
static int fs_install_locked(unsigned long long epoch){
  unsigned char seed[32]; ipin_fs_session ns;
  unsigned long long now=(unsigned long long)time(0);
  long rot=fs_rotate_sec();
  ipin_fs_session old=FS_SESSION; unsigned char old_seed[32];
  unsigned long long old_created=FS_CREATED,old_rotate=FS_ROTATE_AT;
  int had=FS_LOADED;
  memcpy(old_seed,FS_SEED,32);
  if(!shell_random(seed,32)) return 0;
  if(!ipin_fs_session_init_at(&ME,epoch,seed,now>60?now-60:1,
        now+(rot>0?(unsigned long long)rot+60:30ULL*86400),now,&ns)){
    memset(seed,0,32); return 0; }
  FS_SESSION=ns; memcpy(FS_SEED,seed,32); memset(seed,0,32);
  FS_CREATED=now; FS_ROTATE_AT=rot>0?now+(unsigned long long)rot:0;
  FS_LOADED=1;
  if(!fs_save_locked()){
    ipin_fs_session_wipe(&FS_SESSION);
    FS_SESSION=old; memcpy(FS_SEED,old_seed,32);
    FS_CREATED=old_created; FS_ROTATE_AT=old_rotate; FS_LOADED=had;
    memset(old_seed,0,32); return 0; }
  if(had) ipin_fs_session_wipe(&old);
  memset(old_seed,0,32);
  printf("fs: session epoch=%llu owner=%s rotate_at=%llu\n",
         FS_SESSION.epoch,ME.id,FS_ROTATE_AT); fflush(stdout);
  return 1;
}
/* parse fs.state into globals. Caller holds FS_LOCK + flock.
   1=loaded, 0=absent, -1=corrupt/oversized/owner mismatch */
static int fs_load_locked(void){
  char p[600],owner[64]="",seed_hex[80]="",pub_hex[80]="";
  char ann_hex[1025]="";
  unsigned long long epoch=0,nb=0,na=0,created=0,rotate_at=0;
  unsigned char *raw,seed[32],pub[32]; size_t n=0; int err=0;
  char *save=0,*line; int npeers=0;
  static struct { ipin_fs_peer_key key; char announce_hex[800]; }
    peers[FS_PEER_MAX];
  path_of(p,sizeof p,"fs.state");
  /* read cap follows FS_PEER_MAX (~1KB/peer line) so raising the
     peer cap cannot make a legit fs.state unreadable; 256KiB floor */
  raw=read_whole_ex(p,&n,
    (size_t)FS_PEER_MAX*1024+16384>(size_t)(256<<10)
    ?(size_t)FS_PEER_MAX*1024+16384:(size_t)(256<<10),&err);
  if(!raw) return err==1?0:-1;
  raw[n]=0;
  for(line=strtok_r((char*)raw,"\n",&save);line;
      line=strtok_r(0,"\n",&save)){
    if(!strcmp(line,"v1")) continue;
    else if(!strncmp(line,"owner=",6))
      snprintf(owner,sizeof owner,"%s",line+6);
    else if(!strncmp(line,"epoch=",6)) epoch=strtoull(line+6,0,10);
    else if(!strncmp(line,"seed=",5))
      snprintf(seed_hex,sizeof seed_hex,"%s",line+5);
    else if(!strncmp(line,"pub=",4))
      snprintf(pub_hex,sizeof pub_hex,"%s",line+4);
    else if(!strncmp(line,"not_before=",11))
      nb=strtoull(line+11,0,10);
    else if(!strncmp(line,"not_after=",10))
      na=strtoull(line+10,0,10);
    else if(!strncmp(line,"created=",8))
      created=strtoull(line+8,0,10);
    else if(!strncmp(line,"rotate_at=",10))
      rotate_at=strtoull(line+10,0,10);
    else if(!strncmp(line,"announce=",9))
      snprintf(ann_hex,sizeof ann_hex,"%s",line+9);
    else if(!strncmp(line,"peer\t",5)){
      char *sv=0,*f[7]; int nf=0; char *t;
      for(t=strtok_r(line,"\t",&sv);t&&nf<7;t=strtok_r(0,"\t",&sv))
        f[nf++]=t;
      if(nf<6||npeers>=FS_PEER_MAX){ free(raw); return -1; }
      memset(&peers[npeers],0,sizeof peers[0]);
      snprintf(peers[npeers].key.owner_id,IPIN_ID_LEN+1,"%s",f[1]);
      peers[npeers].key.epoch=strtoull(f[2],0,10);
      if(!peers[npeers].key.epoch
         ||!fs_unhex(f[3],peers[npeers].key.pub,32)){
        free(raw); return -1; }
      peers[npeers].key.not_before=strtoull(f[4],0,10);
      peers[npeers].key.not_after=strtoull(f[5],0,10);
      if(nf>=7) snprintf(peers[npeers].announce_hex,
                         sizeof peers[0].announce_hex,"%s",f[6]);
      npeers++;
    }
    /* unknown lines ignored (forward compatibility) */
  }
  free(raw);
  if(strcmp(owner,ME.id)||!epoch||na<=nb
     ||!fs_unhex(seed_hex,seed,32)||!fs_unhex(pub_hex,pub,32))
    return -1;
  { ipin_fs_session ns;
    if(!ipin_fs_session_init(&ME,epoch,seed,nb,na,&ns)
       ||memcmp(ns.pub,pub,32)){ memset(seed,0,32); return -1; }
    if(ann_hex[0]){ /* stored announce must match this session */
      unsigned char ann[512]; ipin_fs_peer_key pk;
      size_t an=strlen(ann_hex)/2;
      if(an>sizeof ann||!fs_unhex(ann_hex,ann,an)
         ||!ipin_unpack_session_key(ann,an,ME.id,nb+1,epoch-1,&pk)
         ||pk.epoch!=epoch||memcmp(pk.pub,pub,32)){
        ipin_fs_session_wipe(&ns); memset(seed,0,32); return -1; } }
    if(FS_LOADED&&epoch<FS_SESSION.epoch){ /* file went backwards */
      ipin_fs_session_wipe(&ns); memset(seed,0,32); return -1; }
    if(FS_LOADED) ipin_fs_session_wipe(&FS_SESSION);
    FS_SESSION=ns; memcpy(FS_SEED,seed,32); memset(seed,0,32);
    FS_CREATED=created; FS_ROTATE_AT=rotate_at;
    memcpy(FS_PEERS,peers,sizeof peers[0]*(size_t)npeers);
    FS_NPEERS=npeers; FS_LOADED=1;
  }
  return 1;
}
static int fs_due_locked(void){
  long rot=fs_rotate_sec(); unsigned long long now,deadline;
  if(rot<=0||!FS_LOADED) return 0;
  now=(unsigned long long)time(0);
  deadline=FS_CREATED+(unsigned long long)rot;
  if(FS_ROTATE_AT&&FS_ROTATE_AT<deadline) deadline=FS_ROTATE_AT;
  return now>=deadline;
}
/* load or create, rotating first if due. 1=ok 0=fail closed */
static int fs_ensure(void){
  int lfd,rc,ok=1;
  pthread_mutex_lock(&FS_LOCK);
  lfd=fs_flock();
  rc=fs_load_locked();
  if(rc<0){
    printf("fs: fs.state corrupt/oversized/owner mismatch: "
           "refusing (epoch rollback risk), file untouched\n");
    fflush(stdout); ok=0;
  } else if(rc==0){
    FS_NPEERS=0; FS_LOADED=0;
    if(!fs_install_locked(1)) ok=0;
  } else if(fs_due_locked()){
    if(!fs_install_locked(FS_SESSION.epoch+1)) ok=0;
  }
  if(lfd>=0) close(lfd);
  pthread_mutex_unlock(&FS_LOCK);
  return ok;
}
/* periodic check; reloads first so a CLI fs-rotate in another
   process is adopted, never clobbered back. 1=rotated 0=not due
   -1=error (state corrupt/deleted: fail closed, keep old session) */
static int fs_maybe_rotate(void){
  int lfd,rc,r=0;
  pthread_mutex_lock(&FS_LOCK);
  lfd=fs_flock();
  rc=fs_load_locked();
  if(rc!=1) r=-1;
  else if(fs_due_locked())
    r=fs_install_locked(FS_SESSION.epoch+1)?1:-1;
  if(lfd>=0) close(lfd);
  pthread_mutex_unlock(&FS_LOCK);
  if(r<0){ printf("fs: rotation check failed (fs.state "
                  "corrupt/deleted), keeping current epoch\n");
           fflush(stdout); }
  return r;
}
static int fs_force_rotate(void){
  int lfd,rc,ok;
  pthread_mutex_lock(&FS_LOCK);
  lfd=fs_flock();
  rc=fs_load_locked();
  ok=(rc==1)&&fs_install_locked(FS_SESSION.epoch+1);
  if(lfd>=0) close(lfd);
  pthread_mutex_unlock(&FS_LOCK);
  return ok;
}
/* verify + persist a peer type-32 announce. expected may be NULL
   (owner taken from the verified frame sender).
   1=ok (incl. idempotent same epoch+pub), 0=rollback/conflict,
   -1=invalid/expired/wrong owner, -2=peer table full, -3=state */
static int fs_import_announce(const unsigned char *frame,size_t n,
                              const char *expected,
                              ipin_fs_peer_key *out){
  char sender[IPIN_ID_LEN+1]; ipin_fs_peer_key pk;
  memset(&pk,0,sizeof pk);
  if(out) memset(out,0,sizeof *out); /* never an uninitialised pk */
  int lfd,i,rc,r;
  if(n<IPIN_FRAME_HEAD||memcmp(frame,"IPIN",4)) return -1;
  memcpy(sender,frame+6,IPIN_ID_LEN); sender[IPIN_ID_LEN]=0;
  if(expected&&strcmp(expected,sender)) return -1;
  if(!ipin_unpack_session_key(frame,n,sender,
        (unsigned long long)time(0),0,&pk)) return -1;
  if(out) *out=pk;
  if(!strcmp(sender,ME.id)) return 1; /* own announce: no peer row */
  pthread_mutex_lock(&FS_LOCK);
  lfd=fs_flock();
  rc=fs_load_locked();
  if(rc!=1){ r=-3; goto done; }
  for(i=0;i<FS_NPEERS;i++)
    if(!strcmp(FS_PEERS[i].key.owner_id,sender)) break;
  if(i<FS_NPEERS){
    if(pk.epoch<FS_PEERS[i].key.epoch
       ||(pk.epoch==FS_PEERS[i].key.epoch
          &&memcmp(pk.pub,FS_PEERS[i].key.pub,32))){ r=0; goto done; }
    if(pk.epoch==FS_PEERS[i].key.epoch){ r=1; goto done; }
  } else {
    if(FS_NPEERS>=FS_PEER_MAX){ r=-2; goto done; }
    i=FS_NPEERS++;
  }
  FS_PEERS[i].key=pk;
  if(n*2<sizeof FS_PEERS[i].announce_hex)
    fs_hex(frame,n,FS_PEERS[i].announce_hex);
  else FS_PEERS[i].announce_hex[0]=0;
  r=fs_save_locked()?1:-3;
done:
  if(lfd>=0) close(lfd);
  pthread_mutex_unlock(&FS_LOCK);
  return r;
}
static int fs_peer_for(const char *owner,ipin_fs_peer_key *out){
  int i,found=0;
  if(out) memset(out,0,sizeof *out);
  pthread_mutex_lock(&FS_LOCK);
  for(i=0;i<FS_NPEERS;i++)
    if(!strcmp(FS_PEERS[i].key.owner_id,owner)){
      { if(out) *out=FS_PEERS[i].key; found=1; break; } }
  pthread_mutex_unlock(&FS_LOCK);
  return found;
}
/* announce hex for own id or a cached peer. 1=ok */
static int fs_announce_hex_for(const char *owner,char *out,size_t cap,
                               unsigned long long *epoch){
  int i,ok=0;
  pthread_mutex_lock(&FS_LOCK);
  if(FS_LOADED&&!strcmp(owner,ME.id)){
    unsigned char ann[512]; size_t an=
      fs_announce_frame_locked(ann,sizeof ann);
    if(an&&2*an+1<=cap){ fs_hex(ann,an,out);
      { if(epoch) *epoch=FS_SESSION.epoch; ok=1; } }
  } else for(i=0;i<FS_NPEERS;i++)
    if(!strcmp(FS_PEERS[i].key.owner_id,owner)
       &&FS_PEERS[i].announce_hex[0]
       &&strlen(FS_PEERS[i].announce_hex)+1<=cap){
      snprintf(out,cap,"%s",FS_PEERS[i].announce_hex);
      { if(epoch) *epoch=FS_PEERS[i].key.epoch; ok=1; break; } }
  pthread_mutex_unlock(&FS_LOCK);
  return ok;
}
static void *fs_thread(void *arg){ /* HQ periodic rotation */
  (void)arg;
  for(;;){ sleep(1); fs_maybe_rotate(); }
  return 0;
}

static pthread_mutex_t STORE_LOCK=PTHREAD_MUTEX_INITIALIZER;
/* Cached per-entry class index for QUERY. Without it the class
   ranker re-classified every entry (50 keyword scans each) on
   every query: 21 req/s at 1600 entries in the 2026-12-26
   full-chain bench, all serialized under STORE_LOCK. Appends
   extend the index incrementally; delete/sync mark it dirty and
   the next query rebuilds once. Guarded by STORE_LOCK. */
static ipin_class_index CLASS_IX;
static int CLASS_IX_DIRTY=1;
static void *client_thread(void *arg);
static int HQ_PORT=4711;
static char BACKUP_ADDR[128]="";
static int HQ_STANDBY=0;
/* Per-shard table caps (2026-12-26 scale pass): every table below
   bounds ONE HQ/node process, never the network. All are
   compile-time configurable (-DIPIN_..._MAX=...); defaults are the
   previous hard-coded values, so a default build is unchanged.
   Ultra scale = more shards (mid/high federation), each with its
   own tables; raising one table only costs that process RAM
   (roughly: online ~136B, rqueue ~88B+frame, pending ~216B,
   reg-nonce ~144B, rate-sender ~128B, join ~216B, join-decided
   192B, punchep ~160B per slot) and linear-scan time. Safety
   semantics are unchanged at any size: replay/rate tables still
   fail closed when full, they never evict live entries. */
#ifndef IPIN_ONLINE_MAX
#define IPIN_ONLINE_MAX 256
#endif
#ifndef IPIN_RQUEUE_MAX
#define IPIN_RQUEUE_MAX 128
#endif
#ifndef IPIN_PENDING_MAX
#define IPIN_PENDING_MAX 128
#endif
#ifndef IPIN_REG_NONCE_MAX
#define IPIN_REG_NONCE_MAX 2048
#endif
#ifndef IPIN_RATE_SENDER_MAX
#define IPIN_RATE_SENDER_MAX 512
#endif
#ifndef IPIN_JOIN_MAX
#define IPIN_JOIN_MAX 512
#endif
#ifndef IPIN_JOIN_DECIDED_MAX
#define IPIN_JOIN_DECIDED_MAX 512
#endif
#ifndef IPIN_PUNCHEP_MAX
#define IPIN_PUNCHEP_MAX 256
#endif
#ifndef IPIN_DELIVER_MAX
#define IPIN_DELIVER_MAX 128
#endif
#ifndef IPIN_QUERY_HITS_MAX
#define IPIN_QUERY_HITS_MAX 50
#endif
#ifndef IPIN_LISTEN_BACKLOG
#define IPIN_LISTEN_BACKLOG 256
#endif
/* online nodes for relay */
static struct { char id[64]; char name[64]; int fd; }
  ONLINE[IPIN_ONLINE_MAX];
static int NONLINE=0;
/* queued relay frames for offline targets */
static struct { char target[64]; unsigned char *frame; size_t len; }
  RQUEUE[IPIN_RQUEUE_MAX];
/* pending capability calls: HQ routes CAP_RESULT only to the caller
   that opened call_id, only from the target node; execute calls are
   never queued for an offline target. */
static struct { char call_id[65]; char caller[64]; char target[64];
                int caller_fd; long expiry; } PENDING[IPIN_PENDING_MAX];
static int NPENDING=0;
static int cap_name_ok(const char *s){
  size_t i,n=strlen(s); if(!n||n>48) return 0;
  for(i=0;i<n;i++){ char c=s[i];
    if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='.'||c=='_'||c=='-'))
      return 0; }
  return 1;
}
static int cap_id_ok(const char *s){
  size_t i,n=strlen(s); if(n<8||n>64) return 0;
  for(i=0;i<n;i++){ char c=s[i];
    if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')
         ||c=='_'||c=='-')) return 0; }
  return 1;
}
static int cap_level3_allowed(const char *sender,const char *self_id){
  const char *e=getenv("IPIN_CAP_LEVEL3_IDS"); char buf[1024],*save=0,*t;
  if(self_id&&!strcmp(sender,self_id)) return 1;
  if(!e||!e[0]) return 0;
  snprintf(buf,sizeof buf,"%s",e);
  for(t=strtok_r(buf,",; \t",&save);t;t=strtok_r(0,",; \t",&save))
    if(!strcmp(t,sender)) return 1;
  return 0;
}
/* declared level for capability in caps ";act1:name=2,other=3", 0 none */
static int cap_declared_level(const char *caps,const char *cap){
  const char *a=strstr(caps,";act1:"); char buf[320],*save=0,*t;
  if(!a) return 0;
  snprintf(buf,sizeof buf,"%s",a+6);
  buf[strcspn(buf,";")]=0;
  for(t=strtok_r(buf,",",&save);t;t=strtok_r(0,",",&save)){
    char *eq=strchr(t,'=');
    if(eq){ *eq=0; if(!strcmp(t,cap))
      return (eq[1]>='1'&&eq[1]<='3'&&!eq[2])?eq[1]-'0':0; }
  }
  return 0;
}

/* Strict CAP_CALL confirm-field parse: payload is
   call_id\ntarget\ncapability\nconfirm\nargs and only field 4
   counts. A "\n2\n" substring in target/capability/args must never
   be mistaken for shared-pool mode 2 (join-gate bypass). */
static int cap_call_confirm_is(const char *payload,const char *want){
  const char *f=payload; int i;
  if(!payload||!want) return 0;
  for(i=0;i<3;i++){ f=strchr(f,'\n'); if(!f||f==payload) return 0; f++; }
  { const char *e=strchr(f,'\n'); size_t n=e?(size_t)(e-f):strlen(f);
    return n==strlen(want)&&!strncmp(f,want,n); }
}

/* Split payload into at most maxf newline fields IN PLACE,
   preserving empty fields (strtok_r would skip an empty args
   field and shift a proof tail into its place). Returns count,
   or -1 when there are more than maxf fields (truncation of
   meaning is refused, never silently dropped). */
static int id_in_env_list(const char *env,const char *id);
static int join_approver_ok(const char *sender);
static int split_lines(char *payload,char **f,int maxf){
  int nf=0; char *p=payload;
  if(!payload||maxf<1) return -1;
  for(;;){
    char *nl;
    if(nf>=maxf) return -1;
    f[nf++]=p;
    nl=strchr(p,'\n');
    if(!nl) break;
    *nl=0; p=nl+1;
  }
  return nf;
}
static int parse_long_strict(const char *s,long *out){
  char *end=0; long v;
  if(!s||!s[0]) return 0;
  v=strtol(s,&end,10);
  if(!end||*end) return 0;
  *out=v; return 1;
}
static int nonce_hex_ok(const char *s){
  size_t i,n=strlen(s);
  if(n<16||n>64||(n&1)) return 0;
  for(i=0;i<n;i++){ char c=s[i];
    if(!((c>='0'&&c<='9')||(c>='a'&&c<='f'))) return 0; }
  return 1;
}
/* SYNC authorization: only the owner / configured primary HQ may
   replace this HQ's store. Any approved node could previously
   wipe/overwrite it with a signed snapshot (or an empty one). */
static int sync_sender_authorized(const char *sender){
  /* CAP_OWNER_IDS (cap-proof signers) deliberately excluded:
     authorizing a capability proof is not authorizing a whole
     store replacement. */
  return !strcmp(sender,ME.id)
    || id_in_env_list("IPIN_SYNC_IDS",sender)
    || id_in_env_list("IPIN_PRIMARY_HQ_IDS",sender)
    || id_in_env_list("IPIN_JOIN_OWNER_IDS",sender);
}
/* Join-gate exemption for shared-pool calls, merged stricter
   semantics (Codex-1 + H3 proof): confirm=2 is caller-asserted
   and by itself never exempts an unapproved sender. Exemption
   requires a proof tail whose signature verifies for this exact
   call and whose signer is owner/HQ/pool-authorized; the node
   still re-decides pool membership / owner proof finally. */
static int cap_call_pool_proof_ok(const char *payload,
                                  const char *sender){
  char buf[2048],signer[64]; char *f[6]; int nf; long pexp=0;
  if(!payload||strlen(payload)>=sizeof buf
     ||!cap_call_confirm_is(payload,"2")) return 0;
  snprintf(buf,sizeof buf,"%s",payload);
  nf=split_lines(buf,f,6);
  if(nf!=6||strcmp(f[3],"2")) return 0;
  if(!ipin_cap_proof_verify(f[5],2,f[0],f[1],f[2],sender,f[4],
                            time(0),signer,&pexp)) return 0;
  if(pexp<=time(0)||pexp>time(0)+3600) return 0;
  return join_approver_ok(signer)
    || id_in_env_list("IPIN_CAP_POOL_IDS",signer)
    || id_in_env_list("IPIN_PRIMARY_HQ_IDS",signer);
}
/* REGISTER freshness nonces, persisted so a restart inside the
   ts window does not reopen replay. Touched under STORE_LOCK. */
static struct { char id[64]; char nonce[65]; long ts; }
  REG_NONCES[IPIN_REG_NONCE_MAX];
static int NREG_NONCES=0,REG_NONCES_LOADED=0;
static void reg_nonces_load(long now){
  char p[600],line[256]; FILE *f;
  if(REG_NONCES_LOADED) return;
  REG_NONCES_LOADED=1;
  path_of(p,sizeof p,"register-nonces.state");
  f=fopen(p,"r"); if(!f) return;
  while(fgets(line,sizeof line,f)&&NREG_NONCES<IPIN_REG_NONCE_MAX){
    char id[64],nonce[65]; long ts=0;
    if(sscanf(line,"%63s %64s %ld",id,nonce,&ts)==3
       &&now-ts<=600&&ts-now<=600){
      snprintf(REG_NONCES[NREG_NONCES].id,64,"%s",id);
      snprintf(REG_NONCES[NREG_NONCES].nonce,65,"%s",nonce);
      REG_NONCES[NREG_NONCES].ts=ts; NREG_NONCES++;
    }
  }
  fclose(f);
}
/* 1 = fresh (recorded+persisted), 0 = replay/stale/full */
static int reg_nonce_fresh(const char *sender,const char *nonce,long ts){
  long now=time(0); int i,w=0; char p[600]; FILE *f;
  if(ts<=0||labs(now-ts)>300) return 0;
  reg_nonces_load(now);
  for(i=0;i<NREG_NONCES;i++)
    if(now-REG_NONCES[i].ts<=600) REG_NONCES[w++]=REG_NONCES[i];
  NREG_NONCES=w;
  for(i=0;i<NREG_NONCES;i++)
    if(!strcmp(REG_NONCES[i].id,sender)
       &&!strcmp(REG_NONCES[i].nonce,nonce)) return 0;
  if(NREG_NONCES>=IPIN_REG_NONCE_MAX) return 0; /* fail closed, never evict live */
  snprintf(REG_NONCES[NREG_NONCES].id,64,"%s",sender);
  snprintf(REG_NONCES[NREG_NONCES].nonce,65,"%s",nonce);
  REG_NONCES[NREG_NONCES].ts=ts; NREG_NONCES++;
  path_of(p,sizeof p,"register-nonces.state");
  f=fopen(p,"a");
  if(!f) return 0;
  fprintf(f,"%s %s %ld\n",sender,nonce,ts);
  if(fclose(f)!=0) return 0;
  chmod(p,0600);
  return 1;
}
static int online_fd_of(const char *id){
  int i; for(i=0;i<NONLINE;i++)
    if(!strcmp(ONLINE[i].id,id)) return ONLINE[i].fd;
  return -1;
}

/* ---- REGISTER/REPORT flood limits (HQ, fixed 60s windows) ----
   Per-sender + global REGISTER caps stop pending-join/store fill;
   per-sender REPORT frame+entry caps stop entry flooding while
   staying far above normal node/gateway traffic (gateway bursts
   ~50 writes/min). REPORT also has GLOBAL frame+entry caps
   (Codex review round 3): per-sender caps alone let many
   identities multiply the entry flood past what the store can
   absorb, so the aggregate is bounded too (defaults 10x the
   per-sender caps). Env overrides exist for tests/ops; values
   <=0 keep defaults so limits cannot be switched off by
   accident. All state is touched only under STORE_LOCK. */
/* SAFETY limits (anti-abuse), runtime-configurable by the operator
   via IPIN_RATE_* env (rate_init below) but never raised by peers:
   per-sender + global fixed-window caps. A bigger shard raises
   the GLOBAL values (and IPIN_RATE_SENDER_MAX) in step with its
   node count; per-sender values stay small at any scale. */
static long RATE_REG_PER_MIN=30,RATE_GLOBAL_REG_PER_MIN=300;
static long RATE_REPORT_PER_MIN=600,RATE_REPORT_ENTRIES_PER_MIN=2000;
static long RATE_GLOBAL_REPORT_PER_MIN=6000;
static long RATE_GLOBAL_REPORT_ENTRIES_PER_MIN=20000;
static long RATE_MUTATION_PER_MIN=600;
static struct { char id[64]; long win; int reg,rep,entries;
                ipin_store_rate mut; }
  RATE_SENDERS[IPIN_RATE_SENDER_MAX];
static int NRATE_SENDERS=0;
static long RATE_GLOBAL_WIN=0; static int RATE_GLOBAL_REG=0;
static long RATE_GLOBAL_REP_WIN=0;
static long RATE_GLOBAL_REP=0,RATE_GLOBAL_REP_ENTRIES=0;
static void rate_env(const char *name,long *dst){
  const char *e=getenv(name); long v=e?atol(e):0; if(v>0) *dst=v;
}
static void rate_init(void){
  rate_env("IPIN_RATE_REGISTER_PER_MIN",&RATE_REG_PER_MIN);
  rate_env("IPIN_RATE_GLOBAL_REGISTER_PER_MIN",&RATE_GLOBAL_REG_PER_MIN);
  rate_env("IPIN_RATE_REPORT_PER_MIN",&RATE_REPORT_PER_MIN);
  rate_env("IPIN_RATE_REPORT_ENTRIES_PER_MIN",
           &RATE_REPORT_ENTRIES_PER_MIN);
  rate_env("IPIN_RATE_GLOBAL_REPORT_PER_MIN",
           &RATE_GLOBAL_REPORT_PER_MIN);
  rate_env("IPIN_RATE_GLOBAL_REPORT_ENTRIES_PER_MIN",
           &RATE_GLOBAL_REPORT_ENTRIES_PER_MIN);
  rate_env("IPIN_RATE_MUTATION_PER_MIN",&RATE_MUTATION_PER_MIN);
}
static int rate_sender_slot(const char *id,long now){
  int i,oldest=0;
  for(i=0;i<NRATE_SENDERS;i++){
    if(!strcmp(RATE_SENDERS[i].id,id)){
      if(now-RATE_SENDERS[i].win>=60){
        RATE_SENDERS[i].win=now; RATE_SENDERS[i].reg=0;
        RATE_SENDERS[i].rep=0; RATE_SENDERS[i].entries=0; }
      return i; }
    if(RATE_SENDERS[i].win<RATE_SENDERS[oldest].win) oldest=i;
  }
  if(NRATE_SENDERS<IPIN_RATE_SENDER_MAX) i=NRATE_SENDERS++;
  else if(now-RATE_SENDERS[oldest].win>=60) i=oldest;
  else return -1; /* table full of live senders: fail closed */
  snprintf(RATE_SENDERS[i].id,64,"%s",id); RATE_SENDERS[i].win=now;
  RATE_SENDERS[i].reg=0; RATE_SENDERS[i].rep=0;
  RATE_SENDERS[i].entries=0;
  ipin_store_rate_init(&RATE_SENDERS[i].mut,
                       (int)RATE_MUTATION_PER_MIN,60);
  return i;
}
/* kind: 0=REGISTER, 1=REPORT (entries = entry lines in frame),
   2=other store/state mutation (core ipin_store_rate gate:
   heartbeat/status/delete/cap-declare/sync/join/session/switch/
   relay/cap-call -- these rewrote store or state unlimited).
   Counts only when allowed; a denied frame changes no store. */
static int rate_allow(const char *sender,int kind,int entries){
  long now=time(0); int i=rate_sender_slot(sender,now);
  if(i<0) return 0;
  if(kind==0){
    if(now-RATE_GLOBAL_WIN>=60){ RATE_GLOBAL_WIN=now; RATE_GLOBAL_REG=0; }
    if(RATE_SENDERS[i].reg>=RATE_REG_PER_MIN
       ||RATE_GLOBAL_REG>=RATE_GLOBAL_REG_PER_MIN) return 0;
    RATE_SENDERS[i].reg++; RATE_GLOBAL_REG++; return 1;
  }
  if(kind==2)
    return ipin_store_rate_allow(&RATE_SENDERS[i].mut,now,1);
  if(entries<0) entries=0;
  if(now-RATE_GLOBAL_REP_WIN>=60){ RATE_GLOBAL_REP_WIN=now;
    RATE_GLOBAL_REP=0; RATE_GLOBAL_REP_ENTRIES=0; }
  if(RATE_SENDERS[i].rep>=RATE_REPORT_PER_MIN
     ||RATE_SENDERS[i].entries+entries>RATE_REPORT_ENTRIES_PER_MIN
     ||RATE_GLOBAL_REP>=RATE_GLOBAL_REPORT_PER_MIN
     ||RATE_GLOBAL_REP_ENTRIES+entries
         >RATE_GLOBAL_REPORT_ENTRIES_PER_MIN)
    return 0;
  RATE_SENDERS[i].rep++; RATE_SENDERS[i].entries+=entries;
  RATE_GLOBAL_REP++; RATE_GLOBAL_REP_ENTRIES+=entries; return 1;
}
static int report_entry_lines(const char *payload){
  int n=0; const char *line=payload;
  while(line&&*line){ const char *e=strchr(line,'\n');
    const char *tab=strchr(line,'\t');
    if(tab&&(!e||tab<e)&&strncmp(line,"@eid ",5)) n++;
    line=e?e+1:0; }
  return n;
}

/* ---- layered join approval (owner decision 2026-12-26) ----
   Node->mid and mid->high joins need approval; node->high direct
   is allowed once approved and marked index=none (no mid index).
   Mid/high are deployment roles of this same program (--role).
   Unapproved strangers are level 1: no level-2 private read.
   Shared-pool calls (CAP_CALL confirm=2) are NOT a join-gate
   exemption by themselves: confirm is caller-asserted. Only a
   verified owner/HQ/pool proof exempts an unapproved sender,
   and HQ+node core still re-check pool eligibility/allowlist.
   Approvals are approver-signed type-31 frames, replay-guarded,
   persisted in join.state. Existing store nodes at first start
   after upgrade are grandfathered; owner may pre-approve an id. */
static int HQ_ROLE=IPIN_ROLE_MID;
static struct { char id[64]; char from[8]; char to[8]; char name[64];
                char join_id[65]; int approved; } JOINS[IPIN_JOIN_MAX];
static int NJOINS=0;
static char JOIN_DECIDED[IPIN_JOIN_DECIDED_MAX][192];
static int NJOIN_DECIDED=0;
static int id_in_env_list(const char *env,const char *id){
  const char *e=getenv(env); char buf[2048],*save=0,*t;
  if(!e||!e[0]) return 0;
  snprintf(buf,sizeof buf,"%s",e);
  for(t=strtok_r(buf,",; \t",&save);t;t=strtok_r(0,",; \t",&save))
    if(!strcmp(t,id)) return 1;
  return 0;
}
static int join_approver_ok(const char *sender){
  return !strcmp(sender,ME.id)
    || id_in_env_list("IPIN_JOIN_OWNER_IDS",sender)
    || id_in_env_list("IPIN_CAP_OWNER_IDS",sender);
}
static int join_find(const char *id){
  int i; for(i=0;i<NJOINS;i++) if(!strcmp(JOINS[i].id,id)) return i;
  return -1;
}
static int join_is_approved(const char *id){
  int i;
  if(!strcmp(id,ME.id)) return 1;
  if(id_in_env_list("IPIN_JOIN_APPROVED_IDS",id)) return 1;
  i=join_find(id);
  return i>=0&&JOINS[i].approved;
}
/* 1=join.state durably replaced, 0=write/flush/sync/rename
   failed (old file kept, failure logged). Callers with a client
   waiting must reply err on 0, never pending/ok: an approval or
   replay key that only exists in RAM is lost on restart. */
static int join_save(void){
  char p[600],tmp[640]; FILE *f; int i,bad=0,err=0,created=0;
  path_of(p,sizeof p,"join.state");
  f=open_tmp_excl(p,tmp,sizeof tmp); created=f!=0;
  if(!f){ if(!bad) err=errno; bad=1; }
  if(!bad){
    for(i=0;i<NJOINS&&!bad;i++)
      if(fprintf(f,"%s\t%s\t%s\t%s\t%s\t%s\n",JOINS[i].id,JOINS[i].from,
              JOINS[i].to,JOINS[i].join_id,
              JOINS[i].approved?"approved":"pending",JOINS[i].name)<0)
        bad=1;
    for(i=0;i<NJOIN_DECIDED&&!bad;i++)
      if(fprintf(f,"-\t-\t-\t%s\tdecided\t-\n",JOIN_DECIDED[i])<0)
        bad=1;
    if(!bad&&fflush(f)!=0) bad=1;
    if(!bad&&!fsync_file(f)) bad=1;
    if(bad) err=errno;
    if(fclose(f)!=0&&!bad){ bad=1; err=errno; }
  }
  if(!bad&&!rename_replace(tmp,p)){ bad=1; err=errno; }
  if(bad){
    if(created) remove(tmp); /* never remove a foreign tmp path */
    printf("join_save: join.state write failed errno=%d "
           "(old file kept, in-memory state not durable)\n",err);
    fflush(stdout);
    return 0;
  }
  return 1;
}
static void join_load(void){
  char p[600],line[512]; FILE *f; int i,dropped=0;
  path_of(p,sizeof p,"join.state"); f=fopen(p,"r");
  if(f){ while(fgets(line,sizeof line,f)){
      char id[64],from[8],to[8],jid[65],st[16],name[64];
      line[strcspn(line,"\n")]=0;
      if(sscanf(line,"%63[^\t]\t%7[^\t]\t%7[^\t]\t%64[^\t]\t%15[^\t]\t%63[^\n]",
                id,from,to,jid,st,name)<5) continue;
      if(!strcmp(st,"decided")){
        if(NJOIN_DECIDED<IPIN_JOIN_DECIDED_MAX)
          snprintf(JOIN_DECIDED[NJOIN_DECIDED++],192,"%s",jid);
        else dropped++;
      } else if(join_find(id)>=0){
      } else if(NJOINS<IPIN_JOIN_MAX){
        snprintf(JOINS[NJOINS].id,64,"%s",id);
        snprintf(JOINS[NJOINS].from,8,"%s",from);
        snprintf(JOINS[NJOINS].to,8,"%s",to);
        snprintf(JOINS[NJOINS].join_id,65,"%s",jid);
        snprintf(JOINS[NJOINS].name,64,"%s",name);
        JOINS[NJOINS].approved=!strcmp(st,"approved"); NJOINS++;
      }
    } fclose(f); }
  if(dropped) printf("join.state: %d rows over 512 cap dropped "
                     "(join table full)\n",dropped);
  /* migration: nodes already in the store before this feature are
     grandfathered once; new strangers start pending */
  for(i=0;i<STORE.nnodes;i++)
    if(join_find(STORE.nodes[i].id)<0&&NJOINS<IPIN_JOIN_MAX){
      snprintf(JOINS[NJOINS].id,64,"%s",STORE.nodes[i].id);
      snprintf(JOINS[NJOINS].from,8,"node");
      snprintf(JOINS[NJOINS].to,8,"%s",ipin_join_role_name(HQ_ROLE));
      snprintf(JOINS[NJOINS].join_id,65,"grandfathered");
      snprintf(JOINS[NJOINS].name,64,"%s",STORE.nodes[i].name);
      JOINS[NJOINS].approved=1; NJOINS++;
    }
  if(!join_save())
    printf("join_load: join.state not persisted at startup "
           "(see join_save log); approvals are RAM-only\n");
}
/* replay key is composite join_id+subject+from+to+decision:
   replaying an old approve is refused, but a later revoke of the
   same join (different decision) is not blocked by it */
static int join_decided_has(const char *key){
  int i; for(i=0;i<NJOIN_DECIDED;i++)
    if(!strcmp(JOIN_DECIDED[i],key)) return 1;
  return 0;
}
/* Re-approval after removal (seed-rotation rollback): the subject
   row holds the revoke/reject decision's join_id, and that removal
   is in the decided log. A FRESH owner-signed approve with a NEW
   join_id is then a deliberate re-approval, not a replay -- the
   composite decided key still refuses replaying the old approve
   itself. A merely pending request (no removal decided) keeps the
   strict approve-must-match-request rule. */
/* any decided revoke/reject for this subject, ever (decided keys
   are jid|subject|from|to|decision): distinguishes "record was
   removed by owner cleanup" from a pre-approved identity that
   simply has not registered yet (legacy report path kept) */
static int join_removed_ever(const char *subject){
  int i; size_t sl=strlen(subject);
  for(i=0;i<NJOIN_DECIDED;i++){
    const char *k=JOIN_DECIDED[i],*bar=strchr(k,'|');
    size_t kl=strlen(k);
    if(!bar||strncmp(bar+1,subject,sl)||bar[1+sl]!='|') continue;
    if((kl>=7&&!strcmp(k+kl-7,"|revoke"))
       ||(kl>=7&&!strcmp(k+kl-7,"|reject"))) return 1;
  }
  return 0;
}
static int join_was_removed(int ji,const char *subject,
                            const char *from,const char *to){
  char key[192];
  if(ji<0||JOINS[ji].approved||!JOINS[ji].join_id[0]) return 0;
  snprintf(key,sizeof key,"%s|%s|%s|%s|revoke",
           JOINS[ji].join_id,subject,JOINS[ji].from,JOINS[ji].to);
  if(join_decided_has(key)) return 1;
  snprintf(key,sizeof key,"%s|%s|%s|%s|reject",
           JOINS[ji].join_id,subject,JOINS[ji].from,JOINS[ji].to);
  if(join_decided_has(key)) return 1;
  if(from&&to){
    snprintf(key,sizeof key,"%s|%s|%s|%s|revoke",
             JOINS[ji].join_id,subject,from,to);
    if(join_decided_has(key)) return 1;
    snprintf(key,sizeof key,"%s|%s|%s|%s|reject",
             JOINS[ji].join_id,subject,from,to);
    if(join_decided_has(key)) return 1;
  }
  return 0;
}
static const char *join_index_mark(const char *id){
  int i=join_find(id);
  if(HQ_ROLE==IPIN_ROLE_HIGH&&i>=0&&!strcmp(JOINS[i].from,"node"))
    return "none"; /* direct node->high: no mid index, honest */
  return "mid";
}

static int NRQUEUE=0;
/* punch rendezvous endpoints (observed addr). Entries expire after
   PUNCH_TTL_SEC without a fresh PUNCH_REG: a node that punched in an
   earlier run leaves a dead NAT port behind, and handing that stale
   addr to the next early starter breaks the punch (2026-12-26 bug).
   Active punchers re-register every loop (~300ms), so 30s is ample.
   Override with IPIN_PUNCH_TTL_SEC (tests / ops). */
static struct { char name[64]; char id[64]; struct sockaddr_in addr;
                long last; } PUNCHEP[IPIN_PUNCHEP_MAX];
static int NPUNCHEP=0;
static long PUNCH_TTL_SEC=30;

/* 1=route recorded (existing id updated or new slot taken),
   0=online table full and id not already routed: caller must
   reply err, never ok registered with no relay/cap route */
static int online_set(const char *id,const char *name,int fd){
  int i; for(i=0;i<NONLINE;i++) if(!strcmp(ONLINE[i].id,id)){
    snprintf(ONLINE[i].name,sizeof ONLINE[i].name,"%s",name); ONLINE[i].fd=fd; return 1; }
  if(NONLINE>=IPIN_ONLINE_MAX) return 0;
  snprintf(ONLINE[NONLINE].id,64,"%s",id);
  snprintf(ONLINE[NONLINE].name,64,"%s",name); ONLINE[NONLINE].fd=fd; NONLINE++;
  return 1;
}
static void online_del(int fd){
  int i; for(i=0;i<NONLINE;i++) if(ONLINE[i].fd==fd){
    ONLINE[i]=ONLINE[--NONLINE]; return; }
}
/* drop a revoked identity's relay/cap route at once: the socket may
   stay open, but nothing may be routed to it by name or id */
static void online_del_id(const char *id){
  int i; for(i=NONLINE-1;i>=0;i--) if(!strcmp(ONLINE[i].id,id))
    ONLINE[i]=ONLINE[--NONLINE];
}
/* push store snapshot to backup HQ (called without STORE_LOCK held) */
static void sync_to_backup(void){
  char *snap; size_t n; int fd;
  if(!BACKUP_ADDR[0]) return;
  snap=malloc(STORE_BUF_CAP); if(!snap) return;
  pthread_mutex_lock(&STORE_LOCK);
  n=ipin_store_serialize(&STORE,snap,STORE_BUF_CAP);
  pthread_mutex_unlock(&STORE_LOCK);
  /* SAFETY frame cap, not configurable: one SYNC frame stays under
     the 64KiB frame limit every receiver buffers. A shard whose
     snapshot outgrows it must shard smaller / sync incrementally
     (per-entry eid), never raise the frame cap for everyone. */
  if(!n||n>=STORE_BUF_CAP||n>60000){
    printf("sync skip snapshot=%zu bytes (>60000 frame cap)\n",n);
    fflush(stdout); free(snap); return; }
  fd=connect_to(BACKUP_ADDR);
  if(fd<0){ printf("sync to backup %s FAILED connect\n",BACKUP_ADDR); fflush(stdout);
    free(snap); return; }
  snap[n]=0;
  if(send_msg(fd,IPIN_MSG_SYNC,snap)){
    unsigned char *b=malloc(65536); size_t rn=recv_frame(fd,b,65536); ipin_frame fr;
    if(rn&&ipin_unpack(b,rn,&fr))
      printf("sync to backup %s: %.*s\n",BACKUP_ADDR,(int)fr.plen,fr.payload);
    free(b);
  }
  fflush(stdout); close(fd); free(snap);
}
/* discovery responder: UDP 4712 (fixed) and HQ_PORT+1 */
static void *discover_thread(void *arg){
  int port=(int)(long)arg,fd=udp_socket(),one=1; struct sockaddr_in a;
  struct ip_mreq mreq;
  if(fd<0) return 0;
  setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,(const char*)&one,sizeof one);
  memset(&a,0,sizeof a); a.sin_family=AF_INET;
  a.sin_addr.s_addr=INADDR_ANY; a.sin_port=htons((unsigned short)port);
  if(bind(fd,(struct sockaddr*)&a,sizeof a)<0){
    printf("discovery udp %d bind failed\n",port); fflush(stdout); close(fd); return 0; }
  memset(&mreq,0,sizeof mreq);
  inet_pton(AF_INET,"239.255.71.71",&mreq.imr_multiaddr);
  mreq.imr_interface.s_addr=INADDR_ANY;
  setsockopt(fd,IPPROTO_IP,IP_ADD_MEMBERSHIP,(const char*)&mreq,sizeof mreq);
  printf("discovery udp listening %d\n",port); fflush(stdout);
  for(;;){
    unsigned char *buf=malloc(65536); ipin_frame fr; struct sockaddr_in src;
    if(udp_recv_frame(fd,60000,buf,65536,&fr,&src)&&fr.type==IPIN_MSG_DISCOVER){
      char payload[128],sa[80]; addr_str(&src,sa,sizeof sa);
      snprintf(payload,sizeof payload,"hq %d %s %s",HQ_PORT,MY_NAME[0]?MY_NAME:"hq",HQ_STANDBY?"standby":"primary");
      udp_send_frame(fd,&src,IPIN_MSG_RESULT,payload);
      printf("discovery reply to %s (%s)\n",sa,fr.sender); fflush(stdout);
    }
    free(buf);
  }
  return 0;
}
/* punch rendezvous: UDP HQ_PORT+2, records observed addr per name */
static void *punch_thread(void *arg){
  int port=HQ_PORT+2,fd=udp_socket(),one=1; struct sockaddr_in a;
  (void)arg;
  if(fd<0) return 0;
  setsockopt(fd,SOL_SOCKET,SO_REUSEADDR,(const char*)&one,sizeof one);
  memset(&a,0,sizeof a); a.sin_family=AF_INET;
  a.sin_addr.s_addr=INADDR_ANY; a.sin_port=htons((unsigned short)port);
  if(bind(fd,(struct sockaddr*)&a,sizeof a)<0){
    printf("punch udp %d bind failed\n",port); fflush(stdout); close(fd); return 0; }
  printf("punch rendezvous udp listening %d\n",port); fflush(stdout);
  for(;;){
    unsigned char *buf=malloc(65536); ipin_frame fr; struct sockaddr_in src;
    if(udp_recv_frame(fd,60000,buf,65536,&fr,&src)){
      char payload[256],sa[80]; size_t pl;
      pl=fr.plen<sizeof payload-1?fr.plen:sizeof payload-1;
      memcpy(payload,fr.payload,pl); payload[pl]=0;
      payload[strcspn(payload,"\n")]=0;
      addr_str(&src,sa,sizeof sa);
      pthread_mutex_lock(&STORE_LOCK);
      if(fr.type==IPIN_MSG_PUNCH_REG){
        int i,found=-1; long now=time(0);
        /* purge expired entries so stale addrs never answer a query
           and dead names cannot fill the table */
        for(i=NPUNCHEP-1;i>=0;i--)
          if(now-PUNCHEP[i].last>PUNCH_TTL_SEC&&strcmp(PUNCHEP[i].name,payload)){
            printf("punch expire %s age=%lds\n",PUNCHEP[i].name,
                   now-PUNCHEP[i].last); fflush(stdout);
            PUNCHEP[i]=PUNCHEP[--NPUNCHEP]; }
        for(i=0;i<NPUNCHEP;i++) if(!strcmp(PUNCHEP[i].name,payload)) found=i;
        if(found<0&&NPUNCHEP<IPIN_PUNCHEP_MAX) found=NPUNCHEP++;
        if(found<0){ /* table full of live entries: evict the oldest */
          found=0;
          for(i=1;i<NPUNCHEP;i++)
            if(PUNCHEP[i].last<PUNCHEP[found].last) found=i;
          printf("punch evict %s (table full)\n",PUNCHEP[found].name);
          fflush(stdout); }
        { int changed=strcmp(PUNCHEP[found].name,payload)||
            PUNCHEP[found].addr.sin_addr.s_addr!=src.sin_addr.s_addr||
            PUNCHEP[found].addr.sin_port!=src.sin_port;
          snprintf(PUNCHEP[found].name,64,"%s",payload);
          snprintf(PUNCHEP[found].id,64,"%s",fr.sender);
          PUNCHEP[found].addr=src; PUNCHEP[found].last=now;
          /* log only on addr change: active punchers re-register
             every ~300ms and two nodes alternating used to spam */
          if(changed){ printf("punch reg %s observed=%s\n",payload,sa);
            fflush(stdout); } }
        { char out[128]; snprintf(out,sizeof out,"observed %s",sa);
          pthread_mutex_unlock(&STORE_LOCK);
          udp_send_frame(fd,&src,IPIN_MSG_RESULT,out); }
      } else if(fr.type==IPIN_MSG_PUNCH_QUERY){
        int i; char out[256]="none"; long now=time(0);
        for(i=0;i<NPUNCHEP;i++) if(!strcmp(PUNCHEP[i].name,payload)){
          if(now-PUNCHEP[i].last>PUNCH_TTL_SEC){
            printf("punch expire %s age=%lds (on query)\n",PUNCHEP[i].name,
                   now-PUNCHEP[i].last); fflush(stdout);
            PUNCHEP[i]=PUNCHEP[--NPUNCHEP];
          } else {
            char pa[80]; addr_str(&PUNCHEP[i].addr,pa,sizeof pa);
            /* trailing age lets the client log how fresh the addr is;
               older clients parse only the first two fields */
            snprintf(out,sizeof out,"peer %s %s %ld",pa,PUNCHEP[i].id,
                     now-PUNCHEP[i].last); }
          break; }
        pthread_mutex_unlock(&STORE_LOCK);
        udp_send_frame(fd,&src,IPIN_MSG_RESULT,out);
      } else pthread_mutex_unlock(&STORE_LOCK);
    }
    free(buf);
  }
  return 0;
}
static int cmd_hq(int port,const char *backup){
  int ls,one=1; struct sockaddr_in a;
  home_init();
  if(!load_identity()){ cmd_init("hq"); load_identity(); }
  { const char *e=getenv("IPIN_HQ_HEARTBEAT_SAVE_SEC");
    if(e&&e[0]) HEARTBEAT_SAVE_SEC=atol(e); }
  { const char *e=getenv("IPIN_PUNCH_TTL_SEC");
    if(e&&e[0]&&atol(e)>0) PUNCH_TTL_SEC=atol(e); }
  rate_init();
  if(!store_load()) return 2; /* over-cap/corrupt store: fail closed */
  seen_load(); join_load();
  if(!fs_ensure()) return 2; /* corrupt fs.state: no epoch rollback */
  ls=socket(AF_INET,SOCK_STREAM,0);
  setsockopt(ls,SOL_SOCKET,SO_REUSEADDR,&one,sizeof one);
  memset(&a,0,sizeof a); a.sin_family=AF_INET;
  a.sin_addr.s_addr=INADDR_ANY; a.sin_port=htons(port);
  if(bind(ls,(struct sockaddr*)&a,sizeof a)<0||listen(ls,IPIN_LISTEN_BACKLOG)<0){
    perror("bind/listen"); return 1; }
  HQ_PORT=port;
  if(backup) snprintf(BACKUP_ADDR,sizeof BACKUP_ADDR,"%s",backup);
  printf("ipin hq %s role=%s listening %d nodes=%d entries=%d backup=%s\n",
         ME.id,ipin_join_role_name(HQ_ROLE),port,STORE.nnodes,STORE.nentries,BACKUP_ADDR[0]?BACKUP_ADDR:"-");
  fflush(stdout); write_pidfile();
  { pthread_t th;
    if(pthread_create(&th,0,discover_thread,(void*)(long)4712)==0) pthread_detach(th);
    if(port+1!=4712&&pthread_create(&th,0,discover_thread,(void*)(long)(port+1))==0) pthread_detach(th);
    if(pthread_create(&th,0,punch_thread,0)==0) pthread_detach(th);
    if(pthread_create(&th,0,fs_thread,0)==0) pthread_detach(th); }
  for(;;){
    int fd=accept(ls,0,0); pthread_t th;
    if(!guardian_check()) return 0; /* wipe tombstone */
    if(fd<0) continue;
    set_nodelay(fd);
    if(pthread_create(&th,0,client_thread,(void*)(long)fd)==0) pthread_detach(th);
    else close(fd);
  }
  return 0;
}
static void *client_thread(void *arg){
    int fd=(int)(long)arg; unsigned char *buf=malloc(65536); size_t n;
    while((n=recv_frame(fd,buf,65536))>0){
      int need_sync=0;
      ipin_frame fr; char *payload=malloc(65536); size_t pl;
      char *reply=malloc(16384); int have_reply=0; int reply_type=IPIN_MSG_RESULT; int cap_forward=0; char cap_call_id[65]="";
      /* queued relay frames to deliver after the register reply */
      unsigned char *deliver[IPIN_DELIVER_MAX];
      size_t deliver_len[IPIN_DELIVER_MAX]; int ndeliver=0;
      /* relay target socket (dup'ed under lock, sent after unlock) */
      int relay_fd=-1; char relay_target[128]="";
      /* Signature verify is the expensive part and touches no shared
         state: it used to run under STORE_LOCK, serializing every
         node's verify+reply-send+store-rewrite behind one mutex.
         Now the lock covers only the store mutation itself; reply
         signing/sending and relay forwarding happen after unlock. */
      if(!ipin_unpack(buf,n,&fr)){
        printf("REJECT forged/tampered frame\n"); fflush(stdout);
        free(payload); free(reply); goto done;
      }
      /* payload truncation is refused, never silently cut: a
         cut SYNC/CAP_CALL/REGISTER would act on different bytes
         than the signer signed. Text frame types also refuse an
         embedded NUL (everything after it would be invisible to
         the C-string parsers below). Binary-carrying types
         (relay/encrypted/session) are exempt. */
      /* SAFETY frame cap, not configurable: receivers buffer one
         64KiB frame; bigger content is split across frames/shards */
      if(fr.plen>65535
         ||(fr.type!=IPIN_MSG_RELAY&&fr.type!=IPIN_MSG_ENCRYPTED
            &&fr.type!=IPIN_MSG_ENCRYPTED2
            &&fr.type!=IPIN_MSG_ENCRYPTED3
            &&fr.type!=IPIN_MSG_SESSION_KEY
            &&fr.type!=IPIN_MSG_MESH_RELAY
            &&memchr(fr.payload,0,fr.plen))){
        printf("REJECT truncated/NUL payload type=%d plen=%zu from %s\n",
               fr.type,fr.plen,fr.sender); fflush(stdout);
        send_msg(fd,IPIN_MSG_RESULT,"err malformed payload");
        free(payload); free(reply); continue;
      }
      pl=fr.plen;
      memcpy(payload,fr.payload,pl); payload[pl]=0;
      reply[0]=0;
      pthread_mutex_lock(&STORE_LOCK);
      if((fr.type==IPIN_MSG_HEARTBEAT
           ||fr.type==IPIN_MSG_HEARTBEAT_STATUS
           ||fr.type==IPIN_MSG_DELETE||fr.type==IPIN_MSG_SYNC
           ||fr.type==IPIN_MSG_RELAY||fr.type==IPIN_MSG_CAP_DECLARE
           ||fr.type==IPIN_MSG_CAP_CALL||fr.type==IPIN_MSG_CAP_SWITCH
           ||fr.type==IPIN_MSG_JOIN_REQUEST
           ||fr.type==IPIN_MSG_JOIN_DECISION
           ||fr.type==IPIN_MSG_SESSION_KEY)
          &&!rate_allow(fr.sender,2,1)){
        if(fr.type==IPIN_MSG_CAP_CALL||fr.type==IPIN_MSG_CAP_SWITCH){
          char cid[65]="invalid"; char *nl=strchr(payload,'\n');
          if(nl&&nl-payload<65) snprintf(cid,sizeof cid,"%.*s",
                                         (int)(nl-payload),payload);
          snprintf(reply,16384,"%s\nerror\nrate limited",cid);
          reply_type=IPIN_MSG_CAP_RESULT;
        } else snprintf(reply,16384,
                        "err rate limited mutation retry later");
        have_reply=1;
        printf("rate DENY mutation type=%d %s\n",fr.type,fr.sender);
      } else if(fr.type==IPIN_MSG_REGISTER){
        char name[64]="",addr[64]="",caps[320]="";
        char *rf[5]; int rnf=split_lines(payload,rf,5);
        int reg_fresh=0,reg_bad=0;
        if(rnf<1||rnf==4||strlen(rf[0])>=sizeof name) reg_bad=1;
        else {
          snprintf(name,sizeof name,"%s",rf[0]);
          if(rnf>=2){
            if(strlen(rf[1])>=sizeof addr) reg_bad=1;
            else snprintf(addr,sizeof addr,"%s",rf[1]);
          }
          if(rnf>=3){
            if(strlen(rf[2])>=sizeof caps) reg_bad=1;
            else snprintf(caps,sizeof caps,"%s",rf[2]);
          }
        }
        if(!reg_bad&&rnf==5){
          long rts=0;
          if(!parse_long_strict(rf[3],&rts)||!nonce_hex_ok(rf[4])
             ||!reg_nonce_fresh(fr.sender,rf[4],rts)) reg_bad=2;
          else reg_fresh=1;
        }
        if(reg_bad){
          snprintf(reply,16384,"err register_%s code=REGISTER_%s",
                   reg_bad==2?"replay_or_stale":"malformed",
                   reg_bad==2?"REPLAY":"MALFORMED");
          have_reply=1;
          printf("register DENY %s from %s\n",
                 reg_bad==2?"replay/stale":"malformed",fr.sender);
        } else if(!reg_fresh&&online_fd_of(fr.sender)>=0
                  &&online_fd_of(fr.sender)!=fd){
          /* legacy REGISTER (no ts/nonce) is replayable forever:
             it must never steal an existing online route (relay /
             cap calls would go to the replaying connection) */
          snprintf(reply,16384,
                   "err register_legacy_route_held code=REGISTER_REPLAY");
          have_reply=1;
          printf("register DENY legacy replay, online route held %s %s\n",
                 name,fr.sender);
        } else if(!rate_allow(fr.sender,0,0)){
          snprintf(reply,16384,"err rate limited register retry later");
          have_reply=1;
          printf("rate DENY register %s\n",fr.sender);
        } else if(!join_is_approved(fr.sender)){
          int ji=join_find(fr.sender);
          if(ji<0&&NJOINS>=IPIN_JOIN_MAX){
            snprintf(reply,16384,"err join_table_full joins=%d/512 "
                     "code=JOIN_TABLE_FULL",NJOINS);
            have_reply=1;
            printf("register DENY join_table_full %s %s\n",
                   name,fr.sender);
          } else {
          if(ji<0){ ji=NJOINS++;
            snprintf(JOINS[ji].id,64,"%s",fr.sender);
            snprintf(JOINS[ji].from,8,"node");
            snprintf(JOINS[ji].to,8,"%s",ipin_join_role_name(HQ_ROLE));
            snprintf(JOINS[ji].join_id,65,"reg-%.40s",fr.sender+5);
            JOINS[ji].approved=0; }
          snprintf(JOINS[ji].name,64,"%s",name);
          if(!join_save()){
            snprintf(reply,16384,"err join_persist_failed "
                     "id=%s code=JOIN_PERSIST_FAILED",fr.sender);
            printf("register DENY join_persist_failed %s %s\n",
                   name,fr.sender);
          } else {
            printf("register pending approval %s %s role=%s\n",
                   name,fr.sender,ipin_join_role_name(HQ_ROLE));
            snprintf(reply,16384,"pending join approval node->%s id=%s",
                     ipin_join_role_name(HQ_ROLE),fr.sender);
          }
          have_reply=1;
          }
        } else {
        const ipin_node_rec *by_id=ipin_store_find_id(&STORE,fr.sender);
        const ipin_node_rec *by_name=name[0]
          ?ipin_store_find_name(&STORE,name):0;
        if(by_name&&strcmp(by_name->id,fr.sender)
           &&!join_is_approved(by_name->id)){
          /* Seed rotation cleanup: the name holder is no longer
             approved (owner revoked the old identity; a pre-fix HQ
             may have left its node record behind). The registrant
             here IS approved (join gate above), so the stale
             record is removed and the name freed -- entries stay
             attributed to the old id. A still-approved holder
             keeps NAME_CONFLICT below: no name hijack. */
          char stale[64]; snprintf(stale,sizeof stale,"%s",by_name->id);
          if(ipin_store_remove_node(&STORE,stale)==1){
            online_del_id(stale);
            printf("register cleanup stale node %s name=%s "
                   "(holder not approved, successor %s)\n",
                   stale,name,fr.sender); fflush(stdout);
            by_name=0;
            by_id=ipin_store_find_id(&STORE,fr.sender);
          }
        }
        if(by_name&&strcmp(by_name->id,fr.sender)){
          /* name held by another id: no online/save/sync/queue */
          snprintf(reply,16384,"err name_conflict name=%s "
                   "nodes=%d/%d entries=%d/%d code=NAME_CONFLICT",
                   name,STORE.nnodes,IPIN_MAX_NODES,
                   STORE.nentries,IPIN_MAX_ENTRIES);
          have_reply=1;
          printf("register DENY name_conflict %s %s\n",name,fr.sender);
        } else if(!by_id&&STORE.nnodes>=IPIN_MAX_NODES){
          snprintf(reply,16384,"err store_full nodes=%d/%d "
                   "entries=%d/%d code=STORE_FULL",
                   STORE.nnodes,IPIN_MAX_NODES,
                   STORE.nentries,IPIN_MAX_ENTRIES);
          have_reply=1;
          printf("register DENY store_full %s %s nodes=%d/%d\n",
                 name,fr.sender,STORE.nnodes,IPIN_MAX_NODES);
        } else if(online_fd_of(fr.sender)<0
                  &&NONLINE>=IPIN_ONLINE_MAX){
          /* no route slot: refuse BEFORE mutating the store, so
             the client retries instead of believing it is
             reachable. Re-registering an already-routed id
             still updates its fd above this cap. */
          snprintf(reply,16384,"err online_full online=%d/%d "
                   "code=ONLINE_FULL",NONLINE,IPIN_ONLINE_MAX);
          have_reply=1;
          printf("register DENY online_full %s %s online=%d/%d\n",
                 name,fr.sender,NONLINE,IPIN_ONLINE_MAX);
        } else if(ipin_store_register(&STORE,name,fr.sender,addr,caps,
                                      time(0))<0){
          snprintf(reply,16384,"err store_full nodes=%d/%d "
                   "entries=%d/%d code=STORE_FULL",
                   STORE.nnodes,IPIN_MAX_NODES,
                   STORE.nentries,IPIN_MAX_ENTRIES);
          have_reply=1;
          printf("register DENY register_failed %s %s\n",
                 name,fr.sender);
        } else if(!online_set(fr.sender,name,fd)){
          /* unreachable under STORE_LOCK after the pre-check;
             kept so a future caller change cannot false-ok */
          snprintf(reply,16384,"err online_full online=%d/%d "
                   "code=ONLINE_FULL",NONLINE,IPIN_ONLINE_MAX);
          have_reply=1;
          printf("register DENY online_full(late) %s %s\n",
                 name,fr.sender);
        } else {
        printf("register %s %s\n",name,fr.sender);
        if(store_save()){ need_sync=1;
        snprintf(reply,16384,"ok registered nodes=%d/%d entries=%d/%d",
                 STORE.nnodes,IPIN_MAX_NODES,
                 STORE.nentries,IPIN_MAX_ENTRIES);
        } else snprintf(reply,16384,"err store_persist_failed "
                 "nodes=%d/%d entries=%d/%d code=STORE_PERSIST_FAILED",
                 STORE.nnodes,IPIN_MAX_NODES,
                 STORE.nentries,IPIN_MAX_ENTRIES);
        have_reply=1;
        { int i; for(i=0;i<NRQUEUE;i++)
            if(!strcmp(RQUEUE[i].target,name)||!strcmp(RQUEUE[i].target,fr.sender)){
              if(ndeliver<IPIN_DELIVER_MAX){
                deliver[ndeliver]=RQUEUE[i].frame;
                deliver_len[ndeliver]=RQUEUE[i].len; ndeliver++;
              } else free(RQUEUE[i].frame);
              printf("relay queued delivered to %s\n",name);
              RQUEUE[i]=RQUEUE[--NRQUEUE]; i--; } }
        }
        }
      } else if(fr.type==IPIN_MSG_JOIN_REQUEST){
        char *save=0,*jid=strtok_r(payload,"\n",&save);
        char *from=strtok_r(0,"\n",&save);
        char *to=strtok_r(0,"\n",&save);
        char *name=strtok_r(0,"\n",&save);
        int fr_role=from?ipin_join_role_parse(from):0;
        int to_role=to?ipin_join_role_parse(to):0;
        if(!jid||!cap_id_ok(jid)||!ipin_join_legal(fr_role,to_role)
           ||to_role!=HQ_ROLE||(name&&strlen(name)>=64)){
          snprintf(reply,16384,"err join wrong layer role=%s",
                   ipin_join_role_name(HQ_ROLE)); have_reply=1;
        } else if(join_is_approved(fr.sender)){
          snprintf(reply,16384,"ok join approved %s->%s index=%s",
                   from,to,join_index_mark(fr.sender)); have_reply=1;
        } else if(join_find(fr.sender)<0&&NJOINS>=IPIN_JOIN_MAX){
          snprintf(reply,16384,"err join_table_full joins=%d/512 "
                   "code=JOIN_TABLE_FULL",NJOINS);
          have_reply=1;
          printf("join DENY join_table_full %s\n",fr.sender);
        } else {
          int ji=join_find(fr.sender),join_ok=0;
          if(ji<0) ji=NJOINS++;
          if(ji>=0){
            snprintf(JOINS[ji].id,64,"%s",fr.sender);
            snprintf(JOINS[ji].from,8,"%s",from);
            snprintf(JOINS[ji].to,8,"%s",to);
            snprintf(JOINS[ji].join_id,65,"%s",jid);
            snprintf(JOINS[ji].name,64,"%s",name?name:"");
            JOINS[ji].approved=0; join_ok=join_save(); }
          if(!join_ok){
            snprintf(reply,16384,"err join_persist_failed %s %s->%s "
                     "code=JOIN_PERSIST_FAILED",jid,from,to);
            printf("join DENY join_persist_failed %s %s->%s id=%s\n",
                   jid,from,to,fr.sender);
          } else {
            printf("join pending %s %s->%s id=%s\n",
                   jid,from,to,fr.sender);
            snprintf(reply,16384,"pending join approval %s %s->%s",
                     jid,from,to);
          }
          have_reply=1;
        }
      } else if(fr.type==IPIN_MSG_JOIN_DECISION){
        char *save=0,*jid=strtok_r(payload,"\n",&save);
        char *subject=strtok_r(0,"\n",&save);
        char *from=strtok_r(0,"\n",&save);
        char *to=strtok_r(0,"\n",&save);
        char *decision=strtok_r(0,"\n",&save);
        char *confirm=strtok_r(0,"\n",&save);
        int dec=!decision?0:!strcmp(decision,"approve")?IPIN_JOIN_APPROVE
               :!strcmp(decision,"reject")?IPIN_JOIN_REJECT
               :!strcmp(decision,"revoke")?IPIN_JOIN_REVOKE:0;
        char dkey[192]="";
        unsigned char subj_pub[32];
        int ji=subject?join_find(subject):-1;
        int subj_approved=(ji>=0&&JOINS[ji].approved)
          ||(subject&&id_in_env_list("IPIN_JOIN_APPROVED_IDS",subject));
        if(jid&&subject&&from&&to&&decision)
          snprintf(dkey,sizeof dkey,"%s|%s|%s|%s|%s",
                   jid,subject,from,to,decision);
        /* subject must be a canonical ipin1 id and confirm exactly
           0/1: a garbage subject/confirm used to be recorded and
           a garbage confirm counted as 0, letting reject through */
        int verdict=(!jid||!subject||!from||!to||!confirm||!cap_id_ok(jid)
                     ||!ipin_pub_from_id(subject,subj_pub)
                     ||(strcmp(confirm,"0")&&strcmp(confirm,"1")))
          ? IPIN_JOIN_DENY_DECISION
          : ipin_join_approve_decide_state(ipin_join_role_parse(from),
              ipin_join_role_parse(to),dec,
              join_approver_ok(fr.sender),!strcmp(confirm,"1"),
              !join_decided_has(dkey),subj_approved);
        if(verdict==IPIN_JOIN_ALLOW&&ipin_join_role_parse(to)!=HQ_ROLE)
          verdict=IPIN_JOIN_DENY_ROLE;
        if(verdict==IPIN_JOIN_ALLOW&&dec==IPIN_JOIN_APPROVE&&ji>=0
           &&!JOINS[ji].approved&&JOINS[ji].join_id[0]
           &&strcmp(JOINS[ji].join_id,"grandfathered")
           &&strncmp(JOINS[ji].join_id,"reg-",4)
           &&strcmp(JOINS[ji].join_id,jid)
           &&!join_was_removed(ji,subject,from,to))
          verdict=IPIN_JOIN_DENY_REPLAY; /* approve must match request,
             unless re-approving after a decided revoke/reject with
             a fresh decision id (rollback path; old approve replay
             itself is still refused by the decided key) */
        if(verdict!=IPIN_JOIN_ALLOW){
          snprintf(reply,16384,"err join decision denied verdict=%d",
                   verdict); have_reply=1;
          printf("join decision DENY %s from %s verdict=%d\n",
                 jid?jid:"?",fr.sender,verdict);
        } else if((ji<0&&NJOINS>=IPIN_JOIN_MAX)
                  ||NJOIN_DECIDED>=IPIN_JOIN_DECIDED_MAX){
          /* applying without a row / replay key would lose the
             decision or reopen replay: refuse explicitly */
          snprintf(reply,16384,"err join_table_full joins=%d/512 "
                   "decided=%d/512 code=JOIN_TABLE_FULL",
                   NJOINS,NJOIN_DECIDED);
          have_reply=1;
          printf("join decision DENY join_table_full %s\n",
                 subject?subject:"?");
        } else {
          snprintf(JOIN_DECIDED[NJOIN_DECIDED++],192,"%s",dkey);
          if(ji<0) ji=NJOINS++;
          if(ji>=0){
            snprintf(JOINS[ji].id,64,"%s",subject);
            snprintf(JOINS[ji].from,8,"%s",from);
            snprintf(JOINS[ji].to,8,"%s",to);
            snprintf(JOINS[ji].join_id,65,"%s",jid);
            JOINS[ji].approved=(dec==IPIN_JOIN_APPROVE); }
          int join_ok=join_save();
          /* Old-node cleanup: reject/revoke also removes the node
             record (presence/name/caps; entries kept under the old
             id) and its online route, so a successor identity
             (rotated seed) can register the same name at once
             instead of hitting NAME_CONFLICT forever. Persisted
             in the same step; a persist failure is reported, and
             re-issuing revoke with a fresh id retries the cleanup
             (removal is attempted whenever a record remains). */
          int node_removed=0,persist_ok=1;
          if(dec!=IPIN_JOIN_APPROVE){
            node_removed=ipin_store_remove_node(&STORE,subject)==1;
            online_del_id(subject);
            if(node_removed||SAVE_DIRTY){
              persist_ok=store_save();
              if(persist_ok) need_sync=1;
            }
          }
          printf("join decision %s %s %s->%s by %s node_removed=%d%s\n",
                 decision,subject,from,to,fr.sender,node_removed,
                 join_ok?"":" join_persist_failed=1");
          if(!join_ok)
            /* decision applied in RAM only; a restart loses it
               (and its replay key), so err, not ok. Re-issue
               with a fresh join_id after fixing the disk. */
            snprintf(reply,16384,"err join_persist_failed "
                     "join %s %s code=JOIN_PERSIST_FAILED",
                     decision,subject);
          else if(!persist_ok)
            snprintf(reply,16384,"err store_persist_failed "
                     "join %s %s code=STORE_PERSIST_FAILED",
                     decision,subject);
          else
            snprintf(reply,16384,"ok join %s %s %s->%s index=%s "
                     "node_removed=%d",
                     decision,subject,from,to,
                     dec==IPIN_JOIN_APPROVE?join_index_mark(subject):"-",
                     node_removed);
          have_reply=1;
        }
      } else if(!join_is_approved(fr.sender)
                &&fr.type!=IPIN_MSG_HEARTBEAT
                &&fr.type!=IPIN_MSG_HEARTBEAT_STATUS
                &&!(fr.type==IPIN_MSG_CAP_CALL
                     &&cap_call_pool_proof_ok(payload,fr.sender))
                &&!(fr.type==IPIN_MSG_CAP_SWITCH&&join_approver_ok(fr.sender))
                &&!(fr.type==IPIN_MSG_SYNC
                     &&sync_sender_authorized(fr.sender))){
        /* unapproved stranger: level 1 presence only; level-2
           private data/capabilities unreadable, including a
           self-asserted shared-pool CAP_CALL confirm=2. Only a
           verified owner/HQ/pool proof (above) exempts, and the
           node core still re-checks the pool item finally. */
        if(fr.type==IPIN_MSG_CAP_CALL){
          char cid[65]="invalid"; char *nl=strchr(payload,'\n');
          if(nl&&nl-payload<65) snprintf(cid,sizeof cid,"%.*s",
                                         (int)(nl-payload),payload);
          snprintf(reply,16384,"%s\nerror\npending join approval",cid);
          reply_type=IPIN_MSG_CAP_RESULT;
        } else snprintf(reply,16384,
                        "err pending join approval level=1 id=%s",
                        fr.sender);
        have_reply=1;
        printf("join gate DENY type=%d from %s\n",fr.type,fr.sender);
      } else if(fr.type==IPIN_MSG_SESSION_KEY){
        /* type32 announce: verify + pin highest epoch, cache for
           fs-announce queries. Rollback is an explicit error. */
        ipin_fs_peer_key pk; int r;
        memset(&pk,0,sizeof pk);
        r=fs_import_announce(buf,n,fr.sender,&pk);
        if(r==1)
          snprintf(reply,16384,"ok session_key owner=%s epoch=%llu",
                   fr.sender,pk.epoch);
        else if(r==0)
          snprintf(reply,16384,"err session_key_rollback owner=%s "
                   "epoch=%llu code=FS_ROLLBACK",fr.sender,pk.epoch);
        else if(r==-2)
          snprintf(reply,16384,"err fs_peer_table_full peers=%d/%d "
                   "code=FS_PEER_TABLE_FULL",FS_NPEERS,FS_PEER_MAX);
        else
          snprintf(reply,16384,"err session_key_invalid owner=%s "
                   "code=FS_INVALID",fr.sender);
        have_reply=1;
        printf("session_key %s epoch=%llu r=%d\n",
               fr.sender,pk.epoch,r);
      } else if(fr.type==IPIN_MSG_REPORT||fr.type==IPIN_MSG_REPORT_EID){
       if(!ipin_store_find_id(&STORE,fr.sender)
          &&join_removed_ever(fr.sender)){
        /* approved but node record was removed by revoke cleanup
           and not yet re-registered: entries must not land
           orphaned without presence/name. Client re-registers
           (fresh REGISTER) and retries. A pre-approved identity
           that never registered keeps the legacy report path. */
        snprintf(reply,16384,"err not_registered id=%s "
                 "code=NOT_REGISTERED",fr.sender);
        have_reply=1;
        printf("report DENY not_registered %s\n",fr.sender);
       } else if(!rate_allow(fr.sender,1,report_entry_lines(payload))){
        snprintf(reply,16384,"err rate limited report retry later");
        have_reply=1;
        printf("rate DENY report %s\n",fr.sender);
       } else {
        int cnt=0,dedup=0,rejected=0,seen_full=0,seen_persist_failed=0;
        int before=STORE.nentries;
        char (*pend_eid)[33]=0; int npend=0,cappend=0;
        char *save=0,*line=strtok_r(payload,"\n",&save);
        char mark[33]="",last_eid[33]="";
        while(line){
          if(!strncmp(line,"@eid ",5)){
            snprintf(mark,sizeof mark,"%.32s",line+5);
          } else {
            char *tab=strchr(line,'\t');
            if(tab){ char eid[33]; *tab=0;
              /* trust only the recomputed id, never the marker:
                 a node cannot pre-claim another node's eid */
              eid_hex(fr.sender,line,tab+1,eid);
              snprintf(last_eid,sizeof last_eid,"%s",eid);
              if(mark[0]&&strcmp(mark,eid))
                printf("report eid mismatch mark=%s computed=%s\n",
                       mark,eid);
              if(seen_has(eid)) dedup++; /* true duplicate */
              else { int b=STORE.nentries;
                int idx=ipin_store_append(&STORE,fr.sender,line,tab+1);
                if(idx<0) rejected++; /* full: NOT seen, retryable */
                else { if(STORE.nentries==b) dedup++;
                       /* seen only AFTER store persist succeeds:
                          recording it first would dedup-drop a
                          resend after crash-before-persist */
                       if(npend>=cappend){ cappend=cappend?cappend*2:64;
                         pend_eid=realloc(pend_eid,cappend*33); }
                       if(pend_eid) snprintf(pend_eid[npend++],33,"%s",eid);
                       else seen_full=1; } }
              mark[0]=0;
            }
          }
          line=strtok_r(0,"\n",&save);
        }
        cnt=STORE.nentries-before;
        if(cnt>0&&!CLASS_IX_DIRTY&&CLASS_IX.nentries==before){
          int i; /* appends land at the end: extend index in place */
          for(i=before;i<STORE.nentries;i++){
            int c=ipin_classify_text(STORE.entries[i].title,
                                     STORE.entries[i].text,0);
            CLASS_IX.entry_class[i]=(unsigned char)c;
            CLASS_IX.counts[c]++;
          }
          CLASS_IX.nentries=STORE.nentries;
        } else if(cnt>0) CLASS_IX_DIRTY=1;
        { int persist_ok=((cnt==0&&!SAVE_DIRTY)||store_save());
        if(persist_ok){ int i;
          for(i=0;i<npend;i++){ int sr=seen_add(pend_eid[i]);
            if(sr==0) seen_full=1;
            else if(sr<0) seen_persist_failed=1; } }
        free(pend_eid);
        printf("report %s entries+%d dedup=%d rejected=%d total=%d%s%s\n",
               fr.sender,cnt,dedup,rejected,STORE.nentries,
               seen_full?" seen_full=1":"",
               seen_persist_failed?" seen_persist_failed=1":"");
        if(persist_ok&&seen_persist_failed)
          /* entries are stored, dedup record is not durable:
             err so the sender resends (store hash dedups the
             entry, seen append is retried), never a false ok */
          snprintf(reply,16384,"err seen_persist_failed eid=%s +%d "
                   "dedup=%d rejected=%d total=%d "
                   "code=SEEN_PERSIST_FAILED",
                   last_eid,cnt,dedup,rejected,STORE.nentries);
        else if(!persist_ok)
          snprintf(reply,16384,"err store_persist_failed eid=%s +%d "
                   "dedup=%d rejected=%d total=%d entries=%d/%d "
                   "code=STORE_PERSIST_FAILED%s",
                   last_eid,cnt,dedup,rejected,STORE.nentries,
                   STORE.nentries,IPIN_MAX_ENTRIES,
                   seen_full?" seen_full=1":"");
        else if(rejected>0)
          snprintf(reply,16384,"err store_full eid=%s +%d dedup=%d "
                   "rejected=%d total=%d entries=%d/%d "
                   "code=STORE_FULL%s",
                   last_eid,cnt,dedup,rejected,STORE.nentries,
                   STORE.nentries,IPIN_MAX_ENTRIES,
                   seen_full?" seen_full=1":"");
        else
          snprintf(reply,16384,"ok reported eid=%s +%d dedup=%d "
                   "total=%d%s",
                   last_eid,cnt,dedup,STORE.nentries,
                   seen_full?" seen_full=1":"");
        }
        have_reply=1;
       }
      } else if(fr.type==IPIN_MSG_DELETE){
        /* payload title[\ttext]; only sender's own entries (node_id
           is the verified frame sender, never payload-supplied) */
        char *tab=strchr(payload,'\t'); int removed;
        if(tab) *tab=0;
        removed=ipin_store_delete(&STORE,fr.sender,payload,
                                  tab?tab+1:0);
        if(removed<0){
          snprintf(reply,16384,"err delete_malformed code=DELETE_MALFORMED");
          have_reply=1;
          printf("delete DENY malformed/overlong from %s\n",fr.sender);
        } else {
        if(removed>0) CLASS_IX_DIRTY=1; /* entries shifted */
        printf("delete %s title=%s removed=%d total=%d\n",
               fr.sender,payload,removed,STORE.nentries);
        if((removed==0&&!SAVE_DIRTY)||store_save())
          snprintf(reply,16384,"ok deleted %d total=%d",
                   removed,STORE.nentries);
        else
          snprintf(reply,16384,"err store_persist_failed removed=%d "
                   "total=%d code=STORE_PERSIST_FAILED",
                   removed,STORE.nentries);
        have_reply=1;
        }
      } else if(fr.type==IPIN_MSG_HEARTBEAT){
        int hb=ipin_store_heartbeat(&STORE,fr.sender,payload,time(0));
        printf("heartbeat %s%s\n",fr.sender,hb<0?" unknown":"");
        store_save_maybe();
        /* ok only with a real presence record + approval. A
           pending join row (registered, awaiting approval) is
           "pending"; anything else with no record -- unknown
           id, pre-approved but never registered, or approved
           after revoke cleanup removed the record -- is an
           explicit err telling the client to (re-)register,
           never a false "ok alive". */
        if(hb>=0&&join_is_approved(fr.sender))
          snprintf(reply,16384,"ok alive");
        else if(join_find(fr.sender)>=0
                &&!join_is_approved(fr.sender))
          snprintf(reply,16384,"pending join approval");
        else
          snprintf(reply,16384,"err not_registered id=%s "
                   "code=NOT_REGISTERED",fr.sender);
        have_reply=1;
      } else if(fr.type==IPIN_MSG_HEARTBEAT_STATUS){
        /* dynamic device status; sender is the verified frame id */
        int hb=ipin_store_set_status(&STORE,fr.sender,payload,time(0));
        printf("heartbeat %s %s%s\n",fr.sender,payload,
               hb<0?" unknown":"");
        store_save_maybe();
        if(hb>=0&&join_is_approved(fr.sender))
          snprintf(reply,16384,"ok alive st2");
        else if(join_find(fr.sender)>=0
                &&!join_is_approved(fr.sender))
          snprintf(reply,16384,"pending join approval");
        else
          snprintf(reply,16384,"err not_registered id=%s "
                   "code=NOT_REGISTERED",fr.sender);
        have_reply=1;
      } else if(fr.type==IPIN_MSG_QUERY
                &&!strncmp(payload,"fs-announce:",12)){
        char ann_hex[1025]; unsigned long long ep=0;
        if(fs_announce_hex_for(payload+12,ann_hex,sizeof ann_hex,&ep))
          snprintf(reply,16384,"ok session_key owner=%s epoch=%llu "
                   "announce=%s",payload+12,ep,ann_hex);
        else
          snprintf(reply,16384,"err no_session_key owner=%s "
                   "code=FS_NO_ANNOUNCE",payload+12);
        have_reply=1;
      } else if(fr.type==IPIN_MSG_QUERY){
        ipin_hit hits[IPIN_QUERY_HITS_MAX]; /* strong-node: local class-weighted ranker
           via reserved ipin_ai_ranker slot, over the cached class
           index; plain keyword when OTHER */
        ipin_class_ranker_ctx ctx; int nh,i; size_t o=0;
        if(CLASS_IX_DIRTY||CLASS_IX.nentries!=STORE.nentries){
          ipin_class_index_build(&STORE,&CLASS_IX);
          CLASS_IX_DIRTY=0;
        }
        ctx.cls=0; ctx.boost=5; ctx.index=&CLASS_IX;
        nh=ipin_index_search_ai(&STORE,payload,hits,IPIN_QUERY_HITS_MAX,
                                ipin_class_ranker,&ctx);
        o+=snprintf(reply+o,16384-o,"hits=%d nodes=%d entries=%d role=%s index=%s join=approved\n",
                    nh,STORE.nnodes,STORE.nentries,
                    ipin_join_role_name(HQ_ROLE),join_index_mark(fr.sender));
        for(i=0;i<nh;i++){
          const ipin_entry *e=&STORE.entries[hits[i].entry];
          const ipin_node_rec *nd=ipin_store_find_id(&STORE,e->node_id);
          o+=snprintf(reply+o,16384-o,"[%s] %s: %s (score %d)\n",
                      nd?nd->name:"?",e->title,e->text,hits[i].score);
          if(o>16384-1024) break;
        }
        printf("query '%s' class=%s hits=%d\n",payload,
               ipin_class_name(ipin_classify_text(0,payload,0)),nh);
        have_reply=1;
      } else if(fr.type==IPIN_MSG_RELAY){
        char target[128]=""; int i,found=0; char *nl=strchr(payload,'\n');
        if(nl) snprintf(target,sizeof target,"%.*s",(int)(nl-payload),payload);
        snprintf(relay_target,sizeof relay_target,"%s",target);
        for(i=0;i<NONLINE;i++)
          if(!strcmp(ONLINE[i].name,target)||!strcmp(ONLINE[i].id,target)){
            if(ONLINE[i].fd!=fd){
#ifndef _WIN32
              relay_fd=dup(ONLINE[i].fd); /* same socket, safe past unlock */
#else
              /* winsock: no dup for sockets, send under lock */
              if(send_all(ONLINE[i].fd,buf,n)){ found=1; relay_fd=-2; }
#endif
              if(relay_fd>=0) found=1;
            }
            break; }
        if(!found&&NRQUEUE<IPIN_RQUEUE_MAX){
          snprintf(RQUEUE[NRQUEUE].target,64,"%s",target);
          RQUEUE[NRQUEUE].frame=malloc(n); memcpy(RQUEUE[NRQUEUE].frame,buf,n);
          RQUEUE[NRQUEUE].len=n; NRQUEUE++;
          printf("relay %s -> %s queued (target offline)\n",fr.sender,target);
          snprintf(reply,16384,"ok queued (target offline)");
          have_reply=1;
        } else if(!found){
          snprintf(reply,16384,"err relay queue full"); have_reply=1;
        }
        /* found: reply is built after the unlocked send below */

      } else if(fr.type==IPIN_MSG_CAP_DECLARE){
        /* validate declaration, record compact act1 segment in caps */
        char act[256]="",linebuf[4096]; int ok=1,ncap=0;
        ipin_node_rec *nd=0; int i;
        if(pl>=sizeof linebuf) ok=0; /* truncated declaration refused */
        snprintf(linebuf,sizeof linebuf,"%s",payload);
        { char *save=0,*line=strtok_r(linebuf,"\n",&save);
          if(!line||strcmp(line,"cap1")) ok=0;
          while(ok&&(line=strtok_r(0,"\n",&save))){
            char *c1=strchr(line,':'),*c2=c1?strchr(c1+1,':'):0;
            /* SAFETY cap, not configurable: <=16 declared caps/node,
               bounded by the act segment + IPIN_CAPS_MAX field */
            if(!c1||!c2||ncap>=16){ ok=0; break; }
            *c1=0; *c2=0;
            if(!cap_name_ok(line)||(strcmp(c1+1,"1")&&strcmp(c1+1,"2")&&strcmp(c1+1,"3"))
               ||strlen(c2+1)>96){ ok=0; break; }
            /* core floor: unknown capability or declared below the
               floor (rogue downgrade, e.g. light.sim=1) is refused */
            if(!ipin_cap_floor(line)
               ||atoi(c1+1)<ipin_cap_floor(line)){ ok=0; break; }
            if(cap_declared_level(act,line)) { /* dup check via temp */ }
            { char tmp[320]; snprintf(tmp,sizeof tmp,";act1:%s",act);
              if(cap_declared_level(tmp,line)){ ok=0; break; } }
            if(strlen(act)+strlen(line)+4>=sizeof act){ ok=0; break; }
            if(ncap) strcat(act,",");
            strcat(act,line); strcat(act,"="); strcat(act,c1+1); ncap++;
          }
          if(!ncap) ok=0;
        }
        for(i=0;i<STORE.nnodes;i++)
          if(!strcmp(STORE.nodes[i].id,fr.sender)) nd=&STORE.nodes[i];
        if(!ok||!nd){
          snprintf(reply,16384,"err cap declare invalid or unregistered");
          have_reply=1;
        } else {
          char caps[IPIN_CAPS_MAX],*a=strstr(nd->caps,";act1:");
          if(a){ char *semi=strchr(a+1,';');
            snprintf(caps,sizeof caps,"%.*s;act1:%s%s",
                     (int)(a-nd->caps),nd->caps,act,semi?semi:"");
          } else snprintf(caps,sizeof caps,"%s;act1:%s",nd->caps,act);
          if(strlen(caps)>=IPIN_CAPS_MAX){
            snprintf(reply,16384,"err cap declare caps full"); have_reply=1;
          } else {
            snprintf(nd->caps,sizeof nd->caps,"%s",caps);
            if(store_save()){ need_sync=1;
            printf("cap declare %s act1:%s\n",nd->name,act);
            snprintf(reply,16384,"ok caps act1:%s",act);
            } else snprintf(reply,16384,"err store_persist_failed "
                     "code=STORE_PERSIST_FAILED");
            have_reply=1;
          }
        }
      } else if(fr.type==IPIN_MSG_CAP_CALL){
        /* payload call_id\ntarget\ncapability\nconfirm\nargs[\nproof] */
        char *cf[6]; int cnf=split_lines(payload,cf,6);
        char *cid=cnf>0?cf[0]:0,*target=cnf>1?cf[1]:0;
        char *cap=cnf>2?cf[2]:0,*confirm=cnf>3?cf[3]:0;
        char *args=cnf>4?cf[4]:"";
        char *proof=cnf>5?cf[5]:0;
        const ipin_node_rec *nd=0; int i,req=0,caller_level=2,online=0;
        long now=time(0);
        for(i=0;i<NPENDING;i++) if(PENDING[i].expiry<now){
          PENDING[i]=PENDING[--NPENDING]; i--; }
        if(cid) snprintf(cap_call_id,sizeof cap_call_id,"%s",cid);
        if(cnf<4||!cid||!target||!cap||!confirm||!cap_id_ok(cid)
           ||!cap_name_ok(cap)||strlen(target)>63||strlen(args)>512
           ||(proof&&strlen(proof)>=IPIN_CAP_PROOF_MAX)
           ||(strcmp(confirm,"0")&&strcmp(confirm,"1")&&strcmp(confirm,"2"))){
          snprintf(reply,16384,"%s\nerror\nmalformed call",
                   cap_id_ok(cap_call_id)?cap_call_id:"invalid");
          reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
        } else {
          nd=ipin_store_find_name(&STORE,target);
          if(!nd) nd=ipin_store_find_id(&STORE,target);
          if(nd) req=cap_declared_level(nd->caps,cap);
          if(nd&&cap_level3_allowed(fr.sender,nd->id)) caller_level=3;
          else if(!strcmp(confirm,"2")) caller_level=1; /* stranger
                        pool surface; node verifies pool membership */
          for(i=0;i<NONLINE;i++)
            if(nd&&!strcmp(ONLINE[i].id,nd->id)&&ONLINE[i].fd!=fd){
#ifndef _WIN32
              relay_fd=dup(ONLINE[i].fd);
#else
              relay_fd=ONLINE[i].fd; /* sent under lock below via flag */
#endif
              online=1; snprintf(relay_target,sizeof relay_target,"%s",nd->name);
              break; }
          { char decl[320]=""; const char *a=
              nd?strstr(nd->caps,";act1:"):0; int verdict=1;
            if(a){ snprintf(decl,sizeof decl,"%s",a+6);
              decl[strcspn(decl,";")]=0; }
            /* HQ forwarding check only: HQ cannot grant pool or
               level-3 access. confirm=2 is a self-report, so HQ
               passes shared=1 merely to forward a pooled-capable
               call to the node, which re-decides against its own
               pool state / HQ-owner proof and is final. Level 3
               additionally needs a proof whose signature verifies
               here; the node checks the signer is the owner. */
            { char signer[64]; long pexp=0; int proof_ok=0,proof_owner=0;
              if(proof&&ipin_cap_proof_verify(proof,atoi(confirm),cid,
                    target,cap,fr.sender,args,time(0),signer,&pexp)
                 &&pexp>time(0)&&pexp<=time(0)+3600){
                proof_ok=1;
                proof_owner=nd&&(!strcmp(signer,nd->id)
                  ||id_in_env_list("IPIN_CAP_OWNER_IDS",signer));
              }
              if(nd&&req) verdict=ipin_cap_decide3(cap,decl,caller_level,
                atoi(confirm),cap_level3_allowed(fr.sender,nd->id),
                !strcmp(confirm,"2")?1:0,1,args,proof_owner,proof_ok);
            }
          if(!nd||!req){
            snprintf(reply,16384,"%s\nerror\nunknown target or capability",cid);
            reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
            if(relay_fd>=0&&relay_fd!=fd){
#ifndef _WIN32
              close(relay_fd);
#endif
              relay_fd=-1; }
          } else if(verdict!=IPIN_CAP_ALLOW){
            snprintf(reply,16384,"%s\nerror\npermission denied level %d required%s",
                     cid,req,req==3?" owner confirm":"");
            reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
            printf("cap call DENY %s -> %s %s req=%d caller=%d confirm=%s\n",
                   fr.sender,nd->name,cap,req,caller_level,confirm);
            if(relay_fd>=0&&relay_fd!=fd){
#ifndef _WIN32
              close(relay_fd);
#endif
              relay_fd=-1; }
          } else if(!online){
            snprintf(reply,16384,"%s\nerror\ntarget offline",cid);
            reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
          } else if(NPENDING>=IPIN_PENDING_MAX){
            snprintf(reply,16384,"%s\nerror\ntoo many pending calls",cid);
            reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
#ifndef _WIN32
            close(relay_fd);
#endif
            relay_fd=-1;
          } else {
            int dupcall=0;
            for(i=0;i<NPENDING;i++)
              if(!strcmp(PENDING[i].call_id,cid)) dupcall=1;
            if(dupcall){
              snprintf(reply,16384,"%s\nerror\nduplicate call_id",cid);
              reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
#ifndef _WIN32
              close(relay_fd); relay_fd=-1;
#endif
            } else {
              snprintf(PENDING[NPENDING].call_id,65,"%s",cid);
              snprintf(PENDING[NPENDING].caller,64,"%s",fr.sender);
              snprintf(PENDING[NPENDING].target,64,"%s",nd->id);
              PENDING[NPENDING].caller_fd=fd;
              PENDING[NPENDING].expiry=now+30; NPENDING++;
              cap_forward=1;
              printf("cap call %s %s -> %s %s req=%d\n",
                     cid,fr.sender,nd->name,cap,req);
#ifdef _WIN32
              /* winsock cannot dup: forward now under lock */
              if(send_all(relay_fd,buf,n)) relay_fd=-3;
              else { NPENDING--; relay_fd=-1;
                snprintf(reply,16384,"%s\nerror\ntarget vanished",cid);
                reply_type=IPIN_MSG_CAP_RESULT; have_reply=1; cap_forward=0; }
#endif
            }
          }
          } /* verdict block */
        }
      } else if(fr.type==IPIN_MSG_CAP_SWITCH){
        /* payload switch_id\ntarget\nkind\ncap\nvalue\nconfirm;
           HQ only routes to an online target, node core-decides
           owner signature/confirm/replay and records the attempt */
        char *sf[6]; int snf=split_lines(payload,sf,6);
        char *sid=snf>0?sf[0]:0,*target=snf>1?sf[1]:0;
        char *kind=snf>2?sf[2]:0,*cap=snf>3?sf[3]:0;
        char *value=snf>4?sf[4]:0,*confirm=snf>5?sf[5]:0;
        const ipin_node_rec *nd=0; int i,online=0; long now=time(0);
        for(i=0;i<NPENDING;i++) if(PENDING[i].expiry<now){
          PENDING[i]=PENDING[--NPENDING]; i--; }
        if(sid) snprintf(cap_call_id,sizeof cap_call_id,"%s",sid);
        if(snf!=6||!sid||!target||!kind||!cap||!value||!confirm
           ||!cap_id_ok(sid)||!cap_name_ok(cap)||strlen(target)>63
           ||strlen(value)>2
           ||(strcmp(kind,"l3-on")&&strcmp(kind,"l3-off")
              &&strcmp(kind,"pool-on")&&strcmp(kind,"pool-off")
              &&strcmp(kind,"set-level"))
           ||(strcmp(confirm,"0")&&strcmp(confirm,"1"))){
          snprintf(reply,16384,"%s\nerror\nmalformed switch",
                   cap_id_ok(cap_call_id)?cap_call_id:"invalid");
          reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
        } else {
          nd=ipin_store_find_name(&STORE,target);
          if(!nd) nd=ipin_store_find_id(&STORE,target);
          for(i=0;i<NONLINE;i++)
            if(nd&&!strcmp(ONLINE[i].id,nd->id)&&ONLINE[i].fd!=fd){
#ifndef _WIN32
              relay_fd=dup(ONLINE[i].fd);
#else
              relay_fd=ONLINE[i].fd;
#endif
              online=1; snprintf(relay_target,sizeof relay_target,"%s",nd->name);
              break; }
          if(!nd||!online||NPENDING>=IPIN_PENDING_MAX){
            snprintf(reply,16384,"%s\nerror\ntarget offline or unknown",sid);
            reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
            if(relay_fd>=0&&relay_fd!=fd){
#ifndef _WIN32
              close(relay_fd);
#endif
              relay_fd=-1; }
          } else {
            int dupcall=0;
            for(i=0;i<NPENDING;i++)
              if(!strcmp(PENDING[i].call_id,sid)) dupcall=1;
            if(dupcall){
              snprintf(reply,16384,"%s\nerror\nduplicate switch_id",sid);
              reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
#ifndef _WIN32
              close(relay_fd); relay_fd=-1;
#endif
            } else {
              snprintf(PENDING[NPENDING].call_id,65,"%s",sid);
              snprintf(PENDING[NPENDING].caller,64,"%s",fr.sender);
              snprintf(PENDING[NPENDING].target,64,"%s",nd->id);
              PENDING[NPENDING].caller_fd=fd;
              PENDING[NPENDING].expiry=now+30; NPENDING++;
              cap_forward=1;
              printf("cap switch %s %s -> %s %s %s\n",
                     sid,fr.sender,nd->name,kind,cap);
#ifdef _WIN32
              if(send_all(relay_fd,buf,n)) relay_fd=-3;
              else { NPENDING--; relay_fd=-1;
                snprintf(reply,16384,"%s\nerror\ntarget vanished",sid);
                reply_type=IPIN_MSG_CAP_RESULT; have_reply=1; cap_forward=0; }
#endif
            }
          }
        }
      } else if(fr.type==IPIN_MSG_CAP_RESULT){
        char *nl=strchr(payload,'\n'); char cid[65]=""; int i,found=-1;
        if(nl&&nl-payload<65) snprintf(cid,sizeof cid,"%.*s",(int)(nl-payload),payload);
        for(i=0;i<NPENDING;i++)
          if(!strcmp(PENDING[i].call_id,cid)
             &&!strcmp(PENDING[i].target,fr.sender)) found=i;
        if(found<0){
          printf("cap result DROP unknown/mismatched %s from %s\n",cid,fr.sender);
        } else {
          int cfd=PENDING[found].caller_fd;
          snprintf(relay_target,sizeof relay_target,"%s",PENDING[found].caller);
          PENDING[found]=PENDING[--NPENDING];
          if(cfd!=fd){
#ifndef _WIN32
            relay_fd=dup(cfd);
#else
            if(send_all(cfd,buf,n)) relay_fd=-3;
#endif
            cap_forward=2; /* result route: no reply to node */
            printf("cap result %s from %s routed\n",cid,fr.sender);
          }
        }
      } else if(fr.type==IPIN_MSG_SYNC){
        static ipin_store tmp_store;
        if(!sync_sender_authorized(fr.sender)||pl==0){
          /* only owner / configured primary HQ may replace the
             store; an empty snapshot is a wipe, not a sync */
          snprintf(reply,16384,"err sync_unauthorized nodes=%d/%d "
                   "entries=%d/%d code=SYNC_UNAUTHORIZED",
                   STORE.nnodes,IPIN_MAX_NODES,
                   STORE.nentries,IPIN_MAX_ENTRIES);
          printf("sync DENY unauthorized/empty from %s, store kept "
                 "nodes=%d entries=%d\n",
                 fr.sender,STORE.nnodes,STORE.nentries);
        } else if(!ipin_store_deserialize(&tmp_store,payload,pl)){
          /* deserialize empties its target on failure: never let
             a bad/over-cap snapshot wipe + overwrite the live store */
          snprintf(reply,16384,"err sync_invalid nodes=%d/%d "
                   "entries=%d/%d code=SYNC_INVALID",
                   STORE.nnodes,IPIN_MAX_NODES,
                   STORE.nentries,IPIN_MAX_ENTRIES);
          printf("sync DENY invalid/over-cap from %s, store kept "
                 "nodes=%d entries=%d\n",
                 fr.sender,STORE.nnodes,STORE.nentries);
        } else {
          STORE=tmp_store;
          CLASS_IX_DIRTY=1;
          if(store_save())
            snprintf(reply,16384,"ok synced nodes=%d entries=%d",
                     STORE.nnodes,STORE.nentries);
          else
            snprintf(reply,16384,"err store_persist_failed nodes=%d "
                     "entries=%d code=STORE_PERSIST_FAILED",
                     STORE.nnodes,STORE.nentries);
          printf("sync received from %s nodes=%d entries=%d\n",
                 fr.sender,STORE.nnodes,STORE.nentries);
        }
        have_reply=1;
      }
      fflush(stdout);
      pthread_mutex_unlock(&STORE_LOCK);
      if(relay_fd>=0){
        int done=send_all(relay_fd,buf,n);
#ifndef _WIN32
        close(relay_fd);
#endif
        if(cap_forward){
          if(!done&&cap_forward==1){
            int i; pthread_mutex_lock(&STORE_LOCK);
            for(i=0;i<NPENDING;i++)
              if(!strcmp(PENDING[i].call_id,cap_call_id)){
                PENDING[i]=PENDING[--NPENDING]; break; }
            pthread_mutex_unlock(&STORE_LOCK);
            snprintf(reply,16384,"%s\nerror\ntarget vanished",cap_call_id);
            reply_type=IPIN_MSG_CAP_RESULT; have_reply=1;
          }
          /* success: caller waits for CAP_RESULT, node gets no ack */
        } else if(done){
          printf("relay %s -> %s forwarded raw signed frame %zu bytes\n",
                 fr.sender,relay_target,n);
          snprintf(reply,16384,"ok relayed to %s",relay_target);
        } else {
          /* target vanished mid-relay: queue for its next register
             instead of dropping (old code queued on send failure) */
          pthread_mutex_lock(&STORE_LOCK);
          if(NRQUEUE<IPIN_RQUEUE_MAX){
            snprintf(RQUEUE[NRQUEUE].target,64,"%s",relay_target);
            RQUEUE[NRQUEUE].frame=malloc(n);
            memcpy(RQUEUE[NRQUEUE].frame,buf,n);
            RQUEUE[NRQUEUE].len=n; NRQUEUE++;
            snprintf(reply,16384,"ok queued (target offline)");
          } else snprintf(reply,16384,"err relay queue full");
          pthread_mutex_unlock(&STORE_LOCK);
        }
        if(!cap_forward) have_reply=1;
      } else if(relay_fd==-2){
        snprintf(reply,16384,"ok relayed to %s",relay_target);
        have_reply=1;
      } else if(relay_fd==-3){
        /* windows cap forward/result already sent under lock */
      }
      if(have_reply) send_msg(fd,reply_type,reply);
      { int i; for(i=0;i<ndeliver;i++){
          send_all(fd,deliver[i],deliver_len[i]); free(deliver[i]); } }
      free(payload); free(reply);
      if(need_sync) sync_to_backup();
    }
  done:
    pthread_mutex_lock(&STORE_LOCK); online_del(fd);
    { int i; for(i=0;i<NPENDING;i++) if(PENDING[i].caller_fd==fd){
        PENDING[i]=PENDING[--NPENDING]; i--; } }
    pthread_mutex_unlock(&STORE_LOCK);
    free(buf); close(fd); return 0;
}
/* ---------- node ---------- */
static void sanitize(char *s){ for(;*s;s++) if(*s=='\t'||*s=='\n'||*s=='\r') *s=' '; }

/* ---- device capability identification (2026-12-26) ----
   Presence only, permission-free reads. Sensitive data is NEVER
   read by default: no GPS coordinates, no microphone audio, no
   camera frames -- only whether the hardware exists, plus
   battery level / charging and radio on/off state.
   Static declaration (REGISTER caps tail):
     store,report;dev2:os=linux,arch=x86_64,bat=1,wifi=1,bt=0,
       gps=?,mic=0,cam=0,sens=acc+gyr   (1 present, 0 absent, ? unknown)
   Dynamic status (HEARTBEAT_STATUS type15 payload):
     st2:bat=87,chg=1,wifi=1,bt=0       (unknown fields omitted)
   Wrapper overrides: IPIN_DEVICE_CAPS env replaces the dev2 part
   (the Android APK supplies PackageManager/SensorManager facts the
   native binary cannot see); IPIN_STATUS_FILE is re-read on every
   heartbeat (the APK writes fresh battery/radio state there). */
#ifdef _WIN32
#include <iphlpapi.h>
#include <setupapi.h>
#endif
static int read_trim(const char *path,char *out,size_t cap){
  FILE *f=fopen(path,"r"); size_t n;
  if(!f) return 0;
  n=fread(out,1,cap-1,f); fclose(f); out[n]=0;
  while(n&&(out[n-1]=='\n'||out[n-1]=='\r'||out[n-1]==' ')) out[--n]=0;
  return 1;
}
#if !defined(_WIN32) && !defined(__APPLE__)
/* scan /sys/class/power_supply for a Battery; returns pct or -1,
   sets *present (1/0) and *chg (1 charging/full, 0 not, -1 unknown) */
static int linux_battery(int *present,int *chg){
  DIR *d=opendir("/sys/class/power_supply"); struct dirent *de;
  *present=0; *chg=-1;
  if(!d){ *present=-1; return -1; }
  while((de=readdir(d))){
    char p[512],v[64];
    if(de->d_name[0]=='.') continue;
    snprintf(p,sizeof p,"/sys/class/power_supply/%s/type",de->d_name);
    if(!read_trim(p,v,sizeof v)){ *present=-1; continue; }
    if(strcmp(v,"Battery")) continue;
    *present=1;
    snprintf(p,sizeof p,"/sys/class/power_supply/%s/status",de->d_name);
    if(read_trim(p,v,sizeof v))
      *chg=(!strcmp(v,"Charging")||!strcmp(v,"Full"))?1:0;
    snprintf(p,sizeof p,"/sys/class/power_supply/%s/capacity",de->d_name);
    if(read_trim(p,v,sizeof v)){ int pct=atoi(v); closedir(d);
      return pct>=0&&pct<=100?pct:-1; }
    closedir(d); return -1;
  }
  closedir(d); return -1;
}
static int linux_wifi(int *up){ /* 1 present, 0 absent, -1 unknown */
  DIR *d=opendir("/sys/class/net"); struct dirent *de; int found=0;
  *up=-1;
  if(!d) return -1;
  while((de=readdir(d))){
    char p[512],v[256]; struct stat st;
    if(de->d_name[0]=='.') continue;
    snprintf(p,sizeof p,"/sys/class/net/%s/wireless",de->d_name);
    if(stat(p,&st)!=0){
      snprintf(p,sizeof p,"/sys/class/net/%s/uevent",de->d_name);
      if(!read_trim(p,v,sizeof v)||!strstr(v,"DEVTYPE=wlan")) continue;
    }
    found=1;
    snprintf(p,sizeof p,"/sys/class/net/%s/operstate",de->d_name);
    if(read_trim(p,v,sizeof v)) *up=!strcmp(v,"up")?1:0;
  }
  closedir(d); return found;
}
static int linux_bt(int *on){
  DIR *d; struct dirent *de; int found=0;
  *on=-1;
  d=opendir("/sys/class/bluetooth");
  if(d){ while((de=readdir(d))) if(de->d_name[0]!='.') found=1;
         closedir(d); }
  else return -1;
  d=opendir("/sys/class/rfkill");
  if(d){ while((de=readdir(d))){
      char p[512],v[64];
      if(de->d_name[0]=='.') continue;
      snprintf(p,sizeof p,"/sys/class/rfkill/%s/type",de->d_name);
      if(!read_trim(p,v,sizeof v)||strcmp(v,"bluetooth")) continue;
      snprintf(p,sizeof p,"/sys/class/rfkill/%s/state",de->d_name);
      if(read_trim(p,v,sizeof v)) *on=(v[0]=='1')?1:0;
    } closedir(d); }
  return found;
}
static int linux_dev_present(const char *dir,const char *prefix,char suffix){
  DIR *d=opendir(dir); struct dirent *de; int found=0; size_t pl=strlen(prefix);
  if(!d) return -1;
  while((de=readdir(d))){
    size_t l=strlen(de->d_name);
    if(!strncmp(de->d_name,prefix,pl)&&l>pl&&(!suffix||de->d_name[l-1]==suffix))
      found=1;
  }
  closedir(d); return found;
}
static void linux_sensors(char *out,size_t cap){
  static const struct{const char *key,*code;} MAP[]={
    {"accel","acc"},{"gyro","gyr"},{"magn","mag"},{"als","lux"},
    {"light","lux"},{"prox","prox"},{"pressure","press"},
    {"humidity","hum"},{"temp","temp"},{0,0}};
  DIR *d=opendir("/sys/bus/iio/devices"); struct dirent *de; int any=0;
  out[0]=0;
  if(!d){ snprintf(out,cap,"?"); return; }
  while((de=readdir(d))){
    char p[512],v[128]; int i;
    if(strncmp(de->d_name,"iio:device",10)) continue;
    snprintf(p,sizeof p,"/sys/bus/iio/devices/%s/name",de->d_name);
    if(!read_trim(p,v,sizeof v)) continue;
    for(i=0;MAP[i].key;i++) if(strstr(v,MAP[i].key)){
      char tok[16]; snprintf(tok,sizeof tok,"+%s",MAP[i].code);
      if(!strstr(out,tok+1)){ /* crude dedup, codes are distinct */
        size_t l=strlen(out);
        snprintf(out+l,cap-l,"%s%s",any?"+":"",MAP[i].code); any=1;
      }
      break;
    }
  }
  closedir(d);
  if(!any) snprintf(out,cap,"none");
}
#endif /* linux/android sysfs */
#ifdef _WIN32
static int win_battery(int *present,int *chg){
  SYSTEM_POWER_STATUS s;
  *present=-1; *chg=-1;
  if(!GetSystemPowerStatus(&s)) return -1;
  if(s.BatteryFlag==128){ *present=0; return -1; } /* no system battery */
  if(s.BatteryFlag==255) return -1;                 /* status unknown */
  *present=1;
  if(s.ACLineStatus!=255) *chg=(s.ACLineStatus==1)?1:0;
  return s.BatteryLifePercent<=100?(int)s.BatteryLifePercent:-1;
}
static int win_wifi(int *up){
  ULONG len=16384; IP_ADAPTER_ADDRESSES *aa=malloc(len); int found=0;
  *up=-1;
  if(!aa) return -1;
  if(GetAdaptersAddresses(AF_UNSPEC,0,0,aa,&len)==ERROR_BUFFER_OVERFLOW){
    free(aa); aa=malloc(len); if(!aa) return -1;
  }
  if(GetAdaptersAddresses(AF_UNSPEC,0,0,aa,&len)==NO_ERROR){
    IP_ADAPTER_ADDRESSES *p;
    for(p=aa;p;p=p->Next) if(p->IfType==IF_TYPE_IEEE80211){
      found=1; if(p->OperStatus==IfOperStatusUp) *up=1;
      else if(*up<0) *up=0;
    }
  } else { free(aa); return -1; }
  free(aa); return found;
}
static int win_devclass_present(const GUID *g){
  HDEVINFO h=SetupDiGetClassDevsA(g,0,0,DIGCF_PRESENT);
  SP_DEVINFO_DATA d; int found;
  if(h==INVALID_HANDLE_VALUE) return -1;
  d.cbSize=sizeof d;
  found=SetupDiEnumDeviceInfo(h,0,&d)?1:0;
  SetupDiDestroyDeviceInfoList(h);
  return found;
}
#endif /* _WIN32 */
static const char *tri(int v){ return v>0?"1":v==0?"0":"?"; }
/* static capability declaration: "store,report;dev2:..." */
static void device_caps(char *out,size_t cap){
  const char *env=getenv("IPIN_DEVICE_CAPS");
  struct utsname un; const char *os; char sens[96];
  int bat=-1,batp=-1,chg=-1,wifi=-1,wup=-1,bt=-1,bton=-1;
  int gps=-1,mic=-1,cam=-1;
  if(env&&env[0]){
    snprintf(out,cap,"store,report;%s",env); sanitize(out); return;
  }
  uname(&un);
#if defined(_WIN32)
  os="windows";
  bat=win_battery(&batp,&chg); wifi=win_wifi(&wup);
  { static const GUID BTG={0xE0CBF06C,0xCD8B,0x4647,
      {0xBB,0x8A,0x26,0x3B,0x43,0xF0,0xF9,0x74}};
    static const GUID CAMG={0xCA3E7AB9,0xB4C3,0x4AE6,
      {0x82,0x51,0x57,0x9E,0xF9,0x33,0x89,0x0F}};
    bt=win_devclass_present(&BTG); cam=win_devclass_present(&CAMG); }
  snprintf(sens,sizeof sens,"?");
#elif defined(__APPLE__)
  os="macos"; snprintf(sens,sizeof sens,"?");
#else
  { struct stat st; os=(stat("/system/build.prop",&st)==0)?"android":"linux"; }
  bat=linux_battery(&batp,&chg); wifi=linux_wifi(&wup); bt=linux_bt(&bton);
  mic=linux_dev_present("/dev/snd","pcmC",'c');
  cam=linux_dev_present("/dev","video",0);
  linux_sensors(sens,sizeof sens);
  if(!strcmp(os,"android")){
    /* Android SELinux hides sysfs from app/shell uids: absence of
       evidence is NOT evidence of absence (Meizu 20 shell test
       2026-12-26 reported bat=0 bt=0 sens=none on a phone with all
       three). Only positive evidence counts; the APK wrapper's
       IPIN_DEVICE_CAPS declaration is authoritative on Android. */
    if(batp==0) batp=-1;
    if(bt==0) bt=-1;
    if(!strcmp(sens,"none")) snprintf(sens,sizeof sens,"?");
  }
#endif
  (void)bat; (void)chg; (void)wup; (void)bton;
  snprintf(out,cap,
    "store,report;dev2:os=%s,arch=%s,bat=%s,wifi=%s,bt=%s,gps=%s,"
    "mic=%s,cam=%s,sens=%s",
    os,un.machine,tri(batp),tri(wifi),tri(bt),tri(gps),tri(mic),
    tri(cam),sens);
  sanitize(out);
}
/* dynamic status for HEARTBEAT_STATUS: "st2:bat=87,chg=1,wifi=1,bt=0" */
static void device_status(char *out,size_t cap){
  const char *sf=getenv("IPIN_STATUS_FILE");
  int bat=-1,batp=-1,chg=-1,wifi=-1,wup=-1,bt=-1,bton=-1; size_t o;
  if(sf&&sf[0]&&read_trim(sf,out,cap)&&out[0]){
    sanitize(out);
    if(strncmp(out,"st2:",4)){ /* wrap bare field list */
      char tmp[160]; snprintf(tmp,sizeof tmp,"st2:%s",out);
      snprintf(out,cap,"%s",tmp);
    }
    return;
  }
#if defined(_WIN32)
  bat=win_battery(&batp,&chg); wifi=win_wifi(&wup);
#elif defined(__APPLE__)
  (void)batp;
#else
  bat=linux_battery(&batp,&chg); wifi=linux_wifi(&wup); bt=linux_bt(&bton);
#endif
  (void)wifi; (void)bt;
  o=(size_t)snprintf(out,cap,"st2:");
  if(bat>=0) o+=(size_t)snprintf(out+o,cap-o,"%sbat=%d",o>4?",":"",bat);
  if(chg>=0) o+=(size_t)snprintf(out+o,cap-o,"%schg=%d",o>4?",":"",chg);
  if(wup>=0) o+=(size_t)snprintf(out+o,cap-o,"%swifi=%d",o>4?",":"",wup);
  if(bton>=0) o+=(size_t)snprintf(out+o,cap-o,"%sbt=%d",o>4?",":"",bton);
  if(o==4) snprintf(out,cap,"st2:unknown");
}
/* Per-capability levels: policy lives in core/ipin_cap.c (native C,
   owner decision 2026-12-26); this shell only executes. Owner may
   raise levels via IPIN_CAP_LEVELS or a signed set-level switch,
   floors cannot be lowered. Level-3 items are OFF by default; the
   owner enables each item by signed switch (state file below) or
   local bootstrap env IPIN_CAP_L3_ENABLED. State is re-read on
   every call, so revocation takes effect immediately. */
static void list_subtract(char *list,const char *off){
  char out[512]="",buf[512],*save=0,*t; size_t o=0;
  if(!off||!off[0]) return;
  snprintf(buf,sizeof buf,"%s",list);
  for(t=strtok_r(buf,",",&save);t;t=strtok_r(0,",",&save)){
    if(ipin_cap_list_has(off,t)) continue;
    o+=(size_t)snprintf(out+o,sizeof out-o,"%s%s",o?",":"",t);
  }
  snprintf(list,512,"%s",out);
}
static void cap_state_load3(char *l3,size_t l3cap,char *levels,
                            size_t lvccap,char *pool,size_t poolcap){
  char p[600],line[512],l3off[512]="",pooloff[512]=""; FILE *f;
  snprintf(l3,l3cap,"%s",getenv("IPIN_CAP_L3_ENABLED")?
           getenv("IPIN_CAP_L3_ENABLED"):"");
  snprintf(levels,lvccap,"%s",getenv("IPIN_CAP_LEVELS")?
           getenv("IPIN_CAP_LEVELS"):"");
  if(pool) snprintf(pool,poolcap,"%s",getenv("IPIN_CAP_POOL_ENABLED")?
           getenv("IPIN_CAP_POOL_ENABLED"):"");
  path_of(p,sizeof p,"cap-switch.state"); f=fopen(p,"r");
  if(!f) return;
  while(fgets(line,sizeof line,f)){
    line[strcspn(line,"\n")]=0;
    if(!strncmp(line,"l3=",3)&&line[3]){
      size_t o=strlen(l3);
      snprintf(l3+o,l3cap-o,"%s%s",o?",":"",line+3);
    } else if(!strncmp(line,"levels=",7)&&line[7]){
      size_t o=strlen(levels);
      snprintf(levels+o,lvccap-o,"%s%s",o?",":"",line+7);
    } else if(pool&&!strncmp(line,"pool=",5)&&line[5]){
      size_t o=strlen(pool);
      snprintf(pool+o,poolcap-o,"%s%s",o?",":"",line+5);
    } else if(!strncmp(line,"l3_off=",7)){
      snprintf(l3off,sizeof l3off,"%s",line+7);
    } else if(!strncmp(line,"pool_off=",9)){
      snprintf(pooloff,sizeof pooloff,"%s",line+9);
    }
  }
  fclose(f);
  /* explicit owner switch-off beats env bootstrap: an item the
     owner turned off stays off even if IPIN_CAP_* env lists it */
  list_subtract(l3,l3off);
  if(pool) list_subtract(pool,pooloff);
}
static void cap_state_load(char *l3,size_t l3cap,char *levels,size_t lvccap){
  cap_state_load3(l3,l3cap,levels,lvccap,0,0);
}
/* exact-field id log: "<ts> <id> ..." lines, id compared as a
   whole field (substring matching let one id shadow another) */
static int id_log_seen(const char *file,const char *id){
  char p[600],line[512]; FILE *f; int seen=0;
  path_of(p,sizeof p,file); f=fopen(p,"r"); if(!f) return 0;
  while(fgets(line,sizeof line,f)){
    char ts[32],lid[65];
    if(sscanf(line,"%31s %64s",ts,lid)==2&&!strcmp(lid,id)){ seen=1; break; }
  }
  fclose(f); return seen;
}
static int id_log_append(const char *file,const char *id,const char *what){
  char p[600]; FILE *f;
  path_of(p,sizeof p,file); f=fopen(p,"a"); if(!f) return 0;
  fprintf(f,"%ld %s %s\n",(long)time(0),id,what);
  if(fclose(f)!=0) return 0;
  chmod(p,0600); return 1;
}
static int cap_required_level(const char *cap){
  char l3[512],levels[512]; cap_state_load(l3,sizeof l3,levels,sizeof levels);
  return ipin_cap_level(cap,levels);
}
static int cap_owner_allowed(const char *sender){
  const char *e=getenv("IPIN_CAP_OWNER_IDS"); char buf[1024],*save=0,*t;
  if(!strcmp(sender,ME.id)) return 1; /* self = seed-code owner */
  if(!e||!e[0]) return 0;
  snprintf(buf,sizeof buf,"%s",e);
  for(t=strtok_r(buf,",; \t",&save);t;t=strtok_r(0,",; \t",&save))
    if(!strcmp(t,sender)) return 1;
  return 0;
}
static void cap_declare_payload(char *out,size_t cap){
  /* description text is shell display data (core keeps name+floor) */
  static const char *const DESC[]={"list shared code files and functions",
    "device status","list shared file names","read one shared code file",
    "simulated light on off toggle",
    "run owner python code natively (L3 confirm)",
    "append text to one shared code file"};
  size_t i,o=(size_t)snprintf(out,cap,"cap1\n");
  for(i=0;i<(size_t)IPIN_NCAPS;i++)
    o+=(size_t)snprintf(out+o,cap-o,"%s:%d:%s\n",IPIN_CAPS[i].name,
                        cap_required_level(IPIN_CAPS[i].name),DESC[i]);
}
static int cmd_caps(void){
  char caps[384],st[192],decl[1024];
  device_caps(caps,sizeof caps); device_status(st,sizeof st);
  cap_declare_payload(decl,sizeof decl);
  home_init();
  printf("caps: %s\nstatus: %s\nseed_custody: %s\nhost_trust: %s "
         "(self-reported, unverified)\nactions:\n%s",
         caps,st,seed_custody_str(),host_trust_str(),decl);
  return 0;
}

/* ---- callable capabilities (2026-12-26) ----
   Declared actions only; NO shell, NO arbitrary path. Level 2 is
   read-only (status, files.list names in the shared dir). Level 3
   executes (light.sim simulated state file) and requires BOTH
   owner_confirm=1 in the signed call AND caller id allowlisted in
   IPIN_CAP_LEVEL3_IDS on this node (or self). HQ checks the same
   before forwarding; node re-checks, HQ compromise alone cannot
   execute. call_id replay: last 128 ids remembered, duplicates
   refused without re-executing (toggle safety). */
static char NODE_DIR[512]=".";
static void light_state(char *out,size_t cap){
  char p[600]; FILE *f; snprintf(out,cap,"off");
  path_of(p,sizeof p,"light.state"); f=fopen(p,"r");
  if(f){ if(fgets(out,(int)cap,f)) out[strcspn(out,"\n")]=0; fclose(f); }
  if(strcmp(out,"on")&&strcmp(out,"off")) snprintf(out,cap,"off");
}

/* ---- code capabilities: same grading as other capabilities ---- */
static int code_name_ok(const char *n){
  size_t i,len=strlen(n); const char *dot;
  if(!len||len>96||n[0]=='.'||strchr(n,'/')||strchr(n,'\\')||strstr(n,"..")) return 0;
  for(i=0;i<len;i++){ char c=n[i];
    if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')
         ||c=='.'||c=='_'||c=='-')) return 0; }
  dot=strrchr(n,'.'); if(!dot) return 0;
  return !strcmp(dot,".c")||!strcmp(dot,".h")||!strcmp(dot,".py")
      ||!strcmp(dot,".js")||!strcmp(dot,".md")||!strcmp(dot,".txt");
}
static int regular_no_link(const char *fp){
  struct stat st;
#ifdef _WIN32
  return stat(fp,&st)==0&&S_ISREG(st.st_mode);
#else
  return lstat(fp,&st)==0&&S_ISREG(st.st_mode); /* S_ISREG excludes links */
#endif
}
static void code_list(char *result,size_t cap,const char *cid){
  DIR *d=opendir(NODE_DIR); struct dirent *de; int n=0;
  size_t o=(size_t)snprintf(result,cap,"%s\nok\n",cid);
  if(!d){ snprintf(result+o,cap-o,"(no shared dir)"); return; }
  while((de=readdir(d))&&n<50){
    char fp[1024],line[512]; FILE *f;
    if(!code_name_ok(de->d_name)) continue;
    snprintf(fp,sizeof fp,"%s/%s",NODE_DIR,de->d_name);
    if(!regular_no_link(fp)) continue;
    o+=(size_t)snprintf(result+o,cap-o,"%s%s",n?"\n":"",de->d_name); n++;
    f=fopen(fp,"r"); if(!f) continue;
    while(fgets(line,sizeof line,f)&&o<cap-256){
      char *fn=0;
      if(!strncmp(line,"def ",4)) fn=line+4;
      else if(!strncmp(line,"function ",9)) fn=line+9;
      if(fn){ char name[96]; size_t k=0;
        while(fn[k]&&fn[k]!='('&&fn[k]!=' '&&k<sizeof name-1){name[k]=fn[k];k++;}
        name[k]=0; if(k) o+=(size_t)snprintf(result+o,cap-o," %s()",name); }
    }
    fclose(f);
    if(o>cap-512) break;
  }
  closedir(d);
  if(!n) snprintf(result+o,cap-o,"(no code files)");
}
static void code_read(char *result,size_t cap,const char *cid,
                      const char *args){
  char fp[1024]; FILE *f; size_t r,o;
  if(!code_name_ok(args)){
    snprintf(result,cap,"%s\nerror\ncode.read takes one shared file name",cid);
    return; }
  snprintf(fp,sizeof fp,"%s/%s",NODE_DIR,args);
  if(!regular_no_link(fp)){
    snprintf(result,cap,"%s\nerror\nno such shared code file",cid);
    return; }
  f=fopen(fp,"r");
  if(!f){ snprintf(result,cap,"%s\nerror\nno such shared code file",cid);
    return; }
  o=(size_t)snprintf(result,cap,"%s\nok\n",cid);
  r=fread(result+o,1,cap-o-1,f); result[o+r]=0; fclose(f);
}
static void code_write(char *result,size_t cap,const char *cid,
                       const char *args){
  char name[128],fp[1024]; const char *sp=strchr(args,' '); FILE *f;
  if(!sp||(size_t)(sp-args)>=sizeof name){
    snprintf(result,cap,"%s\nerror\ncode.write args: <file> <text>",cid);
    return; }
  snprintf(name,sizeof name,"%.*s",(int)(sp-args),args);
  if(!code_name_ok(name)||!sp[1]){
    snprintf(result,cap,"%s\nerror\nbad code file name or empty text",cid);
    return; }
  snprintf(fp,sizeof fp,"%s/%s",NODE_DIR,name);
  { struct stat st;
#ifndef _WIN32
    if(lstat(fp,&st)==0&&!S_ISREG(st.st_mode)){
#else
    if(stat(fp,&st)==0&&!S_ISREG(st.st_mode)){
#endif
      snprintf(result,cap,"%s\nerror\ncode write refused (not a regular file)",cid);
      return; } }
  f=fopen(fp,"a"); if(!f){
    snprintf(result,cap,"%s\nerror\ncode write failed",cid); return; }
  fprintf(f,"%s\n",sp+1); fclose(f);
  snprintf(result,cap,"%s\nok\ncode.write appended to %s",cid,name);
}
/* Runtime form (owner correction 2026-12-26): IPIN itself runs
   natively resident on the machine, never in a sandbox. Owner code
   runs natively on the machine after level-3 confirmation
   (native=1). The sandbox is only a tool trial option (ipin try)
   and for safely executing shared untrusted code (native=0). */
static void code_run(char *result,size_t cap,const char *cid,
                     const char *args,int native){
#ifndef _WIN32
  char fp[1024],tmpd[1100]="/tmp/ipin-sandbox-XXXXXX",dst[1100];
  FILE *in,*out; int pipefd[2]; pid_t pid; size_t o; int status=0;
  if(!code_name_ok(args)||strcmp(args+strlen(args)-3,".py")){
    snprintf(result,cap,"%s\nerror\ncode.run takes one shared .py file",cid);
    return; }
  snprintf(fp,sizeof fp,"%s/%s",NODE_DIR,args);
  if(!regular_no_link(fp)){
    snprintf(result,cap,"%s\nerror\nno such shared code file",cid);
    return; }
  in=fopen(fp,"r"); if(!in){
    snprintf(result,cap,"%s\nerror\nno such code file",cid); return; }
  if(native){ /* owner code: run the real file, in place */
    snprintf(dst,sizeof dst,"%s",fp);
    snprintf(tmpd,sizeof tmpd,"%s",NODE_DIR);
    fclose(in);
  } else { /* sandbox trial / shared untrusted code: isolated copy */
    if(!mkdtemp(tmpd)){ fclose(in);
      snprintf(result,cap,"%s\nerror\nsandbox unavailable",cid); return; }
    snprintf(dst,sizeof dst,"%s/%s",tmpd,args);
    out=fopen(dst,"w");
    if(out){ char buf[4096]; size_t r;
      while((r=fread(buf,1,sizeof buf,in))>0) fwrite(buf,1,r,out);
      fclose(out); }
    fclose(in);
  }
  if(pipe(pipefd)){ snprintf(result,cap,"%s\nerror\nsandbox pipe failed",cid);
    return; }
  pid=fork();
  if(pid==0){
    struct rlimit rl;
    char *envp[]={"PATH=/usr/bin:/bin","PYTHONDONTWRITEBYTECODE=1",0};
    char *argv[]={"python3","-I",dst,0}; int fd;
    dup2(pipefd[1],1); dup2(pipefd[1],2);
    for(fd=3;fd<1024;fd++) close(fd); /* no inherited sockets/files */
    if(chdir(tmpd)) _exit(127);
    if(!native){
    /* sandbox only: read-only trial, best effort per platform: no new
       privileges, own network namespace (no network), tight
       rlimits, isolated cwd copy. Full FS isolation needs a
       mount namespace/root and is NOT claimed (PARTIAL). */
#ifdef __linux__
    { extern int unshare(int); extern int prctl(int,unsigned long,
        unsigned long,unsigned long,unsigned long);
      if(prctl(38 /*PR_SET_NO_NEW_PRIVS*/,1,0,0,0)
         ||unshare(0x40000000 /*CLONE_NEWNET*/)) _exit(126); }
#endif
    rl.rlim_cur=rl.rlim_max=3; setrlimit(RLIMIT_CPU,&rl);
    rl.rlim_cur=rl.rlim_max=256<<20; setrlimit(RLIMIT_AS,&rl);
    rl.rlim_cur=rl.rlim_max=1<<20; setrlimit(RLIMIT_FSIZE,&rl);
    rl.rlim_cur=rl.rlim_max=64; setrlimit(RLIMIT_NOFILE,&rl);
#ifdef RLIMIT_NPROC
    rl.rlim_cur=rl.rlim_max=64; setrlimit(RLIMIT_NPROC,&rl);
#endif
    } else { /* native owner run: only a CPU bound so a runaway
                script cannot wedge the resident node */
      rl.rlim_cur=rl.rlim_max=10; setrlimit(RLIMIT_CPU,&rl); }
    execve("/usr/bin/python3",argv,envp); _exit(127);
  }
  close(pipefd[1]);
  o=(size_t)snprintf(result,cap,"%s\nok\n%s: ",cid,
                     native?"native":"sandbox");
  { ssize_t r; time_t deadline=time(0)+4;
    /* bounded wait: 4s wall clock total, trickle output included */
    for(;;){ fd_set rf; struct timeval tv; int sel;
      if(time(0)>=deadline){ kill(pid,SIGKILL); break; }
      FD_ZERO(&rf); FD_SET(pipefd[0],&rf); tv.tv_sec=1; tv.tv_usec=0;
      sel=select(pipefd[0]+1,&rf,0,0,&tv);
      if(sel>0){ r=read(pipefd[0],result+o,cap-o-1);
        if(r<=0) break; o+=(size_t)r; result[o]=0;
        if(o>cap-64){ kill(pid,SIGKILL); break; } }
      else if(sel<0) break;
    } }
  close(pipefd[0]); waitpid(pid,&status,0);
  if(!native){ unlink(dst); rmdir(tmpd); }
  if(o>=cap-64) result[cap-1]=0;
  else snprintf(result+o,cap-o,"\n[%s exit %d]",
                native?"native":"sandbox",
                WIFEXITED(status)?WEXITSTATUS(status):-1);
#else
  if(!native){
    snprintf(result,cap,"%s\nerror\nsandbox trial unavailable on this platform",cid);
    return; }
  { char cmd[1200],buf[1024]; FILE *pp; size_t o; int st;
    if(!code_name_ok(args)||strcmp(args+strlen(args)-3,".py")){
      snprintf(result,cap,"%s\nerror\ncode.run takes one .py file",cid);
      return; }
    snprintf(cmd,sizeof cmd,"python \"%s\\%s\" 2>&1",NODE_DIR,args);
    pp=_popen(cmd,"r");
    if(!pp){ snprintf(result,cap,"%s\nerror\nnative run failed",cid);
             return; }
    o=(size_t)snprintf(result,cap,"%s\nok\nnative: ",cid);
    while(o<cap-64&&fgets(buf,sizeof buf,pp)){
      size_t l=strlen(buf); if(l>cap-o-64) l=cap-o-64;
      memcpy(result+o,buf,l); o+=l; result[o]=0; }
    st=_pclose(pp);
    snprintf(result+o,cap-o,"\n[native exit %d]",st); }
#endif
}
static int handle_cap_call(int fd,const ipin_frame *fr){
  char payload[2048]; char *cf[6]; int cnf;
  char *cid,*target,*cap,*confirm,*args,*proof;
  char result[8192]; int req;
  /* truncated payload refused: executing a cut args/proof field
     is acting on bytes the signer did not sign */
  if(fr->plen>=sizeof payload||memchr(fr->payload,0,fr->plen)){
    snprintf(result,sizeof result,"invalid\nerror\nmalformed call");
    return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
  }
  memcpy(payload,fr->payload,fr->plen); payload[fr->plen]=0;
  cnf=split_lines(payload,cf,6);
  cid=cnf>0?cf[0]:0; target=cnf>1?cf[1]:0; cap=cnf>2?cf[2]:0;
  confirm=cnf>3?cf[3]:0; args=cnf>4?cf[4]:""; proof=cnf>5?cf[5]:0;
  if(cnf<4||!cid||!target||!cap||!confirm||!cap_id_ok(cid)
     ||!cap_name_ok(cap)||strlen(target)>63||strlen(args)>512
     ||(proof&&strlen(proof)>=IPIN_CAP_PROOF_MAX)
     ||(strcmp(confirm,"0")&&strcmp(confirm,"1")
     &&strcmp(confirm,"2"))){
    snprintf(result,sizeof result,"%s\nerror\nmalformed call",
             cid&&cap_id_ok(cid)?cid:"invalid");
    return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
  }
  if(strcmp(target,ME.id)&&strcmp(target,MY_NAME)){
    snprintf(result,sizeof result,"%s\nerror\nnot this node",cid);
    return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
  }
  { static ipin_cap_replay replay; static ipin_cap_gate shared_gate;
    static int gate_init=0;
    /* call_id replay: memory ring + persisted exact log, recorded
       BEFORE execution; restart and ring wrap (128) no longer
       reopen replay, and a persistence failure refuses the call */
    if(id_log_seen("cap-call.log",cid)
       ||!ipin_cap_replay_check(&replay,cid)
       ||!id_log_append("cap-call.log",cid,cap)){
      snprintf(result,sizeof result,"%s\nerror\nduplicate call_id refused",cid);
      return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
    }
    req=cap_required_level(cap);
    if(!req){
      snprintf(result,sizeof result,"%s\nerror\nunknown capability",cid);
      return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
    }
    { int mode=atoi(confirm);
      int allow=cap_level3_allowed(fr->sender,ME.id);
      int caller=allow?3:(mode==2?1:2);
      char l3[512],levels[512],pool[512];
      char signer[64]; long pexp=0; int proof_sig=0,proof_owner=0,
           proof_pool=0,shared;
      cap_state_load3(l3,sizeof l3,levels,sizeof levels,
                      pool,sizeof pool);
      if(proof&&ipin_cap_proof_verify(proof,mode,cid,target,cap,
            fr->sender,args,time(0),signer,&pexp)
         &&pexp>time(0)&&pexp<=time(0)+3600){
        proof_sig=1;
        proof_owner=cap_owner_allowed(signer);
        proof_pool=proof_owner
          ||id_in_env_list("IPIN_CAP_POOL_IDS",signer)
          ||id_in_env_list("IPIN_PRIMARY_HQ_IDS",signer);
      }
      /* shared membership is node-local state or an HQ/owner pool
         proof -- confirm=2 alone (even allowlisted) grants none */
      shared=ipin_cap_list_has(pool,cap)||proof_pool;
      int verdict=ipin_cap_decide3(cap,levels,caller,
                                  mode,allow,shared,
                                  ipin_cap_list_has(l3,cap),args,
                                  proof_owner,proof_pool);
      if(verdict!=IPIN_CAP_ALLOW){
        printf("cap DENY %s from %s verdict=%d\n",cap,fr->sender,verdict);
        snprintf(result,sizeof result,
                 "%s\nerror\npermission denied verdict %d",cid,verdict);
        return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
      }
      if(mode==2){ /* shared pool second-layer rate gate in core */
        if(!gate_init){ ipin_cap_gate_init(&shared_gate,30,60,0);
          gate_init=1; }
        if(!ipin_cap_gate_check(&shared_gate,time(0))){
          snprintf(result,sizeof result,
                   "%s\nerror\nshared pool rate limit",cid);
          return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
        }
      }
    }
  }
  if(!strcmp(cap,"status")){
    char caps[384],st[192],light[16];
    device_caps(caps,sizeof caps); device_status(st,sizeof st);
    light_state(light,sizeof light);
    snprintf(result,sizeof result,
             "%s\nok\nname=%s id=%s caps=%s status=%s light.sim=%s",
             cid,MY_NAME,ME.id,caps,st,light);
  } else if(!strcmp(cap,"files.list")){
    DIR *d; struct dirent *de; int n=0; size_t o;
    if(args[0]&&strcmp(args,".")){
      snprintf(result,sizeof result,
               "%s\nerror\nfiles.list takes no path argument",cid);
      return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
    }
    o=(size_t)snprintf(result,sizeof result,"%s\nok\n",cid);
    d=opendir(NODE_DIR);
    if(!d) o+=(size_t)snprintf(result+o,sizeof result-o,"(no shared dir)");
    else {
      while((de=readdir(d))&&n<50){
        char name[256]; struct stat st; char fp[1024];
        if(de->d_name[0]=='.') continue;
        snprintf(fp,sizeof fp,"%s/%s",NODE_DIR,de->d_name);
#ifdef _WIN32
        if(stat(fp,&st)||!S_ISREG(st.st_mode)) continue;
#else
        if(lstat(fp,&st)||!S_ISREG(st.st_mode)) continue;
#endif
        snprintf(name,sizeof name,"%s",de->d_name); sanitize(name);
        o+=(size_t)snprintf(result+o,sizeof result-o,"%s%s",
                            n?",":"",name);
        n++; if(o>sizeof result-512) break;
      }
      closedir(d);
      if(!n) o+=(size_t)snprintf(result+o,sizeof result-o,"(empty)");
    }
  } else if(!strcmp(cap,"code.list")){
    code_list(result,sizeof result,cid);
  } else if(!strcmp(cap,"code.read")){
    code_read(result,sizeof result,cid,args);
  } else if(!strcmp(cap,"code.write")){
    code_write(result,sizeof result,cid,args);
  } else if(!strcmp(cap,"code.run")){
    code_run(result,sizeof result,cid,args,1); /* owner L3: native */
  } else { /* light.sim */
    char cur[16],p[600]; FILE *f;
    light_state(cur,sizeof cur);
    if(!strcmp(args,"on")) snprintf(cur,sizeof cur,"on");
    else if(!strcmp(args,"off")) snprintf(cur,sizeof cur,"off");
    else if(!strcmp(args,"toggle"))
      snprintf(cur,sizeof cur,"%s",strcmp(cur,"on")?"on":"off");
    else if(strcmp(args,"status")){
      snprintf(result,sizeof result,
               "%s\nerror\nlight.sim args: on|off|toggle|status",cid);
      return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
    }
    if(strcmp(args,"status")){
      path_of(p,sizeof p,"light.state"); f=fopen(p,"w");
      if(!f){ snprintf(result,sizeof result,"%s\nerror\nstate write failed",cid);
              return send_msg(fd,IPIN_MSG_CAP_RESULT,result); }
      fprintf(f,"%s\n",cur); fclose(f);
    }
    snprintf(result,sizeof result,"%s\nok\nlight.sim=%s (simulated)",cid,cur);
  }
  printf("cap call %s %s from %s -> %s\n",cid,cap,fr->sender,
         strstr(result,"\nok\n")?"ok":"error");
  return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
}
/* Owner switch (type 29): core decides, shell records + persists.
   State file holds only switch-granted items (env bootstrap is
   merged at read time, never written back). */
/* 1=cap-switch.state durably replaced (atomic, 0600), 0=failed
   (old file kept, failure logged). Caller must reply error on 0:
   switch state is re-read from this file, so a failed save means
   the switch did NOT take effect and must not report ok. */
static int cap_state_save(const char *l3,const char *levels,
                           const char *pool,const char *l3off,
                           const char *pooloff){
  char p[600],buf[2816]; int n;
  path_of(p,sizeof p,"cap-switch.state");
  n=snprintf(buf,sizeof buf,"l3=%s\nlevels=%s\npool=%s\n"
             "l3_off=%s\npool_off=%s\n",
             l3,levels,pool?pool:"",l3off?l3off:"",
             pooloff?pooloff:"");
  if(n<0||n>=(int)sizeof buf
     ||!write_file_atomic(p,(unsigned char*)buf,(size_t)n)){
    printf("cap_state_save: cap-switch.state write failed "
           "(old file kept, switch not applied)\n");
    fflush(stdout);
    return 0;
  }
  return 1;
}
static void list_toggle(char *list,size_t cap,const char *item,int on){
  char out[512]="",buf[512],*save=0,*t; size_t o=0;
  snprintf(buf,sizeof buf,"%s",list);
  for(t=strtok_r(buf,",",&save);t;t=strtok_r(0,",",&save)){
    if(!strcmp(t,item)) continue;
    o+=(size_t)snprintf(out+o,sizeof out-o,"%s%s",o?",":"",t);
  }
  if(on) o+=(size_t)snprintf(out+o,sizeof out-o,"%s%s",o?",":"",item);
  snprintf(list,cap,"%s",out);
}
static int handle_cap_switch(int fd,const ipin_frame *fr){
  static ipin_cap_replay replay;
  char payload[1024]; char *sf[6]; int snf;
  char *sid,*target,*kind,*cap,*value,*confirm;
  char result[1024],p[600]; FILE *f; int k=0,verdict,fresh;
  long vnum=0;
  if(fr->plen>=sizeof payload||memchr(fr->payload,0,fr->plen)){
    snprintf(result,sizeof result,"invalid\nerror\nmalformed switch");
    return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
  }
  memcpy(payload,fr->payload,fr->plen); payload[fr->plen]=0;
  snf=split_lines(payload,sf,6);
  sid=snf>0?sf[0]:0; target=snf>1?sf[1]:0; kind=snf>2?sf[2]:0;
  cap=snf>3?sf[3]:0; value=snf>4?sf[4]:0; confirm=snf>5?sf[5]:0;
  if(snf!=6||!sid||!target||!kind||!cap||!value||!confirm
     ||!cap_id_ok(sid)||!cap_name_ok(cap)||strlen(target)>63
     ||!parse_long_strict(value,&vnum)
     ||(strcmp(confirm,"0")&&strcmp(confirm,"1"))){
    snprintf(result,sizeof result,"%s\nerror\nmalformed switch",
             sid&&cap_id_ok(sid)?sid:"invalid");
    return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
  }
  if(strcmp(target,ME.id)&&strcmp(target,MY_NAME)){
    snprintf(result,sizeof result,"%s\nerror\nnot this node",sid);
    return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
  }
  if(!strcmp(kind,"l3-on")) k=IPIN_SW_L3_ON;
  else if(!strcmp(kind,"l3-off")) k=IPIN_SW_L3_OFF;
  else if(!strcmp(kind,"pool-on")) k=IPIN_SW_POOL_ON;
  else if(!strcmp(kind,"pool-off")) k=IPIN_SW_POOL_OFF;
  else if(!strcmp(kind,"set-level")) k=IPIN_SW_SET_LEVEL;
  /* replay: in-memory ring + exact-field recorded log (restart) */
  fresh=ipin_cap_replay_check(&replay,sid)
        &&!id_log_seen("cap-switch.log",sid);
  verdict=k?ipin_cap_switch_decide(k,cap,(int)vnum,
              cap_owner_allowed(fr->sender),!strcmp(confirm,"1"),fresh)
           :IPIN_CAP_DENY_UNKNOWN;
  /* pool-on/off now lands in node-local pool state (owner-signed
     + confirm for pool-on, core-decided above): this is the state
     handle_cap_call checks instead of trusting confirm=2 */
  /* record the attempt BEFORE applying: replay log is the
     persistence, a crash after apply must not reopen replay.
     Persistence failure refuses an otherwise-allowed switch. */
  { char what[256];
    snprintf(what,sizeof what,"%s %s %s %s verdict=%d",
             fr->sender,kind,cap,value,verdict);
    if(!id_log_append("cap-switch.log",sid,what)
       &&verdict==IPIN_CAP_ALLOW) verdict=IPIN_CAP_DENY_REPLAY;
  }
  if(verdict==IPIN_CAP_ALLOW){
    /* load state-file part only (strip env bootstrap by re-reading) */
    char l3[512]="",levels[512]="",pool[512]="",line[512];
    char l3off[512]="",pooloff[512]="";
    path_of(p,sizeof p,"cap-switch.state"); f=fopen(p,"r");
    if(f){ while(fgets(line,sizeof line,f)){
             line[strcspn(line,"\n")]=0;
             if(!strncmp(line,"l3=",3)) snprintf(l3,sizeof l3,"%s",line+3);
             else if(!strncmp(line,"levels=",7))
               snprintf(levels,sizeof levels,"%s",line+7);
             else if(!strncmp(line,"pool_off=",9))
               snprintf(pooloff,sizeof pooloff,"%s",line+9);
             else if(!strncmp(line,"pool=",5))
               snprintf(pool,sizeof pool,"%s",line+5);
             else if(!strncmp(line,"l3_off=",7))
               snprintf(l3off,sizeof l3off,"%s",line+7);
           } fclose(f); }
    if(k==IPIN_SW_L3_ON){ list_toggle(l3,sizeof l3,cap,1);
      list_toggle(l3off,sizeof l3off,cap,0); }
    else if(k==IPIN_SW_L3_OFF){ list_toggle(l3,sizeof l3,cap,0);
      list_toggle(l3off,sizeof l3off,cap,1); }
    else if(k==IPIN_SW_POOL_ON){ list_toggle(pool,sizeof pool,cap,1);
      list_toggle(pooloff,sizeof pooloff,cap,0); }
    else if(k==IPIN_SW_POOL_OFF){ list_toggle(pool,sizeof pool,cap,0);
      list_toggle(pooloff,sizeof pooloff,cap,1); }
    else if(k==IPIN_SW_SET_LEVEL){
      char item[80]; snprintf(item,sizeof item,"%s=%ld",cap,vnum);
      /* replace existing grading for this cap */
      char out[512]="",buf[512],*sv=0,*t; size_t o=0;
      snprintf(buf,sizeof buf,"%s",levels);
      for(t=strtok_r(buf,",",&sv);t;t=strtok_r(0,",",&sv)){
        char *eq=strchr(t,'=');
        if(eq&&(size_t)(eq-t)==strlen(cap)&&!memcmp(t,cap,strlen(cap)))
          continue;
        o+=(size_t)snprintf(out+o,sizeof out-o,"%s%s",o?",":"",t);
      }
      o+=(size_t)snprintf(out+o,sizeof out-o,"%s%s",o?",":"",item);
      snprintf(levels,sizeof levels,"%s",out);
    }
    if(!cap_state_save(l3,levels,pool,l3off,pooloff)){
      /* state file is the switch: not persisted = not applied.
         sid is already in the replay log, retry needs a fresh
         switch id after fixing the disk. */
      printf("cap switch %s %s %s from %s persist_failed=1\n",
             sid,kind,cap,fr->sender);
      snprintf(result,sizeof result,
               "%s\nerror\nswitch persist failed "
               "code=CAP_PERSIST_FAILED",sid);
      return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
    }
  }
  printf("cap switch %s %s %s from %s verdict=%d\n",
         sid,kind,cap,fr->sender,verdict);
  if(verdict!=IPIN_CAP_ALLOW){
    snprintf(result,sizeof result,
             "%s\nerror\nswitch denied verdict %d",sid,verdict);
    return send_msg(fd,IPIN_MSG_CAP_RESULT,result);
  }
  snprintf(result,sizeof result,"%s\nok\nswitch %s %s applied",
           sid,kind,cap);
  if(!send_msg(fd,IPIN_MSG_CAP_RESULT,result)) return 0;
  /* grading/enabled changed: re-declare so HQ/gateway see it */
  { char decl[1024]; cap_declare_payload(decl,sizeof decl);
    send_msg(fd,IPIN_MSG_CAP_DECLARE,decl); }
  return 1;
}
/* send own type-32 announce to HQ (cache) and consume its reply;
   a cap call racing the reply is served, not dropped. Old HQ
   ignores type 32: 3s probe, then carry on. */
static void fs_send_announce_wait(int fd){
  unsigned char ann[512]; size_t an; int i;
  pthread_mutex_lock(&FS_LOCK);
  an=fs_announce_frame_locked(ann,sizeof ann);
  pthread_mutex_unlock(&FS_LOCK);
  if(!an||!send_all(fd,ann,an)) return;
  set_timeout(fd,3);
  for(i=0;i<4;i++){
    static unsigned char b[65536]; size_t n=recv_frame(fd,b,sizeof b);
    ipin_frame fr;
    if(!n||!ipin_unpack(b,n,&fr)) break;
    if(fr.type==IPIN_MSG_CAP_CALL||fr.type==IPIN_MSG_CAP_SWITCH){
      if(!(fr.type==IPIN_MSG_CAP_CALL?handle_cap_call(fd,&fr)
                                     :handle_cap_switch(fd,&fr)))
        break;
      continue; }
    printf("hq: %.*s\n",(int)fr.plen,fr.payload); fflush(stdout);
    if(fr.plen>=3&&(!memcmp(fr.payload,"ok ",3)
                    ||!memcmp(fr.payload,"err",3))) break;
  }
  set_timeout(fd,10);
}
static int cmd_node(const char *hq_in,const char *dir,int once){
  int fd,enq=0; char payload[768]; struct utsname un; DIR *d;
  char hqbuf[128]; const char *hq; size_t approx=0;
  home_init(); snprintf(NODE_DIR,sizeof NODE_DIR,"%s",dir);
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!fs_ensure()){ fprintf(stderr,"fs state unusable\n"); return 2; }
  write_pidfile();
  /* queue first, connect second: entries are on disk before any
     network attempt, so offline / crash / lost ack all resend on
     the next start instead of being lost or blindly re-reported */
  uname(&un);
  { char text[256];
    snprintf(text,sizeof text,"%s %s %s",
             un.nodename,un.sysname,un.machine);
    sanitize(text);
    enq+=outbox_enqueue("device",text); }
  d=opendir(dir);
  if(d){
    struct dirent *de;
    while((de=readdir(d))){
      char fp[1024],sum[420],title[256];
      struct stat st; FILE *f; size_t r;
      if(de->d_name[0]=='.') continue;
      snprintf(fp,sizeof fp,"%s/%s",dir,de->d_name);
#ifdef _WIN32
      if(stat(fp,&st)||!S_ISREG(st.st_mode)) continue;
#else
      if(lstat(fp,&st)||!S_ISREG(st.st_mode)) continue; /* no link escape */
#endif
      sum[0]=0;
      f=fopen(fp,"r");
      if(f){ r=fread(sum,1,400,f); sum[r]=0; fclose(f); sanitize(sum); }
      snprintf(title,sizeof title,"%s",de->d_name); sanitize(title);
      enq+=outbox_enqueue(title,sum);
      approx+=strlen(title)+strlen(sum)+2;
      if(approx>7168) break;
    }
    closedir(d);
  }
  printf("outbox: %d report entries, %d pending in %s/outbox\n",
         enq,outbox_count(),HOME_DIR);
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf);
  if(!hq){ printf("outbox: kept for resend (no HQ found)\n"); return 1; }
  fd=connect_to(hq);
  if(fd<0){ perror("connect hq");
    printf("outbox: %d entries kept for resend on reconnect\n",
           outbox_count());
    return 1; }
  { char caps[384]; device_caps(caps,sizeof caps);
    snprintf(payload,sizeof payload,"%s\n%s\n%s",MY_NAME,hq,caps);
    printf("caps: %s\n",caps); }
  send_register(fd,payload);
  { static unsigned char b[65536]; size_t n=recv_frame(fd,b,sizeof b);
    ipin_frame fr; if(n&&ipin_unpack(b,n,&fr))
      printf("hq: %.*s\n",(int)fr.plen,fr.payload); }
  fs_send_announce_wait(fd);
  if(!outbox_flush(fd)){ close(fd); return 1; }
  /* capability declaration (type26); old HQ ignores it, probe 3s */
  set_timeout(fd,3);
  { char decl[1024]; cap_declare_payload(decl,sizeof decl);
  if(send_msg(fd,IPIN_MSG_CAP_DECLARE,decl)){
    static unsigned char b[65536]; size_t n=recv_frame(fd,b,sizeof b);
    ipin_frame fr;
    if(n&&ipin_unpack(b,n,&fr)&&fr.type==IPIN_MSG_RESULT)
      printf("hq: %.*s\n",(int)fr.plen,fr.payload);
    else printf("cap declare: no ack (old HQ?), actions unavailable\n");
  } }
  set_timeout(fd,10);
  { int st2=-1; long next_hb=0;
    /* Resident service loop: heartbeat every 30s AND capability
       calls as they arrive (select, never sleep past a call).
       Exit on HQ disconnect for supervisor restart. */
    for(;;){
      char st[192]; static unsigned char b[65536]; size_t n;
      ipin_frame fr; fd_set rf; struct timeval tv; int sel;
      if(time(0)>=next_hb){
        device_status(st,sizeof st);
        if(st2<0) set_timeout(fd,3);
        if(!send_msg(fd,st2==0?IPIN_MSG_HEARTBEAT:IPIN_MSG_HEARTBEAT_STATUS,
                     st2==0?"":st)){
          printf("hq connection lost (send), exiting for restart\n");
          close(fd); return 1; }
        n=recv_frame(fd,b,sizeof b);
        if(st2<0){
          set_timeout(fd,10);
          if(n&&ipin_unpack(b,n,&fr)&&(fr.type==IPIN_MSG_CAP_CALL||fr.type==IPIN_MSG_CAP_SWITCH)){
            /* a call raced the first heartbeat: serve it, probe later */
            if(!(fr.type==IPIN_MSG_CAP_CALL?handle_cap_call(fd,&fr):handle_cap_switch(fd,&fr))){ close(fd); return 1; }
          } else if(n&&ipin_unpack(b,n,&fr)&&fr.plen>=12
             &&!memcmp(fr.payload,"ok alive st2",12)){
            st2=1; printf("hq: %.*s [%s]\n",(int)fr.plen,fr.payload,st);
          } else {
            st2=0;
            printf("hq: no status ack (old HQ), plain heartbeat [%s]\n",st);
            if(!send_msg(fd,IPIN_MSG_HEARTBEAT,"")){ close(fd); return 1; }
            n=recv_frame(fd,b,sizeof b);
            if(!n||!ipin_unpack(b,n,&fr)){ close(fd); return 1; }
            if(fr.type==IPIN_MSG_CAP_CALL||fr.type==IPIN_MSG_CAP_SWITCH){
              if(!(fr.type==IPIN_MSG_CAP_CALL?handle_cap_call(fd,&fr):handle_cap_switch(fd,&fr))){ close(fd); return 1; }
            } else printf("hq: %.*s\n",(int)fr.plen,fr.payload);
          }
        } else {
          if(!n||!ipin_unpack(b,n,&fr)){
            printf("hq connection lost (recv), exiting for restart\n");
            close(fd); return 1; }
          if(fr.type==IPIN_MSG_CAP_CALL||fr.type==IPIN_MSG_CAP_SWITCH){
            if(!(fr.type==IPIN_MSG_CAP_CALL?handle_cap_call(fd,&fr):handle_cap_switch(fd,&fr))){ close(fd); return 1; }
          } else printf("hq: %.*s [%s]\n",(int)fr.plen,fr.payload,st);
        }
        if(once) break;
        next_hb=time(0)+30;
        continue;
      }
      FD_ZERO(&rf); FD_SET(fd,&rf);
      tv.tv_sec=1; tv.tv_usec=0;
      sel=select(fd+1,&rf,0,0,&tv);
      if(sel<0){ close(fd); return 1; }
      if(sel==0){ if(!guardian_check()){ close(fd); return 0; }
                  if(fs_maybe_rotate()==1) fs_send_announce_wait(fd);
                  continue; }
      n=recv_frame(fd,b,sizeof b);
      if(!n||!ipin_unpack(b,n,&fr)){
        printf("hq connection lost (recv), exiting for restart\n");
        close(fd); return 1; }
      if(fr.type==IPIN_MSG_CAP_CALL||fr.type==IPIN_MSG_CAP_SWITCH){
        if(!(fr.type==IPIN_MSG_CAP_CALL?handle_cap_call(fd,&fr)
                                       :handle_cap_switch(fd,&fr))){
          close(fd); return 1; }
      } else if(fr.type==IPIN_MSG_RELAY){
        printf("relay from=%s payload=%.*s\n",
               fr.sender,(int)fr.plen,fr.payload);
      } else printf("hq: %.*s\n",(int)fr.plen,fr.payload);
      fflush(stdout);
    }
  }
  close(fd);
  return 0;
}

/* Sign an owner/HQ cap proof out of band (for a caller who is
   allowlisted but not the owner, or an HQ pool proof): the caller
   then passes it with call --proof and the same --id. */
static int cmd_cap_proof(int mode,const char *cid,const char *target,
                         const char *cap,const char *caller,
                         const char *args){
  char proof[IPIN_CAP_PROOF_MAX];
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!ipin_cap_proof_sign(&ME,mode,cid,target,cap,caller,args?args:"",
                          time(0)+300,proof,sizeof proof)){
    fprintf(stderr,"proof sign failed (bad fields?)\n"); return 1; }
  printf("%s\n",proof);
  return 0;
}
static int cmd_call(const char *hq_in,const char *target,const char *cap,
                    const char *args,int confirm,int yes,
                    const char *proof_arg,const char *fixed_id){
  int fd,i; static unsigned char b[65536]; size_t n; ipin_frame fr;
  char hqbuf[128],cid[65],payload[2048],proof[IPIN_CAP_PROOF_MAX]="";
  const char *hq;
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  /* level-3 confirm is a platform owner check, not a flag the
     caller sets on itself: typed CONFIRM here (or --yes as the
     explicit automation form), then an owner proof bound to this
     exact call is signed and appended as the tail field. A proof
     supplied with --proof (owner/HQ signed out of band) is used
     as-is; the node verifies signer + expiry + binding. */
  if(confirm==1&&!proof_arg){
    if(!yes){
      char line[128];
      printf("Owner confirmation: %s on %s. Type CONFIRM: ",cap,target);
      fflush(stdout);
      if(!fgets(line,sizeof line,stdin)||strcmp(line,"CONFIRM\n")){
        printf("call aborted (not sent)\n"); return 2; }
    }
  }
  if(fixed_id) snprintf(cid,sizeof cid,"%s",fixed_id);
  else { unsigned char rnd[8]; int i;
    if(!shell_random(rnd,8)){ fprintf(stderr,"no randomness\n");
      return 1; }
    snprintf(cid,sizeof cid,"cap-%.12s-",ME.id+5);
    for(i=0;i<8;i++) snprintf(cid+17+i*2,3,"%02x",rnd[i]); }
  if(proof_arg) snprintf(proof,sizeof proof,"%s",proof_arg);
  else if(confirm==1){
    if(!ipin_cap_proof_sign(&ME,1,cid,target,cap,ME.id,args?args:"",
                            time(0)+300,proof,sizeof proof)){
      fprintf(stderr,"proof sign failed\n"); return 1; }
  }
  if(proof[0])
    snprintf(payload,sizeof payload,"%s\n%s\n%s\n%d\n%s\n%s",
             cid,target,cap,confirm,args?args:"",proof);
  else
    snprintf(payload,sizeof payload,"%s\n%s\n%s\n%d\n%s",
             cid,target,cap,confirm,args?args:"");
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf); if(!hq) return 1;
  fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
  if(!send_msg(fd,IPIN_MSG_CAP_CALL,payload)){ close(fd); return 1; }
  for(i=0;i<16;i++){
    n=recv_frame(fd,b,sizeof b);
    if(!n||!ipin_unpack(b,n,&fr)){ fprintf(stderr,"no valid result\n");
      close(fd); return 1; }
    if(fr.type==IPIN_MSG_CAP_RESULT){
      char pl[8192]; size_t c=fr.plen<sizeof pl-1?fr.plen:sizeof pl-1;
      memcpy(pl,fr.payload,c); pl[c]=0;
      printf("%s\n",pl); close(fd);
      return strstr(pl,"\nok\n")?0:1;
    }
    printf("hq type=%d: %.*s\n",fr.type,(int)fr.plen,fr.payload);
  }
  close(fd); return 1;
}
/* Owner switch CLI: signed by this identity (owner key). Dangerous
   direction needs an explicit CONFIRM typed here (desktop stand-in
   for unlock/biometric/seed/push approval; mobile shells gate the
   same flag behind their platform check). Wrong/EOF = send nothing,
   so an accidental tap cannot open anything. --yes is the explicit
   automation form of the same confirmation. */
static int cmd_switch(const char *hq_in,const char *target,
                      const char *kind,const char *cap,const char *value,
                      int yes,const char *fixed_id){
  int fd,i,danger,confirm=0; static unsigned char b[65536]; size_t n;
  ipin_frame fr; char hqbuf[128],sid[65],payload[1024]; const char *hq;
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  danger=!strcmp(kind,"l3-on")||!strcmp(kind,"pool-on")
         ||!strcmp(kind,"set-level");
  if(danger&&!yes){
    char line[128];
    printf("Owner confirmation: %s %s on %s. Type CONFIRM: ",
           kind,cap,target); fflush(stdout);
    if(!fgets(line,sizeof line,stdin)||strcmp(line,"CONFIRM\n")){
      printf("switch aborted (not sent)\n"); return 2; }
    confirm=1;
  } else if(danger) confirm=1;
  if(fixed_id) snprintf(sid,sizeof sid,"%s",fixed_id);
  else { unsigned char rnd[8];
    if(!shell_random(rnd,8)){ fprintf(stderr,"no randomness\n");
      return 1; }
    snprintf(sid,sizeof sid,"sw-%.12s-",ME.id+5);
    for(i=0;i<8;i++) snprintf(sid+15+i*2,3,"%02x",rnd[i]); }
  snprintf(payload,sizeof payload,"%s\n%s\n%s\n%s\n%s\n%d",
           sid,target,kind,cap,value?value:"0",confirm);
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf); if(!hq) return 1;
  fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
  if(!send_msg(fd,IPIN_MSG_CAP_SWITCH,payload)){ close(fd); return 1; }
  for(i=0;i<16;i++){
    n=recv_frame(fd,b,sizeof b);
    if(!n||!ipin_unpack(b,n,&fr)){ fprintf(stderr,"no valid result\n");
      close(fd); return 1; }
    if(fr.type==IPIN_MSG_CAP_RESULT){
      char pl[8192]; size_t c=fr.plen<sizeof pl-1?fr.plen:sizeof pl-1;
      memcpy(pl,fr.payload,c); pl[c]=0;
      printf("%s\n",pl); close(fd);
      return strstr(pl,"\nok\n")?0:1;
    }
    printf("hq type=%d: %.*s\n",fr.type,(int)fr.plen,fr.payload);
  }
  close(fd); return 1;
}
/* Tool sandbox trial: try a .py file in the sandbox before the
   owner runs it natively. IPIN itself is native resident; this
   option exists only for trial / shared untrusted code. */
static int cmd_try(const char *file){
  char result[8192],dir[512],base[128]; const char *slash;
  slash=strrchr(file,'/');
#ifdef _WIN32
  if(!slash) slash=strrchr(file,'\\');
#endif
  if(slash){ snprintf(dir,sizeof dir,"%.*s",(int)(slash-file),file);
             snprintf(base,sizeof base,"%s",slash+1); }
  else { snprintf(dir,sizeof dir,"."); snprintf(base,sizeof base,"%s",file); }
  snprintf(NODE_DIR,sizeof NODE_DIR,"%s",dir[0]?dir:".");
  code_run(result,sizeof result,"try",base,0);
  printf("%s\n",result);
  return strstr(result,"\nok\n")?0:1;
}

/* Layered join CLI: request approval to join a layer, and the
   approver decision (signed; approve/revoke need CONFIRM/--yes,
   the desktop stand-in for unlock/biometric/seed/push approval). */
static int join_send(const char *hq_in,int type,const char *payload){
  int fd; static unsigned char b[65536]; size_t n; ipin_frame fr;
  char hqbuf[128]; const char *hq;
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf); if(!hq) return 1;
  fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
  if(!send_msg(fd,type,payload)){ close(fd); return 1; }
  n=recv_frame(fd,b,sizeof b);
  if(n&&ipin_unpack(b,n,&fr)) printf("%.*s\n",(int)fr.plen,fr.payload);
  else { fprintf(stderr,"no valid result\n"); close(fd); return 1; }
  close(fd);
  return (fr.plen>=2&&!memcmp(fr.payload,"ok",2))?0:
         (fr.plen>=7&&!memcmp(fr.payload,"pending",7))?3:1;
}
static void join_random_id(char *out,size_t cap,const char *prefix){
  unsigned char rnd[8]; int i;
  if(!shell_random(rnd,8)){ snprintf(out,cap,"%s-%ld",prefix,(long)time(0)); return; }
  snprintf(out,cap,"%s-%.12s-",prefix,ME.id+5);
  for(i=0;i<8;i++) snprintf(out+strlen(out),3,"%02x",rnd[i]);
}
static int cmd_join(const char *hq,const char *from,const char *to,
                    const char *fixed_id){
  char jid[65],payload[512];
  home_init(); if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(fixed_id) snprintf(jid,sizeof jid,"%s",fixed_id);
  else join_random_id(jid,sizeof jid,"join");
  snprintf(payload,sizeof payload,"%s\n%s\n%s\n%s",jid,from,to,MY_NAME);
  printf("join_id=%s id=%s\n",jid,ME.id);
  return join_send(hq,IPIN_MSG_JOIN_REQUEST,payload);
}
static int cmd_approve(const char *hq,const char *jid,const char *subject,
                       const char *from,const char *to,
                       const char *decision,int yes){
  char payload[768]; int confirm=0;
  if(!strcmp(decision,"reject")&&yes) confirm=1; /* reject of an
    already-approved subject needs confirm at HQ, like revoke */
  if(strcmp(decision,"reject")){
    if(!yes){ char line[128];
      printf("Owner confirmation: %s %s %s->%s. Type CONFIRM: ",
             decision,subject,from,to); fflush(stdout);
      if(!fgets(line,sizeof line,stdin)||strcmp(line,"CONFIRM\n")){
        printf("approve aborted (not sent)\n"); return 2; } }
    confirm=1;
  }
  snprintf(payload,sizeof payload,"%s\n%s\n%s\n%s\n%s\n%d",
           jid,subject,from,to,decision,confirm);
  return join_send(hq,IPIN_MSG_JOIN_DECISION,payload);
}

static int cmd_search(const char *hq_in,const char *word){
  int fd; static unsigned char b[65536]; size_t n; ipin_frame fr;
  char hqbuf[128]; const char *hq;
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf); if(!hq) return 1;
  fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
  send_msg(fd,IPIN_MSG_QUERY,word);
  n=recv_frame(fd,b,sizeof b);
  if(n&&ipin_unpack(b,n,&fr)) printf("%.*s",(int)fr.plen,fr.payload);
  else { fprintf(stderr,"no valid result\n"); return 1; }
  close(fd); return 0;
}
/* ---------- backup / restore ---------- */
/* ---- private store migration / rollback / status ----
   Explicit owner-run switch between legacy plaintext store.txt
   and sealed store.enc. Migration: timestamped plaintext backup
   (0600, owner deletes it after verifying), seal, decrypt-verify
   byte-for-byte, only then remove store.txt. Rollback is the
   mirror image and keeps a sealed backup. Neither runs while an
   HQ is expected to be writing: stop the HQ first (the commands
   cannot see another process's in-memory store). */
static void stamp_name(char *out,size_t cap,const char *base){
  time_t t=time(0); struct tm *tmv=localtime(&t); char ts[32];
  if(tmv) strftime(ts,sizeof ts,"%Y%m%d-%H%M%S",tmv);
  else snprintf(ts,sizeof ts,"%ld",(long)t);
  snprintf(out,cap,"%s.bak-%s",base,ts);
}
static int cmd_store_migrate(void){
  char penc[600],ptxt[600],bak[700];
  unsigned char *plain,*sealed,*back; size_t n=0,sn,pn;
  home_init();
  if(!load_identity()){ printf("run: ipin init <name>\n"); return 1; }
  path_of(penc,sizeof penc,"store.enc");
  path_of(ptxt,sizeof ptxt,"store.txt");
  if(file_exists(penc)){
    printf("already encrypted: store.enc exists, nothing done\n");
    return 0; }
  plain=read_whole(ptxt,&n,STORE_BUF_CAP-1);
  if(!plain){ printf("no store.txt to migrate (fresh HQ: set "
                     "IPIN_STORE_ENC=1 or just start hq after "
                     "creating an empty store.txt)\n"); return 1; }
  stamp_name(bak,sizeof bak,ptxt);
  if(!write_file_atomic(bak,plain,n)){
    printf("backup write failed, migration aborted, store.txt kept\n");
    free(plain); return 1; }
  printf("backup: %s (%zu bytes, PLAINTEXT - delete after verifying)\n",
         bak,n);
  sealed=malloc(n+STORE_ENC_OVERHEAD);
  sn=sealed?store_seal(plain,n,sealed,n+STORE_ENC_OVERHEAD):0;
  if(!sn){ printf("seal failed, migration aborted, store.txt kept\n");
    free(plain); free(sealed); return 1; }
  back=malloc(n?n:1);
  pn=back?store_unseal(sealed,sn,back,n):(size_t)-1;
  if(pn!=n||(n&&memcmp(back,plain,n))){
    printf("verify failed, migration aborted, store.txt kept\n");
    free(plain); free(sealed); free(back); return 1; }
  free(back);
  if(!write_file_atomic(penc,sealed,sn)){
    printf("store.enc write failed, migration aborted, store.txt kept\n");
    free(plain); free(sealed); return 1; }
  free(sealed); memset(plain,0,n); free(plain);
  if(remove(ptxt)!=0){
    printf("store.enc written and verified, but store.txt could "
           "not be removed: remove it manually, HQ ignores it\n");
    return 1; }
  printf("migrated: store.enc %zu bytes sealed+verified, "
         "store.txt removed, backup kept at %s\n",sn,bak);
  printf("note: gateway/midlayer plaintext readers cannot read "
         "store.enc yet; do not migrate production until they "
         "read via HQ frames or gain sealed-store support\n");
  return 0;
}
static int cmd_store_rollback(void){
  char penc[600],ptxt[600],bak[700];
  unsigned char *sealed,*plain; size_t n=0,pn;
  home_init();
  if(!load_identity()){ printf("run: ipin init <name>\n"); return 1; }
  path_of(penc,sizeof penc,"store.enc");
  path_of(ptxt,sizeof ptxt,"store.txt");
  sealed=read_whole(penc,&n,STORE_BUF_CAP+STORE_ENC_OVERHEAD);
  if(!sealed){ printf("no store.enc to roll back\n"); return 1; }
  plain=malloc(STORE_BUF_CAP);
  pn=plain?store_unseal(sealed,n,plain,STORE_BUF_CAP-1):(size_t)-1;
  if(pn==(size_t)-1){
    printf("store.enc decrypt failed (wrong owner seed or "
           "tampered): rollback aborted, nothing changed\n");
    free(sealed); free(plain); return 2; }
  stamp_name(bak,sizeof bak,penc);
  if(!write_file_atomic(bak,sealed,n)){
    printf("sealed backup write failed, rollback aborted\n");
    free(sealed); free(plain); return 1; }
  printf("backup: %s (%zu bytes, sealed)\n",bak,n);
  if(!write_file_atomic(ptxt,plain,pn)){
    printf("store.txt write failed, rollback aborted, store.enc kept\n");
    free(sealed); free(plain); return 1; }
  free(sealed); memset(plain,0,pn); free(plain);
  if(remove(penc)!=0){
    printf("store.txt restored but store.enc could not be removed: "
           "HQ would keep using store.enc, remove it manually\n");
    return 1; }
  printf("rolled back: store.txt %zu bytes restored, store.enc "
         "removed, sealed backup kept at %s\n",pn,bak);
  return 0;
}
static int cmd_store_status(void){
  char penc[600],ptxt[600]; struct stat st;
  home_init();
  if(!load_identity()){ printf("run: ipin init <name>\n"); return 1; }
  path_of(penc,sizeof penc,"store.enc");
  path_of(ptxt,sizeof ptxt,"store.txt");
  printf("owner %s home=%s\n",ME.id,HOME_DIR);
  if(stat(penc,&st)==0)
    printf("store.enc present %ld bytes mode=%o (encrypted, "
           "authoritative)\n",(long)st.st_size,
           (unsigned)(st.st_mode&0777));
  else printf("store.enc absent\n");
  if(stat(ptxt,&st)==0)
    printf("store.txt present %ld bytes mode=%o (legacy PLAINTEXT)\n",
           (long)st.st_size,(unsigned)(st.st_mode&0777));
  else printf("store.txt absent\n");
  if(!store_load()){ printf("store: UNREADABLE with this seed\n");
    return 2; }
  printf("store readable: nodes=%d entries=%d encrypted_mode=%d\n",
         STORE.nnodes,STORE.nentries,STORE_ENC_MODE);
  return 0;
}
static int cmd_backup(void){
  char p[600],bak[IPIN_BACKUP_MAX]; unsigned char seed[32]; FILE *f; size_t n;
  home_init();
  if(!load_identity()){ fprintf(stderr,"not initialized\n"); return 1; }
  if(!HAVE_SEED){ fprintf(stderr,"no seed\n"); return 1; }
  memcpy(seed,MY_SEED,32);
  n=ipin_backup_export(seed,MY_NAME,bak,sizeof bak);
  if(!n){ fprintf(stderr,"backup failed\n"); return 1; }
  printf("%.*s",(int)n,bak);
  fprintf(stderr,"WARNING: this file IS your identity. Store offline, never send it.\n");
  return 0;
}
static int cmd_restore(const char *file,int force){
  char p[600],text[4096],name[64]; unsigned char seed[32];
  ipin_identity id; FILE *f; size_t n;
  home_init();
  path_of(p,sizeof p,"seed");
  f=fopen(p,"rb");
  if(f){ fclose(f);
    if(!force){ fprintf(stderr,"already initialized; use restore --force to overwrite\n");
      return 1; } }
  f=fopen(file,"r");
  if(!f){ perror("open backup"); return 1; }
  n=fread(text,1,sizeof text-1,f); fclose(f);
  if(!ipin_backup_import(text,n,seed,name,&id)){
    fprintf(stderr,"invalid/corrupted backup file\n"); return 1; }
  if(!seed_file_write(p,seed)){ fprintf(stderr,"seed write failed\n"); return 1; }
  path_of(p,sizeof p,"name");
  f=fopen(p,"w"); fprintf(f,"%s\n",name); fclose(f);
  printf("restored: %s %s\n",name,id.id);
  return 0;
}

static int cmd_discover(void){
  char out[128];
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(discover_hq(out,sizeof out,4)){ printf("%s\n",out); return 0; }
  printf("no HQ found on LAN\n"); return 1;
}
/* listen for relayed messages via HQ; exits after first relay or timeout */
static int cmd_listen(const char *hq_in,int seconds){
  int fd; char hqbuf[128]; const char *hq; time_t end;
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf); if(!hq) return 1;
  fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
  { char payload[640],caps[384]; device_caps(caps,sizeof caps);
    snprintf(payload,sizeof payload,"%s\n%s\nlisten;%s",MY_NAME,hq,
             strchr(caps,';')?strchr(caps,';')+1:caps);
    send_register(fd,payload); }
  printf("listening as %s %s via %s for %ds\n",MY_NAME,ME.id,hq,seconds);
  fflush(stdout);
  end=time(0)+seconds;
  while(time(0)<end){
    fd_set rf; struct timeval tv; unsigned char *b=malloc(65536);
    size_t n; ipin_frame fr;
    FD_ZERO(&rf); FD_SET(fd,&rf); tv.tv_sec=1; tv.tv_usec=0;
    if(select(fd+1,&rf,0,0,&tv)<=0){ free(b); continue; }
    n=recv_frame(fd,b,65536);
    if(n&&ipin_unpack(b,n,&fr)){
      if(fr.type==IPIN_MSG_RELAY){
        printf("RELAY from=%s verified=1 payload=%.*s\n",
               fr.sender,(int)fr.plen,fr.payload);
        fflush(stdout); free(b); close(fd); return 0;
      }
      printf("hq: %.*s\n",(int)fr.plen,fr.payload); fflush(stdout);
    } else if(!n){ free(b); break; }
    free(b);
  }
  printf("listen timeout, no relay received\n"); close(fd); return 1;
}
static int cmd_send(const char *hq_in,const char *target,const char *text){
  int fd; char hqbuf[128]; const char *hq; char payload[4096];
  unsigned char *b=malloc(65536); size_t n; ipin_frame fr;
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf); if(!hq) return 1;
  fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
  snprintf(payload,sizeof payload,"%s\n%s",target,text);
  send_msg(fd,IPIN_MSG_RELAY,payload);
  n=recv_frame(fd,b,65536);
  if(n&&ipin_unpack(b,n,&fr)) printf("hq: %.*s\n",(int)fr.plen,fr.payload);
  else { fprintf(stderr,"no valid result\n"); free(b); close(fd); return 1; }
  free(b); close(fd); return 0;
}
/* local classification of free text (no network): ipin classify <text...> */
static int cmd_classify(int argc,char **argv){
  int i,j,sc[IPIN_CLASS_COUNT]={0},tmp[IPIN_CLASS_COUNT],cls=0;
  if(argc>2&&!strcmp(argv[2],"-")){
    /* stdin mode: full text never appears in argv/ps */
    static char buf[65536]; size_t n;
    while((n=fread(buf,1,sizeof buf-1,stdin))>0){
      buf[n]=0; ipin_classify_text(0,buf,tmp);
      for(j=0;j<IPIN_CLASS_COUNT;j++) sc[j]+=tmp[j];
    }
  } else for(i=2;i<argc;i++){
    ipin_classify_text(0,argv[i],tmp);
    for(j=0;j<IPIN_CLASS_COUNT;j++) sc[j]+=tmp[j];
  }
  for(i=1;i<IPIN_CLASS_COUNT;i++) if(sc[i]>sc[cls]) cls=i;
  printf("class=%s scores=%d,%d,%d,%d,%d,%d\n",
         ipin_class_name(cls),
         sc[0],sc[1],sc[2],sc[3],sc[4],sc[5]);
  return 0;
}
/* Encrypted message carried inside the existing RELAY frame:
   payload = recipient_id "\n" <raw encrypted frame>. Preferred
   envelope is type33 to the recipient's type-32 session key
   (forward secrecy); the peer announce comes from persisted
   fs.state or an explicit --announce; --require-fs also
   queries the HQ cache (QUERY "fs-announce:<id>"). With no valid announce enc-send
   falls back to legacy type25 and says so (no forward secrecy);
   --require-fs refuses the fallback, --legacy25 forces type25.
   An announce that fails verification or rolls back aborts the
   send instead of silently downgrading. HQ forwards/queues the
   raw relay frame and sees only ciphertext (+ ids, timing, size).
   --tamper flips one ciphertext byte before wrapping (test only:
   recipient must REJECT). Plaintext is never printed here. */
static int fs_peer_valid(const ipin_fs_peer_key *pk){
  unsigned long long now=(unsigned long long)time(0);
  return pk->epoch&&now>=pk->not_before&&now<pk->not_after;
}
static int cmd_enc_send(int argc,char **argv){
  const char *hq_in=argv[2],*recipient=argv[3],*text=argv[4];
  const char *announce_arg=0;
  int tamper=0,legacy=0,require_fs=0,i,fd,use33=0;
  char hqbuf[128]; const char *hq;
  unsigned char seed[32],nonce[24]; /* fresh per message */
  unsigned char *enc=malloc(65536),*wrap=malloc(65536),*b=malloc(65536);
  size_t en,wn,n; ipin_frame fr; ipin_fs_peer_key peer;
  if(!enc||!wrap||!b){ fprintf(stderr,"out of memory\n");
    free(enc); free(wrap); free(b); return 1; }
  memset(&peer,0,sizeof peer);
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!fs_ensure()){ fprintf(stderr,"fs state unusable, not sending\n");
    return 2; }
  for(i=5;i<argc;i++){
    if(!strcmp(argv[i],"--tamper")) tamper=1;
    else if(!strcmp(argv[i],"--legacy25")) legacy=1;
    else if(!strcmp(argv[i],"--require-fs")) require_fs=1;
    else if(!strcmp(argv[i],"--announce")&&i+1<argc)
      announce_arg=argv[++i];
    else { fprintf(stderr,"unknown enc-send option %s\n",argv[i]);
           return 1; } }
  if(announce_arg){
    unsigned char ann[512]; size_t an=strlen(announce_arg)/2; int r;
    if(an>sizeof ann||!fs_unhex(announce_arg,ann,an)){
      fprintf(stderr,"--announce is not valid hex\n"); return 1; }
    r=fs_import_announce(ann,an,recipient,&peer);
    if(r!=1){ fprintf(stderr,"fs announce rejected r=%d "
                      "(rollback/invalid/full), not sending\n",r);
              return 2; }
    printf("fs: imported announce owner=%s epoch=%llu\n",
           recipient,peer.epoch);
  }
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf); if(!hq) return 1;
  fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
  if(!legacy&&require_fs
     &&!(fs_peer_for(recipient,&peer)&&fs_peer_valid(&peer))){
    /* --require-fs only: ask HQ cache before giving up. Default
       enc-send stays single-frame (persisted announce -> type33,
       none -> legacy type25) for wire compatibility. */
    char q[128]; snprintf(q,sizeof q,"fs-announce:%s",recipient);
    if(send_msg(fd,IPIN_MSG_QUERY,q)){
      n=recv_frame(fd,b,65536);
      if(n&&ipin_unpack(b,n,&fr)&&fr.type==IPIN_MSG_RESULT){
        char pl[2048]; size_t c=fr.plen<sizeof pl-1?fr.plen:sizeof pl-1;
        char *ah;
        memcpy(pl,fr.payload,c); pl[c]=0;
        ah=strstr(pl,"announce=");
        if(ah){ unsigned char ann[512]; size_t an=strlen(ah+9)/2;
          int r;
          ah[9+2*an]=0;
          if(an>sizeof ann||!fs_unhex(ah+9,ann,an)){
            fprintf(stderr,"hq announce malformed, not sending\n");
            close(fd); return 2; }
          r=fs_import_announce(ann,an,recipient,&peer);
          if(r!=1){ fprintf(stderr,"hq announce rejected r=%d "
                            "(rollback/invalid/full), not sending\n",r);
                    close(fd); return 2; }
          printf("fs: announce from hq cache owner=%s epoch=%llu\n",
                 recipient,peer.epoch);
        } else printf("hq: %s\n",pl);
      }
    }
  }
  use33=!legacy&&fs_peer_for(recipient,&peer)&&fs_peer_valid(&peer);
  if(!use33&&require_fs){
    fprintf(stderr,"fs: no valid peer announce for %s and "
                   "--require-fs set, not sending\n",recipient);
    close(fd); return 2; }
  if(!shell_random(seed,32)||!shell_random(nonce,24)){
    fprintf(stderr,"no randomness\n"); close(fd); return 1; }
  if(use33)
    en=ipin_pack_encrypted3_at(&ME,&peer,IPIN_MSG_REPORT,
        (const unsigned char*)text,strlen(text),seed,nonce,
        (unsigned long long)time(0),enc,65536);
  else
    en=ipin_pack_encrypted2(&ME,recipient,IPIN_MSG_REPORT,
        (const unsigned char*)text,strlen(text),seed,nonce,enc,65536);
  memset(seed,0,32); memset(nonce,0,24);
  if(!en||en<IPIN_FRAME_HEAD+(use33?64:56)+24){
    fprintf(stderr,"enc pack failed (bad recipient id?)\n");
    close(fd); return 1; }
  /* wrap = recipient "\n" enc, inside one 64KiB relay frame:
     bound BOTH parts before memcpy. snprintf's return is the
     would-be length (can exceed the buffer for a long
     recipient), and a max-size enc frame alone can fill wrap,
     so wn+en must be checked, not assumed. */
  { int wr=snprintf((char*)wrap,65536,"%s\n",recipient);
    /* relay payload cap leaves room for its own head+sig */
    if(wr<0||(size_t)wr>=65536-IPIN_FRAME_HEAD-IPIN_SIG_LEN
       ||en>65536-IPIN_FRAME_HEAD-IPIN_SIG_LEN-(size_t)wr){
      fprintf(stderr,"enc-send: wrapped frame too large "
              "(recipient=%zu enc=%zu relay_payload_cap=%d), "
              "not sending\n",strlen(recipient),en,
              65536-IPIN_FRAME_HEAD-IPIN_SIG_LEN);
      close(fd); return 1; }
    wn=(size_t)wr; }
  if(tamper) enc[IPIN_FRAME_HEAD+(use33?64:56)]^=1;
  printf("enc frame type=%d bytes=%zu to=%s",enc[5],en,recipient);
  if(use33) printf(" fs_epoch=%llu",peer.epoch);
  else printf(" legacy25_no_forward_secrecy");
  printf("%s ciphertext=",tamper?" TAMPERED(test)":"");
  for(i=0;i<24;i++)
    printf("%02x",enc[IPIN_FRAME_HEAD+(use33?64:56)+i]);
  printf("...\n");
  memcpy(wrap+wn,enc,en); wn+=en; /* wn+en<=65536 checked above */
  n=ipin_pack(&ME,IPIN_MSG_RELAY,wrap,wn,b,65536);
  if(!n||!send_all(fd,b,n)){ fprintf(stderr,"send failed\n");
                             close(fd); return 1; }
  n=recv_frame(fd,b,65536);
  if(n&&ipin_unpack(b,n,&fr)) printf("hq: %.*s\n",(int)fr.plen,fr.payload);
  else { fprintf(stderr,"no valid result\n"); close(fd); return 1; }
  close(fd); free(enc); free(wrap); free(b); return 0;
}
/* wait for one encrypted relay; exit 0 decrypted, 2 rejected, 1 timeout.
   Type-32 announces arriving by relay are imported (rollback
   refused) and listening continues. Own session rotates on the
   IPIN_FS_ROTATE_SEC cadence while listening; each announce is
   sent to HQ for its cache. */
static int cmd_enc_listen(const char *hq_in,int seconds){
  int fd; char hqbuf[128]; const char *hq; time_t end;
  static ipin_enc_guard guard; char guard_path[600]; int gl;
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!fs_ensure()){ fprintf(stderr,"fs state unusable\n"); return 2; }
  path_of(guard_path,sizeof guard_path,"replay-enc.state");
  gl=ipin_enc_guard_load(&guard,guard_path);
  if(gl<0){ fprintf(stderr,"replay-enc.state corrupt: refusing to "
                    "run with an empty guard (fail closed)\n");
    return 2; }
  hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf); if(!hq) return 1;
  fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
  { char payload[640],caps[384]; device_caps(caps,sizeof caps);
    snprintf(payload,sizeof payload,"%s\n%s\nenc-listen;%s",MY_NAME,hq,
             strchr(caps,';')?strchr(caps,';')+1:caps);
    send_register(fd,payload); }
  { unsigned char ann[512]; size_t an; char ah[1025];
    pthread_mutex_lock(&FS_LOCK);
    an=fs_announce_frame_locked(ann,sizeof ann);
    pthread_mutex_unlock(&FS_LOCK);
    if(an){ send_all(fd,ann,an); fs_hex(ann,an,ah);
      printf("fs announce epoch=%llu announce=%s\n",
             FS_SESSION.epoch,ah); } }
  printf("enc-listening as %s %s via %s for %ds\n",MY_NAME,ME.id,hq,seconds);
  fflush(stdout);
  end=time(0)+seconds;
  while(time(0)<end){
    fd_set rf; struct timeval tv; unsigned char *b=malloc(65536);
    size_t n; ipin_frame fr;
    if(fs_maybe_rotate()==1){
      unsigned char ann[512]; size_t an; char ah[1025];
      pthread_mutex_lock(&FS_LOCK);
      an=fs_announce_frame_locked(ann,sizeof ann);
      pthread_mutex_unlock(&FS_LOCK);
      if(an){ send_all(fd,ann,an); fs_hex(ann,an,ah);
        printf("fs rotated epoch=%llu announce=%s\n",
               FS_SESSION.epoch,ah); fflush(stdout); }
    }
    FD_ZERO(&rf); FD_SET(fd,&rf); tv.tv_sec=1; tv.tv_usec=0;
    if(select(fd+1,&rf,0,0,&tv)<=0){ free(b); continue; }
    n=recv_frame(fd,b,65536);
    if(n&&ipin_unpack(b,n,&fr)){
      if(fr.type==IPIN_MSG_RELAY){
        const unsigned char *nl=memchr(fr.payload,'\n',fr.plen);
        unsigned char *plain=malloc(65536); ipin_frame inner;
        int ok=0,inner_type=-1;
        const unsigned char *raw=0; size_t raw_n=0;
        if(nl&&(size_t)(nl-fr.payload)==strlen(ME.id)
           &&!memcmp(fr.payload,ME.id,strlen(ME.id))){
          raw=nl+1; raw_n=fr.plen-(size_t)(nl+1-fr.payload);
          if(raw_n>5) inner_type=raw[5];
        }
        if(raw&&inner_type==IPIN_MSG_SESSION_KEY){
          ipin_fs_peer_key pk; memset(&pk,0,sizeof pk);
          int r=fs_import_announce(raw,raw_n,0,&pk);
          printf("FS announce %s owner=%s epoch=%llu r=%d\n",
                 r==1?"imported":"REJECTED",pk.owner_id,pk.epoch,r);
          fflush(stdout); free(plain); free(b); continue;
        }
        if(raw&&inner_type==IPIN_MSG_ENCRYPTED3){
          pthread_mutex_lock(&FS_LOCK);
          ok=ipin_unpack_encrypted3_g_at(&FS_SESSION,
                                      (unsigned long long)time(0),raw,raw_n,
                                      plain,65536,&inner,&guard);
          pthread_mutex_unlock(&FS_LOCK);
        } else if(raw)
          ok=ipin_unpack_encrypted_g(&ME,raw,raw_n,plain,65536,
                                     &inner,&guard);
        if(ok&&!ipin_enc_guard_save(&guard,guard_path)){
          memset(plain,0,65536); ok=0;
          printf("ENC REJECT replay state could not be persisted\n");
          fflush(stdout); free(plain); free(b); close(fd); return 2; }
        if(ok) printf("ENC from=%s verified=1 inner_type=%d "
                      "enc_type=%d text=%.*s\n",
                      inner.sender,inner.type,inner_type,
                      (int)inner.plen,inner.payload);
        else printf("ENC REJECT tampered/not-for-me enc_type=%d "
                    "current_epoch=%llu relay_from=%s\n",
                    inner_type,FS_SESSION.epoch,fr.sender);
        fflush(stdout); free(plain); free(b); close(fd);
        return ok?0:2;
      }
      printf("hq: %.*s\n",(int)fr.plen,fr.payload); fflush(stdout);
    } else if(!n){ free(b); break; }
    free(b);
  }
  printf("enc-listen timeout, no encrypted relay received\n");
  close(fd); return 1;
}
/* ---- fs CLI: query / send / import / rotate ---- */
static void fs_print_own(void){
  unsigned char ann[512]; size_t an; char ah[1025],ph[65];
  pthread_mutex_lock(&FS_LOCK);
  an=fs_announce_frame_locked(ann,sizeof ann);
  fs_hex(FS_SESSION.pub,32,ph);
  printf("fs owner=%s epoch=%llu pub=%s not_before=%llu "
         "not_after=%llu created=%llu rotate_at=%llu peers=%d\n",
         ME.id,FS_SESSION.epoch,ph,FS_SESSION.not_before,
         FS_SESSION.not_after,FS_CREATED,FS_ROTATE_AT,FS_NPEERS);
  pthread_mutex_unlock(&FS_LOCK);
  if(an){ fs_hex(ann,an,ah); printf("announce=%s\n",ah); }
}
static int cmd_fs_announce(const char *hq_in,const char *recipient){
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!fs_ensure()) return 2;
  fs_print_own();
  if(!hq_in) return 0;
  { char hqbuf[128]; const char *hq=resolve_hq(hq_in,hqbuf,sizeof hqbuf);
    int fd,i; unsigned char ann[512]; size_t an;
    if(!hq) return 1;
    fd=connect_to(hq); if(fd<0){ perror("connect hq"); return 1; }
    { char payload[640],caps[384]; device_caps(caps,sizeof caps);
      snprintf(payload,sizeof payload,"%s\n%s\nfs-announce;%s",
               MY_NAME,hq,strchr(caps,';')?strchr(caps,';')+1:caps);
      send_register(fd,payload); }
    pthread_mutex_lock(&FS_LOCK);
    an=fs_announce_frame_locked(ann,sizeof ann);
    pthread_mutex_unlock(&FS_LOCK);
    if(!an){ close(fd); return 1; }
    if(recipient){ /* relay the announce to one peer */
      unsigned char *wrap=malloc(65536),*b=malloc(65536);
      int wr; size_t wn,n;
      if(!wrap||!b){ free(wrap); free(b); close(fd); return 1; }
      /* snprintf returns would-be length: bound before memcpy,
         same wrap-overflow class as enc-send */
      wr=snprintf((char*)wrap,65536,"%s\n",recipient);
      if(wr<0||(size_t)wr>=65536-IPIN_FRAME_HEAD-IPIN_SIG_LEN
         ||an>65536-IPIN_FRAME_HEAD-IPIN_SIG_LEN-(size_t)wr){
        fprintf(stderr,"fs-announce: recipient too long, "
                "not sending\n");
        free(wrap); free(b); close(fd); return 1; }
      wn=(size_t)wr;
      memcpy(wrap+wn,ann,an); wn+=an;
      n=ipin_pack(&ME,IPIN_MSG_RELAY,wrap,wn,b,65536);
      if(!n||!send_all(fd,b,n)){ close(fd); return 1; }
      free(wrap); free(b);
    } else if(!send_all(fd,ann,an)){ close(fd); return 1; }
    set_timeout(fd,3);
    for(i=0;i<4;i++){
      unsigned char *b=malloc(65536); size_t n=recv_frame(fd,b,65536);
      ipin_frame fr;
      if(!n||!ipin_unpack(b,n,&fr)){ free(b); break; }
      printf("hq: %.*s\n",(int)fr.plen,fr.payload); free(b);
      if(fr.plen>=13&&!memcmp(fr.payload,"ok session_key",14)) break;
      if(fr.plen>=10&&!memcmp(fr.payload,"ok relayed",10)) break;
      if(fr.plen>=3&&!memcmp(fr.payload,"err",3)) break;
    }
    close(fd); return 0; }
}
static int cmd_fs_import(const char *hex){
  unsigned char ann[512]; size_t an=strlen(hex)/2;
  ipin_fs_peer_key pk; int r;
  memset(&pk,0,sizeof pk);
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!fs_ensure()) return 2;
  if(an>sizeof ann||!fs_unhex(hex,ann,an)){
    fprintf(stderr,"not valid announce hex\n"); return 1; }
  r=fs_import_announce(ann,an,0,&pk);
  if(r==1){ printf("fs imported owner=%s epoch=%llu\n",
                   pk.owner_id,pk.epoch); return 0; }
  printf("err fs announce rejected r=%d owner=%s epoch=%llu %s\n",r,
         pk.owner_id,pk.epoch,
         r==0?"code=FS_ROLLBACK":r==-2?"code=FS_PEER_TABLE_FULL"
                                       :"code=FS_INVALID");
  return 2;
}
static int cmd_fs_peer(const char *owner){
  ipin_fs_peer_key pk; char ph[65];
  memset(&pk,0,sizeof pk);
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!fs_ensure()) return 2;
  if(!fs_peer_for(owner,&pk)){
    printf("err no_session_key owner=%s code=FS_NO_ANNOUNCE\n",owner);
    return 1; }
  fs_hex(pk.pub,32,ph);
  printf("fs peer owner=%s epoch=%llu pub=%s not_before=%llu "
         "not_after=%llu valid=%d\n",pk.owner_id,pk.epoch,ph,
         pk.not_before,pk.not_after,fs_peer_valid(&pk));
  return 0;
}
static int cmd_fs_rotate(void){
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!fs_ensure()) return 2;
  if(!fs_force_rotate()){
    fprintf(stderr,"fs rotate failed (state/randomness)\n"); return 2; }
  fs_print_own(); return 0;
}
static int cmd_fs_status(void){
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!fs_ensure()) return 2;
  fs_print_own(); return 0;
}
/* UDP hole punching: register observed addr at HQ rendezvous (tcpport+2),
   query peer addr, then simultaneous signed HELLOs direct to peer.
   The peer query repeats every second for the whole window: the peer
   may (re)register after we start, and its NAT port changes between
   runs, so the first addr we learn can already be stale (2026-12-26
   bug: have_peer stopped re-querying, early starter kept the old
   port). A changed addr retargets HELLOs; a "none" reply (rendezvous
   entry expired) clears the stale addr instead of punching a dead
   port. Symmetric NAT still defeats direct HELLOs (mapping differs
   per destination); that case falls back to HQ relay, by design. */
static int cmd_punch(const char *hq,const char *peer,int seconds){
  struct sockaddr_in hqa,src,peeraddr; int fd,have_peer=0;
  char peerid[80]="",peer_pa[80]=""; time_t end,last_query=0;
  unsigned char *buf=malloc(65536);
  home_init();
  if(!load_identity()){ fprintf(stderr,"run: ipin init <name>\n"); return 1; }
  if(!parse_addr(hq,&hqa)){ fprintf(stderr,"bad hq addr\n"); return 1; }
  hqa.sin_port=htons((unsigned short)(ntohs(hqa.sin_port)+2));
  fd=udp_socket(); if(fd<0){ perror("udp"); return 1; }
  { struct sockaddr_in any; memset(&any,0,sizeof any);
    any.sin_family=AF_INET; any.sin_addr.s_addr=INADDR_ANY; any.sin_port=0;
    if(bind(fd,(struct sockaddr*)&any,sizeof any)<0){ perror("bind"); return 1; } }
  end=time(0)+seconds;
  printf("punch: %s -> peer %s via rendezvous, %ds\n",MY_NAME,peer,seconds);
  fflush(stdout);
  while(time(0)<end){
    ipin_frame fr; time_t now=time(0);
    udp_send_frame(fd,&hqa,IPIN_MSG_PUNCH_REG,MY_NAME);
    if(now-last_query>=1){ /* periodic re-query, even with a peer addr */
      udp_send_frame(fd,&hqa,IPIN_MSG_PUNCH_QUERY,peer);
      last_query=now; }
    if(have_peer){
      char hello[128];
      snprintf(hello,sizeof hello,"hello from %s",MY_NAME);
      udp_send_frame(fd,&peeraddr,IPIN_MSG_PUNCH_HELLO,hello);
    }
    if(udp_recv_frame(fd,300,buf,65536,&fr,&src)){
      char payload[512],sa[80]; size_t pl;
      pl=fr.plen<sizeof payload-1?fr.plen:sizeof payload-1;
      memcpy(payload,fr.payload,pl); payload[pl]=0;
      addr_str(&src,sa,sizeof sa);
      if(fr.type==IPIN_MSG_RESULT&&!strncmp(payload,"observed ",9)){
        static char last_obs[80]="";
        if(strcmp(last_obs,payload+9)){ snprintf(last_obs,sizeof last_obs,"%s",payload+9);
          printf("punch observed=%s (as seen by HQ)\n",payload+9); fflush(stdout); }
      } else if(fr.type==IPIN_MSG_RESULT&&!strncmp(payload,"peer ",5)){
        char pa[80]="",newid[80]=""; long age=-1;
        sscanf(payload+5,"%79s %79s %ld",pa,newid,&age);
        if(parse_addr(pa,&peeraddr)&&strcmp(newid,ME.id)){
          if(!have_peer)
            printf("punch peer %s at %s id=%s age=%lds, sending HELLO direct\n",
                   peer,pa,newid,age);
          else if(strcmp(peer_pa,pa))
            printf("punch peer %s moved %s -> %s age=%lds, retargeting HELLO\n",
                   peer,peer_pa,pa,age);
          snprintf(peer_pa,sizeof peer_pa,"%s",pa);
          snprintf(peerid,sizeof peerid,"%s",newid);
          have_peer=1; fflush(stdout);
        }
      } else if(fr.type==IPIN_MSG_RESULT&&!strcmp(payload,"none")){
        if(have_peer){
          printf("punch peer %s entry gone/expired, clearing stale addr %s\n",
                 peer,peer_pa); fflush(stdout);
          have_peer=0; peer_pa[0]=0; peerid[0]=0; }
      } else if(fr.type==IPIN_MSG_PUNCH_HELLO&&strcmp(fr.sender,ME.id)){
        printf("DIRECT hello from %s at %s verified=1 payload=%s\n",
               fr.sender,sa,payload);
        udp_send_frame(fd,&src,IPIN_MSG_RESULT,"ack direct ok");
        printf("DIRECT established with %s (no HQ in path)\n",sa);
        fflush(stdout); free(buf); close(fd); return 0;
      } else if(fr.type==IPIN_MSG_RESULT&&!strncmp(payload,"ack ",4)){
        printf("DIRECT ack from %s at %s verified=1\n",fr.sender,sa);
        fflush(stdout); free(buf); close(fd); return 0;
      }
    }
  }
  printf("punch FAILED: no direct hello in %ds (have_peer=%d peer=%s); "
         "use HQ relay fallback (symmetric NAT / filtered UDP)\n",
         seconds,have_peer,have_peer?peer_pa:"-");
  free(buf); close(fd); return 1;
}
int main(int argc,char **argv){
  setvbuf(stdout,0,_IONBF,0); /* line-flush for service logs */
#ifndef _WIN32
  signal(SIGPIPE,SIG_IGN); /* dead HQ socket -> clean exit, supervisor restarts */
#endif
  if(argc<2){ printf("ipin init <name> | hq|serve [port] [--role mid|high] [--backup ip:port] | node <hq:port|auto> <dir> [--once] | search <hq:port|auto> <word> | classify <text...> | discover | listen <hq|auto> [sec] | send <hq|auto> <target> <text> | enc-send <hq|auto> <recipient_id> <text> [--tamper] [--legacy25] [--require-fs] [--announce HEX] | enc-listen <hq|auto> [sec] | fs-announce [hq [recipient_id]] | fs-import <announce_hex> | fs-peer <owner_id> | fs-rotate | fs-status | punch <hq:port> <peer> [sec] | call <hq|auto> <target> <capability> [args] [--confirm|--pool] [--yes] [--proof PROOF] [--id ID] | cap-proof <1|2> <call_id> <target> <capability> <caller_id> [args] | switch <hq|auto> <target> <l3-on|l3-off|pool-on|pool-off|set-level> <capability> [value] [--yes] [--id ID] | join <hq> <node|mid|high> <mid|high> [--id ID] | approve <hq> <join_id> <subject_id> <from> <to> <approve|reject|revoke> [--yes] | caps | id | store-migrate | store-rollback | store-status | backup | restore <file> [--force] | wipe\n"); return 0; }
  if(!strcmp(argv[1],"caps")) return cmd_caps();
  if(!strcmp(argv[1],"status")) return cmd_status();
  if(!strcmp(argv[1],"init")&&argc>2) return cmd_init(argv[2]);
  if(!strcmp(argv[1],"id")){ home_init();
    if(load_identity()){ printf("%s %s\n",MY_NAME,ME.id); return 0; }
    printf("not initialized\n"); return 1; }
  if(!strcmp(argv[1],"hq")||!strcmp(argv[1],"serve")){
    const char *bk=0; int i;
    { const char *e=getenv("IPIN_ROLE");
      if(e&&ipin_join_role_parse(e)>=IPIN_ROLE_MID)
        HQ_ROLE=ipin_join_role_parse(e); }
    for(i=2;i<argc;i++){
      if(!strcmp(argv[i],"--standby")) HQ_STANDBY=1;
      if(i+1<argc&&!strcmp(argv[i],"--backup")) bk=argv[i+1];
      if(i+1<argc&&!strcmp(argv[i],"--role")
         &&ipin_join_role_parse(argv[i+1])>=IPIN_ROLE_MID)
        HQ_ROLE=ipin_join_role_parse(argv[i+1]); }
    return cmd_hq(argc>2&&argv[2][0]>='0'&&argv[2][0]<='9'?atoi(argv[2]):4711,bk); }
  if(!strcmp(argv[1],"discover")) return cmd_discover();
  if(!strcmp(argv[1],"listen")&&argc>2)
    return cmd_listen(argv[2],argc>3?atoi(argv[3]):30);
  if(!strcmp(argv[1],"send")&&argc>4) return cmd_send(argv[2],argv[3],argv[4]);
  if(!strcmp(argv[1],"classify")&&argc>2) return cmd_classify(argc,argv);
  if(!strcmp(argv[1],"enc-send")&&argc>4)
    return cmd_enc_send(argc,argv);
  if(!strcmp(argv[1],"enc-listen")&&argc>2)
    return cmd_enc_listen(argv[2],argc>3?atoi(argv[3]):30);
  if(!strcmp(argv[1],"fs-announce"))
    return cmd_fs_announce(argc>2?argv[2]:0,argc>3?argv[3]:0);
  if(!strcmp(argv[1],"fs-import")&&argc>2)
    return cmd_fs_import(argv[2]);
  if(!strcmp(argv[1],"fs-peer")&&argc>2)
    return cmd_fs_peer(argv[2]);
  if(!strcmp(argv[1],"fs-rotate")) return cmd_fs_rotate();
  if(!strcmp(argv[1],"fs-status")) return cmd_fs_status();
  if(!strcmp(argv[1],"punch")&&argc>3)
    return cmd_punch(argv[2],argv[3],argc>4?atoi(argv[4]):20);
  if(!strcmp(argv[1],"node")&&argc>3)
    return cmd_node(argv[2],argv[3],argc>4&&!strcmp(argv[4],"--once"));
  if(!strcmp(argv[1],"search")&&argc>3) return cmd_search(argv[2],argv[3]);
  if(!strcmp(argv[1],"join")&&argc>4){
    const char *fid=0; int i;
    for(i=5;i<argc;i++) if(!strcmp(argv[i],"--id")&&i+1<argc) fid=argv[++i];
    return cmd_join(argv[2],argv[3],argv[4],fid); }
  if(!strcmp(argv[1],"approve")&&argc>7){
    int yes=0,i; for(i=8;i<argc;i++) if(!strcmp(argv[i],"--yes")) yes=1;
    return cmd_approve(argv[2],argv[3],argv[4],argv[5],argv[6],argv[7],yes); }
  if(!strcmp(argv[1],"call")&&argc>4){
    const char *args="",*proof=0,*fid=0; int confirm=0,yes=0,i;
    for(i=5;i<argc;i++){
      if(!strcmp(argv[i],"--confirm")) confirm=1;
      else if(!strcmp(argv[i],"--pool")) confirm=2;
      else if(!strcmp(argv[i],"--yes")) yes=1;
      else if(!strcmp(argv[i],"--proof")&&i+1<argc) proof=argv[++i];
      else if(!strcmp(argv[i],"--id")&&i+1<argc) fid=argv[++i];
      else args=argv[i]; }
    return cmd_call(argv[2],argv[3],argv[4],args,confirm,yes,proof,fid); }
  if(!strcmp(argv[1],"cap-proof")&&argc>7)
    return cmd_cap_proof(atoi(argv[2]),argv[3],argv[4],argv[5],
                         argv[6],argc>7?argv[7]:"");
  if(!strcmp(argv[1],"switch")&&argc>5){
    const char *value="0",*fid=0; int yes=0,i;
    for(i=6;i<argc;i++){
      if(!strcmp(argv[i],"--yes")) yes=1;
      else if(!strcmp(argv[i],"--id")&&i+1<argc) fid=argv[++i];
      else value=argv[i]; }
    return cmd_switch(argv[2],argv[3],argv[4],argv[5],value,yes,fid); }
  if(!strcmp(argv[1],"wipe")) return cmd_wipe();
  if(!strcmp(argv[1],"try")&&argc>2) return cmd_try(argv[2]);
  if(!strcmp(argv[1],"store-migrate")) return cmd_store_migrate();
  if(!strcmp(argv[1],"store-rollback")) return cmd_store_rollback();
  if(!strcmp(argv[1],"store-status")) return cmd_store_status();
  if(!strcmp(argv[1],"backup")) return cmd_backup();
  if(!strcmp(argv[1],"restore")&&argc>2)
    return cmd_restore(argv[2],argc>3&&!strcmp(argv[3],"--force"));
  fprintf(stderr,"unknown command\n"); return 1;
}
