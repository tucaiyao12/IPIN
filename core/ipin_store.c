/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#include "ipin_store.h"
#include "ipin_core.h"
#include "sha512.h"
#include <string.h>
#include <limits.h>
/* counts are caller-writable struct fields: never trust them past
   the array bounds (audit 2026-12-26) */
static int nodes_ok(const ipin_store *s){ return s&&s->nnodes>=0&&s->nnodes<=IPIN_MAX_NODES; }
static int entries_ok(const ipin_store *s){ return s&&s->nentries>=0&&s->nentries<=IPIN_MAX_ENTRIES; }
static void entry_hash(const char *node_id,const char *title,
                       const char *text,unsigned char out16[16]){
  sha512_context h; unsigned char dig[64]; unsigned char z=0;
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)node_id,strlen(node_id));
  sha512_update(&h,&z,1);
  sha512_update(&h,(const unsigned char*)title,strlen(title));
  sha512_update(&h,&z,1);
  sha512_update(&h,(const unsigned char*)text,strlen(text));
  sha512_final(&h,dig);
  memcpy(out16,dig,16);
}
/* a stored field with no NUL inside its buffer is corrupt state:
   strcmp/strlen on it would read into the next field (or past
   the store). Every reader below refuses/skips it instead. */
static int terminated(const char *f,size_t cap){
  return memchr(f,0,cap)!=0;
}
static int node_ids_ok(const ipin_store *s){
  int i;
  for(i=0;i<s->nnodes;i++)
    if(!terminated(s->nodes[i].id,64)
       ||!terminated(s->nodes[i].name,IPIN_NAME_MAX)) return 0;
  return 1;
}
static void cp(char *dst, size_t cap, const char *src){
  size_t i=0; if(!src) src="";
  while(src[i] && i+1<cap){ dst[i]=src[i]; i++; } dst[i]=0;
}
/* 1 = src (NULL as "") fits cap including NUL; overlong is an
   explicit refusal at every entry point, never truncation */
static int fits(const char *src, size_t cap){
  return strlen(src ? src : "") < cap;
}
void ipin_store_init(ipin_store *s){ if(s) memset(s,0,sizeof *s); }
/* canonical ipin1 id only (FREEZE 1.1): a store record keyed by
   a non-canonical string aliases/shadows a real identity */
static int id_canonical(const char *id){
  unsigned char pub[32];
  return id&&ipin_pub_from_id(id,pub);
}
/* ASCII casefold name equality: "Tutu" and "tutu" are the same
   display name and must not shadow each other. Non-ASCII bytes
   compare exactly (no locale/Unicode folding in core). */
static int name_eq(const char *a,const char *b){
  for(;;a++,b++){
    unsigned char x=(unsigned char)*a,y=(unsigned char)*b;
    if(x>='A'&&x<='Z') x=(unsigned char)(x-'A'+'a');
    if(y>='A'&&y<='Z') y=(unsigned char)(y-'A'+'a');
    if(x!=y) return 0;
    if(!x) return 1;
  }
}
/* display-name hygiene (R2 Q2): non-empty, no leading/trailing
   space/tab, no control bytes anywhere. "tutu " / "a\tb" must not
   shadow "tutu". Unicode folding is NOT done in core (fullwidth
   lookalikes can still coexist; shells/UI own that warning). */
static int name_ok(const char *name){
  size_t i,n;
  if(!name||!name[0]) return 0;
  n=strlen(name);
  if(name[0]==' '||name[0]=='\t'||name[n-1]==' '||name[n-1]=='\t')
    return 0;
  for(i=0;i<n;i++){
    unsigned char c=(unsigned char)name[i];
    if(c<0x20||c==0x7f) return 0;
  }
  return 1;
}
int ipin_store_register(ipin_store *s,const char *name,const char *id,
                        const char *addr,const char *caps,long now){
  int i;
  if(!nodes_ok(s)||!node_ids_ok(s)||!id_canonical(id)) return -1;
  if(!name_ok(name)) return -1;
  if(!fits(name,IPIN_NAME_MAX)||!fits(id,64)||!fits(addr,IPIN_ADDR_MAX)
     ||!fits(caps,IPIN_CAPS_MAX)) return -1;
  /* a name already held by a different id is not re-registered:
     name lookup / relay-by-name must not be shadowed by a second
     identity claiming the same name. Caller must check the return. */
  if(name&&name[0]) for(i=0;i<s->nnodes;i++)
    if(name_eq(s->nodes[i].name,name)&&strcmp(s->nodes[i].id,id)) return -1;
  for(i=0;i<s->nnodes;i++) if(!strcmp(s->nodes[i].id,id)){
    cp(s->nodes[i].name,IPIN_NAME_MAX,name);
    cp(s->nodes[i].addr,IPIN_ADDR_MAX,addr);
    cp(s->nodes[i].caps,IPIN_CAPS_MAX,caps);
    s->nodes[i].last_seen=now; return i;
  }
  if(s->nnodes>=IPIN_MAX_NODES) return -1;
  i=s->nnodes++;
  cp(s->nodes[i].name,IPIN_NAME_MAX,name);
  cp(s->nodes[i].id,64,id);
  cp(s->nodes[i].addr,IPIN_ADDR_MAX,addr);
  cp(s->nodes[i].caps,IPIN_CAPS_MAX,caps);
  s->nodes[i].last_seen=now; return i;
}
int ipin_store_remove_node(ipin_store *s,const char *id){
  int i; if(!nodes_ok(s)||!node_ids_ok(s)||!id||!id[0]||!fits(id,64)) return -1;
  for(i=0;i<s->nnodes;i++) if(!strcmp(s->nodes[i].id,id)){
    /* swap-with-last: node order carries no meaning (lookups are
       by id/name); entries keep their author id untouched */
    s->nodes[i]=s->nodes[--s->nnodes];
    memset(&s->nodes[s->nnodes],0,sizeof s->nodes[0]);
    return 1;
  }
  return 0;
}
int ipin_store_heartbeat(ipin_store *s,const char *id,const char *addr,long now){
  int i; if(!nodes_ok(s)||!node_ids_ok(s)||!id||!fits(id,64)||!fits(addr,IPIN_ADDR_MAX))
    return -1;
  for(i=0;i<s->nnodes;i++) if(!strcmp(s->nodes[i].id,id)){
    if(addr&&addr[0]) cp(s->nodes[i].addr,IPIN_ADDR_MAX,addr);
    s->nodes[i].last_seen=now; return i;
  }
  return -1;
}
int ipin_store_set_status(ipin_store *s,const char *id,
                          const char *status,long now){
  int i; if(!nodes_ok(s)||!node_ids_ok(s)||!id||!fits(id,64)
            ||!fits(status,IPIN_STATUS_MAX)) return -1;
  for(i=0;i<s->nnodes;i++) if(!strcmp(s->nodes[i].id,id)){
    cp(s->nodes[i].status,IPIN_STATUS_MAX,status);
    s->nodes[i].last_seen=now; return i;
  }
  return -1;
}
int ipin_store_append(ipin_store *s,const char *node_id,const char *title,const char *text){
  int i; unsigned char h[16];
  if(!entries_ok(s)||!id_canonical(node_id)) return -1;
  if(!fits(node_id,64)||!fits(title,IPIN_TITLE_MAX)
     ||!fits(text,IPIN_TEXT_MAX)) return -1; /* refuse, not truncate */
  char nid[64],tit[IPIN_TITLE_MAX],txt[IPIN_TEXT_MAX];
  cp(nid,64,node_id); cp(tit,IPIN_TITLE_MAX,title); cp(txt,IPIN_TEXT_MAX,text);
  entry_hash(nid,tit,txt,h);
  for(i=0;i<s->nentries;i++)
    if(!memcmp(s->entries[i].hash,h,16)) return i;  /* duplicate report */
  if(s->nentries>=IPIN_MAX_ENTRIES) return -1;
  i=s->nentries++;
  cp(s->entries[i].node_id,64,nid);
  cp(s->entries[i].title,IPIN_TITLE_MAX,tit);
  cp(s->entries[i].text,IPIN_TEXT_MAX,txt);
  memcpy(s->entries[i].hash,h,16);
  return i;
}
int ipin_store_delete(ipin_store *s,const char *node_id,
                      const char *title,const char *text){
  int i,w=0,removed=0;
  char tit[IPIN_TITLE_MAX],txt[IPIN_TEXT_MAX];
  if(!entries_ok(s)||!id_canonical(node_id)||!title) return -1;
  if(!fits(node_id,64)||!fits(title,IPIN_TITLE_MAX)
     ||(text&&!fits(text,IPIN_TEXT_MAX))) return -1;
  for(i=0;i<s->nentries;i++)
    if(!terminated(s->entries[i].node_id,64)
       ||!terminated(s->entries[i].title,IPIN_TITLE_MAX)
       ||!terminated(s->entries[i].text,IPIN_TEXT_MAX)) return -1;
  cp(tit,IPIN_TITLE_MAX,title);
  if(text) cp(txt,IPIN_TEXT_MAX,text);
  for(i=0;i<s->nentries;i++){
    ipin_entry *e=&s->entries[i];
    if(!strcmp(e->node_id,node_id)&&!strcmp(e->title,tit)
       &&(!text||!strcmp(e->text,txt))){ removed++; continue; }
    if(w!=i) s->entries[w]=*e;
    w++;
  }
  s->nentries=w;
  return removed;
}
const ipin_node_rec *ipin_store_find_id(const ipin_store *s,const char *id){
  int i; if(!nodes_ok(s)||!node_ids_ok(s)||!id) return 0; for(i=0;i<s->nnodes;i++) if(!strcmp(s->nodes[i].id,id)) return &s->nodes[i];
  return 0;
}
const ipin_node_rec *ipin_store_find_name(const ipin_store *s,const char *name){
  int i; if(!nodes_ok(s)||!node_ids_ok(s)||!name) return 0; for(i=0;i<s->nnodes;i++) if(name_eq(s->nodes[i].name,name)) return &s->nodes[i];
  return 0;
}
/* escape \t \n \r \\ ; line format:
   N\tname\tid\taddr\tcaps\tlast[\tstatus]\n  (status tail field only
   when non-empty, so status-less stores stay byte-identical to v1)
   E\tnode_id\ttitle\ttext\n */
static size_t esc(char *out,size_t cap,size_t o,const char *src){
  size_t i; for(i=0;src[i];i++){
    char c=src[i];
    if(c=='\t'||c=='\n'||c=='\r'||c=='\\'){
      if(o+2>=cap) return 0;
      out[o++]='\\';
      out[o++]=(c=='\t'?'t':c=='\n'?'n':c=='\r'?'r':'\\');
    } else { if(o+1>=cap) return 0; out[o++]=c; }
  } return o;
}
static size_t putc_(char *out,size_t cap,size_t o,char c){
  if(o+1>=cap) return 0;
  out[o++]=c;
  return o;
}
size_t ipin_store_serialize(const ipin_store *s,char *out,size_t cap){
  size_t o=0; int i; char num[32];
  if(!nodes_ok(s)||!entries_ok(s)||!out||cap<1) return 0;
  /* corrupt unterminated field: refuse (see terminated above) */
  for(i=0;i<s->nnodes;i++){
    const ipin_node_rec *n=&s->nodes[i];
    if(!terminated(n->name,IPIN_NAME_MAX)||!terminated(n->id,64)
       ||!terminated(n->addr,IPIN_ADDR_MAX)
       ||!terminated(n->caps,IPIN_CAPS_MAX)
       ||!terminated(n->status,IPIN_STATUS_MAX)) return 0;
  }
  for(i=0;i<s->nentries;i++){
    const ipin_entry *e=&s->entries[i];
    if(!terminated(e->node_id,64)||!terminated(e->title,IPIN_TITLE_MAX)
       ||!terminated(e->text,IPIN_TEXT_MAX)) return 0;
  }
  for(i=0;i<s->nnodes;i++){
    const ipin_node_rec *n=&s->nodes[i]; int nl=0; long v=n->last_seen;
    unsigned long long mag;
    if(!(o=putc_(out,cap,o,'N'))) return 0;
    if(!(o=putc_(out,cap,o,'\t'))) return 0;
    if(!(o=esc(out,cap,o,n->name))) return 0;
    if(!(o=putc_(out,cap,o,'\t'))) return 0;
    if(!(o=esc(out,cap,o,n->id))) return 0;
    if(!(o=putc_(out,cap,o,'\t'))) return 0;
    if(!(o=esc(out,cap,o,n->addr))) return 0;
    if(!(o=putc_(out,cap,o,'\t'))) return 0;
    if(!(o=esc(out,cap,o,n->caps))) return 0;
    if(!(o=putc_(out,cap,o,'\t'))) return 0;
    /* magnitude in unsigned so LONG_MIN round-trips exactly (R3-4) */
    mag=(v<0)?(unsigned long long)(-(v+1))+1ULL:(unsigned long long)v;
    if(v<0) num[nl++]='-';
    if(mag==0) num[nl++]='0';
    else { char rev[32]; int r=0;
           while(mag>0){rev[r++]=(char)('0'+(mag%10));mag/=10;}
           while(r) num[nl++]=rev[--r]; }
    num[nl]=0;
    if(!(o=esc(out,cap,o,num))) return 0;
    if(n->status[0]){
      if(!(o=putc_(out,cap,o,'\t'))) return 0;
      if(!(o=esc(out,cap,o,n->status))) return 0;
    }
    if(!(o=putc_(out,cap,o,'\n'))) return 0;
  }
  for(i=0;i<s->nentries;i++){
    const ipin_entry *e=&s->entries[i];
    if(!(o=putc_(out,cap,o,'E'))) return 0;
    if(!(o=putc_(out,cap,o,'\t'))) return 0;
    if(!(o=esc(out,cap,o,e->node_id))) return 0;
    if(!(o=putc_(out,cap,o,'\t'))) return 0;
    if(!(o=esc(out,cap,o,e->title))) return 0;
    if(!(o=putc_(out,cap,o,'\t'))) return 0;
    if(!(o=esc(out,cap,o,e->text))) return 0;
    if(!(o=putc_(out,cap,o,'\n'))) return 0;
  }
  if(o<cap) out[o]=0;
  return o;
}
/* split one line into fields in-place (unescapes); returns field
   count (capped at maxf), or -1 on a bad escape (only \t \n \r \\
   are written by the serializer; \r added R3-4 so CR-bearing
   fields round-trip -- pre-R3 parsers reject \r escapes whole). Fields past maxf are ignored
   whole, however many a future writer appends (FREEZE 1.6: new
   fields only at line end, old parsers ignore extra tail fields);
   their content is not even unescaped. */
static int split(char *line,char **f,int maxf){
  int nf=0; char *r=line,*w=line;
  if(maxf<1) return -1;
  f[nf++]=w;
  while(*r){
    if(*r=='\\'){
      r++;
      if(*r=='t') *w++='\t';
      else if(*r=='n') *w++='\n';
      else if(*r=='r') *w++='\r';
      else if(*r=='\\') *w++='\\';
      else return -1;
      r++;
    }
    else if(*r=='\t'){
      if(nf>=maxf){ *w=0; return nf; } /* ignore extra tail */
      *w++=0; r++;
      f[nf++]=w;
    }
    else *w++=*r++;
  }
  *w=0; return nf;
}
int ipin_store_deserialize(ipin_store *s,const char *buf,size_t len){
  /* static: not thread-safe / not reentrant, serialise calls */
  static char tmp[IPIN_TEXT_MAX+IPIN_TITLE_MAX+IPIN_CAPS_MAX+IPIN_STATUS_MAX+256];
  size_t i=0;
  if(!s||(!buf&&len)) return 0;
  ipin_store_init(s);
  if(len&&memchr(buf,0,len)) return 0; /* embedded NUL: truncated/
                                           smuggled content */
  if(len&&buf[len-1]!='\n') return 0;  /* every serialized record
                                           ends '\n': no final
                                           newline = truncated */
  while(i<len){
    size_t j=i; char *f[8]; int nf;
    while(j<len&&buf[j]!='\n') j++;
    if(j==i){ ipin_store_init(s); return 0; } /* empty line */
    { size_t line_len=j-i, copy_len=line_len;
      if(line_len>=sizeof tmp){
        /* Future tail fields may be arbitrarily long: keep only
           the known prefix (N: 7 tabs incl. status, E: 4 tabs)
           and ignore the tail whole. A known field that itself
           overflows tmp still rejects the whole load. */
        int want_tabs = buf[i]=='N' ? 7 : buf[i]=='E' ? 4 : 0;
        int tabs=0; size_t k;
        if(!want_tabs){ ipin_store_init(s); return 0; }
        for(k=i;k<j;k++) if(buf[k]=='\t' && ++tabs==want_tabs) break;
        if(tabs<want_tabs){ ipin_store_init(s); return 0; }
        copy_len=k-i;
        if(copy_len>=sizeof tmp){ ipin_store_init(s); return 0; }
      }
      memcpy(tmp,buf+i,copy_len); tmp[copy_len]=0;
    }
    if(strchr(tmp,'\r')){ ipin_store_init(s); return 0; }
    nf=split(tmp,f,8);
    if(nf<0){ ipin_store_init(s); return 0; }
    if(!strcmp(f[0],"N")){
      long v=0; const char *p; int neg=0;
      unsigned long long mag=0,lim;
      if(nf<6){ ipin_store_init(s); return 0; }
      p=f[5];
      if(*p=='-'){ neg=1; p++; }
      if(!*p){ ipin_store_init(s); return 0; }
      /* sign-aware bound so LONG_MIN / LONG_MAX parse exactly
         and one past either end still refuses (R3-4) */
      lim=(unsigned long long)LONG_MAX+(neg?1ULL:0ULL);
      for(;*p>='0'&&*p<='9';p++){
        unsigned d=(unsigned)(*p-'0');
        if(mag>(lim-d)/10ULL){ ipin_store_init(s); return 0; }
        mag=mag*10ULL+d;
      }
      if(*p){ ipin_store_init(s); return 0; }
      v=neg?(mag==(unsigned long long)LONG_MAX+1ULL?LONG_MIN
             :-(long)mag):(long)mag;
      /* duplicate node id in one snapshot is malformed, not an
         update: refuse rather than let the later row win */
      if(ipin_store_find_id(s,f[2])){ ipin_store_init(s); return 0; }
      /* full store / name conflict / overlong field: fail whole
         load, never silently drop records and report success;
         on any failure the store is left empty, not half-loaded */
      if(ipin_store_register(s,f[1],f[2],f[3],f[4],v)<0){
        ipin_store_init(s); return 0;
      }
      if(nf>=7&&ipin_store_set_status(s,f[2],f[6],v)<0){
        ipin_store_init(s); return 0;
      }
    } else if(!strcmp(f[0],"E")){
      if(nf<4){ ipin_store_init(s); return 0; }
      if(ipin_store_append(s,f[1],f[2],f[3])<0){
        ipin_store_init(s); return 0;
      }
    } else {
      /* unknown/malformed record: refuse whole load instead of
         silently discarding data the sender believed stored */
      ipin_store_init(s); return 0;
    }
    i=j+1;
  }
  return 1;
}

void ipin_store_rate_init(ipin_store_rate *r, int limit, long window_sec){
  if(!r) return;
  r->window_start=0;
  /* Fail closed on illegal config (Codex review round 3): a
     non-positive limit/window is stored as-is so allow() refuses
     everything; silently substituting the 600/60 defaults would
     turn a broken config into a permissive gate. Callers that
     want defaults must pass them explicitly. */
  r->window_sec=window_sec;
  r->limit=limit;
  r->count=0; r->started=0;
}
int ipin_store_rate_allow(ipin_store_rate *r, long now, int cost){
  if(!r||cost<=0||r->limit<=0||r->window_sec<=0||r->count<0) return 0;
  if(now<=0) return 0; /* same clock rule as gate (R2 Q4):
     a negative/zero now must not build or reset a window */
  if(r->started!=0&&r->started!=1) return 0; /* corrupt state */
  if(cost>r->limit) return 0; /* can never fit: refuse, count nothing */
  if(r->started&&now<r->window_start) return 0; /* clock back */
  /* now>=0 with window_start<0 means the window long elapsed;
     spelling it out avoids signed overflow in the subtraction
     for corrupt/extreme window_start values */
  if(!r->started||(now>=0&&r->window_start<0)
     ||now-r->window_start>=r->window_sec){
    r->window_start=now; r->count=0; r->started=1;
  }
  if(now<r->window_start) return 0;
  if(r->count>r->limit-cost) return 0;
  r->count+=cost; return 1;
}
