/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) -- seed backup text format.
   Shell-side tool adaptation (moved out of core 2026-12-26 optimize:
   base keeps cert/session grading; the frozen backup TEXT format
   (FREEZE.md 1.4) is unchanged, only the code location moved). */
#include "ipin_backup.h"
#include "../../core/sha512.h"
#include <string.h>
static void wipe(void *p,size_t n){ volatile unsigned char *v=(volatile unsigned char*)p; while(n--) *v++=0; }
/* ---- backup ---- */
static const char HEX[]="0123456789abcdef";
static void tohex(char *dst,const unsigned char *src,size_t n){
  size_t i; for(i=0;i<n;i++){ dst[2*i]=HEX[src[i]>>4]; dst[2*i+1]=HEX[src[i]&15]; }
  dst[2*n]=0;
}
static int fromhex(unsigned char *dst,const char *src,size_t n){
  size_t i;
  for(i=0;i<n;i++){
    int hi,lo; char a=src[2*i],b=src[2*i+1];
    hi=(a>='0'&&a<='9')?a-'0':(a>='a'&&a<='f')?a-'a'+10:-1;
    lo=(b>='0'&&b<='9')?b-'0':(b>='a'&&b<='f')?b-'a'+10:-1;
    if(hi<0||lo<0) return 0;
    dst[i]=(unsigned char)((hi<<4)|lo);
  }
  return 1;
}
static void backup_check(const unsigned char seed[32],unsigned char out4[4]){
  sha512_context h; unsigned char dig[64];
  sha512_init(&h);
  sha512_update(&h,(const unsigned char*)"IPIN-BACKUP-1",13);
  sha512_update(&h,seed,32);
  sha512_final(&h,dig);
  memcpy(out4,dig,4);
  wipe(dig,sizeof dig); wipe(&h,sizeof h);
}
static size_t append_str(char *out,size_t cap,size_t o,const char *s){
  size_t n=strlen(s);
  if(o+n>=cap) return 0;
  memcpy(out+o,s,n); return o+n;
}
size_t ipin_backup_export(const unsigned char seed[32],const char *name,
                          char *out,size_t cap){
  ipin_identity id; char hex[65],chk[9]; unsigned char c4[4]; size_t o=0;
  if(!seed||!out||cap<200) return 0;
  out[0]=0;
  if(!name) name="";
  if(strlen(name)>63) return 0; /* import side caps name at 63 */
  if(strchr(name,'\n')||strchr(name,'\r')) return 0;
  /* exact size up front: never leave a partial backup (with seed
     hex) in out on a too-small buffer */
  if(cap<strlen(name)+170) return 0;
  if(!ipin_identity_from_seed(seed,&id)) return 0;
  tohex(hex,seed,32);
  backup_check(seed,c4); tohex(chk,c4,4);
  if(!(o=append_str(out,cap,o,"IPIN-BACKUP-1\nname="))) return 0;
  if(!(o=append_str(out,cap,o,name))) return 0;
  if(!(o=append_str(out,cap,o,"\nid="))) return 0;
  if(!(o=append_str(out,cap,o,id.id))) return 0;
  if(!(o=append_str(out,cap,o,"\nseed="))) return 0;
  if(!(o=append_str(out,cap,o,hex))) return 0;
  if(!(o=append_str(out,cap,o,"\ncheck="))) return 0;
  if(!(o=append_str(out,cap,o,chk))) return 0;
  if(!(o=append_str(out,cap,o,"\n"))){ out[0]=0; wipe(&id,sizeof id); return 0; }
  out[o]=0;
  wipe(&id,sizeof id); /* identity privkey copy does not linger */
  return o;
}
/* find "key=" at line start; copy value (to \n or end) into buf */
/* 1=found once, 0=absent, -1=duplicate or too long (reject: a second
   seed=/id= line must not silently shadow the first) */
static int get_field(const char *text,size_t len,const char *key,
                     char *buf,size_t cap){
  size_t klen=strlen(key),i=0; int found=0;
  while(i<len){
    size_t j=i; while(j<len&&text[j]!='\n') j++;
    if(j-i>klen&&!memcmp(text+i,key,klen)&&text[i+klen]=='='){
      size_t vlen=j-i-klen-1;
      if(found) return -1;
      if(vlen&&text[i+klen+1+vlen-1]=='\r') vlen--;
      if(vlen>=cap) return -1;
      memcpy(buf,text+i+klen+1,vlen); buf[vlen]=0;
      found=1;
    }
    i=j+1;
  }
  return found;
}
int ipin_backup_import(const char *text,size_t len,
                       unsigned char seed_out[32],char *name_out,
                       ipin_identity *identity_out){
  char name[64],idstr[64],seedhex[80],chkhex[16];
  unsigned char seed[32],c4[4],want[4]; ipin_identity id;
  size_t i; int rn;
  if(!text||!seed_out) return 0;
  /* header must be the whole first line, no embedded NUL anywhere */
  if(len<14||memcmp(text,"IPIN-BACKUP-1\n",14)!=0) return 0;
  for(i=0;i<len;i++) if(!text[i]) return 0;
  rn=get_field(text,len,"name",name,sizeof name);
  if(rn<0) return 0;
  if(!rn) name[0]=0;
  if(get_field(text,len,"id",idstr,sizeof idstr)!=1) return 0;
  if(get_field(text,len,"seed",seedhex,sizeof seedhex)!=1) return 0;
  if(get_field(text,len,"check",chkhex,sizeof chkhex)!=1) return 0;
  if(strlen(seedhex)!=64||strlen(chkhex)!=8) return 0;
  if(!fromhex(seed,seedhex,32)||!fromhex(want,chkhex,4)) return 0;
  backup_check(seed,c4);
  if(memcmp(c4,want,4)!=0) return 0;                 /* corrupted backup */
  if(!ipin_identity_from_seed(seed,&id)) return 0;
  if(strcmp(id.id,idstr)!=0) return 0;               /* seed/id mismatch */
  memcpy(seed_out,seed,32);
  if(name_out) memcpy(name_out,name,strlen(name)+1);
  if(identity_out) *identity_out=id;
  wipe(seed,sizeof seed); wipe(seedhex,sizeof seedhex);
  if(!identity_out) wipe(&id,sizeof id);
  return 1;
}
