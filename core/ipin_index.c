/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#include "ipin_index.h"
/* bounded substring count over a fixed-size field: the field may
   be corrupt/unterminated, so length comes from memchr inside
   the field, never strlen past it. -1 = unterminated field. */
static int count_sub_field(const char *field,size_t cap,
                           const char *needle,size_t nl){
  const char *z=(const char*)memchr(field,0,cap);
  size_t hl,i,j; int cnt=0;
  if(!z) return -1;
  hl=(size_t)(z-field);
  if(!nl||nl>hl) return 0;
  for(i=0;i+nl<=hl;i++){
    for(j=0;j<nl;j++){
      char a=field[i+j],b=needle[j];
      if(a>='A'&&a<='Z') a=(char)(a+32);
      if(b>='A'&&b<='Z') b=(char)(b+32);
      if(a!=b) break;
    }
    if(j==nl){ cnt++; i+=nl-1; }
  }
  return cnt;
}
int ipin_index_search(const ipin_store *s,const char *query,
                      ipin_hit *hits,int maxhits){
  int i,n=0,ne;
  size_t ql;
  if(!s||!query||!query[0]||!hits||maxhits<1) return 0;
  /* a query longer than the longest field can never match; capping
     it also bounds the naive substring scan against a huge query
     frame (audit 2026-12-26) */
  ql=strlen(query);
  if(ql>=IPIN_TEXT_MAX) return 0;
  ne=s->nentries;
  if(ne<0) return 0;
  if(ne>IPIN_MAX_ENTRIES) ne=IPIN_MAX_ENTRIES;
  for(i=0;i<ne;i++){
    int ct=count_sub_field(s->entries[i].title,IPIN_TITLE_MAX,
                           query,ql);
    int cx=count_sub_field(s->entries[i].text,IPIN_TEXT_MAX,
                           query,ql);
    if(ct<0||cx<0) continue; /* corrupt entry: skip, never read on */
    ipin_hit_insert(hits,&n,maxhits,i,ct*3+cx);
  }
  return n;
}
int ipin_index_search_ai(const ipin_store *s,const char *query,
                         ipin_hit *hits,int maxhits,
                         ipin_ai_ranker ranker,void *ctx){
  if(ranker) return ranker(s,query,hits,maxhits,ctx);
  return ipin_index_search(s,query,hits,maxhits);
}
