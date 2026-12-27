/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#ifndef IPIN_INDEX_H
#define IPIN_INDEX_H
#include "ipin_store.h"
#include <string.h>
/* IPIN index core: keyword retrieval (Chinese + English substring).
   Retrieval-AI interface reserved: a capable node can plug a smarter
   ranker through ipin_ai_ranker without changing the protocol. */
typedef struct { int entry; int score; } ipin_hit;
/* Shared by classify (index search uses a bounded-field variant
   in ipin_index.c): case-insensitive substring count (UTF-8 bytes
   pass through, NULL hay = 0; hay/needle must be NUL-terminated
   C strings) and sorted-hit insertion (score desc). */
static inline int ipin_count_sub(const char *hay,const char *needle){
  size_t hl,nl,i,j; int cnt=0;
  if(!hay||!needle) return 0;
  hl=strlen(hay); nl=strlen(needle);
  if(!nl||nl>hl) return 0;
  for(i=0;i+nl<=hl;i++){
    for(j=0;j<nl;j++){
      char a=hay[i+j],b=needle[j];
      if(a>='A'&&a<='Z') a=(char)(a+32);
      if(b>='A'&&b<='Z') b=(char)(b+32);
      if(a!=b) break;
    }
    if(j==nl){ cnt++; i+=nl-1; }
  }
  return cnt;
}
static inline void ipin_hit_insert(ipin_hit *hits,int *n,int maxhits,
                                   int entry,int score){
  int k;
  /* corrupt *n (negative/oversized) must never index hits[] */
  if(!hits||!n||score<=0||maxhits<1||*n<0) return;
  if(*n>maxhits) *n=maxhits;
  if(*n>=maxhits&&score<=hits[maxhits-1].score) return;
  k=(*n<maxhits)?(*n)++:maxhits-1;
  while(k>0&&hits[k-1].score<score){ hits[k]=hits[k-1]; k--; }
  hits[k].entry=entry; hits[k].score=score;
}
/* search store entries for query; fills hits sorted by score desc.
   returns hit count (<= maxhits) */
int ipin_index_search(const ipin_store *s, const char *query,
                      ipin_hit *hits, int maxhits);
/* reserved AI ranker: given store+query, fill hits; return count.
   NULL = built-in keyword search. */
typedef int (*ipin_ai_ranker)(const ipin_store *s, const char *query,
                              ipin_hit *hits, int maxhits, void *ctx);
int ipin_index_search_ai(const ipin_store *s, const char *query,
                         ipin_hit *hits, int maxhits,
                         ipin_ai_ranker ranker, void *ctx);
#endif
