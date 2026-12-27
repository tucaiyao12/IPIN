/* IPIN by Tu Caiyao Ciallo~(∠・ω< ) */
#include "ipin_classify.h"
#include <string.h>
/* Built-in keywords: 10 per class (5 zh + 5 en), grouped in enum
   NOTE: the Chinese keywords are classification data matched against
   user content, not interface text; all product output is English.
   order STUDY..FILE so class = index/10+1. Compact NUL-separated
   blob instead of a pointer table keeps the base small (measured
   in shell/evidence-optimize-2026-12-26.log). Substring match: ASCII
   case-insensitive, UTF-8 bytes pass through (as ipin_index.c).
   Extend via ipin_classify_with_rules, not by growing this blob. */
static const char KW[] =
  "学习\0考试\0英语\0数学\0单词\0study\0exam\0english\0math\0homework\0"
  "健康\0心脏\0医院\0睡眠\0体重\0health\0doctor\0sleep\0heart\0medicine\0"
  "钱\0基金\0银行\0工资\0价格\0money\0bank\0fund\0price\0salary\0"
  "设备\0手机\0电脑\0电池\0服务器\0device\0phone\0computer\0battery\0server\0"
  "文件\0文档\0照片\0下载\0备份\0file\0document\0photo\0download\0backup";
static const char NAMES[] = "other\0study\0health\0money\0device\0file";
static const char *nth(const char *blob,int cls){
  if(cls<0||cls>=IPIN_CLASS_COUNT) cls=0;
  while(cls-- >0) blob+=strlen(blob)+1;
  return blob;
}
const char *ipin_class_name(int cls){ return nth(NAMES,cls); }
static int kw_score(const char *title,const char *text,const char *kw){
  if(!kw) return 0;
  return ipin_count_sub(title,kw)*3+ipin_count_sub(text,kw);
}
/* bounded field variant (R3-2): store fields may be corrupt /
   unterminated; length from memchr inside the field, never
   strlen past it (same口径 as core/ipin_index.c). -1 = corrupt. */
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
/* keyword score over one store entry; -1 = corrupt entry */
static int kw_score_entry(const ipin_entry *e,const char *kw){
  int ct,cx; size_t nl;
  if(!kw) return 0;
  nl=strlen(kw);
  ct=count_sub_field(e->title,IPIN_TITLE_MAX,kw,nl);
  cx=count_sub_field(e->text,IPIN_TEXT_MAX,kw,nl);
  if(ct<0||cx<0) return -1;
  return ct*3+cx;
}
static int classify_entry(const ipin_entry *e){
  int sc[IPIN_CLASS_COUNT]={0},i,best=IPIN_CLASS_OTHER;
  const char *kw=KW;
  for(i=0;i<IPIN_CLASS_NRULES;i++){
    int s=kw_score_entry(e,kw);
    if(s<0) return IPIN_CLASS_OTHER; /* corrupt: OTHER, no read-on */
    sc[i/10+1]+=s;
    kw+=strlen(kw)+1;
  }
  for(i=1;i<IPIN_CLASS_COUNT;i++) if(sc[i]>sc[best]) best=i;
  return sc[best]>0?best:IPIN_CLASS_OTHER;
}
int ipin_classify_with_rules(const char *title,const char *text,
                             const ipin_class_rule *extra,int nextra,
                             int scores[IPIN_CLASS_COUNT]){
  int sc[IPIN_CLASS_COUNT]={0},i,best=IPIN_CLASS_OTHER;
  const char *kw=KW;
  for(i=0;i<IPIN_CLASS_NRULES;i++){
    sc[i/10+1]+=kw_score(title,text,kw);
    kw+=strlen(kw)+1;
  }
  if(extra) for(i=0;i<nextra;i++){
    int w=extra[i].weight>0?extra[i].weight:1;
    if(w>100) w=100; /* caller weight must not overflow the score */
    if(extra[i].cls>0&&extra[i].cls<IPIN_CLASS_COUNT)
      sc[extra[i].cls]+=w*kw_score(title,text,extra[i].kw);
  }
  for(i=1;i<IPIN_CLASS_COUNT;i++) if(sc[i]>sc[best]) best=i;
  if(scores) memcpy(scores,sc,sizeof sc);
  return sc[best]>0?best:IPIN_CLASS_OTHER;
}
int ipin_classify_text(const char *title,const char *text,
                       int scores[IPIN_CLASS_COUNT]){
  return ipin_classify_with_rules(title,text,0,0,scores);
}
void ipin_class_index_build(const ipin_store *s,ipin_class_index *ix){
  int i,ne;
  if(!s||!ix) return;
  memset(ix->counts,0,sizeof ix->counts);
  ne=s->nentries;
  if(ne<0) ne=0;
  if(ne>IPIN_MAX_ENTRIES) ne=IPIN_MAX_ENTRIES; /* entry_class bounds */
  ix->nentries=ne;
  for(i=0;i<ne;i++){
    int c=classify_entry(&s->entries[i]);
    ix->entry_class[i]=(unsigned char)c;
    ix->counts[c]++;
  }
}
int ipin_class_index_search(const ipin_store *s,const ipin_class_index *ix,
                            int cls,const char *query,
                            ipin_hit *hits,int maxhits){
  int i,n=0,ne;
  if(!s||!ix||!hits||maxhits<1||cls<0||cls>=IPIN_CLASS_COUNT) return 0;
  ne=s->nentries<ix->nentries?s->nentries:ix->nentries;
  if(ne<0) return 0;
  if(ne>IPIN_MAX_ENTRIES) ne=IPIN_MAX_ENTRIES;
  for(i=0;i<ne;i++){
    if(ix->entry_class[i]!=cls) continue;
    { int sc=(query&&query[0])
        ?kw_score_entry(&s->entries[i],query):1;
      if(sc<0) continue; /* corrupt entry: skip */
      ipin_hit_insert(hits,&n,maxhits,i,sc); }
  }
  return n;
}
int ipin_class_ranker(const ipin_store *s,const char *query,
                      ipin_hit *hits,int maxhits,void *ctx){
  const ipin_class_ranker_ctx *c=(const ipin_class_ranker_ctx*)ctx;
  int i,n=0,cls,boost,ne;
  if(!s||!query||!query[0]||!hits||maxhits<1) return 0;
  if(strlen(query)>=IPIN_TEXT_MAX) return 0;
  ne=s->nentries;
  if(ne<0) return 0;
  if(ne>IPIN_MAX_ENTRIES) ne=IPIN_MAX_ENTRIES;
  cls=(c&&c->cls>0&&c->cls<IPIN_CLASS_COUNT)
      ?c->cls:ipin_classify_text(0,query,0);
  boost=(c&&c->boost>0)?c->boost:5;
  if(boost>1000) boost=1000;
  for(i=0;i<ne;i++){
    int score=kw_score_entry(&s->entries[i],query);
    if(score<0) continue; /* corrupt entry: skip, never read on */
    if(cls!=IPIN_CLASS_OTHER){
      int ec=(c&&c->index&&i<c->index->nentries)
             ?c->index->entry_class[i]
             :classify_entry(&s->entries[i]);
      if(ec==cls) score+=boost;
    }
    ipin_hit_insert(hits,&n,maxhits,i,score);
  }
  return n;
}
