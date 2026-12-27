/* IPIN classify tests: rule classes zh/en, local index, AI-ranker slot.
   Chinese strings here are test corpus (sample user content), not
   product UI; product output is English-only.
   Build: gcc -Oz -Wall -o /tmp/test_classify test_classify.c \
     ../shell/common/ipin_classify.c ipin_index.c ipin_store.c ipin_core.c \
     fe.c ge.c sc.c sha512.c verify.c sign.c keypair.c add_scalar.c key_exchange.c
   (store/core pulled only for ipin_store_append hash + headers) */
#include "../shell/common/ipin_classify.h"
#include <stdio.h>
#include <string.h>
static int fails=0;
#define CHECK(name,cond) do{ printf("%s %s\n",(cond)?"ok  ":"FAIL",name); \
  if(!(cond)) fails++; }while(0)
int main(void){
  int sc[IPIN_CLASS_COUNT];
  static ipin_store s; static ipin_class_index ix;
  ipin_hit hits[10]; int n,i;
  /* --- single-text classification --- */
  CHECK("zh study",ipin_classify_text("英语单词","今天学习数学考试",sc)==IPIN_CLASS_STUDY&&sc[IPIN_CLASS_STUDY]>0);
  CHECK("en study",ipin_classify_text("homework","study english for the exam",0)==IPIN_CLASS_STUDY);
  CHECK("zh health",ipin_classify_text("体检","心脏和睡眠,去医院查体重",0)==IPIN_CLASS_HEALTH);
  CHECK("en health",ipin_classify_text("checkup","doctor said heart and sleep, take medicine",0)==IPIN_CLASS_HEALTH);
  CHECK("zh money",ipin_classify_text("工资","基金和银行,价格涨了,钱不够",0)==IPIN_CLASS_MONEY);
  CHECK("en money",ipin_classify_text("salary","bank fund price, save money",0)==IPIN_CLASS_MONEY);
  CHECK("zh device",ipin_classify_text("手机","电脑电池和服务器设备",0)==IPIN_CLASS_DEVICE);
  CHECK("en device",ipin_classify_text("phone","computer battery server device",0)==IPIN_CLASS_DEVICE);
  CHECK("zh file",ipin_classify_text("备份","下载文档和照片文件",0)==IPIN_CLASS_FILE);
  CHECK("en file",ipin_classify_text("backup","download document photo file",0)==IPIN_CLASS_FILE);
  CHECK("no keyword = other",ipin_classify_text("天气","今天晴转多云",sc)==IPIN_CLASS_OTHER);
  CHECK("null/empty = other",ipin_classify_text(0,0,0)==IPIN_CLASS_OTHER&&ipin_classify_text("","",0)==IPIN_CLASS_OTHER);
  CHECK("title weighs x3",ipin_classify_text("英语","手机",sc)==IPIN_CLASS_STUDY&&sc[IPIN_CLASS_STUDY]==3&&sc[IPIN_CLASS_DEVICE]==1);
  CHECK("case-insensitive en",ipin_classify_text("ENGLISH EXAM",0,0)==IPIN_CLASS_STUDY);
  CHECK("names",!strcmp(ipin_class_name(IPIN_CLASS_STUDY),"study")&&!strcmp(ipin_class_name(IPIN_CLASS_MONEY),"money")&&!strcmp(ipin_class_name(99),"other"));
  /* --- extensible rules --- */
  { static const ipin_class_rule extra[]={{IPIN_CLASS_STUDY,"古琴",2},{IPIN_CLASS_HEALTH,"跑步",1}};
    CHECK("extra rule classifies",ipin_classify_with_rules("古琴练习","每天跑步",extra,2,sc)==IPIN_CLASS_STUDY&&sc[IPIN_CLASS_STUDY]==6);
    CHECK("without extra = other",ipin_classify_text("古琴练习","每天跑步",0)==IPIN_CLASS_OTHER); }
  /* --- local index over a store --- */
  ipin_store_init(&s);
  ipin_store_append(&s,"ipin1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","英语计划","学习单词和数学");      /* 0 study */
  ipin_store_append(&s,"ipin1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","体检报告","心脏睡眠体重去医院");  /* 1 health */
  ipin_store_append(&s,"ipin1aeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","基金定投","银行工资和价格");      /* 2 money */
  ipin_store_append(&s,"ipin1aeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","服务器","手机电脑电池设备");      /* 3 device */
  ipin_store_append(&s,"ipin1aeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","照片备份","下载文档文件");        /* 4 file */
  ipin_store_append(&s,"ipin1aeaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","随记","今天晴转多云");            /* 5 other */
  ipin_store_append(&s,"ipin1aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa","数学错题","考试复习,英语阅读");   /* 6 study */
  ipin_class_index_build(&s,&ix);
  printf("counts other=%d study=%d health=%d money=%d device=%d file=%d\n",
    ix.counts[0],ix.counts[1],ix.counts[2],ix.counts[3],ix.counts[4],ix.counts[5]);
  CHECK("index counts",ix.nentries==7&&ix.counts[IPIN_CLASS_STUDY]==2&&ix.counts[IPIN_CLASS_HEALTH]==1&&ix.counts[IPIN_CLASS_OTHER]==1);
  n=ipin_class_index_search(&s,&ix,IPIN_CLASS_STUDY,0,hits,10);
  CHECK("search by class only",n==2&&hits[0].entry!=hits[1].entry);
  n=ipin_class_index_search(&s,&ix,IPIN_CLASS_STUDY,"英语",hits,10);
  CHECK("search class+keyword",n==2&&hits[0].entry==0&&hits[0].score>hits[1].score);
  n=ipin_class_index_search(&s,&ix,IPIN_CLASS_HEALTH,"英语",hits,10);
  CHECK("keyword outside class excluded",n==0);
  /* --- strong-node ranker through reserved ipin_ai_ranker slot --- */
  n=ipin_index_search(&s,"英语",hits,10);
  printf("plain keyword '英语' hits=%d first=%d score=%d\n",n,n?hits[0].entry:-1,n?hits[0].score:0);
  CHECK("plain keyword baseline",n==2);
  n=ipin_index_search_ai(&s,"英语",hits,10,ipin_class_ranker,0);
  printf("class ranker '英语' hits=%d:",n);
  for(i=0;i<n;i++) printf(" [%d]=%d",hits[i].entry,hits[i].score);
  printf("\n");
  CHECK("ranker boosts same class",n==2&&hits[0].entry==0&&hits[0].score>=8);
  /* class-only expansion: query '学习' hits entry0 by keyword, entry6
     (study, no 学习 substring) only via class boost */
  n=ipin_index_search(&s,"学习",hits,10);
  CHECK("plain '学习' misses class sibling",n==1&&hits[0].entry==0);
  { ipin_class_ranker_ctx ctx={0,5,&ix};
    n=ipin_index_search_ai(&s,"学习",hits,10,ipin_class_ranker,&ctx);
    printf("class ranker+index '学习' hits=%d:",n);
    for(i=0;i<n;i++) printf(" [%d]=%d",hits[i].entry,hits[i].score);
    printf("\n");
    CHECK("ranker expands to same class via index",n==2&&hits[1].entry==6&&hits[1].score==5); }
  /* explicit ctx class overrides query inference */
  { ipin_class_ranker_ctx ctx={IPIN_CLASS_HEALTH,7,0};
    n=ipin_index_search_ai(&s,"报告",hits,10,ipin_class_ranker,&ctx);
    CHECK("ranker ctx class+boost",n==1&&hits[0].entry==1&&hits[0].score==10); }
  /* OTHER query = plain keyword behaviour, no expansion */
  n=ipin_index_search_ai(&s,"晴转多云",hits,10,ipin_class_ranker,0);
  CHECK("other query no boost",n==1&&hits[0].entry==5&&hits[0].score==1);
  printf(fails?"RESULT: %d FAILURES\n":"RESULT: ALL CHECKS PASSED\n",fails);
  return fails?1:0;
}
