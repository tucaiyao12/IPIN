import pathlib
p=pathlib.Path.home()/"workspace/device-server/shell/linux/ipin.c"; s=p.read_text()
def rep(a,b):
 global s; assert a in s,a[:60]; s=s.replace(a,b,1)
rep("""        int cnt=0,dedup=0,rejected=0,seen_full=0,before=STORE.nentries;
        char *save=0,*line=strtok_r(payload,"\\n",&save);""",
"""        int cnt=0,dedup=0,rejected=0,seen_full=0,before=STORE.nentries;
        char (*pend_eid)[33]=0; int npend=0,cappend=0;
        char *save=0,*line=strtok_r(payload,"\\n",&save);""")
rep("""                else { if(STORE.nentries==b) dedup++;
                       if(!seen_add(eid)) seen_full=1; } }""",
"""                else { if(STORE.nentries==b) dedup++;
                       /* seen only AFTER store persist succeeds:
                          recording it first would dedup-drop a
                          resend after crash-before-persist */
                       if(npend>=cappend){ cappend=cappend?cappend*2:64;
                         pend_eid=realloc(pend_eid,cappend*33); }
                       if(pend_eid) snprintf(pend_eid[npend++],33,"%s",eid);
                       else seen_full=1; } }""")
rep("""        printf("report %s entries+%d dedup=%d rejected=%d total=%d%s\\n",
               fr.sender,cnt,dedup,rejected,STORE.nentries,
               seen_full?" seen_full=1":"");
        { int persist_ok=(cnt==0)||store_save();""",
"""        { int persist_ok=((cnt==0&&!SAVE_DIRTY)||store_save());
        if(persist_ok){ int i;
          for(i=0;i<npend;i++) if(!seen_add(pend_eid[i])) seen_full=1; }
        free(pend_eid);
        printf("report %s entries+%d dedup=%d rejected=%d total=%d%s\\n",
               fr.sender,cnt,dedup,rejected,STORE.nentries,
               seen_full?" seen_full=1":"");""")
rep("        if(removed==0||store_save())",
    "        if((removed==0&&!SAVE_DIRTY)||store_save())")
p.write_text(s); print("ok")
