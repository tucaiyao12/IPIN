import pathlib
p=pathlib.Path.home()/"workspace/device-server/shell/linux/ipin.c"
s=p.read_text()
def rep(a,b,cnt=1):
    global s
    assert s.count(a)>=cnt, a[:80]
    s=s.replace(a,b,cnt)
rep("  if(fsync(fileno(f))!=0){ fclose(f); remove(tmp); return 0; }",
    "  if(fdatasync(fileno(f))!=0){ fclose(f); remove(tmp); return 0; }")
rep("""  if(rename(tmp,p)!=0){ remove(tmp); return 0; }
#ifndef _WIN32
  chmod(p,0600);
#endif
  return 1;""",
"""  if(rename(tmp,p)!=0){ remove(tmp); return 0; }
#ifndef _WIN32
  chmod(p,0600);
  { char dir[700]; const char *slash=strrchr(p,'/'); int dfd;
    if(slash&&slash!=p) snprintf(dir,sizeof dir,"%.*s",(int)(slash-p),p);
    else snprintf(dir,sizeof dir,"%s",slash?"/":".");
    dfd=open(dir,O_RDONLY);
    if(dfd<0||fsync(dfd)!=0){ if(dfd>=0) close(dfd); return 0; }
    close(dfd); }
#endif
  return 1;""")
rep("static void store_save(void){","static int store_save(void){")
rep("  if(!buf) buf=malloc(STORE_BUF_CAP);\n  if(!buf) return;",
    "  if(!buf) buf=malloc(STORE_BUF_CAP);\n  if(!buf){ SAVE_DIRTY=1; return 0; }")
rep("""  if(!n){ printf("store_save: serialize failed, keeping old store\\n");
    fflush(stdout); return; }""",
"""  if(!n){ printf("store_save: serialize failed, keeping old store\\n");
    fflush(stdout); SAVE_DIRTY=1; return 0; }""")
rep("    if(!sealed) return;","    if(!sealed){ SAVE_DIRTY=1; return 0; }")
rep("""      free(sealed); return; }
    path_of(p,sizeof p,"store.enc");
    if(!write_file_atomic(p,sealed,sn))
      printf("store_save: store.enc write failed, old file kept\\n");
    free(sealed);
  }else{
    path_of(p,sizeof p,"store.txt");
    if(!write_file_atomic(p,(unsigned char*)buf,n))
      printf("store_save: store.txt write failed, old file kept\\n");
  }
  LAST_SAVE=time(0); SAVE_DIRTY=0;
}""",
"""      free(sealed); SAVE_DIRTY=1; return 0; }
    path_of(p,sizeof p,"store.enc");
    if(!write_file_atomic(p,sealed,sn)){
      printf("store_save: store.enc write failed, old file kept\\n");
      fflush(stdout); free(sealed); SAVE_DIRTY=1; return 0; }
    free(sealed);
  }else{
    path_of(p,sizeof p,"store.txt");
    if(!write_file_atomic(p,(unsigned char*)buf,n)){
      printf("store_save: store.txt write failed, old file kept\\n");
      fflush(stdout); SAVE_DIRTY=1; return 0; }
  }
  LAST_SAVE=time(0); SAVE_DIRTY=0; return 1;
}""")
rep("""static void store_save_maybe(void){
  if(time(0)-LAST_SAVE>=HEARTBEAT_SAVE_SEC) store_save();
  else SAVE_DIRTY=1;
}""",
"""static void store_save_maybe(void){
  /* batched heartbeat-only saves: one fsync per interval;
     failed save stays dirty, retries next beat */
  if(SAVE_DIRTY||time(0)-LAST_SAVE>=HEARTBEAT_SAVE_SEC) store_save();
  else SAVE_DIRTY=1;
}""")
rep("""        online_set(fr.sender,name,fd);
        printf("register %s %s\\n",name,fr.sender);
        store_save(); need_sync=1;
        snprintf(reply,16384,"ok registered nodes=%d/%d entries=%d/%d",
                 STORE.nnodes,IPIN_MAX_NODES,
                 STORE.nentries,IPIN_MAX_ENTRIES);""",
"""        online_set(fr.sender,name,fd);
        printf("register %s %s\\n",name,fr.sender);
        if(store_save()){ need_sync=1;
        snprintf(reply,16384,"ok registered nodes=%d/%d entries=%d/%d",
                 STORE.nnodes,IPIN_MAX_NODES,
                 STORE.nentries,IPIN_MAX_ENTRIES);
        } else snprintf(reply,16384,"err store_persist_failed "
                 "nodes=%d/%d entries=%d/%d code=STORE_PERSIST_FAILED",
                 STORE.nnodes,IPIN_MAX_NODES,
                 STORE.nentries,IPIN_MAX_ENTRIES);""")
rep("""        if(cnt>0) store_save(); /* partial success is persisted */
        if(rejected>0)""",
"""        { int persist_ok=(cnt==0)||store_save();
        if(!persist_ok)
          snprintf(reply,16384,"err store_persist_failed eid=%s +%d "
                   "dedup=%d rejected=%d total=%d entries=%d/%d "
                   "code=STORE_PERSIST_FAILED%s",
                   last_eid,cnt,dedup,rejected,STORE.nentries,
                   STORE.nentries,IPIN_MAX_ENTRIES,
                   seen_full?" seen_full=1":"");
        else if(rejected>0)""")
rep("""                   last_eid,cnt,dedup,STORE.nentries,
                   seen_full?" seen_full=1":"");
        have_reply=1;""",
"""                   last_eid,cnt,dedup,STORE.nentries,
                   seen_full?" seen_full=1":"");
        }
        have_reply=1;""")
rep("""        store_save();
        snprintf(reply,16384,"ok deleted %d total=%d",
                 removed,STORE.nentries);""",
"""        if(removed==0||store_save())
          snprintf(reply,16384,"ok deleted %d total=%d",
                   removed,STORE.nentries);
        else
          snprintf(reply,16384,"err store_persist_failed removed=%d "
                   "total=%d code=STORE_PERSIST_FAILED",
                   removed,STORE.nentries);""")
rep("""            snprintf(nd->caps,sizeof nd->caps,"%s",caps);
            store_save(); need_sync=1;
            printf("cap declare %s act1:%s\\n",nd->name,act);
            snprintf(reply,16384,"ok caps act1:%s",act); have_reply=1;""",
"""            snprintf(nd->caps,sizeof nd->caps,"%s",caps);
            if(store_save()){ need_sync=1;
            printf("cap declare %s act1:%s\\n",nd->name,act);
            snprintf(reply,16384,"ok caps act1:%s",act);
            } else snprintf(reply,16384,"err store_persist_failed "
                     "code=STORE_PERSIST_FAILED");
            have_reply=1;""")
rep("""          STORE=tmp_store;
          CLASS_IX_DIRTY=1;
          store_save();
          snprintf(reply,16384,"ok synced nodes=%d entries=%d",
                   STORE.nnodes,STORE.nentries);""",
"""          STORE=tmp_store;
          CLASS_IX_DIRTY=1;
          if(store_save())
            snprintf(reply,16384,"ok synced nodes=%d entries=%d",
                     STORE.nnodes,STORE.nentries);
          else
            snprintf(reply,16384,"err store_persist_failed nodes=%d "
                     "entries=%d code=STORE_PERSIST_FAILED",
                     STORE.nnodes,STORE.nentries);""")
p.write_text(s)
print("patched")
