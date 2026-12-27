#!/usr/bin/env python3
"""IPIN integrated limit: 1 high + 64 mid shards x128 nodes x2 entries.
AI caller (level2) queries via high, fetches original, stranger denied,
level3 entry invisible to level2. Loopback VM, PARTIAL."""
import hashlib, json, os, socket, subprocess, sys, tempfile, threading, time
HERE=os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0,os.path.join(HERE,"midlayer"));sys.path.insert(0,os.path.join(HERE,"gateway"));sys.path.insert(0,os.path.join(HERE,"highlayer"))
import ipin_midlayer as M
from ipin_gateway import Identity
from ipin_federation import FedClient
MID=os.path.join(HERE,"midlayer","ipin_midlayer.py");FED=os.path.join(HERE,"highlayer","ipin_federation.py")
NS,NODES,ENT=64,int(os.environ.get("NODES","128")),2
CHECKS=[]
def check(n,c,d=""):
    CHECKS.append(bool(c));print(("ok  " if c else "FAIL"),n,d,flush=True)
def pct(v,p):
    s=sorted(v);return round(s[min(len(s)-1,int(round(p/100*(len(s)-1))))],1)
def free_port():
    s=socket.socket();s.bind(("127.0.0.1",0));p=s.getsockname()[1];s.close();return p
tmp=tempfile.mkdtemp(prefix="ipin-integrated-",dir=os.path.expanduser("~/workspace/device-server/scratch") if os.path.isdir(os.path.expanduser("~/workspace/device-server/scratch")) else None)
print("tmp",tmp,flush=True)
procs=[];ctr=[0];lock=threading.Lock()
def ident(name):
    with lock: ctr[0]+=1;c=ctr[0]
    p=os.path.join(tmp,name+".seed")
    with open(p,"wb") as f:f.write(hashlib.sha256(name.encode()).digest())
    return Identity(p),p
try:
    high,high_seed=ident("high");ai,_=ident("ai");owner,_=ident("owner");stranger,_=ident("stranger")
    shards=[];live_files={}
    t0=time.perf_counter()
    def setup_shard(s):
        mid_ident,mid_seed=ident("mid%d"%s)
        node_idents=[ident("n%d-%d"%(s,n)) for n in range(NODES)]
        port=free_port()
        proc=subprocess.Popen([sys.executable,MID,"--db",os.path.join(tmp,"mid%d.db"%s),"serve","--port",str(port),"--seed",mid_seed,"--role","mid","--levels",json.dumps({high.id:3}),"--owners",high.id,"--approved",",".join(n.id for n,_ in node_idents)],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
        procs.append(proc);ready=json.loads(proc.stdout.readline());assert ready["listening"].endswith(":%d"%port)
        extractor=M.MidLayer(os.path.join(tmp,"ex%d.db"%s))
        files={}
        for n,(nid,_) in enumerate(node_idents):
            client=M.MidClient("127.0.0.1",port,nid,fetch_handler=(lambda eid,f=files:{"title":f[eid][0],"text":f[eid][1]}) if n==0 else None,expected_mid_id=mid_ident.id)
            for e in range(ENT):
                topic="english exam study" if e==0 else "zebra%s expedition"%("abcdefghijklmnopqrstuvwxyz"[s//26]+"abcdefghijklmnopqrstuvwxyz"[s%26])
                title="s%d-n%d-%d.txt"%(s,n,e);text="%s %s shard%d node%d entry%d"%(topic,topic,s,n,e)
                eid=M.entry_id(nid.id,title)
                if n==0:files[eid]=(title,text)
                ack=client.label_report(M.make_label_packet(extractor,nid.id,"node%d-%d"%(s,n),"owner-a",title,text,min_level=2))
                assert ack.get("ok"),ack
            if n==0:
                # level3 secret entry on live node
                title="secret%d.txt"%s;text="secretlevel3 shard%d"%s;eid=M.entry_id(nid.id,title);files[eid]=(title,text)
                ack=client.label_report(M.make_label_packet(extractor,nid.id,"node%d-0"%s,"owner-a",title,text,min_level=3));assert ack.get("ok"),ack
                live_files[s]=(client,files)
            else:client.close()
        shards.append({"name":"shard%d"%s,"ident":mid_ident,"port":port,"proc":proc})
    threads=[threading.Thread(target=setup_shard,args=(s,)) for s in range(NS)]
    for t in threads:t.start()
    for t in threads:t.join()
    shards.sort(key=lambda x:int(x["name"][5:]))
    setup_s=round(time.perf_counter()-t0,1)
    print("shards up",len(shards),"nodes",NS*NODES,"entries",NS*NODES*ENT,"setup_s",setup_s,flush=True)
    hp=free_port()
    proc=subprocess.Popen([sys.executable,FED,"serve","--port",str(hp),"--seed",high_seed,"--levels",json.dumps({ai.id:2}),"--owners",owner.id,"--join-owners",owner.id,"--state",os.path.join(tmp,"fed.json")],stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
    procs.append(proc);print("high",proc.stdout.readline().strip(),flush=True)
    ai_c=FedClient("127.0.0.1",hp,ai, expected_high_id=high.id);owner_c=FedClient("127.0.0.1",hp,owner, expected_high_id=high.id);str_c=FedClient("127.0.0.1",hp,stranger, expected_high_id=high.id)
    joined=0
    for s,sh in enumerate(shards):
        reg=FedClient("127.0.0.1",hp,sh["ident"], expected_high_id=high.id);jid="int-join-%d"%s
        out=reg.join_shard(jid,sh["name"],"127.0.0.1",sh["port"]);reg.close()
        if out.startswith("pending"):
            joined+=owner_c.decision(jid,sh["ident"].id,"approve").startswith("ok")
    check("64 shards join+approve",joined==NS,"%d/%d"%(joined,NS))
    time.sleep(20)
    for _ in range(3):ai_c.query("english exam",limit=50)
    qms=[];q=None
    for _ in range(30):
        t=time.perf_counter();q=ai_c.query("english exam",limit=50);qms.append((time.perf_counter()-t)*1000)
    check("AI common query all shards",q.get("ok") and q.get("shards_queried")==NS and q.get("count")==NS*NODES,"queried=%s count=%s failed=%s"%(q.get("shards_queried"),q.get("count"),q.get("shards_failed")))
    print("common query ms p50",pct(qms,50),"p95",pct(qms,95),flush=True)
    ums=[];cov=0;eids={}
    for s in range(NS):
        t=time.perf_counter();uq=ai_c.query("zebra"+("abcdefghijklmnopqrstuvwxyz"[s//26]+"abcdefghijklmnopqrstuvwxyz"[s%26]),limit=200);ums.append((time.perf_counter()-t)*1000)
        if len(uq["hits"])==NODES and {h["shard"] for h in uq["hits"]}=={"shard%d"%s}:
            cov+=1
            live=[h for h in uq["hits"] if h["eid"] in live_files[s][1]]
            if live:eids[s]=live[0]["eid"]
    check("unique topic coverage",cov==NS,"%d/%d"%(cov,NS))
    print("unique query ms p50",pct(ums,50),"p95",pct(ums,95),"avg queried approx via bloom",flush=True)
    fms=[];fetched=0
    for s,eid in eids.items():
        t=time.perf_counter();f=ai_c.fetch(eid);fms.append((time.perf_counter()-t)*1000)
        if f.get("ok") and f.get("text")==live_files[s][1][eid][1] and f.get("via")=="federation-high":fetched+=1
    check("AI fetch original via high",fetched==len(eids) and len(eids)>0,"%d/%d"%(fetched,len(eids)))
    print("fetch ms p50",pct(fms,50) if fms else None,"p95",pct(fms,95) if fms else None,flush=True)
    try:
        sq=str_c.query("english exam",limit=10)
    except Exception as e:
        sq={"hits":[],"error":str(e)}
    check("stranger zero hits",not sq.get("hits"),str(sq)[:160])
    lq=ai_c.query("secretlevel3",limit=200)
    check("level2 cannot see level3 entries",len(lq.get("hits",[]))==0,"hits=%d"%len(lq.get("hits",[])))
    # kill 16 shards
    for s in range(16):shards[s]["proc"].terminate();shards[s]["proc"].wait(timeout=5)
    t=time.perf_counter();q=ai_c.query("english exam",limit=50);kms=(time.perf_counter()-t)*1000
    check("kill16 partial named",q.get("ok") and len(q.get("shards_failed",[]))==16 and q.get("count")==48*NODES,"failed=%d count=%s ms=%.0f"%(len(q.get("shards_failed",[])),q.get("count"),kms))
    print("RESULT %d/%d setup_s=%s nodes=%d entries=%d"%(sum(CHECKS),len(CHECKS),setup_s,NS*NODES,NS*NODES*ENT),flush=True)
finally:
    for p in procs:
        try:p.terminate()
        except Exception:pass
