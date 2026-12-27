#!/usr/bin/env python3
"""IPIN three-layer full-chain bench. Isolated /tmp, no prod touch.
Usage: bench.py <label>   (builds HQ from current source into /tmp)"""
import concurrent.futures as cf, http.client, json, os, shutil, socket
import statistics, subprocess, sys, tempfile, threading, time

ROOT = os.path.expanduser("~/workspace/device-server")
LABEL = sys.argv[1] if len(sys.argv) > 1 else "run"
TMP = tempfile.mkdtemp(prefix="ipin-fc-")
print(f"== fullchain bench label={LABEL} tmp={TMP} {time.strftime('%F %T %Z')}")

def pct(xs, p):
    xs = sorted(xs); return xs[min(len(xs)-1, int(len(xs)*p))]
def stat(name, xs, unit="ms"):
    if not xs: print(f"{name}: NO SAMPLES"); return
    print(f"{name}: n={len(xs)} mean={statistics.mean(xs):.2f}{unit} "
          f"p50={pct(xs,.5):.2f} p95={pct(xs,.95):.2f} max={max(xs):.2f}")
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p

# ---- build HQ from source ----
core = [f"{ROOT}/core/{f}" for f in
        "ipin_core.c ipin_proto.c ipin_keys.c ipin_store.c ipin_index.c "
        "ipin_cap.c ipin_join.c fe.c ge.c sc.c sha512.c verify.c sign.c keypair.c "
        "add_scalar.c key_exchange.c".split()] + \
       [f"{ROOT}/shell/common/{f}" for f in
        "ipin_classify.c ipin_backup.c".split()]
hq_bin = f"{TMP}/ipin"
t0 = time.time()
subprocess.run(["gcc","-O2","-Wall","-pthread","-o",hq_bin,
                f"{ROOT}/shell/linux/ipin.c"]+core, check=True)
print(f"build HQ {os.path.getsize(hq_bin)}B in {time.time()-t0:.1f}s")

HQ_PORT, GW_PORT = free_port(), free_port()
hq_home = f"{TMP}/hq"; os.makedirs(hq_home)
env = dict(os.environ, IPIN_HOME=hq_home)
subprocess.run([hq_bin,"init","bench-hq"], env=env, capture_output=True)
# HQ starts after node/frame/gateway identities exist (below) so
# their layered joins can be pre-approved.

WORDS = "study math english exam health sleep heart money fund device battery server domain cert travel train guqin music note plan".split()
N_NODES, PER = 50, 40
node_dirs = []; node_ids = []
for i in range(N_NODES):
    home, share = f"{TMP}/n{i}", f"{TMP}/share{i}"
    os.makedirs(home); os.makedirs(share)
    subprocess.run([hq_bin,"init",f"node-{i:02d}"], env=dict(os.environ,IPIN_HOME=home),
                   capture_output=True)
    node_ids.append(subprocess.run([hq_bin,"id"],
                    env=dict(os.environ,IPIN_HOME=home),
                    capture_output=True, text=True).stdout.split()[-1])
    for j in range(PER):
        w = " ".join(WORDS[(i+j+k) % len(WORDS)] for k in range(12))
        open(f"{share}/e{j:02d}.txt","w").write(
            f"{w} uniquetok{i}x{j} " + "filler text for entry body length. "*4)
    node_dirs.append((home, share))

# frame identities + gateway identity, created before HQ starts
sys.path.insert(0, f"{ROOT}/shell/gateway")
import ipin_gateway as gw
idents = []
for i in range(N_NODES):
    seed = f"{TMP}/seed{i}"
    open(seed,"wb").write(os.urandom(32))
    idents.append(gw.Identity(seed))
gw_seed = f"{TMP}/gateway.seed"
gw_id = gw.Identity(gw_seed).id
# Pre-approve all bench identities for node->mid. 101 ids do not
# fit the IPIN_JOIN_APPROVED_IDS env buffer, so seed the persisted
# join.state (same format HQ writes for approved joins).
with open(f"{hq_home}/join.state","w") as f:
    for i, nid in enumerate(node_ids):
        f.write(f"{nid}\tnode\tmid\tbench-node-{i}\tapproved\tnode-{i:02d}\n")
    for i, ident in enumerate(idents):
        f.write(f"{ident.id}\tnode\tmid\tbench-hb-{i}\tapproved\thb-{i:02d}\n")
    f.write(f"{gw_id}\tnode\tmid\tbench-gateway\tapproved\tgateway\n")
hq = subprocess.Popen([hq_bin,"hq",str(HQ_PORT),"--role","mid"], env=env,
                      stdout=open(f"{TMP}/hq.log","w"), stderr=subprocess.STDOUT)
time.sleep(0.7)

def run_node(i):
    home, share = node_dirs[i]; t = time.time()
    r = subprocess.run([hq_bin,"node",f"127.0.0.1:{HQ_PORT}",share,"--once"],
                       env=dict(os.environ,IPIN_HOME=home),
                       capture_output=True, text=True, timeout=120)
    return i, time.time()-t, r.returncode, (r.stdout+r.stderr)[-200:]

t0 = time.time(); fails = []
with cf.ThreadPoolExecutor(50) as ex:
    res = list(ex.map(run_node, range(N_NODES)))
wall = time.time()-t0
lat = [r[1]*1000 for r in res]
for i,dt,rc,tail in res:
    if rc != 0: fails.append((i,rc,tail.replace("\n"," | ")))
stat("L1 50-node concurrent register+report(41 entries each)", lat)
print(f"L1 wall={wall:.2f}s fails={len(fails)}/50 entries_throughput="
      f"{N_NODES*(PER+1)/wall:.0f} entries/s")
for f in fails[:5]: print("  FAIL", f)
store = f"{hq_home}/store.txt"
lines = open(store).read().splitlines()
nn = sum(1 for l in lines if l.startswith("N\t")); ne = sum(1 for l in lines if l.startswith("E\t"))
print(f"L1 store.txt bytes={os.path.getsize(store)} nodes={nn} entries={ne} "
      f"seen_lines={sum(1 for _ in open(hq_home+'/seen.txt')) if os.path.exists(hq_home+'/seen.txt') else 0}")

# ---- heartbeat storm + native query, pre-signed frames (HQ-side cost only) ----
# (idents were created before HQ start, above, for join approval)
def pack(ident, mtype, payload):
    body = payload.encode()
    head = b"IPIN"+bytes([1,mtype])+ident.id.encode()+len(body).to_bytes(4,"big")+body
    return head + ident.sign(head)
def recv_frame(sock):
    def exact(n):
        b=b""
        while len(b)<n:
            c=sock.recv(n-len(b))
            if not c: raise ConnectionError("closed")
            b+=c
        return b
    head = exact(67); plen = int.from_bytes(head[63:67],"big")
    return exact(plen+64)[:plen].decode("utf-8","replace")

conns = []
for i,ident in enumerate(idents):
    s = socket.create_connection(("127.0.0.1",HQ_PORT), timeout=10)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    s.sendall(pack(ident,1,f"hb-{i:02d}\n127.0.0.1\nstore,report"))
    assert "ok registered" in recv_frame(s)
    conns.append(s)
hb_frames = [pack(idents[i],15,"st2:bat=90,chg=1,wifi=1,bt=1") for i in range(N_NODES)]
q_frame = pack(idents[0],4,"study math")

def burst(frames_per_conn, rounds, name):
    lats, errs = [], []
    barrier = threading.Barrier(N_NODES)
    def worker(i):
        try:
            barrier.wait()
            for _ in range(rounds):
                t=time.time(); conns[i].sendall(frames_per_conn[i])
                recv_frame(conns[i]); lats.append((time.time()-t)*1000)
        except Exception as e: errs.append(f"{i}:{e}")
    t0=time.time()
    ths=[threading.Thread(target=worker,args=(i,)) for i in range(N_NODES)]
    [t.start() for t in ths]; [t.join() for t in ths]
    wall=time.time()-t0
    stat(name, lats); print(f"{name} throughput={len(lats)/wall:.0f} req/s errs={errs[:3]}")
    return wall

burst(hb_frames, 20, "L1 heartbeat-status 50conn x20")
burst([q_frame]*N_NODES, 10, "L1 native QUERY 50conn x10 (same frame, 2050 entries)")
# report burst: unique entry each round (pre-signed)
rep = [[pack(idents[i],2,f"burst-{i}-{r}\tburst entry study math uniquetokB{i}x{r} "+"x"*120)
        for r in range(10)] for i in range(N_NODES)]
lats, errs = [], []
barrier = threading.Barrier(N_NODES)
def rep_worker(i):
    try:
        barrier.wait()
        for r in range(10):
            t=time.time(); conns[i].sendall(rep[i][r]); recv_frame(conns[i])
            lats.append((time.time()-t)*1000)
    except Exception as e: errs.append(f"{i}:{e}")
t0=time.time()
ths=[threading.Thread(target=rep_worker,args=(i,)) for i in range(N_NODES)]
[t.start() for t in ths]; [t.join() for t in ths]
wall=time.time()-t0
stat("L1 REPORT 50conn x10 unique", lats)
print(f"L1 REPORT throughput={len(lats)/wall:.0f} req/s errs={errs[:3]}")
print(f"L1 store.txt after bursts bytes={os.path.getsize(store)}")

# ---- gateway HTTP + MCP ----
tok_file = f"{TMP}/tokens.json"
out = subprocess.run([sys.executable, f"{ROOT}/shell/gateway/ipin_gateway.py",
                      "gen-token","--level","3","--label","bench","--tokens",tok_file],
                     capture_output=True, text=True).stdout
token = [l.split()[-1] for l in out.splitlines() if "token" in l.lower()][-1] \
        if "token" in out.lower() else out.strip().split()[-1]
gwproc = subprocess.Popen([sys.executable, f"{ROOT}/shell/gateway/ipin_gateway.py","serve",
    "--host","127.0.0.1","--port",str(GW_PORT),"--store",store,"--tokens",tok_file,
    "--hq",f"127.0.0.1:{HQ_PORT}","--seed",gw_seed,"--ranker","tfidf",
    "--public",f"{TMP}/public.db"],
    stdout=open(f"{TMP}/gw.log","w"), stderr=subprocess.STDOUT)
time.sleep(1.2)
def http_req(method, path, body=None, conn=None):
    c = conn or http.client.HTTPConnection("127.0.0.1",GW_PORT,timeout=15)
    h = {"Authorization":f"Bearer {token}"}
    if body: h["Content-Type"]="application/json"
    c.request(method, path, body=body, headers=h)
    r = c.getresponse(); data = r.read()
    return r.status, data, c

# first search right after heartbeat burst (cache invalidation cost)
burst(hb_frames, 1, "L1 heartbeat x1 (pre-gateway-search)")
t=time.time(); st,data,_ = http_req("GET","/search?q=study+math&ranker=tfidf")
print(f"L3 gateway first search after heartbeat burst: {(time.time()-t)*1000:.1f}ms "
      f"status={st} hits={json.loads(data).get('count')}")
def http_burst(name, fn, threads=20, rounds=10):
    lats, errs = [], []
    def worker(w):
        c = http.client.HTTPConnection("127.0.0.1",GW_PORT,timeout=15)
        try:
            for r in range(rounds):
                t=time.time(); fn(c,w,r); lats.append((time.time()-t)*1000)
        except Exception as e: errs.append(str(e))
        finally: c.close()
    t0=time.time()
    ths=[threading.Thread(target=worker,args=(w,)) for w in range(threads)]
    [t.start() for t in ths]; [t.join() for t in ths]
    wall=time.time()-t0; stat(name,lats)
    print(f"{name} throughput={len(lats)/wall:.0f} req/s errs={errs[:3]}")
http_burst("L3 HTTP /search tfidf 20x10",
           lambda c,w,r: http_req("GET","/search?q=study+math&ranker=tfidf",conn=c))
http_burst("L3 HTTP /search rule 20x10",
           lambda c,w,r: http_req("GET","/search?q=uniquetok7x3&ranker=rule",conn=c))
http_burst("L3 HTTP /health 20x10", lambda c,w,r: http_req("GET","/health",conn=c))
http_burst("L3 HTTP POST /entries write 20x5",
           lambda c,w,r: http_req("POST","/entries",
               json.dumps({"action":"write","title":f"gw-{w}-{r}",
                           "text":f"gateway write study uniquetokGW{w}x{r}"}),conn=c),
           threads=20, rounds=5)
burst(hb_frames, 1, "L1 heartbeat x1 (post-steady)")
for i in range(3):
    t=time.time(); st,data,_ = http_req("GET","/search?q=study+math&ranker=tfidf")
    print(f"L3 gateway search after heartbeat #{i}: {(time.time()-t)*1000:.1f}ms hits={json.loads(data).get('count')} total={json.loads(data).get('total')}")
# MCP stdio persistent
mcp = subprocess.Popen([sys.executable, f"{ROOT}/shell/gateway/ipin_gateway.py","mcp",
    "--store",store,"--tokens",tok_file,"--hq",f"127.0.0.1:{HQ_PORT}",
    "--seed",gw_seed],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True,
    env=dict(os.environ, IPIN_TOKEN=token))
def mcp_call(mid, method, params):
    t=time.time()
    mcp.stdin.write(json.dumps({"jsonrpc":"2.0","id":mid,"method":method,"params":params})+"\n")
    mcp.stdin.flush(); line = mcp.stdout.readline()
    return (time.time()-t)*1000, json.loads(line)
ms,_ = mcp_call(1,"initialize",{"protocolVersion":"2025-11-25","capabilities":{},
                                "clientInfo":{"name":"bench","version":"0"}})
print(f"L3 MCP initialize {ms:.1f}ms")
lats=[]
for i in range(20):
    ms,resp = mcp_call(10+i,"tools/call",{"name":"ipin_search",
                                          "arguments":{"q":"study math","ranker":"tfidf"}})
    lats.append(ms)
stat("L3 MCP ipin_search tfidf x20 (serial stdio)", lats)
mcp.terminate()

# ---- midlayer ----
sys.path.insert(0, f"{ROOT}/shell/midlayer")
import ipin_midlayer as mid
print("midlayer API:", [x for x in dir(mid) if not x.startswith("_")][:40])
t0=time.time()
r = subprocess.run([sys.executable, f"{ROOT}/shell/midlayer/ipin_midlayer.py",
                    "--db",f"{TMP}/mid.db","sync","--store",store],
                   capture_output=True, text=True)
print(f"L2 midlayer sync CLI {(time.time()-t0)*1000:.0f}ms rc={r.returncode} "
      f"out={r.stdout.strip()[-160:]} err={r.stderr.strip()[-160:]}")
print(f"L2 mid.db bytes={os.path.getsize(TMP+'/mid.db') if os.path.exists(TMP+'/mid.db') else -1}")
lats=[]
for i in range(10):
    t=time.time()
    r = subprocess.run([sys.executable, f"{ROOT}/shell/midlayer/ipin_midlayer.py",
                        "--db",f"{TMP}/mid.db","query","study math"],
                       capture_output=True, text=True)
    lats.append((time.time()-t)*1000)
stat("L2 midlayer query CLI x10 (incl python startup)", lats)
print("L2 query sample:", r.stdout.strip()[:200].replace("\n"," | "))

# ---- public dual DB ----
pub = gw.PublicDB(f"{TMP}/public.db", private_path=store)
entries = []
for l in open(store):
    if l.startswith("E\t"):
        _,nid,title,text = l.rstrip("\n").split("\t",3)
        entries.append({"node_id":nid,"title":title,"text":text})
t0=time.time(); pub.copy_entries(entries); pub.set_enabled(True)
print(f"DUAL public copy {len(entries)} entries {(time.time()-t0)*1000:.0f}ms "
      f"public.db={os.path.getsize(TMP+'/public.db')}B")
for name, fn in [("DUAL public search common-word", lambda: pub.search("study")),
                 ("DUAL public search rare", lambda: pub.search("uniquetok7x3")),
                 ("DUAL public entry by title", lambda: pub.entry("e03.txt")),
                 ("DUAL public devices", lambda: pub.devices()),
                 ("DUAL public status", lambda: pub.status())]:
    lats=[]; res={}
    for _ in range(30):
        t=time.time()
        try: res=fn()
        except Exception as e: res={"error":str(e)}
        lats.append((time.time()-t)*1000)
    stat(name, lats)
    if "search" in name: print(f"   hits={res.get('count')}")

# midlayer in-process query (server form, no CLI startup)
try:
    ml = mid.MidLayer(f"{TMP}/mid.db")
    lats=[]
    for _ in range(30):
        t=time.time(); r=ml.query("study math"); lats.append((time.time()-t)*1000)
    stat("L2 midlayer query in-process x30", lats)
    print(f"   hits_returned={len(r['hits'])} count={r['count']}")
    lats=[]
    for _ in range(30):
        t=time.time(); r=ml.query("uniquetok7x3"); lats.append((time.time()-t)*1000)
    stat("L2 midlayer query rare in-process x30", lats)
except Exception as e:
    print("L2 in-process query FAILED", e)

# mesh relay: build + run existing tests, time them
try:
    subprocess.run(["gcc","-O2","-w","-pthread","-o",f"{TMP}/ipin-mesh",
                    f"{ROOT}/shell/mesh/ipin_mesh.c"]+
                   [f"{ROOT}/core/{f}" for f in
                    "ipin_core.c ipin_proto.c ipin_cap.c ipin_join.c fe.c ge.c sc.c sha512.c verify.c sign.c keypair.c add_scalar.c key_exchange.c".split()],
                   check=True)
    for tname in ["test_mesh.py","test_mesh_multihop.py"]:
        t0=time.time()
        r=subprocess.run([sys.executable,f"{ROOT}/shell/mesh/{tname}"],
                         capture_output=True,text=True,timeout=300,
                         env=dict(os.environ,IPIN_MESH_BIN=f"{TMP}/ipin-mesh"))
        tail=(r.stdout+r.stderr).strip().splitlines()[-3:]
        print(f"MESH {tname} rc={r.returncode} {time.time()-t0:.1f}s tail={tail}")
except Exception as e:
    print("MESH bench FAILED", e)

gwproc.terminate(); hq.terminate()
for s in conns:
    try: s.close()
    except Exception: pass
print(f"== bench done label={LABEL} tmp kept {TMP}")
