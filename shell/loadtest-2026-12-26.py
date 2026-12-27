#!/usr/bin/env python3
"""IPIN large-scale load test, isolated local only, no production touch.
Usage: loadtest-2026-12-26.py <native|gateway|midlayer|oversize>
Phases are separate processes so one phase OOM/timeout does not lose
the others' evidence. State dir: /tmp/ipin-loadtest-20261226
Target: 10000 nodes / 100000 entries. Native C core caps are
256 nodes / 4096 entries (core/ipin_store.h); gateway Store and
midlayer SQLite have no such cap, so the full target is injected
at the storage-file layer in batches and the native layer is driven
into its cap + overflow to measure reject behaviour.
"""
import concurrent.futures as cf
import gc, hashlib, http.client, json, os, shutil, socket, sqlite3
import statistics, subprocess, sys, threading, time

ROOT = os.path.expanduser("~/workspace/device-server")
TMP = "/tmp/ipin-loadtest-20261226"
WORDS = ("study math english exam health sleep heart money fund device "
         "battery server domain cert travel train guqin music note plan").split()

def log(*a):
    print(*a, flush=True)

def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]

def stat(name, xs, unit="ms"):
    if not xs:
        log(f"{name}: NO SAMPLES"); return
    log(f"{name}: n={len(xs)} mean={statistics.mean(xs):.2f}{unit} "
        f"p50={pct(xs,.5):.2f} p95={pct(xs,.95):.2f} max={max(xs):.2f}")

def rss_kb(pid):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        pass
    return -1

def memavail_kb():
    for line in open("/proc/meminfo"):
        if line.startswith("MemAvailable:"):
            return int(line.split()[1])
    return -1

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

def entry_text(i):
    w = " ".join(WORDS[(i + k) % len(WORDS)] for k in range(12))
    return f"{w} uniquetok{i} " + "filler text for entry body length. " * 3

# ---------------------------------------------------------------- native
def build_hq():
    core = [f"{ROOT}/core/{f}" for f in
            "ipin_core.c ipin_proto.c ipin_keys.c ipin_store.c ipin_index.c "
            "ipin_cap.c ipin_join.c fe.c ge.c sc.c sha512.c verify.c sign.c "
            "keypair.c add_scalar.c key_exchange.c".split()] + \
           [f"{ROOT}/shell/common/{f}" for f in
            "ipin_classify.c ipin_backup.c".split()]
    hq_bin = f"{TMP}/ipin"
    t0 = time.time()
    subprocess.run(["gcc", "-O2", "-Wall", "-pthread", "-o", hq_bin,
                    f"{ROOT}/shell/linux/ipin.c"] + core, check=True)
    log(f"build HQ from current source: {os.path.getsize(hq_bin)}B "
        f"in {time.time()-t0:.1f}s sha256="
        f"{hashlib.sha256(open(hq_bin,'rb').read()).hexdigest()[:16]}")
    return hq_bin

def pack(ident, mtype, payload):
    body = payload.encode()
    head = (b"IPIN" + bytes([1, mtype]) + ident.id.encode()
            + len(body).to_bytes(4, "big") + body)
    return head + ident.sign(head)

def recv_frame(sock):
    def exact(n):
        b = b""
        while len(b) < n:
            c = sock.recv(n - len(b))
            if not c:
                raise ConnectionError("closed")
            b += c
        return b
    head = exact(67)
    plen = int.from_bytes(head[63:67], "big")
    return exact(plen + 64)[:plen].decode("utf-8", "replace")

def start_hq(hq_bin, home, port, logname, extra_env=None):
    env = dict(os.environ, IPIN_HOME=home)
    if extra_env:
        env.update(extra_env)
    lf = open(f"{TMP}/{logname}", "w")
    t0 = time.time()
    proc = subprocess.Popen([hq_bin, "hq", str(port), "--role", "mid"],
                            env=env, stdout=lf, stderr=subprocess.STDOUT)
    deadline = t0 + 30
    while time.time() < deadline:
        try:
            with open(f"{TMP}/{logname}") as f:
                for line in f:
                    if "listening" in line:
                        return proc, time.time() - t0, line.strip()
        except OSError:
            pass
        if proc.poll() is not None:
            break
        time.sleep(0.01)
    raise RuntimeError(f"HQ did not start, log={logname}")

def send_one(port, frame):
    s = socket.create_connection(("127.0.0.1", port), timeout=30)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t = time.time()
    s.sendall(frame)
    reply = recv_frame(s)
    dt = (time.time() - t) * 1000
    s.close()
    return dt, reply

def burst(port, frames, workers, name):
    """frames: list of pre-signed frames, one connection each."""
    lats, replies, errs = [], [], []
    lock = threading.Lock()
    def work(frame):
        try:
            dt, reply = send_one(port, frame)
            with lock:
                lats.append(dt); replies.append(reply)
        except Exception as e:
            with lock:
                errs.append(str(e))
    t0 = time.time()
    with cf.ThreadPoolExecutor(workers) as ex:
        list(ex.map(work, frames))
    wall = time.time() - t0
    stat(name, lats)
    log(f"{name}: wall={wall:.2f}s throughput={len(lats)/wall:.1f} req/s "
        f"errors={len(errs)} {errs[:3]}")
    return replies, wall

def reply_kinds(replies):
    kinds = {}
    for r in replies:
        k = r.split("\n")[0][:60]
        # normalise counters in report replies
        if k.startswith("ok reported"):
            parts = k.split()
            k = "ok reported " + " ".join(
                p for p in parts if p.startswith("+") or p.startswith("dedup"))
            k = "ok reported (see totals below)"
        kinds[k] = kinds.get(k, 0) + 1
    return kinds

def phase_native():
    if os.path.isdir(TMP):
        shutil.rmtree(TMP)
    os.makedirs(TMP)
    log(f"== IPIN loadtest native {time.strftime('%F %T %Z')} tmp={TMP}")
    log(f"host: cpu={os.cpu_count()} memavail={memavail_kb()//1024}MiB "
        f"(VM balloon: total 7.8GiB, available is the real budget)")
    log("target 10000 nodes / 100000 entries; native caps "
        "IPIN_MAX_NODES=256 IPIN_MAX_ENTRIES=4096 JOIN table=512 "
        "RATE table=512 ONLINE=256 SEEN_MAX=8192 STORE_BUF=8MiB")
    hq_bin = build_hq()
    sys.path.insert(0, f"{ROOT}/shell/gateway")
    import ipin_gateway as gw
    NID = 600
    t0 = time.time()
    idents = []
    for i in range(NID):
        seed = f"{TMP}/seed{i}"
        open(seed, "wb").write(os.urandom(32))
        idents.append(gw.Identity(seed))
    log(f"client prep: {NID} identities generated in {time.time()-t0:.1f}s "
        f"(excluded from throughput)")

    # ---- default rate limits, empirical (separate HQ, default env) ----
    home = f"{TMP}/hq-default-rate"; os.makedirs(home)
    subprocess.run([hq_bin, "init", "bench-hq"],
                   env=dict(os.environ, IPIN_HOME=home), capture_output=True)
    with open(f"{home}/join.state", "w") as f:
        for i in range(320):
            f.write(f"{idents[i].id}\tnode\tmid\tbench-{i}\tapproved\tnode-{i}\n")
    port = free_port()
    proc, dt, line = start_hq(hq_bin, home, port, "hq-default.log")
    log(f"default-rate HQ start {dt*1000:.0f}ms: {line}")
    frames = [pack(idents[i], 1, f"node-{i}\n127.0.0.1\nstore,report")
              for i in range(320)]
    replies, _ = burst(port, frames, 32,
                       "N0 REGISTER x320 default rate (global cap 300/min)")
    log(f"N0 replies: {reply_kinds(replies)}")
    proc.terminate(); proc.wait(timeout=10)

    # ---- main HQ, rate limits raised via env (isolated only) ----
    home = f"{TMP}/hq-main"; os.makedirs(home)
    subprocess.run([hq_bin, "init", "bench-hq"],
                   env=dict(os.environ, IPIN_HOME=home), capture_output=True)
    with open(f"{home}/join.state", "w") as f:
        for i in range(NID):  # only first 512 fit JOINS[512]
            f.write(f"{idents[i].id}\tnode\tmid\tbench-{i}\tapproved\tnode-{i}\n")
    port = free_port()
    raised = {"IPIN_RATE_REGISTER_PER_MIN": "100000",
              "IPIN_RATE_GLOBAL_REGISTER_PER_MIN": "1000000",
              "IPIN_RATE_REPORT_PER_MIN": "100000",
              "IPIN_RATE_REPORT_ENTRIES_PER_MIN": "1000000"}
    proc, dt, line = start_hq(hq_bin, home, port, "hq-main.log", raised)
    log(f"main HQ (rate env raised, isolated) start {dt*1000:.0f}ms: {line}")
    log(f"main HQ RSS empty: {rss_kb(proc.pid)//1024}MiB")

    frames = [pack(idents[i], 1, f"node-{i}\n127.0.0.1\nstore,report")
              for i in range(256)]
    replies, _ = burst(port, frames, 32, "N1 REGISTER x256 (to cap)")
    log(f"N1 replies: {reply_kinds(replies)}")

    frames = [pack(idents[i], 1, f"node-{i}\n127.0.0.1\nstore,report")
              for i in range(256, 512)]
    replies, _ = burst(port, frames, 32,
                       "N2 REGISTER x256 overflow approved (257..512)")
    log(f"N2 replies: {reply_kinds(replies)}")

    frames = [pack(idents[i], 1, f"node-{i}\n127.0.0.1\nstore,report")
              for i in range(512, 600)]
    replies, _ = burst(port, frames, 32,
                       "N3 REGISTER x88 beyond JOIN table 512")
    log(f"N3 replies: {reply_kinds(replies)}")

    _, reply = send_one(port, pack(idents[0], 4, "study math"))
    log(f"N-check query after registers: {reply.splitlines()[0]}")
    log(f"main HQ RSS after 600 register attempts: {rss_kb(proc.pid)//1024}MiB")

    # report to entry cap: 64 nodes x 64 entries, batch 32/frame
    frames = []
    for n in range(64):
        for b in range(2):
            lines = []
            for j in range(32):
                idx = n * 64 + b * 32 + j
                lines.append(f"e{idx}.txt\t{entry_text(idx)}")
            frames.append(pack(idents[n], 2, "\n".join(lines)))
    replies, wall = burst(port, frames, 16,
                          "N4 REPORT 128 frames x32 entries =4096 (to cap)")
    log(f"N4 entries throughput={4096/wall:.0f} entries/s "
        f"sample reply: {replies[0].splitlines()[0] if replies else '-'}")

    frames = []
    for n in range(10):
        lines = [f"overflow{n}x{j}.txt\t{entry_text(900000 + n*32 + j)}"
                 for j in range(32)]
        frames.append(pack(idents[n], 2, "\n".join(lines)))
    replies, _ = burst(port, frames, 10,
                       "N5 REPORT overflow 10 frames x32 =320 entries")
    log(f"N5 sample replies: {[r.splitlines()[0] for r in replies[:3]]}")

    # query latency at cap, persistent conns
    for label, q in [("common 'study math'", "study math"),
                     ("rare 'uniquetok1234'", "uniquetok1234")]:
        conns = []
        for i in range(20):
            s = socket.create_connection(("127.0.0.1", port), timeout=30)
            s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
            conns.append(s)
        frame = pack(idents[0], 4, q)
        lats, first = [], []
        def qwork(s):
            for _ in range(10):
                t = time.time(); s.sendall(frame)
                r = recv_frame(s); lats.append((time.time()-t)*1000)
                if not first:
                    first.append(r.splitlines()[0])
        t0 = time.time()
        ths = [threading.Thread(target=qwork, args=(s,)) for s in conns]
        [t.start() for t in ths]; [t.join() for t in ths]
        wall = time.time() - t0
        stat(f"N6 QUERY {label} 20conn x10 at 256/4096", lats)
        log(f"N6 {label}: throughput={len(lats)/wall:.0f} req/s "
            f"first reply: {first[0] if first else '-'}")
        for s in conns:
            s.close()

    store = f"{home}/store.txt"
    lines = open(store).read().splitlines()
    nn = sum(1 for l in lines if l.startswith("N\t"))
    ne = sum(1 for l in lines if l.startswith("E\t"))
    log(f"N7 on-disk: store.txt={os.path.getsize(store)}B nodes={nn} "
        f"entries={ne} seen.txt="
        f"{os.path.getsize(home+'/seen.txt') if os.path.exists(home+'/seen.txt') else 0}B "
        f"join.state={os.path.getsize(home+'/join.state')}B "
        f"HQ RSS={rss_kb(proc.pid)//1024}MiB")

    # restart recovery at cap
    proc.terminate(); proc.wait(timeout=10)
    proc, dt, line = start_hq(hq_bin, home, port, "hq-main-restart.log", raised)
    log(f"N8 HQ restart recovery to listening: {dt*1000:.0f}ms: {line}")
    t = time.time()
    _, reply = send_one(port, pack(idents[0], 4, "uniquetok1234"))
    log(f"N8 first query after restart {(time.time()-t)*1000:.1f}ms: "
        f"{reply.splitlines()[0]} RSS={rss_kb(proc.pid)//1024}MiB")
    proc.terminate(); proc.wait(timeout=10)
    log("== native phase done")

# ---------------------------------------------------------------- gateway
def fake_id(i):
    b32 = "abcdefghijklmnopqrstuvwxyz234567"
    h = hashlib.sha256(f"loadtest-node-{i}".encode()).digest()
    return "ipin1" + "".join(b32[b & 31] for b in h)[:52]

def phase_gateway():
    log(f"== IPIN loadtest gateway/storage {time.strftime('%F %T %Z')}")
    log(f"memavail={memavail_kb()//1024}MiB")
    bigdir = f"{TMP}/big"; os.makedirs(bigdir, exist_ok=True)
    store = f"{bigdir}/store.txt"
    if os.path.exists(store):
        os.remove(store)
    now = int(time.time())
    # batch injection: 10 batches x (1000 nodes + 10000 entries)
    sys.path.insert(0, f"{ROOT}/shell/gateway")
    import ipin_gateway as gw
    total_t = 0.0
    for batch in range(10):
        t0 = time.time()
        with open(store, "a", encoding="utf-8") as f:
            for i in range(batch*1000, (batch+1)*1000):
                f.write(f"N\tnode-{i:05d}\t{fake_id(i)}\t127.0.0.1\t"
                        f"store,report\t{now}\n")
            for j in range(batch*10000, (batch+1)*10000):
                f.write(f"E\t{fake_id(j//10)}\te{j}.txt\t{entry_text(j)}\n")
            f.flush(); os.fsync(f.fileno())
        dt = time.time() - t0; total_t += dt
        log(f"G1 batch {batch+1}/10 append+fsync {dt:.2f}s "
            f"cumulative nodes={(batch+1)*1000} entries={(batch+1)*10000} "
            f"store.txt={os.path.getsize(store)}B")
        if batch + 1 in (1, 5, 10):
            t0 = time.time()
            nodes, entries = gw.Store(store).load()
            log(f"G2 gateway Store parse at {len(nodes)} nodes/"
                f"{len(entries)} entries: {(time.time()-t0)*1000:.0f}ms "
                f"self RSS={rss_kb(os.getpid())//1024}MiB "
                f"memavail={memavail_kb()//1024}MiB")
            del nodes, entries; gc.collect()

    tok_file = f"{bigdir}/tokens.json"
    out = subprocess.run([sys.executable,
                          f"{ROOT}/shell/gateway/ipin_gateway.py",
                          "gen-token", "--level", "3", "--label", "loadtest",
                          "--tokens", tok_file],
                         capture_output=True, text=True)
    token = out.stdout.strip().split()[-1]

    def start_gw():
        port = free_port()
        lf = open(f"{bigdir}/gw.log", "w")
        t0 = time.time()
        proc = subprocess.Popen(
            [sys.executable, f"{ROOT}/shell/gateway/ipin_gateway.py",
             "serve", "--host", "127.0.0.1", "--port", str(port),
             "--store", store, "--tokens", tok_file,
             "--seed", f"{bigdir}/gateway.seed",
             "--ranker", "tfidf", "--public", f"{bigdir}/public.db",
             "--collect", f"{bigdir}/collect.db"],
            stdout=lf, stderr=subprocess.STDOUT)
        while time.time() - t0 < 60:
            try:
                c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
                c.request("GET", "/health",
                          headers={"Authorization": f"Bearer {token}"})
                r = c.getresponse(); r.read(); c.close()
                if r.status == 200:
                    return proc, port, time.time() - t0
            except OSError:
                time.sleep(0.05)
        raise RuntimeError("gateway did not become healthy")

    def http_req(port, path, conn=None):
        c = conn or http.client.HTTPConnection("127.0.0.1", port, timeout=60)
        t = time.time()
        c.request("GET", path,
                  headers={"Authorization": f"Bearer {token}"})
        r = c.getresponse(); data = r.read()
        return r.status, data, (time.time()-t)*1000, c

    proc, port, dt = start_gw()
    log(f"G3 gateway start to /health 200: {dt*1000:.0f}ms "
        f"RSS={rss_kb(proc.pid)//1024}MiB")
    for label, path in [
            ("first tfidf common (index build)",
             "/search?q=study+math&ranker=tfidf"),
            ("first rule common", "/search?q=study+math&ranker=rule")]:
        st, data, ms, _ = http_req(port, path)
        d = json.loads(data)
        log(f"G4 {label}: {ms:.0f}ms status={st} count={d.get('count')} "
            f"total={d.get('total')} nodes={d.get('nodes')} "
            f"entries={d.get('entries')} resp={len(data)}B "
            f"RSS={rss_kb(proc.pid)//1024}MiB")

    def http_burst(name, path, threads=10, rounds=5):
        lats, errs, sizes = [], [], []
        def worker():
            c = http.client.HTTPConnection("127.0.0.1", port, timeout=60)
            try:
                for _ in range(rounds):
                    st, data, ms, _ = http_req(port, path, conn=c)
                    lats.append(ms); sizes.append(len(data))
                    if st != 200:
                        errs.append(st)
            except Exception as e:
                errs.append(str(e))
            finally:
                c.close()
        t0 = time.time()
        ths = [threading.Thread(target=worker) for _ in range(threads)]
        [t.start() for t in ths]; [t.join() for t in ths]
        wall = time.time() - t0
        stat(name, lats)
        log(f"{name}: throughput={len(lats)/wall:.1f} req/s "
            f"resp~{sizes[0] if sizes else 0}B errs={errs[:3]}")
    http_burst("G5 HTTP search tfidf common 10x5",
               "/search?q=study+math&ranker=tfidf")
    http_burst("G5 HTTP search rule common 10x5",
               "/search?q=study+math&ranker=rule")
    http_burst("G5 HTTP search tfidf rare 10x5",
               "/search?q=uniquetok54321&ranker=tfidf")
    http_burst("G5 HTTP search rule rare 10x5",
               "/search?q=uniquetok54321&ranker=rule")
    st, data, ms, _ = http_req(port, "/devices")
    log(f"G6 HTTP /devices (10000 nodes): {ms:.0f}ms status={st} "
        f"resp={len(data)}B RSS={rss_kb(proc.pid)//1024}MiB")
    log(f"G7 on-disk store.txt={os.path.getsize(store)}B "
        f"gateway RSS={rss_kb(proc.pid)//1024}MiB "
        f"memavail={memavail_kb()//1024}MiB")
    proc.terminate(); proc.wait(timeout=15)
    proc, port, dt = start_gw()
    log(f"G8 gateway restart to /health 200: {dt*1000:.0f}ms "
        f"RSS={rss_kb(proc.pid)//1024}MiB")
    st, data, ms, _ = http_req(port, "/search?q=uniquetok54321&ranker=tfidf")
    d = json.loads(data)
    log(f"G8 first tfidf rare search after restart: {ms:.0f}ms "
        f"count={d.get('count')} total={d.get('total')} "
        f"entries={d.get('entries')} RSS={rss_kb(proc.pid)//1024}MiB")
    proc.terminate(); proc.wait(timeout=15)
    log("== gateway phase done")

# ---------------------------------------------------------------- midlayer
def phase_midlayer(scale_entries=100000):
    log(f"== IPIN loadtest midlayer {time.strftime('%F %T %Z')} "
        f"scale_entries={scale_entries}")
    log(f"memavail={memavail_kb()//1024}MiB self RSS="
        f"{rss_kb(os.getpid())//1024}MiB")
    store = f"{TMP}/big/store.txt"
    if scale_entries < 100000:
        # slice: all node lines up to entries/10, first scale entries
        sliced = f"{TMP}/big/store-{scale_entries}.txt"
        nn = scale_entries // 10
        with open(store) as src, open(sliced, "w") as dst:
            ncnt = ecnt = 0
            for line in src:
                if line.startswith("N\t") and ncnt < nn:
                    dst.write(line); ncnt += 1
                elif line.startswith("E\t") and ecnt < scale_entries:
                    dst.write(line); ecnt += 1
        store = sliced
        log(f"M0 sliced store {store} nodes={nn} entries={scale_entries} "
            f"bytes={os.path.getsize(store)}")
    sys.path.insert(0, f"{ROOT}/shell/midlayer")
    import ipin_midlayer as mid
    # db on workspace disk: /tmp is a 512M tmpfs and filled up on the
    # first 100k attempt (environment limit, logged in evidence)
    scratch = os.path.expanduser("~/workspace/.ipin-loadtest-scratch")
    os.makedirs(scratch, exist_ok=True)
    db = f"{scratch}/mid-{scale_entries}.db"
    log(f"M0 mid db path={db}")
    for suffix in ("", "-wal", "-shm"):
        if os.path.exists(db + suffix):
            os.remove(db + suffix)
    ml = mid.MidLayer(db)
    stop = threading.Event()
    peak = [rss_kb(os.getpid())]
    def sampler():
        while not stop.wait(2):
            peak[0] = max(peak[0], rss_kb(os.getpid()))
    th = threading.Thread(target=sampler, daemon=True); th.start()
    t0 = time.time()
    delta = ml.sync_store(store)
    dt = time.time() - t0
    stop.set()
    log(f"M1 midlayer sync_store: {dt:.1f}s "
        f"({scale_entries/dt:.0f} entries/s) nodes={delta.get('nodes')} "
        f"source_entries={delta.get('source_entries')} "
        f"catalog={delta.get('catalog_entries')} "
        f"added={len(delta.get('added', []))}")
    log(f"M1 self RSS now={rss_kb(os.getpid())//1024}MiB "
        f"peak(sampled 2s)={peak[0]//1024}MiB "
        f"memavail={memavail_kb()//1024}MiB")
    ml.db.commit()
    log(f"M2 mid.db on-disk={os.path.getsize(db)}B")
    con = sqlite3.connect(db)
    for tbl in ("catalog", "entry_tags", "vectors", "term_df"):
        try:
            n = con.execute(f"SELECT COUNT(*) FROM {tbl}").fetchone()[0]
            log(f"M2 table {tbl}: {n} rows")
        except sqlite3.Error as e:
            log(f"M2 table {tbl}: {e}")
    con.close()
    for label, q in [("common 'study math'", "study math"),
                     ("rare 'uniquetok54321'", "uniquetok54321")]:
        lats, res = [], {}
        for _ in range(20):
            t = time.time(); res = ml.query(q)
            lats.append((time.time()-t)*1000)
        stat(f"M3 midlayer query {label} in-process x20", lats)
        log(f"M3 {label}: hits_returned={len(res.get('hits', []))} "
            f"count={res.get('count')}")
    del ml; gc.collect()
    t0 = time.time()
    ml = mid.MidLayer(db)
    log(f"M4 midlayer reopen (restart recovery): "
        f"{(time.time()-t0)*1000:.0f}ms RSS={rss_kb(os.getpid())//1024}MiB")
    t = time.time(); res = ml.query("uniquetok54321")
    log(f"M4 first query after reopen: {(time.time()-t)*1000:.0f}ms "
        f"count={res.get('count')}")
    # incremental re-sync (unchanged) cost
    t0 = time.time(); delta = ml.sync_store(store)
    log(f"M5 midlayer re-sync unchanged: {time.time()-t0:.1f}s "
        f"unchanged={delta.get('unchanged')} "
        f"added={len(delta.get('added', []))}")
    log("== midlayer phase done")

def phase_midlayer_resync():
    """Fresh process: reopen existing 100k mid.db + unchanged re-sync.
    (First run's M5 crashed on a loadtest-script bug: unchanged is
    an int, not a list. Product code unaffected; rerun here.)"""
    log(f"== IPIN loadtest midlayer-resync {time.strftime('%F %T %Z')}")
    sys.path.insert(0, f"{ROOT}/shell/midlayer")
    import ipin_midlayer as mid
    scratch = os.path.expanduser("~/workspace/.ipin-loadtest-scratch")
    db = f"{scratch}/mid-100000.db"
    store = f"{TMP}/big/store.txt"
    t0 = time.time(); ml = mid.MidLayer(db)
    log(f"M4b fresh-process reopen: {(time.time()-t0)*1000:.0f}ms "
        f"RSS={rss_kb(os.getpid())//1024}MiB db={os.path.getsize(db)}B")
    t = time.time(); res = ml.query("study math")
    log(f"M4b first common query fresh process: "
        f"{(time.time()-t)*1000:.0f}ms count={res.get('count')} "
        f"RSS={rss_kb(os.getpid())//1024}MiB")
    t0 = time.time(); delta = ml.sync_store(store)
    log(f"M5 midlayer re-sync unchanged 100000 entries: "
        f"{time.time()-t0:.1f}s unchanged={delta.get('unchanged')} "
        f"added={len(delta.get('added', []))} "
        f"catalog={delta.get('catalog_entries')} "
        f"RSS={rss_kb(os.getpid())//1024}MiB")
    log("== midlayer-resync phase done")

# ---------------------------------------------------------------- oversize
def phase_oversize():
    log(f"== IPIN loadtest oversize-store into native HQ "
        f"{time.strftime('%F %T %Z')}")
    hq_bin = f"{TMP}/ipin"
    sys.path.insert(0, f"{ROOT}/shell/gateway")
    import ipin_gateway as gw
    seed = f"{TMP}/oversize-seed"
    if not os.path.exists(seed):
        open(seed, "wb").write(os.urandom(32))
    ident = gw.Identity(seed)
    # (a) 300 nodes / 5000 entries, under 8MiB: isolates core caps
    small = f"{TMP}/big/store-300-5000.txt"
    now = int(time.time())
    with open(small, "w") as f:
        for i in range(300):
            f.write(f"N\tnode-{i:05d}\t{fake_id(i)}\t127.0.0.1\t"
                    f"store,report\t{now}\n")
        for j in range(5000):
            f.write(f"E\t{fake_id(j//10)}\te{j}.txt\t{entry_text(j)}\n")
    for label, src in [("300 nodes/5000 entries", small),
                       ("10000 nodes/100000 entries", f"{TMP}/big/store.txt")]:
        home = f"{TMP}/hq-oversize-{os.path.basename(src)}"
        if os.path.isdir(home):
            shutil.rmtree(home)
        os.makedirs(home)
        subprocess.run([hq_bin, "init", "bench-hq"],
                       env=dict(os.environ, IPIN_HOME=home),
                       capture_output=True)
        shutil.copy(src, f"{home}/store.txt")
        with open(f"{home}/join.state", "w") as f:
            f.write(f"{ident.id}\tnode\tmid\toversize\tapproved\tprobe\n")
        before = os.path.getsize(f"{home}/store.txt")
        port = free_port()
        proc, dt, line = start_hq(
            hq_bin, home, port, f"hq-oversize-{os.path.basename(src)}.log",
            {"IPIN_RATE_GLOBAL_REGISTER_PER_MIN": "100000"})
        log(f"O1 HQ with {label} store.txt={before}B start "
            f"{dt*1000:.0f}ms: {line}")
        _, reply = send_one(port, pack(ident, 4, "study math"))
        log(f"O1 query: {reply.splitlines()[0]}")
        _, reply = send_one(port, pack(
            ident, 1, "probe\n127.0.0.1\nstore,report"))
        after = os.path.getsize(f"{home}/store.txt")
        log(f"O2 after 1 register reply={reply.splitlines()[0]!r} "
            f"store.txt {before}B -> {after}B "
            f"(overwrite shrink = {before-after}B lost on this copy)")
        proc.terminate(); proc.wait(timeout=10)
    log("== oversize phase done")

def phase_gateway_write():
    """Legacy gateway write_entry on a COPY of the 100k store:
    each write rewrites the whole store.txt."""
    log(f"== IPIN loadtest gateway-write {time.strftime('%F %T %Z')}")
    sys.path.insert(0, f"{ROOT}/shell/gateway")
    import ipin_gateway as gw
    scratch = os.path.expanduser("~/workspace/.ipin-loadtest-scratch")
    os.makedirs(scratch, exist_ok=True)
    copy = f"{scratch}/store-write-copy.txt"
    shutil.copy(f"{TMP}/big/store.txt", copy)
    log(f"G9 copy store.txt={os.path.getsize(copy)}B")
    st = gw.Store(copy)
    t0 = time.time(); nodes, entries = st.load()
    log(f"G9 initial load {len(nodes)} nodes/{len(entries)} entries "
        f"{(time.time()-t0)*1000:.0f}ms RSS={rss_kb(os.getpid())//1024}MiB")
    del nodes, entries; gc.collect()
    lats = []
    for i in range(5):
        t = time.time()
        added, total = st.write_entry(fake_id(0), f"loadtest-write-{i}.txt",
                                      entry_text(800000 + i))
        lats.append((time.time()-t)*1000)
        log(f"G9 write_entry #{i}: {lats[-1]:.0f}ms added={added} "
            f"total={total} file={os.path.getsize(copy)}B")
    stat("G9 gateway legacy write_entry x5 at 100k entries", lats)
    log(f"G9 RSS={rss_kb(os.getpid())//1024}MiB")
    log("== gateway-write phase done")

if __name__ == "__main__":
    phase = sys.argv[1] if len(sys.argv) > 1 else "native"
    if phase == "native":
        phase_native()
    elif phase == "gateway":
        phase_gateway()
    elif phase == "midlayer":
        phase_midlayer(int(sys.argv[2]) if len(sys.argv) > 2 else 100000)
    elif phase == "midlayer-resync":
        phase_midlayer_resync()
    elif phase == "oversize":
        phase_oversize()
    elif phase == "gateway-write":
        phase_gateway_write()
    else:
        log(f"unknown phase {phase}"); sys.exit(2)
