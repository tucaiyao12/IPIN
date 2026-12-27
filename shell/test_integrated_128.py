#!/usr/bin/env python3
"""IPIN integrated 128: 1 high + 128 Python mid shards x256 nodes x2 entries
= 32768 nodes, true federation (high -> mid -> node), loopback, PARTIAL.

Derived from test_integrated_limit.py (64x128 VM). Checks: shard join+approve,
AI(level2) common query all shards, unique-topic coverage per shard, fetch
original via high, stranger zero hits, level3 entries invisible to level2,
capability call (shard0 node0 declares status=2 / light.sim=3, SIMULATED
light): L2 status ok, L2 light denied, owner+confirm light on; kill 32
shards partial named. Seeds = sha256(name) so identities never collide
across runs/names; unique topic words are pure letters, unique per shard.

Env overrides (smoke only; defaults are the real scale):
  NS=128 NODES=256 ENT=2 IPIN128_TMP=<base dir> TIMEOUT_S=1500
  MEM_GUARD_MB=1024  abort+cleanup if available physical RAM stays below
                     this for 3 samples (virtual/pagefile use is allowed,
                     1GiB physical headroom is kept)
Records setup_s, common/unique query p50/p95, fetch p50/p95, cap ms,
test-process RSS sum peak + min available physical RAM (2s sampling).
"""
import hashlib, json, os, socket, subprocess, sys, tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
for _d in ("midlayer", "gateway", "highlayer"):
    sys.path.insert(0, os.path.join(HERE, _d))
import ipin_midlayer as M
from ipin_gateway import Identity
from ipin_federation import FedClient

MID = os.path.join(HERE, "midlayer", "ipin_midlayer.py")
FED = os.path.join(HERE, "highlayer", "ipin_federation.py")
NS = int(os.environ.get("NS", "128"))
NODES = int(os.environ.get("NODES", "256"))
ENT = int(os.environ.get("ENT", "2"))
TIMEOUT_S = float(os.environ.get("TIMEOUT_S", "1500"))
MEM_GUARD_MB = float(os.environ.get("MEM_GUARD_MB", "1024"))
T_START = time.perf_counter()
CHECKS = []


def log(*a):
    print("[%7.1fs]" % (time.perf_counter() - T_START), *a, flush=True)


def check(n, c, d=""):
    CHECKS.append(bool(c))
    log("ok  " if c else "FAIL", n, d)


def pct(v, p):
    s = sorted(v)
    return round(s[min(len(s) - 1, int(round(p / 100 * (len(s) - 1))))], 1)


def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p


def topic_word(s):
    # pure letters, unique for s in 0..675: zebraaa, zebraab, ...
    return "zebra" + "abcdefghijklmnopqrstuvwxyz"[s // 26] + \
        "abcdefghijklmnopqrstuvwxyz"[s % 26]


# ---- memory sampling (Windows ctypes / Linux /proc), no psutil ----
def avail_phys_mb():
    if os.name == "nt":
        import ctypes

        class MS(ctypes.Structure):
            _fields_ = [("dwLength", ctypes.c_ulong),
                        ("dwMemoryLoad", ctypes.c_ulong),
                        ("ullTotalPhys", ctypes.c_ulonglong),
                        ("ullAvailPhys", ctypes.c_ulonglong),
                        ("ullTotalPageFile", ctypes.c_ulonglong),
                        ("ullAvailPageFile", ctypes.c_ulonglong),
                        ("ullTotalVirtual", ctypes.c_ulonglong),
                        ("ullAvailVirtual", ctypes.c_ulonglong),
                        ("ullAvailExtendedVirtual", ctypes.c_ulonglong)]
        ms = MS(); ms.dwLength = ctypes.sizeof(MS)
        if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(ms)):
            return ms.ullAvailPhys / 1048576.0, ms.ullAvailPageFile / 1048576.0
        return None, None
    try:
        info = {}
        with open("/proc/meminfo") as f:
            for line in f:
                k, _, v = line.partition(":")
                info[k] = int(v.split()[0])  # kB
        return info.get("MemAvailable", 0) / 1024.0, \
            (info.get("SwapFree", 0) / 1024.0)
    except Exception:
        return None, None


def rss_mb(pid):
    if os.name == "nt":
        import ctypes
        from ctypes import wintypes

        class PMC(ctypes.Structure):
            _fields_ = [("cb", wintypes.DWORD),
                        ("PageFaultCount", wintypes.DWORD),
                        ("PeakWorkingSetSize", ctypes.c_size_t),
                        ("WorkingSetSize", ctypes.c_size_t),
                        ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                        ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                        ("PagefileUsage", ctypes.c_size_t),
                        ("PeakPagefileUsage", ctypes.c_size_t)]
        h = ctypes.windll.kernel32.OpenProcess(0x0400 | 0x0010, False, pid)
        if not h:
            return 0.0
        try:
            pmc = PMC(); pmc.cb = ctypes.sizeof(PMC)
            if ctypes.windll.psapi.GetProcessMemoryInfo(
                    h, ctypes.byref(pmc), pmc.cb):
                return pmc.WorkingSetSize / 1048576.0
            return 0.0
        finally:
            ctypes.windll.kernel32.CloseHandle(h)
    try:
        with open("/proc/%d/status" % pid) as f:
            for line in f:
                if line.startswith("VmRSS:"):
                    return int(line.split()[1]) / 1024.0
    except Exception:
        pass
    return 0.0


procs = []
procs_lock = threading.Lock()
mon = {"peak_rss_mb": 0.0, "min_avail_mb": None, "stop": False,
       "guard_tripped": False}
progress = {"shards_done": 0}


def cleanup_procs():
    with procs_lock:
        ps = list(procs)
    for p in ps:
        try:
            p.terminate()
        except Exception:
            pass
    for p in ps:
        try:
            p.wait(timeout=5)
        except Exception:
            try:
                p.kill()
            except Exception:
                pass


def monitor():
    low = 0
    last_print = 0.0
    while not mon["stop"]:
        avail, pagefile = avail_phys_mb()
        with procs_lock:
            pids = [p.pid for p in procs if p.poll() is None]
        rss = rss_mb(os.getpid()) + sum(rss_mb(pid) for pid in pids)
        mon["peak_rss_mb"] = max(mon["peak_rss_mb"], rss)
        if avail is not None:
            mon["min_avail_mb"] = avail if mon["min_avail_mb"] is None \
                else min(mon["min_avail_mb"], avail)
            low = low + 1 if avail < MEM_GUARD_MB else 0
        now = time.perf_counter() - T_START
        if now - last_print >= 30:
            last_print = now
            log("mem avail_phys=%.0fMiB avail_pagefile=%s test_rss=%.0fMiB "
                "procs=%d shards_done=%d/%d" % (
                    avail or -1,
                    ("%.0fMiB" % pagefile) if pagefile is not None else "?",
                    rss, len(pids) + 1, progress["shards_done"], NS))
        if low >= 3 and not mon["guard_tripped"]:
            mon["guard_tripped"] = True
            log("MEMORY GUARD ABORT avail_phys=%.0fMiB < %.0fMiB for 3 "
                "samples; shards_done=%d/%d; cleaning test procs" % (
                    avail, MEM_GUARD_MB, progress["shards_done"], NS))
            cleanup_procs()
            os._exit(3)
        if now > TIMEOUT_S:
            log("TIMEOUT ABORT %.0fs; shards_done=%d/%d; cleaning" % (
                TIMEOUT_S, progress["shards_done"], NS))
            cleanup_procs()
            os._exit(4)
        time.sleep(2)


# ---- identities: seed = sha256(name), files only where subprocess needs ----
tmp_base = os.environ.get("IPIN128_TMP") or os.path.join(
    HERE, "scratch-integrated128")
os.makedirs(tmp_base, exist_ok=True)
tmp = tempfile.mkdtemp(prefix="run-", dir=tmp_base)


def ident(name):
    return Identity.from_seed(hashlib.sha256(name.encode()).digest())


def ident_file(name):
    p = os.path.join(tmp, name + ".seed")
    with open(p, "wb") as f:
        f.write(hashlib.sha256(name.encode()).digest())
    return Identity(p), p


# simulated light on shard0 node0 (NOT a real actuator)
sim = {"light": "off"}


def cap_handler(cap, args, confirm, sender):
    if cap == "status":
        return True, "simulated light=" + sim["light"]
    if cap == "light.sim":
        if confirm != "1":
            return False, "owner confirm required"
        sim["light"] = args or "on"
        return True, "simulated light=" + sim["light"]
    return False, "unknown cap"


def main():
    log("start NS=%d NODES=%d ENT=%d total_nodes=%d entries=%d tmp=%s "
        "python=%s" % (NS, NODES, ENT, NS * NODES, NS * NODES * ENT, tmp,
                       sys.version.split()[0]))
    avail, pagefile = avail_phys_mb()
    log("mem at start avail_phys=%.0fMiB avail_pagefile=%s guard=%.0fMiB"
        % (avail or -1,
           ("%.0fMiB" % pagefile) if pagefile is not None else "?",
           MEM_GUARD_MB))
    threading.Thread(target=monitor, daemon=True).start()

    high, high_seed = ident_file("i128-high")
    ai, owner, stranger = ident("i128-ai"), ident("i128-owner"), \
        ident("i128-stranger")
    shards, live_files, cap_target = [], {}, [None]
    errors = []
    t0 = time.perf_counter()

    def setup_shard(s):
        try:
            mid_ident, mid_seed = ident_file("i128-mid%d" % s)
            node_idents = [ident("i128-n%d-%d" % (s, n))
                           for n in range(NODES)]
            port = free_port()
            proc = subprocess.Popen(
                [sys.executable, "-S", "-B", MID, "--db",
                 os.path.join(tmp, "mid%d.db" % s), "serve",
                 "--port", str(port), "--seed", mid_seed, "--role", "mid",
                 "--levels", json.dumps({high.id: 3}),
                 "--owners", high.id + "," + owner.id,
                 "--approved", ",".join(n.id for n in node_idents)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
            with procs_lock:
                procs.append(proc)
            ready = json.loads(proc.stdout.readline())
            assert ready["listening"].endswith(":%d" % port), ready
            extractor = M.MidLayer(os.path.join(tmp, "ex%d.db" % s))
            files = {}
            # One connection per shard, identity swapped per signed
            # frame: 32768 short-lived connections exhaust Windows
            # ephemeral ports (10048, reproduced 2026-12-26).
            client = M.MidClient(
                "127.0.0.1", port, node_idents[0],
                fetch_handler=lambda eid, f=files:
                {"title": f[eid][0], "text": f[eid][1]},
                cap_handler=cap_handler if s == 0 else None,
                expected_mid_id=mid_ident.id,
                owner_ids=[owner.id, high.id])
            node0_pkts = None
            for n, nid in enumerate(node_idents):
                client.identity = nid
                pkts = []
                for e in range(ENT):
                    topic = "english exam study" if e == 0 else \
                        topic_word(s) + " expedition"
                    title = "s%d-n%d-%d.txt" % (s, n, e)
                    text = "%s %s shard%d node%d entry%d" % (
                        topic, topic, s, n, e)
                    eid = M.entry_id(nid.id, title)
                    if n == 0:
                        files[eid] = (title, text)
                    pkts.append(M.make_label_packet(
                        extractor, nid.id, "node%d-%d" % (s, n), "owner-a",
                        title, text, min_level=2))
                if n == 0:
                    title = "secret%d.txt" % s
                    text = "secretlevel3 shard%d" % s
                    eid = M.entry_id(nid.id, title)
                    files[eid] = (title, text)
                    pkts.append(M.make_label_packet(
                        extractor, nid.id, "node%d-0" % s, "owner-a",
                        title, text, min_level=3))
                # Batch report: one signed frame + one commit/node
                ack = None
                for attempt in range(3):
                    ack = client.label_report_batch(pkts)
                    if ack.get("ok"):
                        break
                    time.sleep(0.5 * (attempt + 1))
                assert ack.get("ok"), ack
                if n == 0:
                    node0_pkts = pkts
                    if s == 0:
                        out = client.cap_declare(
                            {"status": 2, "light.sim": 3})
                        log("cap declared shard0 node0 status=2 "
                            "light.sim=3 (simulated):", out)
                        cap_target[0] = nid.id
                    live_files[s] = (client, files)
            # Re-register live node0 as the connection's last sender
            client.identity = node_idents[0]
            ack = client.label_report_batch(node0_pkts)
            assert ack.get("ok"), ack
            shards.append({"name": "shard%d" % s, "ident": mid_ident,
                           "port": port, "proc": proc})
        except Exception as e:
            errors.append("shard%d: %r" % (s, e))
            log("shard%d ERROR %r" % (s, e))
        finally:
            with procs_lock:
                progress["shards_done"] += 1
                done = progress["shards_done"]
            if done % 16 == 0 or done == NS:
                log("setup shards_done=%d/%d errors=%d" % (done, NS,
                                                           len(errors)))

    # Setup in waves: all NS mids coexist for the query phase, but only
    # WAVE shards report at once (main-process identity/extractor peak
    # and CPU thrash stay bounded; 128-way reporting starved the host).
    wave = int(os.environ.get("SETUP_WAVE", "16"))
    log("setup wave=%d" % wave)
    for base in range(0, NS, wave):
        threads = [threading.Thread(target=setup_shard, args=(s,))
                   for s in range(base, min(NS, base + wave))]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
    shards.sort(key=lambda x: int(x["name"][5:]))
    setup_s = round(time.perf_counter() - t0, 1)
    log("shards up", len(shards), "nodes", NS * NODES, "entries",
        NS * NODES * ENT, "setup_s", setup_s, "errors", errors[:5])
    assert not errors and len(shards) == NS, errors[:5]

    hp = free_port()
    proc = subprocess.Popen(
        [sys.executable, "-S", "-B", FED, "serve", "--port", str(hp),
         "--seed",
         high_seed, "--levels", json.dumps({ai.id: 2}),
         "--owners", owner.id, "--join-owners", owner.id,
         "--state", os.path.join(tmp, "fed.json")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    with procs_lock:
        procs.append(proc)
    log("high", proc.stdout.readline().strip())
    ai_c = FedClient("127.0.0.1", hp, ai, expected_high_id=high.id)
    owner_c = FedClient("127.0.0.1", hp, owner, expected_high_id=high.id)
    str_c = FedClient("127.0.0.1", hp, stranger, expected_high_id=high.id)

    joined = 0
    for s, sh in enumerate(shards):
        reg = FedClient("127.0.0.1", hp, sh["ident"], expected_high_id=high.id)
        jid = "i128-join-%d" % s
        out = reg.join_shard(jid, sh["name"], "127.0.0.1", sh["port"])
        reg.close()
        if out.startswith("pending"):
            joined += owner_c.decision(
                jid, sh["ident"].id, "approve").startswith("ok")
    check("%d shards join+approve" % NS, joined == NS,
          "%d/%d" % (joined, NS))
    time.sleep(20)  # bloom/route settle, same as 64-shard VM run

    for _ in range(3):
        ai_c.query("english exam", limit=50)
    qms, q = [], None
    for _ in range(30):
        t = time.perf_counter()
        q = ai_c.query("english exam", limit=50)
        qms.append((time.perf_counter() - t) * 1000)
    check("AI common query all shards",
          q.get("ok") and q.get("shards_queried") == NS
          and q.get("count") == NS * NODES,
          "queried=%s count=%s failed=%s" % (
              q.get("shards_queried"), q.get("count"),
              q.get("shards_failed")))
    log("common query ms p50", pct(qms, 50), "p95", pct(qms, 95),
        "n=", len(qms))

    ums, cov, eids = [], 0, {}
    for s in range(NS):
        t = time.perf_counter()
        uq = ai_c.query(topic_word(s), limit=NODES + 44)
        ums.append((time.perf_counter() - t) * 1000)
        if len(uq["hits"]) == NODES and \
                {h["shard"] for h in uq["hits"]} == {"shard%d" % s}:
            cov += 1
            live = [h for h in uq["hits"] if h["eid"] in live_files[s][1]]
            if live:
                eids[s] = live[0]["eid"]
    check("unique topic coverage", cov == NS, "%d/%d" % (cov, NS))
    log("unique query ms p50", pct(ums, 50), "p95", pct(ums, 95),
        "n=", len(ums))

    fms, fetched = [], 0
    for s, eid in sorted(eids.items()):
        t = time.perf_counter()
        f = ai_c.fetch(eid)
        fms.append((time.perf_counter() - t) * 1000)
        if f.get("ok") and f.get("text") == live_files[s][1][eid][1] \
                and f.get("via") == "federation-high":
            fetched += 1
    check("AI fetch original via high",
          fetched == len(eids) and len(eids) == NS,
          "%d/%d" % (fetched, len(eids)))
    log("fetch ms p50", pct(fms, 50) if fms else None, "p95",
        pct(fms, 95) if fms else None, "n=", len(fms))

    try:
        sq = str_c.query("english exam", limit=10)
    except Exception as e:
        sq = {"hits": [], "error": str(e)}
    check("stranger zero hits", not sq.get("hits"), str(sq)[:160])
    lq = ai_c.query("secretlevel3", limit=NODES + 44)
    check("level2 cannot see level3 entries",
          len(lq.get("hits", [])) == 0, "hits=%d" % len(lq.get("hits", [])))

    # capability: shard0 node0 status=2 / light.sim=3 (SIMULATED light)
    cap_ms = []
    t = time.perf_counter()
    r = ai_c.cap_call("i128-c1", cap_target[0], "status")
    cap_ms.append((time.perf_counter() - t) * 1000)
    check("L2 cap status via federation (simulated)",
          r["ok"] and "simulated light=off" in r["result"], r["result"])
    t = time.perf_counter()
    r = ai_c.cap_call("i128-c2", cap_target[0], "light.sim",
                      confirm=1, args="on")
    cap_ms.append((time.perf_counter() - t) * 1000)
    check("L2 cap light.sim denied despite confirm (simulated)",
          not r["ok"] and sim["light"] == "off", r["result"])
    t = time.perf_counter()
    r = owner_c.cap_call("i128-c3", cap_target[0], "light.sim",
                         confirm=1, args="on",
                         proof_identity=owner)
    cap_ms.append((time.perf_counter() - t) * 1000)
    check("owner+confirm cap light.sim on (simulated)",
          r["ok"] and sim["light"] == "on", r["result"])
    log("cap ms", [round(x, 1) for x in cap_ms])

    kill_n = NS // 4
    for s in range(kill_n):
        shards[s]["proc"].terminate()
        shards[s]["proc"].wait(timeout=5)
    t = time.perf_counter()
    q = ai_c.query("english exam", limit=50)
    kms = (time.perf_counter() - t) * 1000
    check("kill%d partial named" % kill_n,
          q.get("ok") and len(q.get("shards_failed", [])) == kill_n
          and q.get("count") == (NS - kill_n) * NODES,
          "failed=%d count=%s ms=%.0f" % (
              len(q.get("shards_failed", [])), q.get("count"), kms))
    log("RESULT %d/%d setup_s=%s nodes=%d entries=%d "
        "common_p50=%s common_p95=%s unique_p50=%s unique_p95=%s "
        "fetch_p50=%s fetch_p95=%s cap_ms=%s" % (
            sum(CHECKS), len(CHECKS), setup_s, NS * NODES, NS * NODES * ENT,
            pct(qms, 50), pct(qms, 95), pct(ums, 50), pct(ums, 95),
            pct(fms, 50) if fms else None, pct(fms, 95) if fms else None,
            [round(x, 1) for x in cap_ms]))
    return 0 if all(CHECKS) else 1


if __name__ == "__main__":
    rc = 1
    try:
        rc = main()
    except Exception as e:
        import traceback
        traceback.print_exc()
        log("ABORT %r shards_done=%d/%d checks=%d/%d" % (
            e, progress["shards_done"], NS, sum(CHECKS), len(CHECKS)))
        rc = 2
    finally:
        mon["stop"] = True
        cleanup_procs()
        time.sleep(2)
        avail, pagefile = avail_phys_mb()
        log("mem peak test_rss=%.0fMiB min_avail_phys=%s "
            "avail_phys_after=%.0fMiB guard_tripped=%s" % (
                mon["peak_rss_mb"],
                ("%.0fMiB" % mon["min_avail_mb"])
                if mon["min_avail_mb"] is not None else "?",
                avail or -1, mon["guard_tripped"]))
        log("PARTIAL loopback only; simulated light; exit=%d" % rc)
    sys.exit(rc)
