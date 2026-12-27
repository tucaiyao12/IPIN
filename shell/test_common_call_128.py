#!/usr/bin/env python3
"""IPIN common-call scale: many nodes parallel `status` via high layer.

128 mid shards x 256 signed directory nodes = 32768 nodes (computer,
loopback). LIVE nodes per shard (default 8 -> 1024) hold their own
TCP connection to their shard and declare status=2 (+light.sim=3 on
shard0/node0, SIMULATED). The AI (level 2) at the high layer calls:
  seq        32 sequential status calls (baseline)
  par128     128 parallel, 1 node per shard, 128 AI connections
  par1024    all 1024 live nodes, 128 AI connections in parallel,
             each connection sequential (sustained throughput)
  single32   32 concurrent calls on ONE AI connection (reply
             matching check: call_id + body must match target)
Every result body names its shard/node; mismatches are counted, not
hidden. Env: NS NODES LIVE AI_CONNS MEM_GUARD_MB TIMEOUT_S.
PARTIAL: loopback, simulated light, directory nodes beyond LIVE are
not online (same口径 as integrated128).
"""
import hashlib, json, os, queue, socket, subprocess, sys, tempfile
import threading, time
from concurrent.futures import ThreadPoolExecutor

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
LIVE = int(os.environ.get("LIVE", "8"))
AI_CONNS = int(os.environ.get("AI_CONNS", "128"))
TIMEOUT_S = float(os.environ.get("TIMEOUT_S", "1200"))
MEM_GUARD_MB = float(os.environ.get("MEM_GUARD_MB", "1024"))
T0 = time.perf_counter()
CHECKS = []


def log(*a):
    print("[%7.1fs]" % (time.perf_counter() - T0), *a, flush=True)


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
    return "zebra" + "abcdefghijklmnopqrstuvwxyz"[s // 26] + \
        "abcdefghijklmnopqrstuvwxyz"[s % 26]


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
            return ms.ullAvailPhys / 1048576.0
        return None
    try:
        with open("/proc/meminfo") as f:
            for line in f:
                if line.startswith("MemAvailable:"):
                    return int(line.split()[1]) / 1024.0
    except Exception:
        pass
    return None


procs, procs_lock = [], threading.Lock()
mon = {"stop": False, "min_avail": None, "guard": False}
progress = {"done": 0}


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
    while not mon["stop"]:
        avail = avail_phys_mb()
        if avail is not None:
            mon["min_avail"] = avail if mon["min_avail"] is None \
                else min(mon["min_avail"], avail)
            low = low + 1 if avail < MEM_GUARD_MB else 0
        if low >= 3 and not mon["guard"]:
            mon["guard"] = True
            log("MEMORY GUARD ABORT avail=%.0fMiB shards_done=%d/%d"
                % (avail, progress["done"], NS))
            cleanup_procs()
            os._exit(3)
        if time.perf_counter() - T0 > TIMEOUT_S:
            log("TIMEOUT ABORT shards_done=%d/%d"
                % (progress["done"], NS))
            cleanup_procs()
            os._exit(4)
        time.sleep(2)


tmp_base = os.environ.get("IPINCC_TMP") or os.path.join(
    HERE, "scratch-commoncall")
os.makedirs(tmp_base, exist_ok=True)
tmp = tempfile.mkdtemp(prefix="run-", dir=tmp_base)


def ident(name):
    return Identity.from_seed(hashlib.sha256(name.encode()).digest())


def ident_file(name):
    p = os.path.join(tmp, name + ".seed")
    with open(p, "wb") as f:
        f.write(hashlib.sha256(name.encode()).digest())
    return Identity(p), p


sim = {"light": "off"}


def main():
    log("start NS=%d NODES=%d LIVE=%d live_total=%d AI_CONNS=%d "
        "avail=%.0fMiB tmp=%s" % (NS, NODES, LIVE, NS * LIVE, AI_CONNS,
                                  avail_phys_mb() or -1, tmp))
    threading.Thread(target=monitor, daemon=True).start()
    high, high_seed = ident_file("cc-high")
    ai, owner, stranger = ident("cc-ai"), ident("cc-owner"), \
        ident("cc-stranger")
    shards, live_targets, live_clients = [], [], []
    errors = []
    t_setup = time.perf_counter()

    def setup_shard(s):
        try:
            mid_ident, mid_seed = ident_file("cc-mid%d" % s)
            node_idents = [ident("cc-n%d-%d" % (s, n))
                           for n in range(NODES)]
            port = free_port()
            proc = subprocess.Popen(
                [sys.executable, "-S", "-B", MID, "--db",
                 os.path.join(tmp, "mid%d.db" % s), "serve",
                 "--port", str(port), "--seed", mid_seed,
                 "--role", "mid",
                 "--levels", json.dumps({high.id: 3}),
                 "--owners", high.id + "," + owner.id,
                 "--approved", ",".join(n.id for n in node_idents)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True)
            with procs_lock:
                procs.append(proc)
            ready = json.loads(proc.stdout.readline())
            assert ready["listening"].endswith(":%d" % port), ready
            extractor = M.MidLayer(os.path.join(tmp, "ex%d.db" % s))
            client = M.MidClient("127.0.0.1", port, node_idents[0],
                                 expected_mid_id=mid_ident.id)
            for n, nid in enumerate(node_idents):
                client.identity = nid
                title = "s%d-n%d.txt" % (s, n)
                text = "english exam %s expedition shard%d node%d" % (
                    topic_word(s), s, n)
                pkt = M.make_label_packet(
                    extractor, nid.id, "node%d-%d" % (s, n), "owner-a",
                    title, text, min_level=2)
                ack = None
                for attempt in range(3):
                    ack = client.label_report_batch([pkt])
                    if ack.get("ok"):
                        break
                    time.sleep(0.5 * (attempt + 1))
                assert ack.get("ok"), ack
            client.close()
            # LIVE nodes: own connection each, declare status
            for n in range(LIVE):
                def handler(cap, args, confirm, sender,
                            s=s, n=n):
                    if cap == "status":
                        return True, "status ok shard%d node%d" % (s, n)
                    if cap == "light.sim":
                        if confirm != "1":
                            return False, "owner confirm required"
                        sim["light"] = args or "on"
                        return True, "simulated light=" + sim["light"]
                    return False, "unknown cap"
                lc = M.MidClient("127.0.0.1", port, node_idents[n],
                                 cap_handler=handler,
                                 expected_mid_id=mid_ident.id,
                                 owner_ids=[owner.id, high.id])
                caps = {"status": 2}
                if s == 0 and n == 0:
                    caps["light.sim"] = 3
                out = lc.cap_declare(caps)
                assert out.startswith("ok"), out
                with procs_lock:
                    live_clients.append(lc)
                    live_targets.append((s, n, node_idents[n].id))
            shards.append({"name": "shard%d" % s, "ident": mid_ident,
                           "port": port, "proc": proc})
        except Exception as e:
            errors.append("shard%d: %r" % (s, e))
            log("shard%d ERROR %r" % (s, e))
        finally:
            with procs_lock:
                progress["done"] += 1
                done = progress["done"]
            if done % 16 == 0 or done == NS:
                log("setup shards_done=%d/%d errors=%d avail=%.0fMiB"
                    % (done, NS, len(errors), avail_phys_mb() or -1))

    wave = int(os.environ.get("SETUP_WAVE", "16"))
    for base in range(0, NS, wave):
        ts = [threading.Thread(target=setup_shard, args=(s,))
              for s in range(base, min(NS, base + wave))]
        for t in ts:
            t.start()
        for t in ts:
            t.join()
    shards.sort(key=lambda x: int(x["name"][5:]))
    live_targets.sort()
    setup_s = round(time.perf_counter() - t_setup, 1)
    log("shards up", len(shards), "directory nodes", NS * NODES,
        "live", len(live_targets), "setup_s", setup_s,
        "errors", errors[:5], "avail=%.0fMiB" % (avail_phys_mb() or -1))
    assert not errors and len(shards) == NS, errors[:5]

    hp = free_port()
    proc = subprocess.Popen(
        [sys.executable, "-S", "-B", FED, "serve", "--port", str(hp),
         "--seed", high_seed, "--levels", json.dumps({ai.id: 2}),
         "--owners", owner.id, "--join-owners", owner.id,
         "--state", os.path.join(tmp, "fed.json")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    with procs_lock:
        procs.append(proc)
    log("high", proc.stdout.readline().strip())
    owner_c = FedClient("127.0.0.1", hp, owner, expected_high_id=high.id)
    joined = 0
    for s, sh in enumerate(shards):
        reg = FedClient("127.0.0.1", hp, sh["ident"], expected_high_id=high.id)
        jid = "cc-join-%d" % s
        out = reg.join_shard(jid, sh["name"], "127.0.0.1", sh["port"])
        reg.close()
        if out.startswith("pending"):
            joined += owner_c.decision(
                jid, sh["ident"].id, "approve").startswith("ok")
    check("%d shards join+approve" % NS, joined == NS,
          "%d/%d" % (joined, NS))
    time.sleep(20)  # bloom/route settle

    ai_pool = queue.Queue()
    for _ in range(AI_CONNS):
        ai_pool.put(FedClient("127.0.0.1", hp, ai, expected_high_id=high.id))
    probe = ai_pool.get()
    learned = 0
    for s in range(NS):
        uq = probe.query(topic_word(s), limit=NODES + 44)
        if len(uq.get("hits", [])) == NODES:
            learned += 1
    check("unique query learns node->shard all shards",
          learned == NS, "%d/%d" % (learned, NS))
    ai_pool.put(probe)

    seq = [0]
    seq_lock = threading.Lock()

    def one_call(target, client=None):
        s, n, nid = target
        with seq_lock:
            seq[0] += 1
            cid = "cc-%d" % seq[0]
        own = client is None
        c = ai_pool.get() if own else client
        t = time.perf_counter()
        try:
            r = c.cap_call(cid, nid, "status")
            ms = (time.perf_counter() - t) * 1000
            ok = bool(r.get("ok")) and \
                r.get("result") == "status ok shard%d node%d" % (s, n)
            match = r.get("call_id") == cid
            return ms, ok, match, "" if ok else str(r)[:120]
        except Exception as e:
            return (time.perf_counter() - t) * 1000, False, False, \
                repr(e)[:120]
        finally:
            if own:
                ai_pool.put(c)

    def run_parallel(label, targets, workers, rounds=1):
        for rnd in range(rounds):
            t = time.perf_counter()
            with ThreadPoolExecutor(max_workers=workers) as ex:
                res = list(ex.map(one_call, targets))
            wall = time.perf_counter() - t
            ms = [r[0] for r in res]
            ok = sum(1 for r in res if r[1])
            match = sum(1 for r in res if r[2])
            bad = [r[3] for r in res if not r[1]][:3]
            log("%s round%d n=%d workers=%d wall=%.2fs rate=%.0f/s "
                "ms p50=%s p95=%s max=%s ok=%d/%d callid_match=%d/%d %s"
                % (label, rnd, len(targets), workers, wall,
                   len(targets) / wall, pct(ms, 50), pct(ms, 95),
                   round(max(ms), 1), ok, len(targets), match,
                   len(targets), bad))
            check("%s round%d all ok+matched" % (label, rnd),
                  ok == len(targets) and match == len(targets),
                  "ok=%d match=%d/%d" % (ok, match, len(targets)))

    # sequential baseline: 32 calls spread across shards
    base_targets = [live_targets[i * LIVE] for i in
                    range(0, NS, max(1, NS // 32))][:32]
    t = time.perf_counter()
    res = [one_call(x) for x in base_targets]
    wall = time.perf_counter() - t
    ms = [r[0] for r in res]
    log("seq n=%d wall=%.2fs rate=%.1f/s ms p50=%s p95=%s ok=%d/%d"
        % (len(res), wall, len(res) / wall, pct(ms, 50), pct(ms, 95),
           sum(1 for r in res if r[1]), len(res)))
    check("seq baseline all ok",
          all(r[1] and r[2] for r in res), "")

    one_per_shard = [live_targets[s * LIVE] for s in range(NS)]
    run_parallel("par128-1pershard", one_per_shard,
                 workers=min(AI_CONNS, NS), rounds=3)
    # grouped order (all 8 nodes of shard0, then shard1...):
    # first AI_CONNS calls hit only AI_CONNS/LIVE shards, whose
    # cap lanes serialize -- measures grouped-call queueing.
    run_parallel("par-all-live-grouped", live_targets,
                 workers=AI_CONNS, rounds=1)
    # interleaved order: round-robin across shards, the spread
    # a high layer scheduling across the fleet would see.
    interleaved = sorted(live_targets, key=lambda x: (x[1], x[0]))
    run_parallel("par-all-live-interleaved", interleaved,
                 workers=AI_CONNS, rounds=2)

    # single AI connection, 32 concurrent: reply matching
    single = FedClient("127.0.0.1", hp, ai, expected_high_id=high.id)
    targets32 = [live_targets[i * LIVE] for i in
                 range(0, NS, max(1, NS // 32))][:32]
    while len(targets32) < 32:  # small-NS smoke: cycle targets
        targets32.append(live_targets[len(targets32) % len(live_targets)])
    t = time.perf_counter()
    with ThreadPoolExecutor(max_workers=32) as ex:
        res = list(ex.map(lambda x: one_call(x, client=single),
                          targets32))
    wall = time.perf_counter() - t
    ok = sum(1 for r in res if r[1])
    match = sum(1 for r in res if r[2])
    log("single-conn32 wall=%.2fs ok_body=%d/32 callid_match=%d/32 "
        "bad=%s" % (wall, ok, match,
                    [r[3] for r in res if not r[1]][:4]))
    check("single AI conn concurrent replies matched",
          ok == 32 and match == 32, "ok=%d match=%d" % (ok, match))
    single.close()

    # permission spot checks at scale (simulated light)
    c = ai_pool.get()
    r = c.cap_call("cc-light-l2", live_targets[0][2], "light.sim",
                   confirm=1, args="on")
    check("L2 light.sim denied (simulated)",
          not r["ok"] and sim["light"] == "off", r["result"])
    ai_pool.put(c)
    r = owner_c.cap_call("cc-light-owner", live_targets[0][2],
                         "light.sim", confirm=1, args="on",
                         proof_identity=owner)
    check("owner+confirm light.sim on (simulated)",
          r["ok"] and sim["light"] == "on", r["result"])
    str_c = FedClient("127.0.0.1", hp, stranger, expected_high_id=high.id)
    r = str_c.cap_call("cc-stranger", live_targets[0][2], "status")
    check("stranger status denied", not r["ok"], r["result"])
    str_c.close()

    log("RESULT %d/%d setup_s=%s directory_nodes=%d live=%d "
        "min_avail=%.0fMiB" % (
            sum(CHECKS), len(CHECKS), setup_s, NS * NODES,
            len(live_targets), mon["min_avail"] or -1))
    return 0 if all(CHECKS) else 1


if __name__ == "__main__":
    rc = 1
    try:
        rc = main()
    except Exception as e:
        import traceback
        traceback.print_exc()
        log("ABORT %r shards_done=%d/%d checks=%d/%d"
            % (e, progress["done"], NS, sum(CHECKS), len(CHECKS)))
        rc = 2
    finally:
        mon["stop"] = True
        cleanup_procs()
        time.sleep(2)
        log("avail_after=%.0fMiB guard=%s PARTIAL loopback; "
            "simulated light; exit=%d"
            % (avail_phys_mb() or -1, mon["guard"], rc))
    sys.exit(rc)
