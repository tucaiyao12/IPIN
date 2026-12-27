#!/usr/bin/env python3
"""IPIN real multi-shard scale test (experiment B), isolated local only.

Real native `ipin` HQ processes (one per mid-layer shard), real Ed25519
identities, real signed REGISTER (type 1) + REPORT (type 2) frames over
TCP loopback. No production HQ / real device touched. Client identity
objects are generated per shard, frames pre-signed, then identities are
released before the next shard (HQ processes stay resident). Signing /
identity-generation time is reported separately and excluded from the
network throughput numbers.

Defaults: 4 shards x 256 nodes x 16 entries = 1024 nodes / 16384
entries, i.e. every shard exactly at the native caps
(IPIN_MAX_NODES=256, IPIN_MAX_ENTRIES=4096). Then: cross-shard query by
fan-out to each shard HQ and aggregating in this client (there is no
high-layer HQ in this topology -- stated, not simulated), STORE_FULL
overflow (register + report), SIGKILL one shard HQ, verify the rest,
restart it on the same home/port and verify recovery.

Identity seeds are deterministic sha256(label) test seeds, isolated
/tmp only; the keypairs and signatures are real Ed25519.

Usage:
  real-scale-2026-12-26.py [--shards 4] [--nodes 256] [--entries 16]
      [--workers 32] [--root ~/workspace/device-server] [--bin PATH]
      [--shard-offset 0] [--keep-tmp]
CI matrix mode: --shards 1 --shard-offset <matrix index> (one shard per
runner). Exit code 0 iff all checks pass; prints PARTIAL otherwise.
"""
import argparse, concurrent.futures as cf, gc, hashlib, os, re, shutil
import signal, socket, statistics, subprocess, sys, tempfile, threading
import time

# --- Ed25519 pure-stdlib, copied from shell/gateway/ipin_gateway.py
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = x * _I % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, _BX * _BY % _Q)
_IDENT = (0, 1, 1, 0)


def _ed_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * _D * t1 * t2 % _Q
    dd = 2 * z1 * z2 % _Q
    e, f, g, h = (b - a) % _Q, (dd - c) % _Q, (dd + c) % _Q, (b + a) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _ed_neg(P):
    x, y, z, t = P
    return (_Q - x, y, z, _Q - t)


def _ed_mul(P, e):
    """Variable-base [e]P via width-4 wNAF (~254 doubles + ~51 adds)."""
    if e == 0:
        return _IDENT
    # odd multiples P, 3P, ..., 15P
    p2 = _ed_add(P, P)
    odds = [P]
    for _ in range(7):
        odds.append(_ed_add(odds[-1], p2))
    digits = []
    while e > 0:
        if e & 1:
            d = e & 15
            if d >= 8:
                d -= 16
            e -= d
            digits.append(d)
        else:
            digits.append(0)
        e >>= 1
    Q = _IDENT
    for d in reversed(digits):
        Q = _ed_add(Q, Q)
        if d > 0:
            Q = _ed_add(Q, odds[d // 2])
        elif d < 0:
            Q = _ed_add(Q, _ed_neg(odds[(-d) // 2]))
    return Q


_B_TABLE = None  # lazy: _B_TABLE[w][d] = [d * 32**w]B, w in 0..50, d 1..31


def _ed_mul_base(e):
    """Fixed-base [e]B via 5-bit windows: ~51 adds, no doublings."""
    global _B_TABLE
    if _B_TABLE is None:
        table = []
        base = _B
        for _w in range(51):
            row = [None, base]
            for _d in range(2, 32):
                row.append(_ed_add(row[-1], base))
            table.append(row)
            for _ in range(5):
                base = _ed_add(base, base)
        _B_TABLE = table
    Q = _IDENT
    w = 0
    while e > 0:
        d = e & 31
        if d:
            Q = _ed_add(Q, _B_TABLE[w][d])
        e >>= 5
        w += 1
    return Q


def _ed_encode(P):
    x, y, z, _t = P
    zi = pow(z, _Q - 2, _Q)
    x, y = x * zi % _Q, y * zi % _Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


_DECODE_CACHE = {}


def _ed_decode(s):
    if len(s) != 32:
        return None
    cached = _DECODE_CACHE.get(s)
    if cached is not None:
        return cached
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _Q:
        return None
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7):
        x = _Q - x
    point = (x, y, 1, x * y % _Q)
    if len(_DECODE_CACHE) >= 128:  # repeat senders only; bound memory
        _DECODE_CACHE.clear()
    _DECODE_CACHE[s] = point
    return point



class Identity:
    """Trimmed copy of shell/gateway Identity (seed -> id, sign)."""
    B32 = "abcdefghijklmnopqrstuvwxyz234567"

    def __init__(self, seed):
        h = hashlib.sha512(seed).digest()
        self._h = h
        self._a = 2 ** 254 + sum(
            2 ** i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
        self.pub = _ed_encode(_ed_mul_base(self._a))
        bits = val = 0
        out = ["ipin1"]
        for byte in self.pub:
            val = (val << 8) | byte
            bits += 8
            while bits >= 5:
                bits -= 5
                out.append(self.B32[(val >> bits) & 31])
        if bits:
            out.append(self.B32[(val << (5 - bits)) & 31])
        self.id = "".join(out)

    def sign(self, msg):
        r = int.from_bytes(
            hashlib.sha512(self._h[32:] + msg).digest(), "little") % _L
        R = _ed_encode(_ed_mul_base(r))
        k = int.from_bytes(
            hashlib.sha512(R + self.pub + msg).digest(), "little")
        S = (r + k * self._a) % _L
        return R + S.to_bytes(32, "little")


def ident(shard, i):
    seed = hashlib.sha256(
        f"ipin-real-scale-2026-12-26-s{shard}-n{i}".encode()).digest()
    return Identity(seed)


def log(*a):
    print(*a, flush=True)


def pct(xs, p):
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(len(xs) * p))]


def stat(name, xs, unit="ms"):
    if not xs:
        log(f"{name}: NO SAMPLES")
        return
    log(f"{name}: n={len(xs)} mean={statistics.mean(xs):.2f}{unit} "
        f"p50={pct(xs, .5):.2f} p95={pct(xs, .95):.2f} max={max(xs):.2f}")


def rss_kb(pid):
    try:
        for line in open(f"/proc/{pid}/status"):
            if line.startswith("VmRSS:"):
                return int(line.split()[1])
    except OSError:
        pass
    return -1


def memavail_kb():
    try:
        for line in open("/proc/meminfo"):
            if line.startswith("MemAvailable:"):
                return int(line.split()[1])
    except OSError:
        pass
    return -1


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def pack(idn, mtype, payload):
    body = payload.encode()
    head = (b"IPIN" + bytes([1, mtype]) + idn.id.encode()
            + len(body).to_bytes(4, "big") + body)
    return head + idn.sign(head)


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


def send_one(port, frame, timeout=30):
    s = socket.create_connection(("127.0.0.1", port), timeout=timeout)
    s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
    t = time.time()
    s.sendall(frame)
    reply = recv_frame(s)
    dt = (time.time() - t) * 1000
    s.close()
    return dt, reply


def burst(port, frames, workers, name):
    lats, replies, errs = [], [], []
    lock = threading.Lock()

    def work(frame):
        try:
            dt, reply = send_one(port, frame)
            with lock:
                lats.append(dt)
                replies.append(reply)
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
    return replies, wall, errs


def kinds(replies):
    k = {}
    for r in replies:
        first = r.split("\n")[0][:70]
        k[first] = k.get(first, 0) + 1
    return k


WORDS = ("study math english exam health sleep heart money fund device "
         "battery server domain cert travel train guqin music note "
         "plan").split()
CHECKS = []


def check(name, ok, detail=""):
    CHECKS.append((name, bool(ok)))
    log(f"CHECK {'ok' if ok else 'FAIL'}: {name} {detail}")


def build(root, tmp):
    cand = ["core/ipin_core.c", "core/ipin_proto.c", "core/ipin_keys.c",
            "core/ipin_store.c", "core/ipin_index.c", "core/ipin_cap.c",
            "core/ipin_join.c", "core/fe.c", "core/ge.c", "core/sc.c",
            "core/sha512.c", "core/verify.c", "core/sign.c",
            "core/keypair.c", "core/add_scalar.c",
            "core/key_exchange.c", "shell/common/ipin_classify.c",
            "core/ipin_classify.c", "shell/common/ipin_backup.c"]
    srcs = [f"{root}/{c}" for c in cand if os.path.exists(f"{root}/{c}")]
    missing = [c for c in cand if not os.path.exists(f"{root}/{c}")]
    hq_bin = f"{tmp}/ipin"
    t0 = time.time()
    subprocess.run(["gcc", "-O2", "-w", "-pthread", "-o", hq_bin,
                    f"{root}/shell/linux/ipin.c"] + srcs, check=True)
    log(f"build HQ from {root}: {os.path.getsize(hq_bin)}B in "
        f"{time.time()-t0:.1f}s sha256="
        f"{hashlib.sha256(open(hq_bin,'rb').read()).hexdigest()[:16]} "
        f"sources={len(srcs)} missing_candidates={missing}")
    return hq_bin


RAISED = {"IPIN_RATE_REGISTER_PER_MIN": "100000",
          "IPIN_RATE_GLOBAL_REGISTER_PER_MIN": "1000000",
          "IPIN_RATE_REPORT_PER_MIN": "100000",
          "IPIN_RATE_REPORT_ENTRIES_PER_MIN": "1000000",
          "IPIN_RATE_MUTATION_PER_MIN": "1000000"}


def start_hq(hq_bin, home, port, logpath):
    env = dict(os.environ, IPIN_HOME=home, **RAISED)
    lf = open(logpath, "a")
    t0 = time.time()
    proc = subprocess.Popen([hq_bin, "hq", str(port), "--role", "mid"],
                            env=env, stdout=lf, stderr=subprocess.STDOUT)
    deadline = t0 + 30
    while time.time() < deadline:
        try:
            with open(logpath) as f:
                for line in f:
                    if "listening" in line and str(port) in line:
                        return proc, time.time() - t0, line.strip()
        except OSError:
            pass
        if proc.poll() is not None:
            break
        time.sleep(0.01)
    raise RuntimeError(f"HQ did not start port={port} log={logpath}")


def store_counts(home):
    p = f"{home}/store.txt"
    if not os.path.exists(p):
        return -1, -1, 0
    nn = ne = 0
    with open(p, errors="replace") as f:
        for line in f:
            if line.startswith("N\t"):
                nn += 1
            elif line.startswith("E\t"):
                ne += 1
    return nn, ne, os.path.getsize(p)


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shards", type=int, default=4)
    ap.add_argument("--nodes", type=int, default=256)
    ap.add_argument("--entries", type=int, default=16,
                    help="entries per node")
    ap.add_argument("--workers", type=int, default=32)
    ap.add_argument("--root", default=os.path.expanduser(
        "~/workspace/device-server"))
    ap.add_argument("--bin", default="")
    ap.add_argument("--shard-offset", type=int, default=0)
    ap.add_argument("--keep-tmp", action="store_true")
    a = ap.parse_args()
    S, N, E = a.shards, a.nodes, a.entries
    shard_ids = [a.shard_offset + i for i in range(S)]
    tmp = tempfile.mkdtemp(prefix="ipin-real-scale-")
    log(f"== IPIN real-scale experiment B {time.strftime('%F %T %Z')} "
        f"tmp={tmp}")
    log(f"topology: {S} mid shard HQ process(es) x {N} real signed "
        f"identities x {E} entries = {S*N} nodes / {S*N*E} entries; "
        f"per-shard caps 256 nodes / 4096 entries; shard_ids={shard_ids}")
    log(f"host: cpu={os.cpu_count()} memavail={memavail_kb()//1024}MiB "
        f"self_RSS={rss_kb(os.getpid())//1024}MiB workers={a.workers}")
    log("path note: cross-shard query = client fan-out to each shard HQ "
        "+ client-side aggregate; NO high-layer HQ in this topology")
    log("rate note: IPIN_RATE_* env raised on isolated HQs only "
        "(default global register cap would throttle the burst)")
    hq_bin = a.bin or build(a.root, tmp)
    if a.bin:
        log(f"using prebuilt bin {a.bin} {os.path.getsize(a.bin)}B")

    shards = []  # dict per shard: id, home, port, proc
    try:
        # ---- start all shard HQs (resident for the whole run) ----
        for s in shard_ids:
            home = f"{tmp}/hq-s{s}"
            os.makedirs(home)
            subprocess.run([hq_bin, "init", f"hq-s{s}"],
                           env=dict(os.environ, IPIN_HOME=home),
                           capture_output=True)
            # pre-approve N nodes + 8 overflow identities via join.state
            # (same format HQ writes; env buffer cannot hold 264 ids)
            t0 = time.time()
            with open(f"{home}/join.state", "w") as f:
                for i in range(N + 8):
                    f.write(f"{ident(s, i).id}\tnode\tmid\t"
                            f"scale-s{s}-{i}\tapproved\ts{s}-n{i}\n")
            log(f"shard {s}: join.state pre-approved {N+8} ids "
                f"(identity gen {time.time()-t0:.1f}s, excluded)")
            gc.collect()
            port = free_port()
            proc, dt, line = start_hq(hq_bin, home, port,
                                      f"{tmp}/hq-s{s}.log")
            shards.append({"s": s, "home": home, "port": port,
                           "proc": proc})
            log(f"shard {s}: HQ pid={proc.pid} port={port} start "
                f"{dt*1000:.0f}ms RSS={rss_kb(proc.pid)//1024}MiB: {line}")
        log(f"all {S} HQ resident: total HQ RSS="
            f"{sum(rss_kb(sh['proc'].pid) for sh in shards)//1024}MiB "
            f"memavail={memavail_kb()//1024}MiB")

        # ---- per-shard register + report (identities freed after) ----
        tot_reg_wall = tot_rep_wall = 0.0
        for sh in shards:
            s, port = sh["s"], sh["port"]
            t0 = time.time()
            reg_frames, rep_frames = [], []
            for i in range(N):
                idn = ident(s, i)
                reg_frames.append(pack(
                    idn, 1, f"s{s}-n{i}\n127.0.0.1\nstore,report"))
                lines = []
                for j in range(E):
                    w = " ".join(WORDS[(i + j + k) % len(WORDS)]
                                 for k in range(10))
                    lines.append(
                        f"e{j}.txt\t{w} shardtok{s} "
                        f"uniquetokS{s}N{i}E{j} filler entry body text.")
                rep_frames.append(pack(idn, 2, "\n".join(lines)))
            log(f"shard {s}: client prep {N} identities + {2*N} signed "
                f"frames in {time.time()-t0:.1f}s (excluded from "
                f"throughput) self_RSS={rss_kb(os.getpid())//1024}MiB")
            replies, wall, errs = burst(
                port, reg_frames, a.workers,
                f"S{s} REGISTER x{N} ({a.workers} workers, 1 conn/req)")
            tot_reg_wall += wall
            ok = sum(1 for r in replies if r.startswith("ok registered"))
            log(f"S{s} register ok={ok}/{N} kinds_sample="
                f"{list(kinds(replies).items())[:2]}")
            check(f"shard{s} register {N}/{N}", ok == N and not errs)
            replies, wall, errs = burst(
                port, rep_frames, a.workers,
                f"S{s} REPORT x{N} frames x{E} entries")
            tot_rep_wall += wall
            ok = sum(1 for r in replies if r.startswith("ok reported"))
            added = sum(int(m.group(1)) for r in replies
                        for m in [re.search(r"\+(\d+)", r)] if m)
            log(f"S{s} report ok_frames={ok}/{N} entries_added={added} "
                f"entries_throughput={added/wall:.0f} entries/s")
            check(f"shard{s} report {N*E} entries",
                  ok == N and added == N * E and not errs)
            del reg_frames, rep_frames, replies
            gc.collect()
            nn, ne, sz = store_counts(sh["home"])
            log(f"S{s} on-disk store.txt={sz}B nodes={nn} entries={ne} "
                f"HQ_RSS={rss_kb(sh['proc'].pid)//1024}MiB "
                f"self_RSS={rss_kb(os.getpid())//1024}MiB "
                f"memavail={memavail_kb()//1024}MiB")
            check(f"shard{s} store.txt {N} nodes/{N*E} entries",
                  nn == N and ne == N * E)
        log(f"TOTAL register: {S*N} nodes in {tot_reg_wall:.2f}s "
            f"aggregate={S*N/tot_reg_wall:.0f} nodes/s (shards loaded "
            f"sequentially, HQs resident)")
        log(f"TOTAL report: {S*N*E} entries in {tot_rep_wall:.2f}s "
            f"aggregate={S*N*E/tot_rep_wall:.0f} entries/s")

        # ---- cross-shard query: fan-out + aggregate ----
        def query(sh, q, who=0):
            return send_one(sh["port"], pack(ident(sh["s"], who), 4, q))

        agg_nodes = agg_entries = 0
        for sh in shards:
            s = sh["s"]
            dt, r = query(sh, f"uniquetokS{s}N7E3")
            head = r.split("\n")[0]
            m = re.search(r"hits=(\d+) nodes=(\d+) entries=(\d+)", head)
            if m:
                agg_nodes += int(m.group(2))
                agg_entries += int(m.group(3))
            log(f"XQ shard{s} rare uniquetokS{s}N7E3: {dt:.1f}ms {head} "
                f"token_in_reply={'uniquetokS%dN7E3' % s in r}")
            check(f"shard{s} rare query exact hit",
                  f"uniquetokS{s}N7E3" in r
                  and (not m or m.group(1) == "1"))
            dt, r = query(sh, f"shardtok{s}")
            log(f"XQ shard{s} common shardtok{s}: {dt:.1f}ms "
                f"{r.splitlines()[0]} (hits capped at 50 by HQ)")
        if S > 1:
            target = shards[1]["s"]
            hits = []
            for sh in shards:
                _, r = query(sh, f"uniquetokS{target}N7E3")
                hits.append(1 if f"uniquetokS{target}N7E3" in r else 0)
            log(f"XQ isolation: shard{target} rare token found per "
                f"shard={hits} (expect exactly one 1)")
            check("cross-shard isolation", sum(hits) == 1)
            log(f"XQ aggregate across {S} shards (client fan-out): "
                f"nodes={agg_nodes} entries={agg_entries}")
            check("aggregate counts", agg_nodes == S * N
                  and agg_entries == S * N * E)

        # concurrent query burst across all shards at once
        lats, errs = [], []
        lock = threading.Lock()

        def qwork(sh):
            frame = pack(ident(sh["s"], 0), 4, f"shardtok{sh['s']}")
            try:
                for _ in range(5):
                    dt, _r = send_one(sh["port"], frame)
                    with lock:
                        lats.append(dt)
            except Exception as e:
                with lock:
                    errs.append(str(e))
        t0 = time.time()
        ths = [threading.Thread(target=qwork, args=(sh,))
               for sh in shards for _ in range(10)]
        [t.start() for t in ths]
        [t.join() for t in ths]
        wall = time.time() - t0
        stat(f"XQ concurrent QUERY {S} shards x10 threads x5 common", lats)
        log(f"XQ concurrent throughput={len(lats)/wall:.0f} req/s "
            f"errors={len(errs)} {errs[:3]}")

        # ---- overflow: register beyond node cap, report beyond
        # entry cap (only meaningful at exact caps) ----
        for sh in shards:
            s, port = sh["s"], sh["port"]
            frames = [pack(ident(s, N + i), 1,
                           f"s{s}-n{N+i}\n127.0.0.1\nstore,report")
                      for i in range(8)]
            replies, _w, errs = burst(port, frames, 8,
                                      f"S{s} REGISTER overflow x8")
            full = sum(1 for r in replies if "STORE_FULL" in r
                       or "store_full" in r)
            log(f"S{s} register overflow STORE_FULL={full}/8 "
                f"sample={replies[0].splitlines()[0] if replies else '-'}")
            if N >= 256:
                check(f"shard{s} register overflow STORE_FULL", full == 8)
            frames = []
            for i in range(8):
                lines = [f"overflow{j}.txt\tshardtok{s} "
                         f"overflowtokS{s}N{i}E{j} filler text body."
                         for j in range(4)]
                frames.append(pack(ident(s, i), 2, "\n".join(lines)))
            replies, _w, errs = burst(port, frames, 8,
                                      f"S{s} REPORT overflow 8x4 entries")
            full = sum(1 for r in replies if "STORE_FULL" in r
                       or "store_full" in r)
            rejected = sum(int(m.group(1)) for r in replies
                           for m in [re.search(r"rejected=(\d+)", r)] if m)
            log(f"S{s} report overflow STORE_FULL={full}/8 "
                f"rejected_entries={rejected}/32 "
                f"sample={replies[0].splitlines()[0] if replies else '-'}")
            if N * E >= 4096:
                check(f"shard{s} report overflow STORE_FULL",
                      full == 8 and rejected == 32)
            nn, ne, _sz = store_counts(sh["home"])
            log(f"S{s} after overflow store nodes={nn} entries={ne}")
            if N >= 256 and N * E >= 4096:
                check(f"shard{s} overflow did not grow store",
                      nn == N and ne == N * E)
            else:
                log(f"S{s} overflow-unchanged check skipped "
                    f"(not at caps in this run)")

        # ---- kill one shard, others must stay up; restart recovery --
        victim = shards[1] if S > 1 else shards[0]
        vs = victim["s"]
        pre_nn, pre_ne, _psz = store_counts(victim["home"])
        log(f"KILL pre-kill shard{vs} store nodes={pre_nn} "
            f"entries={pre_ne}")
        log(f"KILL shard{vs} HQ pid={victim['proc'].pid} SIGKILL")
        victim["proc"].send_signal(signal.SIGKILL)
        victim["proc"].wait(timeout=10)
        try:
            send_one(victim["port"],
                     pack(ident(vs, 0), 4, f"uniquetokS{vs}N7E3"),
                     timeout=3)
            log(f"KILL shard{vs} query unexpectedly succeeded")
            check("killed shard unreachable", False)
        except Exception as e:
            log(f"KILL shard{vs} query fails as expected: "
                f"{type(e).__name__}: {e}")
            check("killed shard unreachable", True)
        for sh in shards:
            if sh is victim:
                continue
            dt, r = query(sh, f"uniquetokS{sh['s']}N7E3")
            log(f"KILL survivor shard{sh['s']} rare query {dt:.1f}ms "
                f"{r.splitlines()[0]}")
            check(f"survivor shard{sh['s']} query ok",
                  f"uniquetokS{sh['s']}N7E3" in r)
        proc, dt, line = start_hq(hq_bin, victim["home"], victim["port"],
                                  f"{tmp}/hq-s{vs}-restart.log")
        victim["proc"] = proc
        log(f"RESTART shard{vs} HQ pid={proc.pid} to listening "
            f"{dt*1000:.0f}ms RSS={rss_kb(proc.pid)//1024}MiB: {line}")
        dtq, r = query(victim, f"uniquetokS{vs}N7E3")
        log(f"RESTART shard{vs} first rare query {dtq:.1f}ms "
            f"{r.splitlines()[0]} token_in_reply="
            f"{'uniquetokS%dN7E3' % vs in r}")
        nn, ne, sz = store_counts(victim["home"])
        log(f"RESTART shard{vs} store.txt={sz}B nodes={nn} entries={ne}")
        check("restart recovery counts + query",
              nn == pre_nn and ne == pre_ne
              and f"uniquetokS{vs}N7E3" in r)
        dtq, r = send_one(victim["port"], pack(
            ident(vs, 0), 1, f"s{vs}-n0\n127.0.0.1\nstore,report"))
        log(f"RESTART shard{vs} re-register existing node0 {dtq:.1f}ms: "
            f"{r.splitlines()[0]}")
        check("re-register existing after restart",
              r.startswith("ok registered"))
    finally:
        for sh in shards:
            p = sh.get("proc")
            if p and p.poll() is None:
                p.terminate()
                try:
                    p.wait(timeout=10)
                except Exception:
                    p.kill()
        log(f"cleanup: all HQ stopped memavail="
            f"{memavail_kb()//1024}MiB tmp={tmp}")
        if not a.keep_tmp:
            shutil.rmtree(tmp, ignore_errors=True)
            log("cleanup: tmp removed")
    passed = sum(1 for _n, ok in CHECKS if ok)
    log(f"== real-scale done checks {passed}/{len(CHECKS)} "
        f"{'ALL PASS (this experiment only)' if passed == len(CHECKS) else 'PARTIAL'}")
    return 0 if passed == len(CHECKS) else 1


if __name__ == "__main__":
    sys.exit(main())
