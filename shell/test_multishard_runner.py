#!/usr/bin/env python3
"""IPIN multi-shard runner loopback test (2026-12-26), PARTIAL.

Simulates the 100k topology at small scale with the real
components as subprocesses: 2 runner_shard processes x 8 shards
x 64 nodes x 4 entries (shards 1000..1015, the GitHub numbering
range) -> relay -> high_side.py proxies (--shard-range) -> 1
high layer. Checks: per-shard CAPNODE/REPORTED/AGENT UP,
RUNNER READY, unique-topic query hits only its shard (both
runners), common query count across all 16 shards, fetch
original via relay, cap status/light.sim level+confirm rules,
stranger query/cap denied, legacy --shards-per-runner default
(single shard) still runs. Prints setup time and per-runner
RSS/thread counts for the 16x256 estimate in relay/README.md.

PARTIAL: loopback only; real GitHub runners, WAN relay port,
20-runner concurrency and 114,688-node scale unverified.
"""
import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("midlayer", "gateway", "highlayer", "relay"):
    sys.path.insert(0, os.path.join(HERE, d))
import ipin_relay as R
import high_side
from runner_shard import unique_topic
from ipin_gateway import Identity
from ipin_federation import FedClient

RUNNERS, K, NODES, ENTRIES, OFFSET = 2, 8, 64, 4, 1000
SECRET = "multishard-test-secret"
TOKEN = "multishard-test-token"
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name, detail, flush=True)
    return bool(cond)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def free_base(n):
    for _ in range(200):
        base = free_port()
        if base + n > 65000:
            continue
        socks = []
        try:
            for i in range(n):
                s = socket.socket()
                s.bind(("127.0.0.1", base + i))
                socks.append(s)
            return base
        except OSError:
            continue
        finally:
            for s in socks:
                s.close()
    raise RuntimeError("no contiguous free port block")


def tree_stats(pid):
    """(rss_kb, threads, procs) for pid + descendants via /proc."""
    ppid, rss, thr = {}, {}, {}
    for name in os.listdir("/proc"):
        if not name.isdigit():
            continue
        try:
            with open("/proc/%s/status" % name) as f:
                st = f.read()
        except OSError:
            continue
        d = dict(line.split(":", 1) for line in st.splitlines()
                 if ":" in line)
        ppid[int(name)] = int(d.get("PPid", "0").strip() or 0)
        rss[int(name)] = int(d.get("VmRSS", "0 kB").split()[0])
        thr[int(name)] = int(d.get("Threads", "0").strip() or 0)
    total_rss = total_thr = procs = 0
    stack = [pid]
    while stack:
        p = stack.pop()
        total_rss += rss.get(p, 0)
        total_thr += thr.get(p, 0)
        procs += 1
        stack += [c for c, par in ppid.items() if par == p]
    return total_rss, total_thr, procs


class Proc:
    """Subprocess with line collection for marker waits."""

    def __init__(self, argv):
        self.p = subprocess.Popen(
            argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True)
        self.lines = []
        self.cond = threading.Condition()
        threading.Thread(target=self._read, daemon=True).start()

    def _read(self):
        for line in self.p.stdout:
            with self.cond:
                self.lines.append(line.rstrip())
                self.cond.notify_all()

    def wait_line(self, prefix, timeout=300):
        deadline = time.time() + timeout
        with self.cond:
            while time.time() < deadline:
                for line in self.lines:
                    if line.startswith(prefix):
                        return line
                if self.p.poll() is not None:
                    break
                self.cond.wait(timeout=1)
        raise RuntimeError("timeout waiting %r; lines=%s"
                           % (prefix, self.lines[-15:]))

    def count(self, prefix):
        return sum(1 for l in self.lines if l.startswith(prefix))

    def kill(self):
        try:
            self.p.kill()
        except OSError:
            pass


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-multishard-")
    procs = []

    def ident(name):
        p = os.path.join(tmp, name + ".seed")
        with open(p, "wb") as f:
            f.write(hashlib.sha256(name.encode()).digest())
        return Identity(p), p

    high, high_seed = ident("high")
    ai, _ = ident("ai")
    owner, _ = ident("owner")
    stranger, _ = ident("stranger")
    print("topology: %d runners x %d shards x %d nodes x %d entries"
          " shards %d..%d (loopback)"
          % (RUNNERS, K, NODES, ENTRIES, OFFSET,
             OFFSET + RUNNERS * K - 1), flush=True)
    print("host cpus=%d python=%s" % (os.cpu_count(), sys.version
                                      .split()[0]), flush=True)

    # high_side numbering: offset form and range form agree
    ns = argparse.Namespace(shards=320, shard_offset=1000,
                            shard_range=None)
    check("high_side offset 1000+320 = 1000..1319",
          high_side.shard_numbers(ns) == list(range(1000, 1320)))
    ns = argparse.Namespace(shards=None, shard_offset=0,
                            shard_range=(0, 127))
    check("high_side range 0-127 = computer shards",
          high_side.shard_numbers(ns) == list(range(128)))

    relay = R.Relay("127.0.0.1", 0, TOKEN)
    threading.Thread(target=relay.serve_forever, daemon=True).start()
    relay_addr = "127.0.0.1:%d" % relay.port
    print("relay", relay_addr, flush=True)

    # high side: proxies + preapproved for the GitHub range
    base_port = free_base(RUNNERS * K)
    hs = Proc([sys.executable, os.path.join(HERE, "relay",
                                            "high_side.py"),
               "--shard-range", "%d-%d" % (OFFSET,
                                           OFFSET + RUNNERS * K - 1),
               "--secret", SECRET, "--relay", relay_addr,
               "--token", TOKEN, "--base-port", str(base_port)])
    procs.append(hs)
    pre_line = hs.wait_line("PREAPPROVED=", timeout=60)
    preapproved = json.loads(pre_line[len("PREAPPROVED="):])
    names = sorted(v[0] for v in preapproved.values())
    ports = sorted(v[2] for v in preapproved.values())
    check("high_side preapproved 16 shards 1000..1015, "
          "compact proxy ports",
          names == ["shard%d" % s for s in range(1000, 1016)]
          and ports == list(range(base_port, base_port + 16)),
          "ports %d..%d" % (ports[0], ports[-1]))

    # runners (real subprocesses, multi-shard in one process)
    runners = []
    t0 = time.time()
    for r in range(RUNNERS):
        base = OFFSET + r * K
        proc = Proc([sys.executable,
                     os.path.join(HERE, "relay", "runner_shard.py"),
                     "--shard", str(base),
                     "--shards-per-runner", str(K),
                     "--secret", SECRET, "--relay", relay_addr,
                     "--token", TOKEN, "--high-id", high.id,
                     "--owner-ids", owner.id,
                     "--nodes", str(NODES),
                     "--entries", str(ENTRIES),
                     "--minutes", "3"])
        procs.append(proc)
        runners.append((base, proc))
    capnodes = {}
    for base, proc in runners:
        ready = proc.wait_line("RUNNER READY", timeout=300)
        print("runner base=%d %s" % (base, ready), flush=True)
        for line in proc.lines:
            if line.startswith("CAPNODE "):
                kv = dict(p.split("=", 1) for p in line.split()[1:])
                capnodes[int(kv["shard"])] = kv["node"]
    wall = time.time() - t0
    check("both runners READY, 8 REPORTED + 8 AGENT UP each",
          all(p.count("REPORTED ") == K
              and p.count("AGENT UP ") == K for _, p in runners),
          "wall_setup_s=%.1f" % wall)
    check("CAPNODE printed per shard (16 total)",
          len(capnodes) == RUNNERS * K
          and sorted(capnodes) == list(range(1000, 1016)),
          "shards=%s" % sorted(capnodes))
    for base, proc in runners:
        rss_kb, threads, nproc = tree_stats(proc.p.pid)
        with open("/proc/%d/status" % proc.p.pid) as f:
            st = dict(l.split(":", 1) for l in f if ":" in l)
        main_kb = int(st["VmRSS"].split()[0])
        main_thr = int(st["Threads"])
        print("runner base=%d tree_rss_mb=%.1f threads=%d procs=%d "
              "main_rss_mb=%.1f main_threads=%d mid_rss_mb_each=%.1f "
              "(%d shards x %d nodes)"
              % (base, rss_kb / 1024.0, threads, nproc,
                 main_kb / 1024.0, main_thr,
                 (rss_kb - main_kb) / 1024.0 / K, K, NODES),
              flush=True)

    # high layer
    high_port = free_port()
    fed = Proc([sys.executable,
                os.path.join(HERE, "highlayer",
                             "ipin_federation.py"),
                "serve", "--port", str(high_port),
                "--seed", high_seed,
                "--levels", json.dumps({ai.id: 2}),
                "--owners", owner.id, "--join-owners", owner.id,
                "--preapproved-shards", json.dumps(preapproved),
                "--state", os.path.join(tmp, "fed-state.json")])
    procs.append(fed)
    print("high", fed.wait_line("{", timeout=60), flush=True)
    time.sleep(2)  # agent pools register with relay

    ai_c = FedClient("127.0.0.1", high_port, ai, expected_high_id=high.id)
    own_c = FedClient("127.0.0.1", high_port, owner, expected_high_id=high.id)
    str_c = FedClient("127.0.0.1", high_port, stranger, expected_high_id=high.id)

    # unique topic per runner (sharduniq token, no word collision)
    uniq_hits = {}
    for s in (1005, 1013):
        q = ai_c.query(unique_topic(s), limit=200)
        uniq_hits[s] = q.get("hits") or []
        check("unique %s hits only shard%d" % (unique_topic(s), s),
              q.get("ok") and q.get("count") == NODES * (ENTRIES // 2)
              and {h["shard"] for h in uniq_hits[s]}
              == {"shard%d" % s}
              and not q.get("shards_failed"),
              "count=%s queried=%s pruned=%s failed=%s"
              % (q.get("count"), q.get("shards_queried"),
                 q.get("shards_pruned"), q.get("shards_failed")))

    t = time.perf_counter()
    q = ai_c.query("english exam", limit=50)
    ms = (time.perf_counter() - t) * 1000
    check("common query count = all 16 shards' common entries",
          q.get("ok")
          and q.get("count") == RUNNERS * K * NODES * (ENTRIES // 2)
          and not q.get("shards_failed"),
          "count=%s queried=%s failed=%s ms=%.0f"
          % (q.get("count"), q.get("shards_queried"),
             q.get("shards_failed"), ms))

    eid = uniq_hits[1005][0]["eid"]
    got = ai_c.fetch(eid)
    check("fetch original via relay (runner A shard1005)",
          got.get("ok") and "shard1005" in (got.get("text") or "")
          and unique_topic(1005) in (got.get("text") or ""),
          "title=%s text=%s" % (got.get("title"),
                                (got.get("text") or "")[:80]))
    eid = uniq_hits[1013][0]["eid"]
    got = ai_c.fetch(eid)
    check("fetch original via relay (runner B shard1013)",
          got.get("ok") and "shard1013" in (got.get("text") or ""),
          "title=%s" % got.get("title"))

    # cap: route learned from unique query above (all 128 hits)
    target = capnodes[1005]
    r = ai_c.cap_call("ms-c1", target, "status")
    check("cap status L2 via relay federation",
          r["ok"] and "light=off" in r["result"], r["result"])
    r = ai_c.cap_call("ms-c2", target, "light.sim",
                      confirm=1, args="on")
    check("cap light.sim denied for L2 despite confirm",
          not r["ok"], r["result"])
    r = own_c.cap_call("ms-c3", target, "light.sim",
                       confirm=0, args="on")
    check("cap light.sim owner without confirm denied",
          not r["ok"], r["result"])
    r = own_c.cap_call("ms-c4", target, "light.sim",
                       confirm=1, args="on", proof_identity=owner)
    check("cap light.sim owner+confirm ok",
          r["ok"] and "light=on" in r["result"], r["result"])
    r = ai_c.cap_call("ms-c5", target, "status")
    check("cap status reflects light=on",
          r["ok"] and "light=on" in r["result"], r["result"])

    q = str_c.query("english exam", limit=50)
    check("stranger zero hits zero fanout",
          not q.get("hits") and q.get("shards_queried", 0) == 0,
          str(q)[:160])
    r = str_c.cap_call("ms-c6", target, "status")
    check("stranger cap denied", not r["ok"], r["result"])

    # legacy compat: no --shards-per-runner => 1 shard, old lines
    legacy = Proc([sys.executable,
                   os.path.join(HERE, "relay", "runner_shard.py"),
                   "--shard", "2000", "--secret", SECRET,
                   "--relay", relay_addr, "--token", TOKEN,
                   "--high-id", high.id, "--nodes", "4",
                   "--entries", "2", "--minutes", "0.02"])
    procs.append(legacy)
    legacy.wait_line("DONE runner", timeout=120)
    rc = legacy.p.wait(timeout=30)
    check("legacy single-shard runner (default K=1) exits 0",
          rc == 0 and legacy.count("REPORTED shard=2000") == 1
          and legacy.count("AGENT UP shard=2000") == 1
          and legacy.count("DONE shard=2000") == 1,
          "rc=%s" % rc)

    print("relay stats", relay.stats, flush=True)
    for p in procs:
        p.kill()
    failed = [n for n, ok in CHECKS if not ok]
    print("RESULT %d/%d %s" % (len(CHECKS) - len(failed),
                                len(CHECKS),
                                "ALL PASS" if not failed else failed),
          flush=True)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
