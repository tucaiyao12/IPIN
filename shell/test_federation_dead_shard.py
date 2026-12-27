#!/usr/bin/env python3
"""IPIN federation dead-shard fast fail: 32 shards, kill 8 (2026-12-26).

PARTIAL, isolated loopback, production untouched. Real subprocesses:
32 mid shards + 1 high layer (shard-timeout 2s, cooldown 5s),
1 label node/shard, 5 common-topic entries/node.

Phases: baseline 20 common queries; terminate 8 shards -> first
query + 30 timed queries (partial results, 8 named failures,
circuit_open fast fail); SIGSTOP 4 survivors (hung, kernel still
accepts) -> first query bounded by shard timeout (no retry drag),
next queries fast via breaker; SIGCONT + recovery probe after
cooldown. Percentile: nearest-index as test_federation_limit.
"""
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "midlayer"))
sys.path.insert(0, os.path.join(HERE, "gateway"))
sys.path.insert(0, os.path.join(HERE, "highlayer"))
import ipin_midlayer as M
from ipin_gateway import Identity
from ipin_federation import FedClient

MID = os.path.join(HERE, "midlayer", "ipin_midlayer.py")
FED = os.path.join(HERE, "highlayer", "ipin_federation.py")
COMMON = "english exam study vocabulary grammar reading"
NSHARDS, KILL, HANG, ENTRIES = 32, 8, 4, 5
CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name, detail, flush=True)
    return bool(cond)


def pct(vals, p):
    s = sorted(vals)
    k = min(len(s) - 1, int(round(p / 100.0 * (len(s) - 1))))
    return round(s[k], 3)


def stats(vals):
    return {"n": len(vals), "p50": pct(vals, 50), "p95": pct(vals, 95),
            "max": round(max(vals), 3),
            "mean": round(sum(vals) / len(vals), 3)}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-feddead-")
    procs, clients = [], []
    ctr = [1]

    def ident(name):
        p = os.path.join(tmp, name + ".seed")
        with open(p, "wb") as f:
            f.write(bytes([ctr[0] % 251 + 1]) * 32)
        ctr[0] += 1
        return Identity(p), p

    try:
        high, high_seed = ident("high")
        ai, _ = ident("ai")
        owner, _ = ident("owner")
        shards = []
        t0 = time.perf_counter()
        for s in range(NSHARDS):
            mid_ident, mid_seed = ident("mid%d" % s)
            node, _ = ident("node%d" % s)
            port = free_port()
            proc = subprocess.Popen(
                [sys.executable, MID, "--db",
                 os.path.join(tmp, "mid%d.db" % s), "serve",
                 "--port", str(port), "--seed", mid_seed,
                 "--role", "mid",
                 "--levels", json.dumps({high.id: 3}),
                 "--owners", high.id, "--approved", node.id],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True)
            procs.append(proc)
            ready = json.loads(proc.stdout.readline())
            assert ready["listening"].endswith(":%d" % port), ready
            extractor = M.MidLayer(os.path.join(tmp, "ex%d.db" % s))
            files = {}
            client = M.MidClient(
                "127.0.0.1", port, node,
                fetch_handler=lambda eid, f=files: {
                    "title": f[eid][0], "text": f[eid][1]},
                expected_mid_id=mid_ident.id)
            clients.append(client)
            for e in range(ENTRIES):
                title = "s%d-note%d.txt" % (s, e)
                text = "%s shard%d entry%d" % (COMMON, s, e)
                eid = M.entry_id(node.id, title)
                files[eid] = (title, text)
                ack = client.label_report(M.make_label_packet(
                    extractor, node.id, "node%d" % s, "owner-a",
                    title, text, min_level=2))
                assert ack.get("ok"), ack
            shards.append({"name": "shard%d" % s, "ident": mid_ident,
                           "port": port, "proc": proc})
        print("32 shards up setup_s=%.2f" % (time.perf_counter() - t0),
              flush=True)

        high_port = free_port()
        proc = subprocess.Popen(
            [sys.executable, FED, "serve", "--port", str(high_port),
             "--seed", high_seed,
             "--levels", json.dumps({ai.id: 2}),
             "--owners", owner.id, "--join-owners", owner.id,
             "--shard-timeout-s", "2", "--shard-cooldown-s", "5",
             "--state", os.path.join(tmp, "fed-state.json")],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        procs.append(proc)
        print("high ready", json.loads(proc.stdout.readline()),
              flush=True)
        ai_c = FedClient("127.0.0.1", high_port, ai, expected_high_id=high.id)
        owner_c = FedClient("127.0.0.1", high_port, owner, expected_high_id=high.id)
        clients += [ai_c, owner_c]
        joined = 0
        for s, shard in enumerate(shards):
            reg = FedClient("127.0.0.1", high_port, shard["ident"], expected_high_id=high.id)
            jid = "feddead-join-shard%d" % s
            out = reg.join_shard(jid, shard["name"], "127.0.0.1",
                                 shard["port"])
            reg.close()
            if out.startswith("pending join approval"):
                out = owner_c.decision(jid, shard["ident"].id,
                                       "approve")
                joined += out.startswith("ok join approve")
        check("32 shards join+approve", joined == NSHARDS,
              "joined=%d/32" % joined)

        def timed_query():
            t = time.perf_counter()
            q = ai_c.query(COMMON, limit=50)
            return q, (time.perf_counter() - t) * 1000

        for _ in range(3):
            ai_c.query(COMMON, limit=50)
        base_ms, q = [], None
        for _ in range(20):
            q, ms = timed_query()
            base_ms.append(ms)
        check("baseline 32/32 queried count=160",
              q.get("shards_queried") == 32
              and q.get("shards_failed") == []
              and q.get("count") == ENTRIES * NSHARDS,
              "queried=%s count=%s" % (q.get("shards_queried"),
                                       q.get("count")))
        print("METRICS baseline_ms", json.dumps(stats(base_ms)),
              flush=True)

        # ---- kill 8 ----
        killed = list(range(KILL))
        for s in killed:
            shards[s]["proc"].terminate()
            shards[s]["proc"].wait(timeout=5)
        q, first_ms = timed_query()
        check("kill8 first query partial 24 queried 8 named failed",
              q.get("ok") and q.get("shards_queried") == 24
              and sorted(x["shard"] for x in q["shards_failed"])
              == ["shard%d" % s for s in killed]
              and q.get("count") == ENTRIES * 24,
              "first_ms=%.1f queried=%s count=%s failed=%s"
              % (first_ms, q.get("shards_queried"), q.get("count"),
                 q.get("shards_failed")))
        pk_ms = []
        for _ in range(30):
            q, ms = timed_query()
            pk_ms.append(ms)
        check("kill8 30 queries partial-ok circuit_open fast fail",
              q.get("shards_queried") == 24
              and len(q["shards_failed"]) == KILL
              and all(x.get("circuit_open")
                      for x in q["shards_failed"]),
              "failed=%s" % (q.get("shards_failed"),))
        print("METRICS kill8_first_ms %.3f" % first_ms, flush=True)
        print("METRICS kill8_query_ms", json.dumps(stats(pk_ms)),
              flush=True)

        # ---- hang 4 survivors (SIGSTOP: accepts, never replies)
        hung = list(range(KILL, KILL + HANG))
        for s in hung:
            shards[s]["proc"].send_signal(signal.SIGSTOP)
        try:
            q, hang_first = timed_query()
            check("hang4 first query bounded by shard timeout "
                  "(<4s, no 10s+retry drag)",
                  q.get("ok") and q.get("shards_queried") == 20
                  and len(q["shards_failed"]) == KILL + HANG
                  and hang_first < 4000,
                  "hang_first_ms=%.1f queried=%s failed=%d"
                  % (hang_first, q.get("shards_queried"),
                     len(q["shards_failed"])))
            hang_ms = []
            for _ in range(10):
                q, ms = timed_query()
                hang_ms.append(ms)
            check("hang4 breaker queries fast (p50<1000ms) partial-ok",
                  q.get("shards_queried") == 20
                  and len(q["shards_failed"]) == KILL + HANG
                  and pct(hang_ms, 50) < 1000,
                  "p50=%.1f" % pct(hang_ms, 50))
            print("METRICS hang4_first_ms %.3f" % hang_first,
                  flush=True)
            print("METRICS hang4_query_ms",
                  json.dumps(stats(hang_ms)), flush=True)
        finally:
            for s in hung:
                shards[s]["proc"].send_signal(signal.SIGCONT)

        # ---- recovery: after cooldown, probe succeeds, breaker closes
        time.sleep(5.5)
        q, rec_ms = timed_query()
        check("recovery after cooldown hung shards back (24 queried)",
              q.get("shards_queried") == 24
              and len(q["shards_failed"]) == KILL,
              "rec_ms=%.1f queried=%s failed=%s"
              % (rec_ms, q.get("shards_queried"),
                 q.get("shards_failed")))
        print("METRICS_ALL " + json.dumps({
            "baseline_ms": stats(base_ms),
            "kill8_first_ms": round(first_ms, 3),
            "kill8_query_ms": stats(pk_ms),
            "hang4_first_ms": round(hang_first, 3),
            "hang4_query_ms": stats(hang_ms)}, sort_keys=True),
            flush=True)
    finally:
        for c in clients:
            try:
                c.close()
            except Exception:
                pass
        for p in procs:
            if p.poll() is None:
                try:
                    p.send_signal(signal.SIGCONT)
                except Exception:
                    pass
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
    fails = [n for n, ok in CHECKS if not ok]
    print("federation dead-shard: %d/%d ok, fails=%s"
          % (len(CHECKS) - len(fails), len(CHECKS), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
