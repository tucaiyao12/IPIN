#!/usr/bin/env python3
"""IPIN high-layer federation multi-shard latency limit (2026-12-26), PARTIAL.

Extends test_federation_e2e.py (3 shards) to 8 and 16 mid shards,
run sequentially (teardown between scales). Isolated loopback,
production untouched. Real subprocesses: N mid shards
(midlayer/ipin_midlayer.py serve role=mid) + 1 high layer
(highlayer/ipin_federation.py serve); 2 label nodes/shard holding
originals in-process, 10 entries/node (5 common-topic, 5 shard-unique
topic), min_level=2. Shards register via JOIN_REQUEST mid->high +
approver JOIN_DECISION (no pre-approval shortcut).

Per scale: warmup 5, then 50 common-topic queries (limit=50) timed
client-side and via server latency_ms -> p50/p95/p99/max/mean;
per-shard unique-topic coverage; fetch original for 1 eid/shard x3
rounds (exact text, via=federation-high); kill 25% of shards
(2/8, 4/16) -> partial results (surviving hits only, named
shards_failed, shards_queried=survivors), 20 post-kill queries timed,
fetch surviving original ok, fetch killed-shard eid fails no text.

Percentile: same nearest-index method as test_federation_e2e.pct
(k=round(p/100*(n-1)) on sorted samples).

Honest limits: loopback only, one host, no WAN/NAT, Bloom routing
on (common-topic queries still fan out to every shard because the
tags exist everywhere; unique-topic pruning is measured in
test_federation_bloom.py), <=32 workers, serialized per shard
connection, small fetch sample, synthetic short texts.
"""
import json
import os
import shutil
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
UNIQUE = ["orchard", "harbor", "desert", "glacier", "volcano",
          "meadow", "canyon", "lagoon", "tundra", "savanna",
          "fjord", "oasis", "quarry", "reef", "summit", "valley"]
NODES, ENTRIES = 2, 10
CHECKS = []
ALL_METRICS = {}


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
            "p99": pct(vals, 99), "max": round(max(vals), 3),
            "mean": round(sum(vals) / len(vals), 3)}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run_scale(nshards):
    tag = "%dshards" % nshards
    print("=== scale %s ===" % tag, flush=True)
    tmp = tempfile.mkdtemp(prefix="ipin-fedlimit-%s-" % tag)
    print("tmp", tmp, flush=True)
    procs, clients_all = [], []
    seed_ctr = [1]

    def ident(name):
        p = os.path.join(tmp, name + ".seed")
        with open(p, "wb") as f:
            f.write(bytes([seed_ctr[0] % 251 + 1]) * 32)
        seed_ctr[0] += 1
        return Identity(p), p

    try:
        high, high_seed = ident("high")
        ai, _ = ident("ai")
        owner, _ = ident("owner")
        shards, node_files = [], {}
        t_setup = time.perf_counter()
        for s in range(nshards):
            mid_ident, mid_seed = ident("mid%d" % s)
            node_idents = [ident("node-s%d-n%d" % (s, n))
                           for n in range(NODES)]
            port = free_port()
            proc = subprocess.Popen(
                [sys.executable, MID, "--db",
                 os.path.join(tmp, "mid%d.db" % s), "serve",
                 "--port", str(port), "--seed", mid_seed,
                 "--role", "mid",
                 "--levels", json.dumps({high.id: 3}),
                 "--owners", high.id,
                 "--approved", ",".join(n.id for n, _ in node_idents)],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True)
            procs.append(proc)
            ready = json.loads(proc.stdout.readline())
            assert ready["listening"].endswith(":%d" % port), ready
            extractor = M.MidLayer(os.path.join(tmp, "extract%d.db" % s))
            clients = []
            for n, (nid, _) in enumerate(node_idents):
                files = {}
                client = M.MidClient(
                    "127.0.0.1", port, nid,
                    fetch_handler=lambda eid, f=files: {
                        "title": f[eid][0], "text": f[eid][1]},
                    expected_mid_id=mid_ident.id)
                clients.append(client)
                clients_all.append(client)
                for e in range(ENTRIES):
                    topic = COMMON if e < 5 else (
                        "%s %s expedition" % (UNIQUE[s], UNIQUE[s]))
                    title = "s%d-n%d-note%d.txt" % (s, n, e)
                    text = ("%s %s shard%d node%d entry%d marker%d%d%d"
                            % (topic, topic, s, n, e, s, n, e))
                    eid = M.entry_id(nid.id, title)
                    files[eid] = (title, text)
                    node_files[eid] = (title, text, s)
                    ack = client.label_report(M.make_label_packet(
                        extractor, nid.id, "node-s%d-n%d" % (s, n),
                        "owner-a", title, text, min_level=2))
                    assert ack.get("ok"), ack
            shards.append({"name": "shard%d" % s, "ident": mid_ident,
                           "port": port, "proc": proc})
        setup_s = round(time.perf_counter() - t_setup, 2)
        print("%s shards up entries=%d setup_s=%s"
              % (tag, len(node_files), setup_s), flush=True)

        high_port = free_port()
        proc = subprocess.Popen(
            [sys.executable, FED, "serve", "--port", str(high_port),
             "--seed", high_seed,
             "--levels", json.dumps({ai.id: 2}),
             "--owners", owner.id, "--join-owners", owner.id,
             "--state", os.path.join(tmp, "federation-state.json")],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        procs.append(proc)
        print("high ready", json.loads(proc.stdout.readline()), flush=True)
        ai_c = FedClient("127.0.0.1", high_port, ai, expected_high_id=high.id)
        owner_c = FedClient("127.0.0.1", high_port, owner, expected_high_id=high.id)
        clients_all += [ai_c, owner_c]

        joined = 0
        for s, shard in enumerate(shards):
            reg = FedClient("127.0.0.1", high_port, shard["ident"], expected_high_id=high.id)
            jid = "fedlimit-join-%s-shard%d" % (tag, s)
            out = reg.join_shard(jid, shard["name"], "127.0.0.1",
                                 shard["port"])
            reg.close()
            if out.startswith("pending join approval"):
                out = owner_c.decision(jid, shard["ident"].id, "approve")
                joined += out.startswith("ok join approve")
        check("%s all shards join+approve" % tag, joined == nshards,
              "joined=%d/%d" % (joined, nshards))

        # ---- query latency: warmup 5 + 50 timed common queries ----
        for _ in range(5):
            ai_c.query(COMMON, limit=50)
        q_ms, srv_ms, q = [], [], None
        for _ in range(50):
            t0 = time.perf_counter()
            q = ai_c.query(COMMON, limit=50)
            q_ms.append((time.perf_counter() - t0) * 1000)
            srv_ms.append(q["latency_ms"])
        check("%s common query aggregates all shards" % tag,
              q.get("ok") and q.get("shards_queried") == nshards
              and q.get("shards_failed") == []
              and q.get("count") == 5 * NODES * nshards
              and len(q["hits"]) == 50,
              "queried=%s count=%s hits=%d failed=%s"
              % (q.get("shards_queried"), q.get("count"),
                 len(q["hits"]), q.get("shards_failed")))

        # ---- per-shard unique coverage + collect 1 eid/shard ----
        # Bloom selection (default on): a unique-topic query fans
        # out only to shards whose summary may match, so queried
        # is small; hits must still be exactly the owner shard's.
        shard_eid, coverage = {}, 0
        for s in range(nshards):
            uq = ai_c.query(UNIQUE[s], limit=50)
            if (1 <= uq.get("shards_queried", 0) <= nshards
                    and len(uq["hits"]) == 5 * NODES
                    and {h["shard"] for h in uq["hits"]}
                    == {"shard%d" % s}):
                coverage += 1
                shard_eid[s] = uq["hits"][0]["eid"]
        check("%s unique topic per shard, hits only from owner shard"
              % tag, coverage == nshards,
              "coverage=%d/%d" % (coverage, nshards))

        # ---- fetch original: 1 eid/shard x 3 rounds ----
        f_ms, fetched = [], 0
        for _ in range(3):
            for s in range(nshards):
                eid = shard_eid[s]
                t0 = time.perf_counter()
                f = ai_c.fetch(eid)
                f_ms.append((time.perf_counter() - t0) * 1000)
                if (f.get("ok") and f.get("text") == node_files[eid][1]
                        and f.get("stale") is False
                        and f.get("source") == "live-node"
                        and f.get("shard") == "shard%d" % s
                        and f.get("via") == "federation-high"):
                    fetched += 1
        check("%s fetch original live via high->shard->node (all shards)"
              % tag, fetched == 3 * nshards,
              "fetched=%d/%d" % (fetched, 3 * nshards))

        # ---- kill 25% of shards: partial results ----
        killed = list(range(nshards // 4))
        survivors = [s for s in range(nshards) if s not in killed]
        for s in killed:
            shards[s]["proc"].terminate()
            shards[s]["proc"].wait(timeout=5)
        print("%s killed shards %s" % (tag, killed), flush=True)
        q = ai_c.query(COMMON, limit=50)
        check("%s killed %d/%d -> partial results + named failures"
              % (tag, len(killed), nshards),
              q.get("ok") and bool(q["hits"])
              and {h["shard"] for h in q["hits"]}
              <= {"shard%d" % s for s in survivors}
              and sorted(x["shard"] for x in q["shards_failed"])
              == ["shard%d" % s for s in killed]
              and q.get("shards_queried") == len(survivors)
              and q.get("count") == 5 * NODES * len(survivors),
              "hits=%d hit_shards=%s failed=%s queried=%s count=%s"
              % (len(q["hits"]),
                 sorted({h["shard"] for h in q["hits"]}),
                 q["shards_failed"], q.get("shards_queried"),
                 q.get("count")))
        pk_ms, pk_srv = [], []
        for _ in range(20):
            t0 = time.perf_counter()
            q = ai_c.query(COMMON, limit=50)
            pk_ms.append((time.perf_counter() - t0) * 1000)
            pk_srv.append(q["latency_ms"])
        check("%s post-kill queries stay partial-ok" % tag,
              q.get("ok") and q.get("shards_queried") == len(survivors)
              and len(q["shards_failed"]) == len(killed))

        eid_surv = shard_eid[survivors[-1]]
        f = ai_c.fetch(eid_surv)
        check("%s fetch surviving-shard original after kill" % tag,
              f.get("ok") and f.get("text") == node_files[eid_surv][1]
              and f.get("shard") == "shard%d" % survivors[-1],
              str(f)[:160])
        eid_dead = shard_eid[killed[0]]
        f = ai_c.fetch(eid_dead)
        check("%s fetch killed-shard eid fails, no text" % tag,
              f.get("ok") is False and "text" not in f, str(f)[:200])

        ALL_METRICS[tag] = {
            "shards": nshards, "nodes": NODES * nshards,
            "entries": len(node_files), "setup_s": setup_s,
            "query_client_ms": stats(q_ms),
            "query_server_ms": stats(srv_ms),
            "fetch_client_ms": stats(f_ms),
            "killed": len(killed),
            "postkill_query_client_ms": stats(pk_ms),
            "postkill_query_server_ms": stats(pk_srv)}
        print("METRICS %s %s" % (tag, json.dumps(ALL_METRICS[tag],
                                                  sort_keys=True)),
              flush=True)
    finally:
        for c in clients_all:
            try:
                c.close()
            except Exception:
                pass
        for p in procs:
            if p.poll() is None:
                p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        shutil.rmtree(tmp, ignore_errors=True)
        print("%s teardown done, tmp removed" % tag, flush=True)


def main():
    for n in (8, 16):
        run_scale(n)
    print("METRICS_ALL " + json.dumps(ALL_METRICS, sort_keys=True))
    fails = [n for n, ok in CHECKS if not ok]
    print("federation limit: %d/%d ok, fails=%s"
          % (len(CHECKS) - len(fails), len(CHECKS), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
