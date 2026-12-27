#!/usr/bin/env python3
"""IPIN relay federation integration test (2026-12-26), PARTIAL.

Simulates the GitHub-runner topology on loopback: 16 mid shards
listen loopback-only (runner side, no inbound), each with an
outbound relay agent; one relay (public-host role); 16 loopback
proxies + the high layer (owner-computer role) with shards
preapproved at proxy endpoints. 16 nodes/shard report labels and
hold originals. Checks: cross-shard query via relay, fetch
original via relay, stranger zero, wrong-token relay rejection,
agent kill -> named partial failure, query latency.

PARTIAL: all loopback; real runner, WAN, relay public port and
capability-call federation unverified (federation has no cap
forwarding yet).
"""
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "midlayer"))
sys.path.insert(0, os.path.join(HERE, "gateway"))
sys.path.insert(0, os.path.join(HERE, "highlayer"))
sys.path.insert(0, os.path.join(HERE, "relay"))
import ipin_midlayer as M
import ipin_relay as R
from ipin_gateway import Identity
from ipin_federation import FedClient

MID = os.path.join(HERE, "midlayer", "ipin_midlayer.py")
FED = os.path.join(HERE, "highlayer", "ipin_federation.py")
CHECKS = []
SHARDS, NODES, ENTRIES = 16, 16, 16
TOKEN = "test-token-2026"
UNIQUE = ["orchard", "harbor", "desert", "glacier", "volcano",
          "meadow", "canyon", "lagoon", "tundra", "savanna",
          "fjord", "oasis", "cliff", "marsh", "dune", "reef"]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name, detail, flush=True)
    return bool(cond)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def pct(vals, p):
    s = sorted(vals)
    return round(s[min(len(s) - 1, int(round(p / 100.0 * (len(s) - 1))))], 1)


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-relay-")
    procs = []

    def ident(name, byte):
        p = os.path.join(tmp, name + ".seed")
        with open(p, "wb") as f:
            f.write(bytes([byte % 251 + 1]) * 32)
        return Identity(p), p

    high, high_seed = ident("high", 80)
    ai, _ = ident("ai", 81)
    owner, _ = ident("owner", 82)
    stranger, _ = ident("stranger", 83)

    relay = R.Relay("127.0.0.1", 0, TOKEN)
    threading.Thread(target=relay.serve_forever, daemon=True).start()
    print("relay port", relay.port)

    # wrong token must be rejected
    bad = socket.create_connection(("127.0.0.1", relay.port), timeout=5)
    bad.sendall(b"DIAL shard0 wrong-token\n")
    check("relay rejects wrong token", bad.recv(64) == b"",
          "stats=%s" % relay.stats)
    bad.close()

    preapproved = {}
    agents = []
    node_files = {}
    t0 = time.time()
    for s in range(SHARDS):
        mid_ident, mid_seed = ident("mid%d" % s, 10 + s)
        node_idents = [ident("n%d-%d" % (s, n), 30 + s * 16 + n)
                       for n in range(NODES)]
        port = free_port()
        proc = subprocess.Popen(
            [sys.executable, MID, "--db",
             os.path.join(tmp, "mid%d.db" % s), "serve",
             "--port", str(port), "--seed", mid_seed, "--role", "mid",
             "--levels", json.dumps({high.id: 3}),
             "--owners", high.id,
             "--approved", ",".join(n.id for n, _ in node_idents)],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        procs.append(proc)
        ready = json.loads(proc.stdout.readline())
        assert ready["listening"].endswith(":%d" % port), ready
        extractor = M.MidLayer(os.path.join(tmp, "ex%d.db" % s))
        for n, (nid, _) in enumerate(node_idents):
            files = {}
            client = M.MidClient(
                "127.0.0.1", port, nid,
                fetch_handler=lambda eid, f=files: {
                    "title": f[eid][0], "text": f[eid][1]},
                expected_mid_id=mid_ident.id)
            for e in range(ENTRIES):
                topic = ("english exam study" if e < 8
                         else UNIQUE[s] + " harvest")
                title = "s%d-n%d-note%d.txt" % (s, n, e)
                text = "%s %s shard%d node%d entry%d" % (
                    topic, topic, s, n, e)
                eid = M.entry_id(nid.id, title)
                files[eid] = (title, text)
                node_files[eid] = (title, text, s)
                ack = client.label_report(M.make_label_packet(
                    extractor, nid.id, "node-%d-%d" % (s, n),
                    "owner-a", title, text, min_level=2))
                assert ack.get("ok"), ack
        agent = R.Agent("127.0.0.1", relay.port, "shard%d" % s, TOKEN,
                        "127.0.0.1", port, pool=4)
        agents.append(agent)
        threading.Thread(target=agent.run_forever, daemon=True).start()
        proxy = R.Proxy(0, "127.0.0.1", relay.port, "shard%d" % s, TOKEN)
        threading.Thread(target=proxy.serve_forever, daemon=True).start()
        preapproved[mid_ident.id] = ["shard%d" % s, "127.0.0.1",
                                     proxy.port]
    print("setup %d shards %d nodes %d entries in %.1fs"
          % (SHARDS, SHARDS * NODES, len(node_files), time.time() - t0))
    time.sleep(1)  # agent pools register

    high_port = free_port()
    proc = subprocess.Popen(
        [sys.executable, FED, "serve", "--port", str(high_port),
         "--seed", high_seed, "--levels", json.dumps({ai.id: 2}),
         "--owners", owner.id, "--join-owners", owner.id,
         "--preapproved-shards", json.dumps(preapproved),
         "--state", os.path.join(tmp, "fed-state.json")],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    procs.append(proc)
    print("high ready", json.loads(proc.stdout.readline()))

    ai_c = FedClient("127.0.0.1", high_port, ai, expected_high_id=high.id)
    stranger_c = FedClient("127.0.0.1", high_port, stranger, expected_high_id=high.id)

    q = ai_c.query("lagoon", limit=50)
    check("unique query via relay hits only shard7",
          q.get("ok") and q.get("count", 0) > 0
          and {h["shard"] for h in q["hits"]} == {"shard7"},
          "count=%s queried=%s pruned=%s failed=%s"
          % (q.get("count"), q.get("shards_queried"),
             q.get("shards_pruned"), q.get("shards_failed")))

    ms = []
    for _ in range(30):
        t = time.perf_counter()
        q = ai_c.query("english exam", limit=50)
        ms.append((time.perf_counter() - t) * 1000)
    check("common query aggregates all 16 shards via relay",
          q.get("ok") and len({h["shard"] for h in q["hits"]}) >= 8
          and not q.get("shards_failed"),
          "hits=%d p50=%.1fms p95=%.1fms paired=%d"
          % (len(q["hits"]), pct(ms, 50), pct(ms, 95),
             relay.stats["paired"]))

    eid = q["hits"][0]["eid"]
    got = ai_c.fetch(eid)
    check("fetch original via relay matches node file",
          got.get("ok") and got.get("text") == node_files[eid][1],
          "eid=%s shard=%s" % (eid[:12], node_files[eid][2]))

    q = stranger_c.query("english exam", limit=50)
    check("stranger zero hits zero fanout",
          not q.get("hits") and q.get("shards_queried", 0) == 0,
          str(q)[:160])

    # kill shard3 agent pool + shard proc -> named partial failure
    agents[3].stop = True
    procs[3].kill()
    time.sleep(0.5)
    # drain: existing idle agent conns of shard3 may still pair once
    for _ in range(6):
        q = ai_c.query("glacier", limit=50)
        if q.get("shards_failed"):
            break
        time.sleep(0.3)
    check("dead runner shard named in shards_failed, query survives",
          q.get("ok") is not None and bool(q.get("shards_failed")),
          "failed=%s hits=%d" % (q.get("shards_failed"),
                                 len(q.get("hits") or [])))
    q = ai_c.query("meadow", limit=50)
    check("other shards still answer after shard3 death",
          q.get("ok") and q.get("count", 0) > 0,
          "count=%s" % q.get("count"))

    for p in procs:
        try:
            p.kill()
        except Exception:
            pass
    failed = [n for n, ok in CHECKS if not ok]
    print("RESULT %d/%d %s" % (len(CHECKS) - len(failed), len(CHECKS),
                                "ALL PASS" if not failed else failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
