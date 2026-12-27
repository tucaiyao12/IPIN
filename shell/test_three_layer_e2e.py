#!/usr/bin/env python3
"""IPIN three-layer system E2E (2026-12-26), PARTIAL.

Topology actually run (loopback, isolated temp dirs, production
untouched):
  bottom  12 label nodes (6+6) holding originals + 1 native C
          capability node (status/files.list/light.sim simulated)
  middle  2 MidServer shards (role=mid): label catalogs only,
          body/title byte-scan must be clean
  high    AI-role client identity (level 2) fanning out to both
          mid shards, fetching originals live from nodes, plus
          gateway HTTP (owner/non-owner tokens) for capability
          calls through native HQ (role=mid)

Honest limits: high-layer cross-shard aggregation here is client
fan-out, there is no high-layer federation HQ in this topology;
light.sim is simulated, no real actuator; loopback only.
"""
import json
import os
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, ".."))
sys.path.insert(0, os.path.join(HERE, "midlayer"))
sys.path.insert(0, os.path.join(HERE, "gateway"))
import ipin_midlayer as M
from ipin_gateway import Identity, Tokens

IPIN = os.environ.get("IPIN_BIN") or os.path.join(HERE, "linux", "ipin")
GW = os.path.join(HERE, "gateway", "ipin_gateway.py")
HQ_PORT, GW_PORT = 18681, 18682
CHECKS = []
METRICS = {}


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name, detail, flush=True)
    return cond


def pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    k = min(len(s) - 1, int(round(p / 100.0 * (len(s) - 1))))
    return round(s[k], 3)


def http(method, path, token=None, body=None):
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (GW_PORT, path), method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {})})
    t0 = time.perf_counter()
    try:
        with urllib.request.urlopen(req, timeout=15) as r:
            return r.status, json.loads(r.read()), \
                (time.perf_counter() - t0) * 1000
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read()), \
            (time.perf_counter() - t0) * 1000


TOPICS = [
    ("english exam study", "vocabulary grammar reading review plan"),
    ("cooking recipe dinner", "rice vegetable soup kitchen taste"),
    ("computer network server", "linux python code database system"),
    ("health sleep exercise", "doctor body rest water daily"),
    ("travel train city", "ticket hotel map journey weather"),
    ("music guitar practice", "song rhythm finger lesson sound"),
]


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-3layer-")
    print("tmp", tmp)

    def ident(name, byte):
        p = os.path.join(tmp, name + ".seed")
        with open(p, "wb") as f:
            f.write(bytes([byte]) * 32)
        return Identity(p)

    ai = ident("ai-high", 90)          # high-layer AI caller, level 2
    owner = ident("owner", 91)
    stranger = ident("stranger", 92)   # never approved anywhere

    # ---------- middle: 2 shards ----------
    shards = []
    nodes_per_shard, entries_per_node = 6, 20
    node_clients, node_files = [], {}
    report_ms = []
    total_entries = 0
    t_report0 = time.perf_counter()
    for s in range(2):
        mid = M.MidLayer(os.path.join(tmp, "mid%d.db" % s))
        mid_ident = ident("mid%d" % s, 10 + s)
        approved, levels = {}, {ai.id: 2, owner.id: 3}
        shard_nodes = []
        for n in range(nodes_per_shard):
            nid = ident("node-s%d-n%d" % (s, n), 20 + s * 10 + n)
            approved[nid.id] = ("node", "mid")
            shard_nodes.append(nid)
        server = M.MidServer(mid, mid_ident, levels=levels,
                             owners={owner.id}, role="mid",
                             approved=approved)
        port = server.start_background()
        shards.append((mid, server, port))
        for n, nid in enumerate(shard_nodes):
            files = {}
            client = M.MidClient(
                "127.0.0.1", port, nid,
                fetch_handler=lambda eid, f=files: {
                    "title": f[eid][0], "text": f[eid][1]},
                expected_mid_id=mid_ident.id)
            node_clients.append(client)
            for e in range(entries_per_node):
                topic, words = TOPICS[(n + e) % len(TOPICS)]
                title = "shard%d-node%d-note%d.txt" % (s, n, e)
                marker = "bodymarker20261226s%dn%de%d" % (s, n, e)
                text = ("%s %s %s shard%d node%d entry%d %s"
                        % (topic, words, topic, s, n, e, marker))
                eid = M.entry_id(nid.id, title)
                files[eid] = (title, text)
                node_files[eid] = (title, text, s, n)
                pkt = M.make_label_packet(
                    mid, nid.id, "node-s%d-n%d" % (s, n), "owner-a",
                    title, text, min_level=2)
                t0 = time.perf_counter()
                ack = client.label_report(pkt)
                report_ms.append((time.perf_counter() - t0) * 1000)
                total_entries += 1
                if not ack.get("ok"):
                    check("label report s%d n%d e%d" % (s, n, e),
                          False, str(ack))
        print("shard%d port=%d catalog=%d" % (s, port, mid._count()))
    report_wall = time.perf_counter() - t_report0
    METRICS["nodes"] = 2 * nodes_per_shard
    METRICS["entries"] = total_entries
    METRICS["report_entries_per_s"] = round(
        total_entries / report_wall, 1)
    METRICS["report_ms_p50"] = pct(report_ms, 50)
    METRICS["report_ms_p95"] = pct(report_ms, 95)
    check("multi-node report all cataloged",
          all(m._count() == nodes_per_shard * entries_per_node
              for m, _, _ in shards),
          str([m._count() for m, _, _ in shards]))

    # ---------- middle stores labels only ----------
    leak = []
    for s, (mid, _, _) in enumerate(shards):
        mid.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        raw = open(os.path.join(tmp, "mid%d.db" % s), "rb").read()
        for marker in (b"bodymarker20261226", b"note0.txt",
                       b"note19.txt"):
            if marker in raw:
                leak.append((s, marker))
        METRICS["mid%d_db_bytes" % s] = len(raw)
    check("mid catalogs hold labels only (no body/title bytes)",
          not leak, str(leak))

    # ---------- high layer: cross-shard query + fetch original --
    ai_clients = [M.MidClient("127.0.0.1", port, ai,
                              expected_mid_id=srv.identity.id)
                  for _, srv, port in shards]
    query_ms, fetch_ms = [], []
    kb_hits = 0
    for topic, _ in TOPICS:
        t0 = time.perf_counter()
        merged = []
        for c in ai_clients:            # client fan-out, no federation
            out = c.label_query(topic, limit=10)
            merged += out.get("hits", [])
        query_ms.append((time.perf_counter() - t0) * 1000)
        if merged:
            kb_hits += 1
    check("high-layer cross-shard query hits all topics",
          kb_hits == len(TOPICS), "%d/%d" % (kb_hits, len(TOPICS)))
    # knowledge-base answer: query -> top hit -> fetch original live
    out0 = ai_clients[0].label_query("english exam study", limit=5)
    out1 = ai_clients[1].label_query("english exam study", limit=5)
    hits = out0.get("hits", []) + out1.get("hits", [])
    check("query hits carry labels only, no title/text",
          bool(hits) and all("title" not in h and "text" not in h
                             for h in hits))
    fetched = 0
    for h in hits[:6]:
        eid = h["eid"]
        s = node_files[eid][2]
        t0 = time.perf_counter()
        f = ai_clients[s].fetch(eid)
        fetch_ms.append((time.perf_counter() - t0) * 1000)
        if f.get("ok") and f.get("text") == node_files[eid][1] \
                and f.get("source") == "live-node" \
                and f.get("stale") is False:
            fetched += 1
    check("fetch original live from node, hash fresh",
          fetched == min(6, len(hits)), "%d fetched" % fetched)
    # repeated query latency sample
    for i in range(30):
        topic = TOPICS[i % len(TOPICS)][0]
        t0 = time.perf_counter()
        for c in ai_clients:
            c.label_query(topic, limit=10)
        query_ms.append((time.perf_counter() - t0) * 1000)
    METRICS["cross_shard_query_ms_p50"] = pct(query_ms, 50)
    METRICS["cross_shard_query_ms_p95"] = pct(query_ms, 95)
    METRICS["fetch_ms_p50"] = pct(fetch_ms, 50)
    METRICS["fetch_ms_p95"] = pct(fetch_ms, 95)

    # ---------- stranger rejected at middle ----------
    st = M.MidClient("127.0.0.1", shards[0][2], stranger,
                     expected_mid_id=shards[0][1].identity.id)
    pkt = M.make_label_packet(shards[0][0], stranger.id, "stranger",
                              "x", "t.txt", "english exam study",
                              min_level=2)
    ack = st.label_report(pkt)
    check("stranger label report denied (pending approval)",
          ack.get("ok") is False and ack.get("denied") is True,
          str(ack))
    q = st.label_query("english exam study")
    check("stranger query level1 denied, zero content",
          q.get("denied") is True and not q.get("hits"), str(q)[:160])
    some_eid = hits[0]["eid"]
    f = st.fetch(some_eid)
    check("stranger fetch denied", f.get("denied") is True, str(f)[:160])

    # ---------- capability: native HQ + node + gateway ----------
    share = os.path.join(tmp, "share"); os.makedirs(share)
    open(os.path.join(share, "alpha.txt"), "w").write("hello")
    seed = os.path.join(tmp, "gateway.seed")
    gw_id = Identity(seed).id
    tokens_path = os.path.join(tmp, "tokens.json")
    tk = Tokens(tokens_path)
    t2 = tk.generate(2, "l2"); t3 = tk.generate(3, "l3")
    town = tk.generate(3, "owner", owner=True)

    def native_init(name):
        home = os.path.join(tmp, name); os.makedirs(home)
        env = dict(os.environ, IPIN_HOME=home)
        subprocess.run([IPIN, "init", name], check=True, env=env,
                       capture_output=True)
        nid = subprocess.run([IPIN, "id"], check=True, env=env,
                             capture_output=True,
                             text=True).stdout.split()[-1]
        return home, nid

    owner_home, owner_id = native_init("capowner")
    node_home, node_id = native_init("capnode")
    env = dict(os.environ, IPIN_CAP_LEVEL3_IDS=gw_id,
               IPIN_CAP_OWNER_IDS=owner_id + "," + gw_id,
               IPIN_CAP_POOL_IDS=gw_id,
               IPIN_JOIN_APPROVED_IDS=",".join([node_id, gw_id, owner_id]))
    procs = []
    try:
        for name, home, args in [
                ("hq", "hq", ["hq", str(HQ_PORT), "--role", "mid"]),
                ("capnode", "capnode",
                 ["node", "127.0.0.1:%d" % HQ_PORT, share])]:
            os.makedirs(os.path.join(tmp, home), exist_ok=True)
            procs.append(subprocess.Popen(
                [IPIN] + args,
                env=dict(env, IPIN_HOME=os.path.join(tmp, home)),
                stdout=open(os.path.join(tmp, name + ".log"), "w"),
                stderr=subprocess.STDOUT))
            time.sleep(1.2)
        procs.append(subprocess.Popen(
            [sys.executable, GW, "serve", "--port", str(GW_PORT),
             "--store", os.path.join(tmp, "hq", "store.txt"),
             "--tokens", tokens_path, "--hq", "127.0.0.1:%d" % HQ_PORT,
             "--seed", seed, "--ranker", "rule"],
            stdout=open(os.path.join(tmp, "gw.log"), "w"),
            stderr=subprocess.STDOUT))
        time.sleep(1.5)

        cap_ms = []
        code, r, ms = http("POST", "/call", token=t2, body={
            "target": "capnode", "capability": "status"})
        cap_ms.append(ms)
        check("capability status level2 via gateway",
              code == 200 and r.get("ok"), str(r)[:160])
        code, r, ms = http("POST", "/call", body={
            "target": "capnode", "capability": "status"})
        check("capability no-token denied", code == 403, str(code))
        code, r, ms = http("POST", "/call", token=t3, body={
            "target": "capnode", "capability": "light.sim",
            "args": "on"})
        check("capability L3 non-owner denied", code == 403, str(code))
        code, r, ms = http("POST", "/call", token=town, body={
            "target": "capnode", "capability": "light.sim",
            "args": "on"})
        check("capability L3 default off even for owner",
              code == 200 and not r.get("ok"), str(r)[:160])
        # owner confirmation: signed switch enables L3 item
        sw = subprocess.run(
            [IPIN, "switch", "127.0.0.1:%d" % HQ_PORT, "capnode",
             "l3-on", "light.sim", "--yes",
             "--id", "sw-3layer-light-0001"],
            env=dict(os.environ, IPIN_HOME=owner_home),
            capture_output=True, text=True, timeout=15)
        check("owner signed switch enables L3 item",
              sw.returncode == 0 and "applied" in sw.stdout,
              (sw.stdout + sw.stderr).strip()[-120:])
        code, r, ms = http("POST", "/call", token=town, body={
            "target": "capnode", "capability": "light.sim",
            "args": "on"})
        cap_ms.append(ms)
        check("capability L3 owner-confirmed simulated light on",
              code == 200 and r.get("ok")
              and "light.sim=on" in r.get("result", ""), str(r)[:160])
        # capability call latency sample (level2 status)
        for _ in range(20):
            code, r, ms = http("POST", "/call", token=t2, body={
                "target": "capnode", "capability": "status"})
            if code == 200 and r.get("ok"):
                cap_ms.append(ms)
        METRICS["cap_call_ms_p50"] = pct(cap_ms, 50)
        METRICS["cap_call_ms_p95"] = pct(cap_ms, 95)
        METRICS["cap_call_samples"] = len(cap_ms)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()

    print("METRICS " + json.dumps(METRICS, sort_keys=True))
    fails = [n for n, ok in CHECKS if not ok]
    print("three-layer E2E: %d/%d ok, fails=%s"
          % (len(CHECKS) - len(fails), len(CHECKS), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
