#!/usr/bin/env python3
"""IPIN high-layer federation E2E (2026-12-26), PARTIAL.

Isolated loopback, production untouched. Real subprocesses:
  3 mid shards  shell/midlayer/ipin_midlayer.py serve (role=mid,
                label catalogs only), 4 label nodes each holding
                originals in-process (live fetch handlers)
  1 high layer  shell/highlayer/ipin_federation.py serve
                (registry state file in the temp dir)

Path under test: shard JOIN_REQUEST mid->high -> approver-signed
JOIN_DECISION -> server-side cross-shard LABEL_QUERY aggregation
(one query to the high layer, not client fan-out) -> FETCH_REQUEST
routed by the high layer to the holding shard -> live node
original. Permission: level-2 AI caller, level-3 owner, level-1
never-approved stranger, payload level-claim escalation, stranger
approver, decision replay, revoke, shard kill (partial results),
high restart with persisted registry.

Honest limits: loopback only, no WAN/NAT shard reachability,
Bloom shard routing on (pruning measured in
test_federation_bloom.py), shard trusts the high layer to cap
caller level (original caller signature is not in the frozen
frames).
"""
import json
import os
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
CHECKS = []
METRICS = {}


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name, detail, flush=True)
    return bool(cond)


def pct(vals, p):
    if not vals:
        return None
    s = sorted(vals)
    k = min(len(s) - 1, int(round(p / 100.0 * (len(s) - 1))))
    return round(s[k], 3)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


UNIQUE = [("orchard apple harvest", "orchard"),
          ("harbor ferry tide", "harbor"),
          ("desert caravan dune", "desert")]
COMMON = "english exam study vocabulary grammar reading"


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-fed-")
    print("tmp", tmp)
    procs = []

    def ident(name, byte):
        p = os.path.join(tmp, name + ".seed")
        with open(p, "wb") as f:
            f.write(bytes([byte]) * 32)
        return Identity(p), p

    high, high_seed = ident("high", 80)
    ai, ai_seed = ident("ai", 81)
    owner, _ = ident("owner", 82)
    stranger, _ = ident("stranger", 83)

    # ---------- 3 mid shards as subprocesses, 4 nodes each ------
    shards = []          # dicts: name, ident, port, proc, nodes
    node_files = {}      # eid -> (title, text, shard_idx)
    secret_eid = None
    nodes_per_shard, entries_per_node = 4, 10
    for s in range(3):
        mid_ident, mid_seed = ident("mid%d" % s, 10 + s)
        node_idents = [ident("node-s%d-n%d" % (s, n), 20 + s * 10 + n)
                       for n in range(nodes_per_shard)]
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
        # local label extractor only; catalog lives in the shard proc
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
            for e in range(entries_per_node):
                topic = COMMON if e < 5 else UNIQUE[s][0]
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
            if s == 0 and n == 0:
                title, text = "vault.txt", \
                    "vault secret english exam private ledger"
                secret_eid = M.entry_id(nid.id, title)
                files[secret_eid] = (title, text)
                node_files[secret_eid] = (title, text, 0)
                ack = client.label_report(M.make_label_packet(
                    extractor, nid.id, "node-s0-n0", "owner-a",
                    title, text, min_level=3))
                assert ack.get("ok"), ack
        shards.append({"name": "shard%d" % s, "ident": mid_ident,
                       "port": port, "proc": proc, "clients": clients})
        print("shard%d port=%d entries=%d"
              % (s, port, nodes_per_shard * entries_per_node
                 + (1 if s == 0 else 0)))
    METRICS["shards"] = 3
    METRICS["nodes"] = 3 * nodes_per_shard
    METRICS["entries"] = len(node_files)

    # ---------- high layer subprocess ----------------------------
    high_port = free_port()
    state = os.path.join(tmp, "federation-state.json")

    def start_high():
        proc = subprocess.Popen(
            [sys.executable, FED, "serve", "--port", str(high_port),
             "--seed", high_seed,
             "--levels", json.dumps({ai.id: 2}),
             "--owners", owner.id, "--join-owners", owner.id,
             "--state", state],
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
            text=True)
        procs.append(proc)
        ready = json.loads(proc.stdout.readline())
        print("high ready", ready)
        return proc

    high_proc = start_high()
    ai_c = FedClient("127.0.0.1", high_port, ai, expected_high_id=high.id)
    owner_c = FedClient("127.0.0.1", high_port, owner, expected_high_id=high.id)
    stranger_c = FedClient("127.0.0.1", high_port, stranger, expected_high_id=high.id)

    # ---------- registration: pending shards are invisible -------
    join_ids = []
    for s, shard in enumerate(shards):
        reg = FedClient("127.0.0.1", high_port, shard["ident"], expected_high_id=high.id)
        jid = "fed-join-shard%d-0001" % s
        join_ids.append(jid)
        out = reg.join_shard(jid, shard["name"], "127.0.0.1",
                             shard["port"])
        reg.close()
        check("shard%d join pending approval" % s,
              out.startswith("pending join approval"), out)
    q = ai_c.query(COMMON, limit=50)
    check("unapproved shards excluded from federation query",
          q.get("ok") and q.get("hits") == []
          and q.get("shards_queried") == 0, str(q)[:200])

    # stranger cannot approve; approver approves shard0+shard1 only
    out = stranger_c.decision(join_ids[0], shards[0]["ident"].id,
                              "approve")
    check("stranger approver decision denied",
          out == "err join decision denied", out)
    for s in (0, 1):
        out = owner_c.decision(join_ids[s], shards[s]["ident"].id,
                               "approve")
        check("approver approves shard%d" % s,
              out.startswith("ok join approve"), out)
    q = ai_c.query(UNIQUE[2][1], limit=50)
    check("still-pending shard2 index not in private surface",
          q.get("ok") and q.get("hits") == []
          and q.get("shards_queried") == 2, str(q)[:200])
    out = owner_c.decision(join_ids[2], shards[2]["ident"].id,
                           "approve")
    check("approver approves shard2",
          out.startswith("ok join approve"), out)
    out = owner_c.decision(join_ids[2], shards[2]["ident"].id,
                           "approve")
    check("decision replay denied",
          out == "err join decision denied", out)

    # ---------- server-side cross-shard aggregation --------------
    query_ms = []
    for i in range(30):
        t0 = time.perf_counter()
        q = ai_c.query(COMMON, limit=50)
        query_ms.append((time.perf_counter() - t0) * 1000)
    hit_shards = {h["shard"] for h in q["hits"]}
    check("one high-layer query aggregates all 3 shards",
          q.get("ok") and q.get("federation") is True
          and q.get("shards_queried") == 3
          and hit_shards == {"shard0", "shard1", "shard2"},
          "hits=%d shards=%s count=%s"
          % (len(q["hits"]), sorted(hit_shards), q.get("count")))
    check("aggregated hits labels only, deduped by eid",
          len({h["eid"] for h in q["hits"]}) == len(q["hits"])
          and all("title" not in h and "text" not in h
                  for h in q["hits"]))
    for s in range(3):
        q = ai_c.query(UNIQUE[s][1], limit=50)
        check("unique topic routes to shard%d only" % s,
              bool(q["hits"])
              and {h["shard"] for h in q["hits"]}
              == {"shard%d" % s},
              "hits=%d" % len(q["hits"]))
    METRICS["fed_query_ms_p50"] = pct(query_ms, 50)
    METRICS["fed_query_ms_p95"] = pct(query_ms, 95)

    cli = subprocess.run(
        [sys.executable, FED, "query", "--high",
         "127.0.0.1:%d" % high_port, "--seed", ai_seed,
         "--high-id", high.id,
         UNIQUE[0][1], "--limit", "5"],
        capture_output=True, text=True, timeout=30)
    cli_out = json.loads(cli.stdout) if cli.returncode == 0 else {}
    check("federation CLI query client",
          cli.returncode == 0 and cli_out.get("ok")
          and {h["shard"] for h in cli_out.get("hits", [])}
          == {"shard0"}, cli.stdout[:160] + cli.stderr[:160])

    # ---------- fetch original through the high layer ------------
    q = ai_c.query(UNIQUE[2][1], limit=5)
    eid2 = q["hits"][0]["eid"]
    fetch_ms, fetched = [], 0
    for h in q["hits"][:5]:
        t0 = time.perf_counter()
        f = ai_c.fetch(h["eid"])
        fetch_ms.append((time.perf_counter() - t0) * 1000)
        if f.get("ok") and f.get("text") == node_files[h["eid"]][1] \
                and f.get("stale") is False \
                and f.get("source") == "live-node" \
                and f.get("shard") == "shard2" \
                and f.get("via") == "federation-high":
            fetched += 1
    check("fetch original live via high->shard2->node",
          fetched == min(5, len(q["hits"])), "%d fetched" % fetched)
    METRICS["fed_fetch_ms_p50"] = pct(fetch_ms, 50)
    METRICS["fed_fetch_ms_p95"] = pct(fetch_ms, 95)

    # ---------- permission levels --------------------------------
    q = ai_c.query("vault secret", limit=50)
    check("level2 caller does not see level3 entry",
          all(h["eid"] != secret_eid for h in q["hits"]),
          "hits=%d" % len(q["hits"]))
    f = ai_c.fetch(secret_eid)
    check("level2 fetch of level3 entry denied, no text",
          f.get("ok") is False and f.get("denied") is True
          and "text" not in f, str(f)[:200])
    q = ai_c.query("vault secret", level=3, limit=50)
    check("payload level claim cannot raise caller level",
          all(h["eid"] != secret_eid for h in q["hits"]))
    q = owner_c.query("vault secret", limit=50)
    check("owner level3 sees level3 entry via federation",
          any(h["eid"] == secret_eid for h in q["hits"]))
    f = owner_c.fetch(secret_eid)
    check("owner fetch level3 original via federation",
          f.get("ok") and f.get("text") == node_files[secret_eid][1],
          str(f)[:160])

    # ---------- stranger: denied, zero fan-out -------------------
    q = stranger_c.query(COMMON, level=3, limit=50)
    check("stranger query denied zero hits zero fan-out",
          q.get("denied") is True and q.get("hits") == []
          and q.get("shards_queried") == 0, str(q)[:200])
    f = stranger_c.fetch(eid2, level=3)
    check("stranger fetch denied, no text",
          f.get("ok") is False and f.get("denied") is True
          and "text" not in f, str(f)[:200])

    # ---------- revoke shard1: next query excludes it ------------
    q = ai_c.query(UNIQUE[1][1], limit=5)
    eid1 = q["hits"][0]["eid"]
    out = owner_c.decision("fed-revoke-shard1-0001",
                           shards[1]["ident"].id, "revoke")
    check("approver revokes shard1",
          out.startswith("ok join revoke"), out)
    q = ai_c.query(UNIQUE[1][1], limit=50)
    check("revoked shard excluded on next query",
          q.get("ok") and q.get("hits") == []
          and q.get("shards_queried") == 2, str(q)[:200])
    f = ai_c.fetch(eid1)
    check("fetch from revoked shard refused, no text",
          f.get("ok") is False and "text" not in f, str(f)[:200])

    # ---------- shard kill: partial results, named failure -------
    shards[0]["proc"].terminate()
    shards[0]["proc"].wait(timeout=5)
    q = ai_c.query(COMMON, limit=50)
    check("killed shard0 -> partial results + named failure",
          q.get("ok") and bool(q["hits"])
          and {h["shard"] for h in q["hits"]} == {"shard2"}
          and [x["shard"] for x in q["shards_failed"]] == ["shard0"],
          "hits=%d failed=%s" % (len(q["hits"]), q["shards_failed"]))

    # ---------- high restart: registry persisted -----------------
    for c in (ai_c, owner_c, stranger_c):
        c.close()
    high_proc.terminate()
    high_proc.wait(timeout=5)
    high_proc = start_high()
    ai_c = FedClient("127.0.0.1", high_port, ai, expected_high_id=high.id)
    q = ai_c.query(UNIQUE[2][1], limit=50)
    check("high restart reloads approved registry (shard2 live, "
          "shard0 failed, revoked shard1 absent)",
          q.get("ok") and bool(q["hits"])
          and {h["shard"] for h in q["hits"]} == {"shard2"}
          and [x["shard"] for x in q["shards_failed"]] == ["shard0"]
          and q.get("shards_queried") == 1,
          "hits=%d failed=%s queried=%s"
          % (len(q["hits"]), q["shards_failed"],
             q.get("shards_queried")))
    ai_c.close()

    for shard in shards:
        for c in shard["clients"]:
            c.close()
    for p in procs:
        if p.poll() is None:
            p.terminate()
    for p in procs:
        try:
            p.wait(timeout=5)
        except subprocess.TimeoutExpired:
            p.kill()

    print("METRICS " + json.dumps(METRICS, sort_keys=True))
    fails = [n for n, ok in CHECKS if not ok]
    print("federation E2E: %d/%d ok, fails=%s"
          % (len(CHECKS) - len(fails), len(CHECKS), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
