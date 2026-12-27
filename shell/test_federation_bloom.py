#!/usr/bin/env python3
"""IPIN high-layer Bloom shard selection (2026-12-26), PARTIAL.

Three phases, isolated loopback, production untouched:
1. unit: BloomFilter no-false-negative / measured false-positive
   rate / b64 roundtrip / token superset forms.
2. in-process 4 mid shards + 1 high layer: summary population,
   unique-topic pruning with correct hits, level-2 filter does not
   route on a level-3 tag, owner finds it, stranger denied with
   zero fan-out, summary_only identity gate at the shard, stale
   summary inside TTL (partial miss), zero-hit retry of pruned
   shards, expired summary fallback inclusion, malformed summary
   refused.
3. subprocess 16 mid shards (same topology as
   test_federation_limit.py) + high layer twice: Bloom on vs
   --no-bloom. Unique-topic query latency p50/p95 and
   shards_queried compared; hit eid sets must be identical;
   common-topic query fans out to all shards in both modes;
   miss query in Bloom mode retries pruned shards (zero hits,
   all queried) instead of trusting a possibly stale summary.

Honest limits: loopback only, one host, synthetic short texts,
small catalogs (summary size at full 4096-entry shard not
measured here), no WAN/NAT.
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
from ipin_federation import FedClient, FederationServer

MID = os.path.join(HERE, "midlayer", "ipin_midlayer.py")
FED = os.path.join(HERE, "highlayer", "ipin_federation.py")
COMMON = "english exam study vocabulary grammar reading"
UNIQUE = ["orchard", "harbor", "desert", "glacier", "volcano",
          "meadow", "canyon", "lagoon", "tundra", "savanna",
          "fjord", "oasis", "quarry", "reef", "summit", "valley"]
CHECKS = []
METRICS = {}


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


_seed_ctr = [100]


def ident():
    _seed_ctr[0] += 1
    return Identity.from_seed(bytes([_seed_ctr[0] % 251 + 1]) * 32)


# ------------------------------------------------------------ phase 1
def phase_unit():
    bf = M.BloomFilter.for_capacity(2000)
    for i in range(2000):
        bf.add("tag%d" % i)
    check("unit no false negative (2000 tags)",
          all("tag%d" % i in bf for i in range(2000)),
          "m=%d k=%d" % (bf.m_bits, bf.k))
    fp = sum(1 for i in range(20000) if "absent%d" % i in bf) / 20000
    check("unit false-positive rate near 1% target", fp < 0.03,
          "fp=%.4f" % fp)
    bf2 = M.BloomFilter.from_b64(bf.m_bits, bf.k, bf.to_b64())
    check("unit b64 roundtrip",
          all("tag%d" % i in bf2 for i in range(2000)))
    try:
        M.BloomFilter.from_b64(bf.m_bits, bf.k, "!!!not-b64!!!")
        bad = False
    except Exception:
        bad = True
    check("unit malformed b64 refused", bad)
    toks = M.bloom_tokens("Café-Node 学习笔记")
    check("unit token superset forms (diacritic/CJK bigram)",
          "cafe" in toks and "学习" in toks and "学" in toks,
          str(sorted(toks)[:12]))
    check("unit query tokens mirror mid matching",
          M.bloom_query_tokens("English exam 学习")
          == ["english", "exam", "学习"])
    METRICS["unit"] = {"m_bits_2000": bf.m_bits, "k": bf.k,
                       "fp_rate": round(fp, 4)}


# ------------------------------------------------------------ phase 2
def phase_inprocess():
    tmp = tempfile.mkdtemp(prefix="ipin-bloom-inproc-")
    clients = []
    try:
        high_id, ai, owner, stranger = ident(), ident(), ident(), ident()
        extractor = M.MidLayer(os.path.join(tmp, "extract.db"))
        shards, node_clients = [], []
        for s in range(4):
            mid_ident, node = ident(), ident()
            mid = M.MidLayer(os.path.join(tmp, "mid%d.db" % s))
            server = M.MidServer(
                mid, mid_ident, levels={high_id.id: 3},
                owners={high_id.id}, role="mid",
                approved={node.id: ("node", "mid")})
            port = server.start_background()
            nc = M.MidClient("127.0.0.1", port, node,
                             expected_mid_id=mid_ident.id)
            clients.append(nc)
            node_clients.append((nc, node))
            files = {}
            for e in range(6):
                topic = COMMON if e < 3 else (
                    "%s %s expedition" % (UNIQUE[s], UNIQUE[s]))
                title = "s%d-note%d.txt" % (s, e)
                text = "%s %s marker%d%d" % (topic, topic, s, e)
                eid = M.entry_id(node.id, title)
                files[eid] = (title, text)
                ack = nc.label_report(M.make_label_packet(
                    extractor, node.id, "node-s%d" % s, "owner-a",
                    title, text, min_level=2))
                assert ack.get("ok"), ack
            if s == 0:
                title, text = "secret.txt", \
                    "secretorchard hidden vault " * 3
                eid = M.entry_id(node.id, title)
                files[eid] = (title, text)
                ack = nc.label_report(M.make_label_packet(
                    extractor, node.id, "node-s0", "owner-a",
                    title, text, min_level=3))
                assert ack.get("ok"), ack
            shards.append({"name": "shard%d" % s, "ident": mid_ident,
                           "port": port, "files": files})
        fed = FederationServer(
            high_id, levels={ai.id: 2}, owners={owner.id},
            preapproved_shards={sh["ident"].id: (sh["name"],
                                                 "127.0.0.1",
                                                 sh["port"])
                                for sh in shards},
            bloom=True, bloom_ttl_s=60.0, bloom_refresh_s=3600.0)
        fed_port = fed.start_background()
        ai_c = FedClient("127.0.0.1", fed_port, ai, expected_high_id=high_id.id)
        owner_c = FedClient("127.0.0.1", fed_port, owner, expected_high_id=high_id.id)
        stranger_c = FedClient("127.0.0.1", fed_port, stranger, expected_high_id=high_id.id)
        clients += [ai_c, owner_c, stranger_c]

        deadline = time.time() + 10
        while time.time() < deadline and not all(
                sh.bloom is not None for sh in fed.shards.values()):
            time.sleep(0.1)
        check("inproc summaries populated by refresher",
              all(sh.bloom is not None for sh in fed.shards.values()),
              str({sh.name: sh.bloom_meta.get("tags")
                   for sh in fed.shards.values()}))

        q = ai_c.query("harbor", limit=50)
        check("inproc unique query prunes, hits only owner shard",
              q.get("ok") and len(q["hits"]) == 3
              and {h["shard"] for h in q["hits"]} == {"shard1"}
              and q["bloom"]["pruned"] >= 1,
              "queried=%s pruned=%s hits=%d"
              % (q.get("shards_queried"), q.get("shards_pruned"),
                 len(q["hits"])))
        q = ai_c.query(COMMON, limit=50)
        check("inproc common query fans out to all shards",
              q.get("shards_queried") == 4
              and q["bloom"]["pruned"] == 0,
              "queried=%s count=%s"
              % (q.get("shards_queried"), q.get("count")))
        q = ai_c.query("secretorchard", limit=50)
        check("inproc level2 cannot see level3 entry via bloom",
              q.get("ok") and q["hits"] == [],
              "pruned=%s queried=%s"
              % (q.get("shards_pruned"), q.get("shards_queried")))
        q = owner_c.query("secretorchard", limit=50)
        check("inproc owner finds level3 entry (level3 filter)",
              len(q["hits"]) >= 1
              and {h["shard"] for h in q["hits"]} == {"shard0"},
              "hits=%d" % len(q["hits"]))
        q = stranger_c.query("harbor", limit=50)
        check("inproc stranger denied zero fan-out",
              q.get("denied") and q.get("shards_queried") == 0
              and q["hits"] == [])

        # summary identity gate at the shard
        sc = M.MidClient("127.0.0.1", shards[0]["port"], stranger,
                         expected_mid_id=shards[0]["ident"].id)
        clients.append(sc)
        out = sc.label_query("", limit=1, summary_only=True)
        check("inproc summary_only denied for stranger identity",
              out.get("ok") is False and "bloom" not in out,
              str(out)[:120])
        hc = M.MidClient("127.0.0.1", shards[0]["port"], high_id,
                         expected_mid_id=shards[0]["ident"].id)
        clients.append(hc)
        out = hc.label_query("", limit=1, summary_only=True)
        check("inproc summary_only ok for high identity",
              out.get("ok") and out.get("bloom", {}).get("kind")
              == "bloom",
              "m=%s tags=%s" % (out.get("bloom", {}).get("m_bits"),
                                out.get("bloom", {}).get("tags")))

        # stale summary inside TTL: new tag on shard2 not yet in
        # the high layer's summary
        nc2, node2 = node_clients[2]
        title, text = "new.txt", "newtopicword fresh arrival " * 3
        ack = nc2.label_report(M.make_label_packet(
            extractor, node2.id, "node-s2", "owner-a", title, text,
            min_level=2))
        assert ack.get("ok"), ack
        selected, pruned, _ = fed._select_shards(
            list(fed.shards.values()), "harbor newtopicword", 2, False)
        shard2_pruned = any(s.name == "shard2" for s in pruned)
        q = ai_c.query("harbor newtopicword", limit=50)
        hit_shards = {h["shard"] for h in q["hits"]}
        check("inproc stale summary partial miss bounded by TTL",
              ("shard2" not in hit_shards) if shard2_pruned
              else ("shard2" in hit_shards),
              "shard2_pruned=%s hit_shards=%s"
              % (shard2_pruned, sorted(hit_shards)))
        q = ai_c.query("newtopicword", limit=50)
        check("inproc zero-hit retry finds stale-summary entry",
              len(q["hits"]) >= 1
              and {h["shard"] for h in q["hits"]} == {"shard2"},
              "retry=%s queried=%s"
              % (q["bloom"]["retry_on_empty"],
                 q.get("shards_queried")))
        # expired summary -> fallback inclusion
        for sh in fed.shards.values():
            if sh.name == "shard2":
                sh.bloom_at = time.monotonic() - 1000
        q = ai_c.query("harbor newtopicword", limit=50)
        check("inproc expired summary falls back to inclusion",
              {"shard1", "shard2"} <= {h["shard"] for h in q["hits"]}
              and q["bloom"]["fallback"] >= 1,
              "fallback=%s hit_shards=%s"
              % (q["bloom"]["fallback"],
                 sorted({h["shard"] for h in q["hits"]})))

        sh0 = next(iter(fed.shards.values()))
        ok = fed._update_bloom(sh0, {"bloom": {
            "kind": "bloom", "v": 1, "m_bits": 10 ** 9, "k": 7,
            "levels": {"2": "AAAA", "3": "AAAA"}}})
        check("inproc malformed/oversized summary refused", not ok)
        METRICS["inproc"] = {
            "summary_meta": {sh.name: sh.bloom_meta
                             for sh in fed.shards.values()}}
    finally:
        for c in clients:
            try:
                c.close()
            except Exception:
                pass
        shutil.rmtree(tmp, ignore_errors=True)


# ------------------------------------------------------------ phase 3
def phase_subprocess(nshards=16, rounds=5):
    tmp = tempfile.mkdtemp(prefix="ipin-bloom-16-")
    procs, clients = [], []
    seed_ctr = [1]

    def ident_file(name):
        p = os.path.join(tmp, name + ".seed")
        with open(p, "wb") as f:
            f.write(bytes([seed_ctr[0] % 251 + 1]) * 32)
        seed_ctr[0] += 1
        return Identity(p), p

    try:
        high, high_seed = ident_file("high")
        ai, _ = ident_file("ai")
        owner, _ = ident_file("owner")
        shards = []
        t_setup = time.perf_counter()
        for s in range(nshards):
            mid_ident, mid_seed = ident_file("mid%d" % s)
            node_idents = [ident_file("node-s%d-n%d" % (s, n))
                           for n in range(2)]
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
            json.loads(proc.stdout.readline())
            extractor = M.MidLayer(os.path.join(tmp, "extract%d.db" % s))
            for n, (nid, _) in enumerate(node_idents):
                client = M.MidClient("127.0.0.1", port, nid,
                                     expected_mid_id=mid_ident.id)
                clients.append(client)
                for e in range(10):
                    topic = COMMON if e < 5 else (
                        "%s %s expedition" % (UNIQUE[s], UNIQUE[s]))
                    title = "s%d-n%d-note%d.txt" % (s, n, e)
                    text = ("%s %s shard%d node%d entry%d marker%d%d%d"
                            % (topic, topic, s, n, e, s, n, e))
                    ack = client.label_report(M.make_label_packet(
                        extractor, nid.id, "node-s%d-n%d" % (s, n),
                        "owner-a", title, text, min_level=2))
                    assert ack.get("ok"), ack
            shards.append({"name": "shard%d" % s, "ident": mid_ident,
                           "port": port})
        print("16 shards up setup_s=%.2f"
              % (time.perf_counter() - t_setup), flush=True)

        def run_high(extra_args, label):
            high_port = free_port()
            proc = subprocess.Popen(
                [sys.executable, FED, "serve", "--port",
                 str(high_port), "--seed", high_seed,
                 "--levels", json.dumps({ai.id: 2}),
                 "--owners", owner.id, "--join-owners", owner.id,
                 "--state", os.path.join(tmp, "fed-state.json")]
                + extra_args,
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True)
            procs.append(proc)
            ready = json.loads(proc.stdout.readline())
            print(label, "high ready", ready, flush=True)
            ai_c = FedClient("127.0.0.1", high_port, ai, expected_high_id=high.id)
            owner_c = FedClient("127.0.0.1", high_port, owner, expected_high_id=high.id)
            clients.extend([ai_c, owner_c])
            joined = 0
            for s, shard in enumerate(shards):
                reg = FedClient("127.0.0.1", high_port, shard["ident"], expected_high_id=high.id)
                jid = "bloom-%s-join-shard%d" % (label, s)
                out = reg.join_shard(jid, shard["name"], "127.0.0.1",
                                     shard["port"])
                reg.close()
                if out.startswith("pending join approval"):
                    out = owner_c.decision(
                        jid, shard["ident"].id, "approve")
                    joined += out.startswith("ok join approve")
                elif out.startswith("ok join approved"):
                    joined += 1
            check("%s all shards joined" % label, joined == nshards,
                  "joined=%d/%d" % (joined, nshards))
            return proc, ai_c

        def measure(ai_c, label):
            for _ in range(3):
                ai_c.query(UNIQUE[0], limit=50)
            ms, queried, eids = [], [], {}
            for r in range(rounds):
                for s in range(nshards):
                    t0 = time.perf_counter()
                    q = ai_c.query(UNIQUE[s], limit=50)
                    ms.append((time.perf_counter() - t0) * 1000)
                    queried.append(q["shards_queried"])
                    if r == 0:
                        eids[s] = sorted(h["eid"] for h in q["hits"])
                    assert q["ok"] and len(q["hits"]) == 10, q
            common = ai_c.query(COMMON, limit=50)
            return {"unique_ms": stats(ms),
                    "unique_queried_mean": round(
                        sum(queried) / len(queried), 2),
                    "unique_queried_max": max(queried),
                    "common_queried": common["shards_queried"],
                    "common_count": common["count"]}, eids, common

        # Bloom on; wait until summaries prune
        proc, ai_c = run_high(
            ["--bloom-refresh-s", "0.5", "--bloom-ttl-s", "30"],
            "bloom")
        deadline = time.time() + 15
        pruned_seen = 0
        while time.time() < deadline:
            q = ai_c.query(UNIQUE[0], limit=50)
            pruned_seen = q["bloom"]["pruned"]
            if pruned_seen >= nshards - 3:
                break
            time.sleep(0.3)
        check("16shard bloom summaries active (pruning)",
              pruned_seen >= nshards - 3,
              "pruned=%d/%d" % (pruned_seen, nshards))
        bloom_metrics, bloom_eids, _ = measure(ai_c, "bloom")
        miss = ai_c.query("zzqqxxyy", limit=50)
        check("16shard miss query zero hits, pruned retried",
              miss["ok"] and miss["hits"] == []
              and miss["bloom"]["retry_on_empty"]
              and miss["shards_queried"] == nshards,
              "queried=%s retry=%s"
              % (miss["shards_queried"],
                 miss["bloom"]["retry_on_empty"]))
        proc.terminate()
        proc.wait(timeout=5)
        procs.remove(proc)

        # Bloom off, same shards/state
        proc, ai_c = run_high(["--no-bloom"], "nobloom")
        nobloom_metrics, nobloom_eids, _ = measure(ai_c, "nobloom")
        proc.terminate()
        proc.wait(timeout=5)
        procs.remove(proc)

        check("16shard hit eid sets identical bloom vs no-bloom",
              bloom_eids == nobloom_eids)
        check("16shard unique queried: bloom << full fan-out",
              bloom_metrics["unique_queried_mean"] <= 3
              and nobloom_metrics["unique_queried_mean"] == nshards,
              "bloom_mean=%s nobloom_mean=%s"
              % (bloom_metrics["unique_queried_mean"],
                 nobloom_metrics["unique_queried_mean"]))
        check("16shard common query all shards both modes",
              bloom_metrics["common_queried"] == nshards
              and nobloom_metrics["common_queried"] == nshards
              and bloom_metrics["common_count"]
              == nobloom_metrics["common_count"] == 5 * 2 * nshards)
        METRICS["16shard"] = {"bloom": bloom_metrics,
                              "no_bloom": nobloom_metrics}
        print("METRICS 16shard %s"
              % json.dumps(METRICS["16shard"], sort_keys=True),
              flush=True)
    finally:
        for c in clients:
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


def main():
    phase_unit()
    phase_inprocess()
    phase_subprocess()
    print("METRICS_ALL " + json.dumps(METRICS, sort_keys=True,
                                      default=str))
    fails = [n for n, ok in CHECKS if not ok]
    print("federation bloom: %d/%d ok, fails=%s"
          % (len(CHECKS) - len(fails), len(CHECKS), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
