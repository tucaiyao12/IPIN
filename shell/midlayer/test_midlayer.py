#!/usr/bin/env python3
"""Mid-layer sample tests (2026-12-26, PARTIAL).

Covers: auto-tag accuracy on a labeled set, FTS5+vector hybrid
query hit@1 and latency, catalog holds no bodies (DB byte scan),
fetch-original-on-demand (incl. stale after body change),
permission filtering at levels 1/2/3+owner, incremental delta
(only changes reported), tag graph neighbors, label-packet ingest
(no body in packet), live HQ node report -> mid-layer sync ->
gateway cross-check, and a 2000-entry/50-node scale latency run.
Chinese strings below are test data (sample user content), not
product UI; product output is English-only.
"""
import json
import os
import socket
import stat
import statistics
import subprocess
import sys
import tempfile
import time
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ipin_midlayer as M  # noqa: E402

IPIN = os.path.join(HERE, "..", "linux", "ipin")
GATEWAY = os.path.join(HERE, "..", "gateway", "ipin_gateway.py")
checks = []


def check(name, cond, detail=""):
    checks.append((name, bool(cond)))
    print("%s %s %s" % ("OK  " if cond else "FAIL", name, detail),
          flush=True)
    return bool(cond)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def alpha(i):
    """Unique alphabetic token (digit tokens are never labels)."""
    out = ""
    i += 1
    while i:
        i, r = divmod(i - 1, 26)
        out = chr(97 + r) + out
    return "uniq" + out + "word"


def write_store(path, nodes, entries):
    lines = []
    for n in nodes:
        lines.append("\t".join(["N", n["name"], n["id"], "127.0.0.1",
                                "store,report", str(int(time.time()))]))
    for e in entries:
        lines.append("\t".join(["E", e["node_id"], e["title"],
                                e["text"]]))
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + "\n")


# ------------------------------------------------------------ corpus
# (expected category, title, text, expected keyword in tags or "")
LABELED = [
    ("study", "english exam plan", "study english words for the exam, homework math review", "english"),
    ("study", "数学考试复习", "学习数学和英语单词，准备考试", "数学"),
    ("study", "homework list", "math homework and english study tonight", "homework"),
    ("study", "单词本", "英语单词学习记录，考试前复习", "单词"),
    ("study", "exam timetable", "english exam monday, math exam friday, study plan", "exam"),
    ("health", "sleep record", "sleep quality and heart rate, doctor advice", "sleep"),
    ("health", "医院检查", "心脏检查结果，医生说注意睡眠和体重", "心脏"),
    ("health", "medicine note", "take medicine after food, health check at hospital doctor", "medicine"),
    ("health", "体重记录", "健康饮食，体重下降，睡眠改善", "体重"),
    ("health", "heart check", "heart doctor visit, sleep early for health", "heart"),
    ("money", "fund record", "bank fund price, salary money saved", "fund"),
    ("money", "基金定投", "银行基金价格，工资到账存钱", "基金"),
    ("money", "salary slip", "salary and bank money this month, price list", "salary"),
    ("money", "银行账单", "钱存在银行，基金价格下跌", "银行"),
    ("money", "price compare", "money price compare before buying, bank card", "price"),
    ("device", "phone battery", "phone battery health of device, computer server backup link", "phone"),
    ("device", "电脑配置", "电脑和手机设备，服务器电池状态", "电脑"),
    ("device", "server status", "server device online, computer battery full", "server"),
    ("device", "手机维修", "手机电池更换，设备检查", "手机"),
    ("device", "computer setup", "computer device drivers, phone sync, server login", "computer"),
    ("file", "photo backup", "photo file backup download document archive", "photo"),
    ("file", "文件备份", "文档和照片文件备份下载", "文件"),
    ("file", "document list", "document file download, photo folder backup", "document"),
    ("file", "下载记录", "文件下载完成，文档备份到硬盘", "下载"),
    ("file", "backup schedule", "backup every file and document, photo download weekly", "backup"),
    ("other", "garden diary", "tomatoes and cucumbers in the garden, watering schedule", "garden"),
    ("other", "travel note", "train to the mountains, lake view and picnic", "train"),
    ("other", "recipe soup", "carrot soup with ginger, boil twenty minutes", "soup"),
    ("other", "movie list", "old movies to watch on sunday afternoon", "movies"),
    ("other", "天气记录", "今天下雨，明天晴天，适合散步", "天气"),
]
QUERIES = [  # (query, expected title)
    ("english exam words", "english exam plan"),
    ("数学考试", "数学考试复习"),
    ("sleep heart doctor", "sleep record"),
    ("心脏睡眠", "医院检查"),
    ("bank fund salary", "fund record"),
    ("基金银行", "基金定投"),
    ("phone battery device", "phone battery"),
    ("手机电池", "手机维修"),
    ("photo backup download", "photo backup"),
    ("文件备份下载", "文件备份"),
]


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-mid-")
    print("tmp=%s vector_backend=%s" % (tmp, M.vector_backend()))

    # ---- 1. labeled corpus: tag accuracy + query + fetch + perm
    nodes = [{"name": "laptop", "id": "ipin1laptop"},
             {"name": "phone1", "id": "ipin1phone"}]
    entries = []
    for i, (cat, title, text, kw) in enumerate(LABELED):
        entries.append({"node_id": nodes[i % 2]["id"], "title": title,
                        "text": text + " markerbody%02d secretphrase%02d"
                        % (i, i)})
    entries.append({"node_id": "ipin1laptop",
                    "title": "private bank vault",
                    "text": "bank money vaultcode9876 do not share"})
    store = os.path.join(tmp, "store.txt")
    write_store(store, nodes, entries)
    db = os.path.join(tmp, "mid.db")
    mid = M.MidLayer(db)
    check("midlayer db mode 0600",
          stat.S_IMODE(os.stat(db).st_mode) == 0o600,
          oct(stat.S_IMODE(os.stat(db).st_mode)))
    check("fts5 available", mid.fts5)
    t0 = time.perf_counter()
    delta = mid.sync_store(store, perm_map={"private": 3}, default_level=2)
    sync_ms = (time.perf_counter() - t0) * 1000
    check("first sync adds all", len(delta["added"]) == len(entries)
          and not delta["changed"] and not delta["removed"],
          "added=%d sync_ms=%.1f" % (len(delta["added"]), sync_ms))

    # tag accuracy: category + expected keyword present
    cat_ok = kw_ok = 0
    for i, (cat, title, text, kw) in enumerate(LABELED):
        eid = M.entry_id(nodes[i % 2]["id"], title)
        # schema v2: dictionary refs + int64 eid (see MidLayer)
        row = mid._catalog_row(M._eid_to_int(eid))
        if row and row["category"] == cat:
            cat_ok += 1
        tags = [mid._tag(t) for t in row["tag_id_list"]] if row else []
        if "kw:" + kw in tags:
            kw_ok += 1
    check("category accuracy", cat_ok == len(LABELED),
          "%d/%d=%.3f" % (cat_ok, len(LABELED), cat_ok / len(LABELED)))
    check("expected keyword in tags", kw_ok >= 27,
          "%d/%d=%.3f" % (kw_ok, len(LABELED), kw_ok / len(LABELED)))

    # no bodies / no titles in the catalog DB bytes
    mid.db.commit()
    mid.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    raw = open(db, "rb").read()
    leaked = [i for i in range(len(LABELED))
              if ("secretphrase%02d" % i).encode() in raw
              or ("markerbody%02d" % i).encode() in raw]
    check("no body text in catalog db", not leaked,
          "leaked=%s db_bytes=%d" % (leaked, len(raw)))
    check("private body not in catalog db",
          b"vaultcode9876" not in raw)

    # hybrid query hit@1 + latency (catalog only, no body returned)
    hit1 = 0
    lat = []
    for q, want_title in QUERIES:
        out = mid.query(q, level=2, limit=5)
        lat.append(out["latency_ms"])
        want_eid = None
        for i, (cat, title, text, kw) in enumerate(LABELED):
            if title == want_title:
                want_eid = M.entry_id(nodes[i % 2]["id"], title)
        if out["hits"] and out["hits"][0]["eid"] == want_eid:
            hit1 += 1
        else:
            print("  miss q=%r top=%s" % (
                q, out["hits"][0]["keywords"] if out["hits"] else None))
        assert all("text" not in h and "title" not in h
                   for h in out["hits"])
    check("query hit@1", hit1 >= 9, "%d/%d" % (hit1, len(QUERIES)))
    check("query returns labels only (no title/body)", True)
    print("  query latency ms p50=%.3f max=%.3f"
          % (statistics.median(lat), max(lat)))

    # fetch original on demand
    eid0 = M.entry_id(nodes[0]["id"], LABELED[0][1])
    got = mid.fetch(eid0, level=2)
    check("fetch original matches node body",
          got["text"] == entries[0]["text"] and not got["stale"],
          "fetch_ms=%.3f" % got["latency_ms"])

    # permission filtering three levels
    priv_eid = M.entry_id("ipin1laptop", "private bank vault")
    out2 = mid.query("bank vault money", level=2)
    check("level2 cannot see level3 entry in catalog",
          all(h["eid"] != priv_eid for h in out2["hits"]),
          "hits=%d" % out2["count"])
    out3 = mid.query("bank vault money", level=3)
    check("level3 sees level3 entry",
          any(h["eid"] == priv_eid for h in out3["hits"]))
    out_o = mid.query("bank vault money", level=2, owner=True)
    check("owner sees level3 entry",
          any(h["eid"] == priv_eid for h in out_o["hits"]))
    for lvl, fn, name in [
            (1, lambda: mid.query("english", level=1), "level1 query denied"),
            (1, lambda: mid.fetch(eid0, level=1), "level1 fetch denied"),
            (2, lambda: mid.fetch(priv_eid, level=2), "level2 fetch level3 denied"),
            (2, lambda: mid.sync_store(store, level=2), "level2 sync denied"),
            (1, lambda: mid.neighbors("kw:english", level=1), "level1 graph denied")]:
        try:
            fn()
            check(name, False, "not denied")
        except PermissionError:
            check(name, True)
    check("level3 fetch private ok",
          "vaultcode9876" in mid.fetch(priv_eid, level=3)["text"])
    st1 = mid.stats(level=1)
    check("level1 stats presence only (no level-3 node leak)",
          "entries" not in st1 and st1["nodes"] == 0, str(st1))
    st2 = mid.stats(level=2)
    print("  stats level2:", json.dumps(st2, ensure_ascii=False))

    # tag graph
    nb = mid.neighbors("kw:english", level=2)
    check("tag graph neighbors", nb["count"] > 0,
          "top=%s" % (nb["neighbors"][:3],))
    nb2 = mid.neighbors("cat:study", level=2)
    check("category tag in graph", nb2["count"] > 0,
          "neighbors=%d" % nb2["count"])

    # ---- 2. incremental: unchanged, one change, one remove, stale
    delta = mid.sync_store(store, perm_map={"private": 3}, default_level=2)
    check("resync unchanged reports no changes",
          not delta["added"] and not delta["changed"]
          and not delta["removed"]
          and delta["unchanged"] == len(entries), str(delta))
    entries2 = [dict(e) for e in entries]
    entries2[0]["text"] = "study english exam updatedbody777 homework"
    write_store(store, nodes, entries2)
    # before resync: fetch sees new body, catalog stale flag set
    got = mid.fetch(eid0, level=2)
    check("fetch after body change returns new body + stale",
          "updatedbody777" in got["text"] and got["stale"])
    delta = mid.sync_store(store, perm_map={"private": 3}, default_level=2)
    check("incremental one change only",
          delta["changed"] == [eid0] and not delta["added"]
          and not delta["removed"]
          and delta["unchanged"] == len(entries) - 1, str(delta))
    check("fetch fresh after resync",
          not mid.fetch(eid0, level=2)["stale"])
    entries3 = entries2[:-1]  # drop private entry
    write_store(store, nodes, entries3)
    delta = mid.sync_store(store, perm_map={"private": 3}, default_level=2)
    check("incremental one removal only",
          delta["removed"] == [priv_eid] and not delta["added"]
          and not delta["changed"], str(delta))
    try:
        mid.fetch(priv_eid, level=3)
        check("removed entry fetch denied/unknown", False)
    except (KeyError, PermissionError):
        check("removed entry fetch denied/unknown", True)

    # ---- 3. label-packet ingest: packet carries no body at all
    db2 = os.path.join(tmp, "mid2.db")
    mid2 = M.MidLayer(db2)
    pkt = {"eid": M.entry_id("ipin1phone", "packet note"),
           "node_id": "ipin1phone", "node_name": "phone1",
           "owner": "phone1", "category": "study",
           "keywords": ["english", "exam", "packetword"],
           "min_level": 2, "content_hash": "abc123"}
    assert "text" not in pkt and "title" not in pkt
    d = mid2.sync_packets([pkt], level=3)
    out = mid2.query("packetword english", level=2)
    check("label packet ingest + query",
          len(d["added"]) == 1 and out["hits"]
          and out["hits"][0]["eid"] == pkt["eid"])

    # ---- 4. live HQ + node report + gateway cross-check
    live_ok = False
    try:
        hq_home = os.path.join(tmp, "hqhome")
        node_home = os.path.join(tmp, "nodehome")
        share = os.path.join(tmp, "share")
        os.makedirs(share)
        with open(os.path.join(share, "midlive-study.txt"), "w") as f:
            f.write("english exam study midliveword homework plan")
        with open(os.path.join(share, "midlive-health.txt"), "w") as f:
            f.write("sleep heart doctor midlivehealth medicine")
        env_hq = dict(os.environ, IPIN_HOME=hq_home)
        env_node = dict(os.environ, IPIN_HOME=node_home)
        subprocess.run([IPIN, "init", "midhq"], env=env_hq,
                       capture_output=True, text=True, timeout=10)
        subprocess.run([IPIN, "init", "midnode"], env=env_node,
                       capture_output=True, text=True, timeout=10)
        # layered approval: pre-approve the live node for node->mid
        node_id = subprocess.run([IPIN, "id"], env=env_node,
                                 capture_output=True, text=True,
                                 timeout=10).stdout.split()[-1]
        env_hq["IPIN_JOIN_APPROVED_IDS"] = node_id
        port = free_port()
        hq = subprocess.Popen([IPIN, "hq", str(port), "--role", "mid"],
                              env=env_hq,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
        try:
            time.sleep(0.8)
            r = subprocess.run(
                [IPIN, "node", "127.0.0.1:%d" % port, share, "--once"],
                env=env_node, capture_output=True, text=True,
                timeout=20)
            print("  node:", r.stdout.strip().splitlines()[-2:])
            time.sleep(0.5)
            hq_store = os.path.join(hq_home, "store.txt")
            live_nodes, live_entries = M.read_store(hq_store)
            print("  hq store nodes=%d entries=%d titles=%s" % (
                len(live_nodes), len(live_entries),
                [e["title"] for e in live_entries]))
            mid3 = M.MidLayer(os.path.join(tmp, "mid3.db"))
            d = mid3.sync_store(hq_store, default_level=2)
            out = mid3.query("midliveword english exam", level=2)
            check("live HQ sync + query hit",
                  len(d["added"]) == len(live_entries)
                  and out["hits"]
                  and "midliveword" in out["hits"][0]["keywords"],
                  "added=%d hits=%d" % (len(d["added"]), out["count"]))
            fetched = mid3.fetch(out["hits"][0]["eid"], level=2)
            check("live fetch original from HQ store",
                  "midliveword" in fetched["text"]
                  and fetched["title"] == "midlive-study.txt",
                  fetched["title"])
            # gateway over the same HQ store agrees on the body
            # (private search needs a level-2 reader token; no token
            # is level-1 presence only and must be refused)
            gw_tokens = os.path.join(tmp, "tokens.json")
            reader = subprocess.run(
                [sys.executable, GATEWAY, "gen-token", "--level", "2",
                 "--label", "midlayer-test", "--tokens", gw_tokens],
                capture_output=True, text=True, check=True).stdout.strip()
            gw_port = free_port()
            gw = subprocess.Popen(
                [sys.executable, GATEWAY, "serve", "--port",
                 str(gw_port), "--store", hq_store, "--tokens",
                 gw_tokens, "--ranker", "tfidf"],
                stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True)
            try:
                body = None
                for _ in range(50):
                    try:
                        url = ("http://127.0.0.1:%d/search?q=%s"
                               % (gw_port,
                                  urllib.parse.quote("midliveword")))
                        req = urllib.request.Request(
                            url, headers={
                                "Authorization": "Bearer " + reader})
                        with urllib.request.urlopen(req, timeout=2) as resp:
                            body = json.loads(resp.read().decode())
                        break
                    except Exception:
                        time.sleep(0.2)
                gw_texts = [h["text"] for h in body["hits"]] if body else []
                check("gateway search agrees with mid-layer fetch",
                      fetched["text"] in gw_texts,
                      "gateway_hits=%d ranker=%s" % (
                          len(gw_texts),
                          body.get("ranker") if body else None))
                live_ok = True
            finally:
                gw.terminate()
                gw.wait(timeout=5)
        finally:
            hq.terminate()
            hq.wait(timeout=5)
    except Exception as e:
        check("live HQ/gateway", False, repr(e))
    check("live HQ/gateway completed", live_ok)

    # ---- 5. scale: 2000 entries / 50 nodes latency
    cats = [("study", "english exam study math homework"),
            ("health", "sleep heart doctor health medicine"),
            ("money", "bank fund salary money price"),
            ("device", "phone computer server battery device"),
            ("file", "file document photo download backup")]
    big_nodes = [{"name": "node%02d" % i, "id": "ipin1node%02d" % i}
                 for i in range(50)]
    big = []
    for i in range(2000):
        cat, words = cats[i % 5]
        big.append({"node_id": big_nodes[i % 50]["id"],
                    "title": "%s note %d" % (cat, i),
                    "text": "%s topic%s %s common text body"
                            % (words, alpha(i % 100), alpha(i))})
    big_store = os.path.join(tmp, "big-store.txt")
    write_store(big_store, big_nodes, big)
    mid4 = M.MidLayer(os.path.join(tmp, "mid4.db"))
    t0 = time.perf_counter()
    d = mid4.sync_store(big_store, default_level=2)
    big_sync_s = time.perf_counter() - t0
    mid4.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    check("scale sync 2000", len(d["added"]) == 2000,
          "sync_s=%.2f db_bytes=%d" % (
              big_sync_s, os.path.getsize(os.path.join(tmp, "mid4.db"))))
    qlat, flat = [], []
    hit1 = 0
    for k in range(60):
        i = (k * 33) % 2000
        out = mid4.query(alpha(i), level=2, limit=5)
        qlat.append(out["latency_ms"])
        want = M.entry_id(big[i]["node_id"], big[i]["title"])
        if out["hits"] and out["hits"][0]["eid"] == want:
            hit1 += 1
            got = mid4.fetch(want, level=2)
            flat.append(got["latency_ms"])
            assert alpha(i) in got["text"]
    qlat.sort()
    flat.sort()
    p50 = qlat[len(qlat) // 2]
    p95 = qlat[int(len(qlat) * 0.95)]
    print("  scale query n=60 hit@1=%d/60 p50=%.2fms p95=%.2fms "
          "max=%.2fms fetch p50=%.2fms p95=%.2fms" % (
              hit1, p50, p95, qlat[-1],
              flat[len(flat) // 2], flat[int(len(flat) * 0.95)]))
    check("scale query hit@1", hit1 == 60, "%d/60" % hit1)
    # incremental at scale: change exactly one of 2000
    big[7]["text"] += " changedword"
    write_store(big_store, big_nodes, big)
    t0 = time.perf_counter()
    d = mid4.sync_store(big_store, default_level=2)
    inc_ms = (time.perf_counter() - t0) * 1000
    check("scale incremental 1/2000",
          len(d["changed"]) == 1 and d["unchanged"] == 1999
          and not d["added"] and not d["removed"],
          "inc_sync_ms=%.1f (unchanged skipped, 1 reindex)"
          % inc_ms)

    failed = [n for n, ok in checks if not ok]
    print("RESULT %d/%d ok, failed=%s (PARTIAL sample)"
          % (len(checks) - len(failed), len(checks), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
