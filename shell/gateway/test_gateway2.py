#!/usr/bin/env python3
"""Gateway round 2 tests (2026-12-26, PARTIAL):
 1) native-frame writes: gateway entry survives HQ saves (node
    register/report/heartbeat), native QUERY finds it, native DELETE
    (type 13, own entries only) survives HQ saves, HQ restart keeps
    entries, gateway reconnects after HQ restart;
 2) concurrency: N parallel HTTP writes + parallel node reports ->
    count present/lost in store.txt and via search;
 3) ranker comparison rule vs tfidf vs onnx (if IPIN_EMBED_MODEL set
    and onnxruntime importable by the gateway python): fixed Chinese
    query set with expected top-1, hit@1/hit@3, latency.
Note: Chinese strings in the ranker corpus below are test data
(sample user content), not product UI; product output is English-only.
Gateway python: $IPIN_GW_PYTHON or sys.executable (use a venv python
with onnxruntime+tokenizers for the onnx ranker).
"""
import concurrent.futures
import json
import os
import socket
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
IPIN = os.path.join(HERE, "..", "linux", "ipin")
GW = os.path.join(HERE, "ipin_gateway.py")
GW_PYTHON = os.environ.get("IPIN_GW_PYTHON", sys.executable)
EMBED_MODEL = os.environ.get("IPIN_EMBED_MODEL", "")
CONC = int(os.environ.get("IPIN_CONC", "40"))

checks = []


def check(name, cond, detail=""):
    checks.append((name, bool(cond)))
    print("%s %s %s" % ("OK  " if cond else "FAIL", name, detail), flush=True)
    return bool(cond)


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def run(cmd, env=None, timeout=20):
    return subprocess.run(cmd, capture_output=True, text=True,
                          env=env, timeout=timeout)


def http(port, path, token=None, method="GET", body=None):
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request("http://127.0.0.1:%d%s" % (port, path),
                                 data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if data:
        req.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(req, timeout=10) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def wait_http(port, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        try:
            if http(port, "/health")[0] == 200:
                return True
        except Exception:
            time.sleep(0.1)
    return False


CORPUS = [
    ("高数复习计划", "每天刷高等数学题目，整理错题，准备专升本考试"),
    ("英语单词记忆", "背单词用间隔重复，每天复习生词和阅读文章"),
    ("心脏不适记录", "胸口阵痛，活动后加重，计划去医院做心电图检查"),
    ("基金定投", "每月定投沪深300指数基金，长期持有不追涨杀跌"),
    ("手机电池", "魅族手机续航和充电，电池健康度下降"),
    ("服务器部署", "阿里云服务器部署网站，配置域名和HTTPS证书"),
    ("古琴练习", "古琴指法练习，左手按弦右手拨弦"),
    ("回家车票", "昆山回南充的火车票，寒假回家行程"),
    ("睡眠作息", "早睡早起，睡眠质量和午休安排"),
    ("电脑散热", "笔记本电脑过热，花屏和风扇噪音问题"),
    ("阅读器开发", "页书阅读器点词翻译，长按整句翻译功能"),
    ("医保缴纳", "城乡居民医保缴费截止日期和报销比例"),
]
QUERIES = [
    ("数学考试怎么复习", "高数复习计划"),
    ("胸口疼去医院查什么", "心脏不适记录"),
    ("每月投钱买指数", "基金定投"),
    ("手机没电续航差", "手机电池"),
    ("网站上线配域名证书", "服务器部署"),
    ("寒假坐火车回家", "回家车票"),
    ("点词翻译功能", "阅读器开发"),
    ("医保报销", "医保缴纳"),
    ("背生词的方法", "英语单词记忆"),
    ("笔记本发热风扇响", "电脑散热"),
]


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-gw2-test-")
    hq_home, node_home, share = (os.path.join(tmp, d)
                                 for d in ("hq", "node", "share"))
    for d in (hq_home, node_home, share):
        os.makedirs(d)
    store = os.path.join(hq_home, "store.txt")
    tokens = os.path.join(tmp, "tokens.json")
    seed = os.path.join(tmp, "gateway.seed")
    hq_port, gw_port = free_port(), free_port()
    hq_addr = "127.0.0.1:%d" % hq_port
    procs = []
    print("tmp=%s hq=%s gw_port=%d gw_python=%s embed_model=%s conc=%d"
          % (tmp, hq_addr, gw_port, GW_PYTHON, EMBED_MODEL or "-", CONC))
    env_hq = dict(os.environ, IPIN_HOME=hq_home)
    env_node = dict(os.environ, IPIN_HOME=node_home)

    def start_hq():
        log = open(os.path.join(tmp, "hq.log"), "a")
        p = subprocess.Popen([IPIN, "hq", str(hq_port), "--role", "mid"],
                             env=env_hq,
                             stdout=log, stderr=subprocess.STDOUT)
        procs.append(p)
        time.sleep(0.5)
        return p

    def node_once():
        return run([IPIN, "node", hq_addr, share, "--once"], env_node)

    try:
        with open(os.path.join(share, "note.txt"), "w") as f:
            f.write("nativeprobe node content\n")
        print(run([IPIN, "init", "hqtest"], env_hq).stdout.strip())
        print(run([IPIN, "init", "nodetest"], env_node).stdout.strip())
        # layered approval: pre-approve node + gateway identities
        sys.path.insert(0, HERE)
        from ipin_gateway import Identity
        node_id = run([IPIN, "id"], env_node).stdout.split()[-1]
        env_hq["IPIN_JOIN_APPROVED_IDS"] = \
            node_id + "," + Identity(seed).id
        hq_proc = start_hq()
        r = node_once()
        check("native node register+report", "ok reported" in r.stdout,
              r.stdout.strip().replace("\n", " | "))

        r = run([GW_PYTHON, GW, "gen-token", "--level", "3",
                 "--label", "writer", "--tokens", tokens])
        writer = r.stdout.strip()
        r = run([GW_PYTHON, GW, "gen-token", "--level", "2",
                 "--label", "reader", "--tokens", tokens])
        reader = r.stdout.strip()

        gw_cmd = [GW_PYTHON, GW, "serve", "--host", "127.0.0.1",
                  "--port", str(gw_port), "--store", store,
                  "--tokens", tokens, "--hq", hq_addr, "--seed", seed]
        if EMBED_MODEL:
            gw_cmd += ["--embed-model", EMBED_MODEL]
        gw_log = open(os.path.join(tmp, "gw.log"), "w")
        procs.append(subprocess.Popen(gw_cmd, stdout=gw_log,
                                      stderr=subprocess.STDOUT))
        check("gateway up (native write path)", wait_http(gw_port))
        code, body = http(gw_port, "/health", reader)
        check("health write_path=native-frame, no path/address leak",
              body.get("write_path") == "native-frame"
              and not ({"store", "hq", "gateway_id"} & set(body)),
              json.dumps(body, ensure_ascii=False)[:300])
        print("rankers:", json.dumps(body.get("rankers"),
                                     ensure_ascii=False))

        # ---- 1) native write survives HQ saves (overwrite regression)
        code, body = http(gw_port, "/entries", writer, "POST",
                          {"action": "write", "title": "gwmarker",
                           "text": "gateway native write surviveme"})
        check("gateway native write ok",
              code == 200 and body.get("added") is True
              and body.get("via") == "native-frame",
              json.dumps(body, ensure_ascii=False))
        code, body = http(gw_port, "/entries", writer, "POST",
                          {"action": "write", "title": "gwmarker",
                           "text": "gateway native write surviveme"})
        check("gateway native duplicate deduped by HQ",
              code == 200 and body.get("added") is False,
              json.dumps(body, ensure_ascii=False))
        for i in range(3):  # each node_once = register+report+heartbeat saves
            node_once()
        code, body = http(gw_port, "/search?q=surviveme&ranker=rule", reader)
        check("gateway entry survives 3x HQ save cycles",
              code == 200 and body.get("count") == 1,
              json.dumps(body, ensure_ascii=False)[:200])
        r = run([IPIN, "search", hq_addr, "surviveme"], env_node)
        check("native QUERY finds gateway-written entry",
              "gwmarker" in r.stdout and "hits=0" not in r.stdout,
              r.stdout.strip().replace("\n", " | "))
        with open(store, encoding="utf-8") as f:
            store_text = f.read()
        check("store.txt has gateway entry under gateway id",
              "gwmarker" in store_text and "gateway" in store_text)

        # delete: own entry ok, other node's entry refused by HQ (0)
        code, body = http(gw_port, "/entries", writer, "POST",
                          {"action": "delete", "title": "note.txt",
                           "text": "nativeprobe node content"})
        check("native delete of other node's entry removes 0",
              code == 200 and body.get("removed") == 0,
              json.dumps(body, ensure_ascii=False))
        code, body = http(gw_port, "/entries", writer, "POST",
                          {"action": "delete", "title": "gwmarker",
                           "text": "gateway native write surviveme"})
        check("native delete own entry ok",
              code == 200 and body.get("removed") == 1
              and body.get("via") == "native-frame",
              json.dumps(body, ensure_ascii=False))
        node_once()
        code, body = http(gw_port, "/search?q=surviveme&ranker=rule", reader)
        check("deleted entry stays deleted after HQ save",
              code == 200 and body.get("count") == 0)

        # ---- 2) concurrency: parallel gateway writes + node reports
        def gw_write(i):
            return http(gw_port, "/entries", writer, "POST",
                        {"action": "write", "title": "conc-%03d" % i,
                         "text": "concurrent entry %d concprobe" % i})

        def dup_write(_i):
            return http(gw_port, "/entries", writer, "POST",
                        {"action": "write", "title": "conc-dup",
                         "text": "same duplicate concprobe"})

        t0 = time.time()
        with concurrent.futures.ThreadPoolExecutor(max_workers=16) as ex:
            futs = [ex.submit(gw_write, i) for i in range(CONC)]
            futs += [ex.submit(dup_write, i) for i in range(10)]
            futs += [ex.submit(node_once) for _ in range(5)]
            results = [f.result() for f in futs]
        elapsed = time.time() - t0
        http_results = results[:CONC + 10]
        ok_writes = sum(1 for c, b in http_results
                        if c == 200 and b.get("ok"))
        added = sum(1 for c, b in http_results if b.get("added"))
        node_once()  # one more HQ save cycle after the storm
        with open(store, encoding="utf-8") as f:
            store_text = f.read()
        present = sum(1 for i in range(CONC)
                      if "conc-%03d" % i in store_text)
        dup_present = store_text.count("conc-dup")
        code, body = http(gw_port, "/search?q=concprobe&ranker=rule", reader)
        print("concurrency: parallel_writes=%d dup_writes=10 node_reports=5 "
              "http_ok=%d added=%d present_in_store=%d lost=%d "
              "dup_rows=%d search_hits=%s elapsed=%.2fs"
              % (CONC, ok_writes, added, present, CONC - present,
                 dup_present, body.get("count"), elapsed))
        check("concurrent writes: none lost",
              ok_writes == CONC + 10 and present == CONC
              and dup_present == 1 and body.get("count") == CONC + 1)

        # ---- HQ restart: persistence + gateway reconnect
        hq_proc.terminate()
        hq_proc.wait(timeout=5)
        procs.remove(hq_proc)
        hq_proc = start_hq()
        code, body = http(gw_port, "/search?q=concprobe&ranker=rule", reader)
        check("entries survive HQ restart (store.txt)",
              code == 200 and body.get("count") == CONC + 1,
              "count=%s" % body.get("count"))
        code, body = http(gw_port, "/entries", writer, "POST",
                          {"action": "write", "title": "after-restart",
                           "text": "gateway reconnected restartprobe"})
        check("gateway write after HQ restart (reconnect+retry)",
              code == 200 and body.get("added") is True,
              json.dumps(body, ensure_ascii=False))

        # ---- 3) ranker comparison on fixed corpus/query set
        for title, text in CORPUS:
            http(gw_port, "/entries", writer, "POST",
                 {"action": "write", "title": title, "text": text})
        code, body = http(gw_port, "/health", reader)
        ranker_status = body.get("rankers", {})
        print("ranker status:", json.dumps(ranker_status,
                                           ensure_ascii=False))
        for ranker in ("rule", "tfidf", "onnx", "http", "auto"):
            lat, hit1, hit3, used = [], 0, 0, set()
            for q, expect in QUERIES:
                path = "/search?ranker=%s&q=%s" % (
                    ranker, urllib.parse.quote(q))
                t0 = time.time()
                code, body = http(gw_port, path, reader)
                lat.append((time.time() - t0) * 1000)
                titles = [h["title"] for h in body.get("hits", [])]
                used.add(body.get("ranker"))
                if titles[:1] == [expect]:
                    hit1 += 1
                if expect in titles[:3]:
                    hit3 += 1
            lat_sorted = sorted(lat)
            print("ranker=%-6s used=%s hit@1=%d/%d hit@3=%d/%d "
                  "latency_ms avg=%.1f p50=%.1f max=%.1f (first incl. "
                  "model load if any: %.1f)"
                  % (ranker, ",".join(sorted(str(u) for u in used)),
                     hit1, len(QUERIES), hit3, len(QUERIES),
                     sum(lat) / len(lat), lat_sorted[len(lat) // 2],
                     max(lat), lat[0]))
            if ranker == "onnx" and EMBED_MODEL:
                check("onnx ranker actually ran (no silent fallback)",
                      used == {"onnx"})
            if ranker == "http":
                check("http ranker without key falls back honestly",
                      used == {"rule"})
        # show top-3 detail for the semantic rankers
        for ranker in ("tfidf", "onnx"):
            for q, expect in QUERIES:
                path = "/search?ranker=%s&q=%s" % (
                    ranker, urllib.parse.quote(q))
                code, body = http(gw_port, path, reader)
                top = [(h["title"], h["score"])
                       for h in body.get("hits", [])[:3]]
                print("  %s q=%s expect=%s top3=%s"
                      % (ranker, q, expect,
                         json.dumps(top, ensure_ascii=False)))
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()

    ok_count = sum(1 for _, ok in checks if ok)
    print("RESULT %d/%d checks ok" % (ok_count, len(checks)))
    print("PARTIAL - UNVERIFIED: non-linux HQ DELETE handling (windows/"
          "android/macos binaries not rebuilt), http embeddings ranker "
          "(no API key), onnx ranker quality beyond this 12-entry/"
          "10-query set, gateway seed backup/rotation, public network")
    return 0 if ok_count == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
