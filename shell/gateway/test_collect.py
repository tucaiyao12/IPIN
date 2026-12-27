#!/usr/bin/env python3
"""Collection endpoint test (2026-12-26, PARTIAL): isolated only.

Covers: whitelist fields (content/account/location refused), consent
off = tool records/uploads nothing, consent on = upload lands in
collect.db, stats aggregate (success rate / system distribution),
owner-only stats, per-client rate limit, gateway POST /collect.
Run: python3 shell/gateway/test_collect.py
"""
import json, os, sys, tempfile, threading, urllib.request, urllib.error
from http.server import ThreadingHTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tool"))
import ipin_collect as C          # noqa: E402
import ipin_gateway as G          # noqa: E402

ok = fail = 0
def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name, extra)
    ok, fail = ok + bool(cond), fail + (not cond)

tmp = tempfile.mkdtemp(prefix="ipin-collect-")
db = C.CollectDB(os.path.join(tmp, "collect.db"))
tokens = os.path.join(tmp, "tokens.json")
owner = G.Tokens(tokens).generate(3, "owner", owner=True)
limiter = C.RateLimiter(per_key=5, window=600)
srv = ThreadingHTTPServer(("127.0.0.1", 0),
                          C.make_handler(db, limiter, tokens))
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % port

def post(path, body, headers=None):
    req = urllib.request.Request(
        base + path, data=json.dumps(body).encode(),
        headers={"Content-Type": "application/json", **(headers or {})},
        method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())

def get(path, headers=None):
    req = urllib.request.Request(base + path, headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())

row = {"ts": 1798260000, "event": "deploy", "ok": True,
       "system": "linux", "machine": "x86_64"}
code, out = post("/collect", row)
check("consented report recorded", code == 200 and out["recorded"], str(out))
code, out = post("/collect", {**row, "event": "install", "ok": False,
                              "system": "windows", "machine": "x86_64"})
check("failed deploy recorded", code == 200, str(out))
for field in ("content", "account", "location", "hostname", "node_id"):
    code, out = post("/collect", {**row, field: "x"})
    check("extra field refused: " + field, code == 400, str(out))
code, _ = post("/collect", {**row, "event": "spy"})
check("unknown event refused", code == 400)
code, _ = post("/collect", {**row, "ok": "yes"})
check("non-bool ok refused", code == 400)
code, _ = get("/collect/stats")
check("stats without owner token refused", code == 401)
code, stats = get("/collect/stats",
                  {"Authorization": "Bearer " + owner})
check("owner stats aggregate", code == 200 and stats["total"] == 2
      and stats["by_event"]["deploy"]["success_rate"] == 1.0
      and stats["by_system"] == {"linux": 1, "windows": 1}
      and stats["ip_stored"] is False, json.dumps(stats))
# rate limit: 2 accepted so far from this client, cap is 5
codes = [post("/collect", {**row, "event": "survival"})[0]
         for _ in range(5)]
check("rate limit kicks in", codes.count(200) == 3
      and codes.count(429) == 2, str(codes))
srv.shutdown()

# tool side: consent on uploads to endpoint, off records/uploads nothing
os.environ["IPIN_COLLECT_URL"] = base + "/collect"
import ipin_tool as T  # noqa: E402
# fresh endpoint (rate limiter reset) for the tool leg
db2 = C.CollectDB(os.path.join(tmp, "collect2.db"))
srv2 = ThreadingHTTPServer(("127.0.0.1", 0),
                           C.make_handler(db2, C.RateLimiter(), tokens))
threading.Thread(target=srv2.serve_forever, daemon=True).start()
os.environ["IPIN_COLLECT_URL"] = \
    "http://127.0.0.1:%d/collect" % srv2.server_address[1]
root = os.path.join(tmp, "tool"); os.makedirs(root)
T.safe_init(T.app_dir(root), "collect-node")  # R4: telemetry-on needs owner
_code = T.D.owner_code(T._seed(root))
out = T.record_telemetry(root, "deploy", True)
check("tool consent-on uploads", out["uploaded"] == 1
      and out["queued_local"] == 0
      and db2.stats()["total"] == 1, json.dumps(out))
T.do_telemetry(root, "off")
out = T.record_telemetry(root, "deploy", True)
check("tool consent-off records/uploads nothing",
      out["recorded"] is False and db2.stats()["total"] == 1)
out = T.flush_telemetry(root)
check("tool consent-off flush uploads nothing",
      out["uploaded"] == 0 and db2.stats()["total"] == 1)
T.do_telemetry(root, "on", code=_code)
out = T.record_telemetry(root, "survival", True)
check("tool back-on uploads again", out["uploaded"] == 1
      and db2.stats()["total"] == 2)
note = T.TELEMETRY_NOTE["zh"] + T.TELEMETRY_NOTE["en"]
check("note: no content/account/location, no paper mention",
      "不收内容" in note and "不收账号" in note and "不收位置" in note
      and "论文" not in note and "paper" not in note.lower())
srv2.shutdown()

# --no-report: no report check ran, so no install telemetry at all
_orig = (T.detect_platform, T.extract_payload, T.do_deploy)
T.detect_platform = lambda *a, **k: {"key": "linux-x86_64",
                                    "system": "linux",
                                    "machine": "x86_64"}
T.extract_payload = lambda root, key: {"installed_to": "/bin/true"}
T.do_deploy = lambda root, name: {"deployed": True}
try:
    out = T.do_install(root, "noreport-node", report=False)
finally:
    T.detect_platform, T.extract_payload, T.do_deploy = _orig
check("--no-report records no success telemetry",
      out["telemetry"].get("recorded") is False
      and str(out["telemetry"].get("reason", "")).startswith("no-report")
      and db2.stats()["total"] == 2, json.dumps(out["telemetry"]))

# gateway integration: POST /collect + owner stats via Gateway object
os.makedirs(os.path.join(tmp, "gw"))
store = os.path.join(tmp, "gw", "store.txt"); open(store, "w").close()
gw = G.Gateway(store, tokens)
out = gw.collect_report(row, "test-client")
check("gateway collect_report", out["recorded"] is True)
try:
    gw.collect_report({**row, "location": "x"}, "test-client")
    check("gateway extra field refused", False)
except ValueError:
    check("gateway extra field refused", True)
try:
    gw.collect_stats(owner=False)
    check("gateway stats owner-only", False)
except PermissionError:
    check("gateway stats owner-only", True)
check("gateway stats ok", gw.collect_stats(owner=True)["total"] == 1)

# trusted-proxy: X-Real-IP only from an explicitly trusted peer
check("X-Real-IP ignored from untrusted peer",
      C.client_key("1.2.3.4", {"X-Real-IP": "9.9.9.9"}, None)
      == "1.2.3.4")
check("X-Real-IP honoured from trusted proxy",
      C.client_key("127.0.0.1", {"X-Real-IP": "9.9.9.9"},
                   ["127.0.0.1"]) == "9.9.9.9")
check("bad X-Real-IP from trusted proxy falls back to peer",
      C.client_key("127.0.0.1", {"X-Real-IP": "junk"},
                   ["127.0.0.0/8"]) == "127.0.0.1")
# HTTP true case: spoofed varying X-Real-IP from a direct peer does
# not reset the per-client rate limit; only a trusted proxy peer
# may assert distinct client IPs.
def _spoof_codes(trusted):
    _db = C.CollectDB(os.path.join(
        tmp, "collect-spoof-%s.db" % bool(trusted)))
    _srv = ThreadingHTTPServer(
        ("127.0.0.1", 0),
        C.make_handler(_db, C.RateLimiter(per_key=2, window=600),
                       tokens, trusted_proxies=trusted))
    threading.Thread(target=_srv.serve_forever, daemon=True).start()
    _base = "http://127.0.0.1:%d" % _srv.server_address[1]
    codes = []
    for i in range(3):
        req = urllib.request.Request(
            _base + "/collect", data=json.dumps(row).encode(),
            headers={"Content-Type": "application/json",
                     "X-Real-IP": "9.9.9.%d" % i}, method="POST")
        try:
            with urllib.request.urlopen(req, timeout=5) as r:
                codes.append(r.status)
        except urllib.error.HTTPError as e:
            codes.append(e.code)
    _srv.shutdown()
    return codes
check("spoofed X-Real-IP cannot bypass collect rate limit",
      _spoof_codes(None) == [200, 200, 429])
check("trusted proxy X-Real-IP buckets per real client",
      _spoof_codes(["127.0.0.1"]) == [200, 200, 200])
# retention + cardinality bounds
db3 = C.CollectDB(os.path.join(tmp, "collect3.db"),
                  retention_days=1, max_rows=5, max_cardinality=3)
for i in range(10):
    db3.add({"event": "deploy", "ok": True,
             "system": "sys%d" % i, "machine": "m%d" % i, "ts": None})
st3 = db3.stats()
check("collect max_rows cap", st3["total"] == 5)
check("collect cardinality folds overflow into other",
      len(st3["by_system"]) <= 4 and "other" in st3["by_system"])
import sqlite3 as _sq, time as _time
con = _sq.connect(os.path.join(tmp, "collect3.db"))
con.execute("UPDATE reports SET received_ts=?",
            (int(_time.time()) - 2 * 86400,))
con.commit(); con.close()
db3.add({"event": "deploy", "ok": True, "system": "linux",
         "machine": "x86_64", "ts": None})
check("collect retention prunes old rows",
      db3.stats()["total"] == 1)

# anonymous-write bounds (Codex round 3): body cap, global cap,
# attempt cap counting junk, illegal limiter config fail-closed
_db4 = C.CollectDB(os.path.join(tmp, "collect4.db"))
_srv4 = ThreadingHTTPServer(
    ("127.0.0.1", 0),
    C.make_handler(_db4, C.RateLimiter(per_key=100, window=600,
                                       global_cap=3,
                                       attempt_global_cap=6),
                   tokens))
threading.Thread(target=_srv4.serve_forever, daemon=True).start()
_base4 = "http://127.0.0.1:%d" % _srv4.server_address[1]
def _post4(raw):
    req = urllib.request.Request(
        _base4 + "/collect", data=raw,
        headers={"Content-Type": "application/json"}, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code
check("collect oversized body refused before parse",
      _post4(b"x" * (C.MAX_BODY + 1)) == 400)
check("collect invalid JSON refused", _post4(b"not json") == 400)
_codes4 = [_post4(json.dumps(row).encode()) for _ in range(4)]
check("collect global accepted cap across clients",
      _codes4 == [200, 200, 200, 429], str(_codes4))
check("collect attempt cap counts junk too (6 total)",
      _post4(json.dumps(row).encode()) == 429
      and _db4.stats()["total"] == 3)
_srv4.shutdown()
for _bad in (dict(per_key=0), dict(window=0), dict(global_cap=0),
             dict(attempt_global_cap=-1), dict(per_key="30")):
    _lim = C.RateLimiter(**_bad)
    check("collect limiter illegal config fail-closed %r" % _bad,
          not _lim.allow("k") and not _lim.allow_attempt())
check("collect anonymous design documented",
      "ANONYMOUS BY DESIGN" in C.__doc__
      and "ANONYMOUS BY DESIGN" in G.__doc__)

print("collect test: %d ok, %d fail" % (ok, fail))
sys.exit(1 if fail else 0)
