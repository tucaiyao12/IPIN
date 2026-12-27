#!/usr/bin/env python3
"""R3 audit C-slice (gateway/collect) adversarial regressions.

PARTIAL: isolation only (temp dirs, loopback, fake HQ object).
Covers: C1 current-grading recheck on public_call (raise to
level 3 / above marked level / dropped / node gone / in
flight), signed public entries/devices tamper, caps.key
orphan beside empty/schema-only public.db, switch_id
cross-instance atomic claim, in-flight revoke+re-add and
disable+re-enable suppression, HTTP/WS/collect thread bounds,
WS malformed frames, collect rate-key bound + validate/
owner_ok malformed shapes, MCP invalid JSON parse error.
"""
import base64
import hashlib
import io
import json
import os
import socket
import sqlite3
import ssl
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.error

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_gateway as G
import ipin_collect as C

ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name, extra if not cond else "")
    ok, fail = ok + bool(cond), fail + (not cond)


def raises(fn, exc):
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


tmp = tempfile.mkdtemp(prefix="ipin-r3c-")
node_ident = G.Identity.from_seed(bytes(range(32)))
node2_ident = G.Identity.from_seed(bytes(range(32, 64)))


def write_store(path, caps="status=2,code.list=1,light.sim=3",
                extra_node=False):
    lines = ["N\tnodeA\t%s\t127.0.0.1\tact1:%s\t9999999999\n"
             % (node_ident.id, caps),
             "E\t%s\tnote\tbody text\n" % node_ident.id]
    if extra_node:
        lines.append("N\tnodeB\t%s\t127.0.0.1\tact1:status=2"
                     "\t9999999999\n" % node2_ident.id)
    tmpf = path + ".new"
    with open(tmpf, "w", encoding="utf-8") as f:
        f.writelines(lines)
    os.replace(tmpf, path)  # new inode: store cache must re-read


def make_gw(sub, caps="status=2,code.list=1,light.sim=3",
            extra_node=False):
    d = os.path.join(tmp, sub)
    os.makedirs(d, exist_ok=True)
    store = os.path.join(d, "store.txt")
    write_store(store, caps, extra_node)
    gw = G.Gateway(store, os.path.join(d, "tokens.json"),
                   public_path=os.path.join(d, "public.db"),
                   collect_path=os.path.join(d, "collect.db"),
                   ranker="rule")
    return gw, d, store


class CountingHQ:
    def __init__(self, hook=None):
        self.n = 0
        self.hook = hook

    def call_capability(self, *a, **k):
        self.n += 1
        if self.hook:
            self.hook()
        return True, "result-%d" % self.n, "cap-%d" % self.n


# ---- 1: C1 current grading recheck
gw, d, store = make_gw("c1")
gw.public.set_enabled(True)
gw.public.add_cap("nodeA", "status", 2, rate_limit=100)
gw.public.add_cap("nodeA", "code.list", 1, rate_limit=100)
gw.hq = CountingHQ()
check("C1 baseline public_call delivered",
      gw.public_call("nodeA", "status")["result"] == "result-1")
check("C1 baseline listing shows both",
      gw.public_capabilities()["count"] == 2)
write_store(store, "status=3,code.list=1,light.sim=3")
n_before = gw.hq.n
check("C1 raised to level 3: public_call refused",
      raises(lambda: gw.public_call("nodeA", "status"),
             PermissionError))
check("C1 raised to level 3: not forwarded to HQ",
      gw.hq.n == n_before)
check("C1 raised to level 3: hidden from listing",
      [c["capability"] for c in
       gw.public_capabilities()["capabilities"]] == ["code.list"])
write_store(store, "status=2,code.list=2,light.sim=3")
check("C1 raised above marked level (1->2): refused",
      raises(lambda: gw.public_call("nodeA", "code.list"),
             PermissionError) and gw.hq.n == n_before)
check("C1 lowered back to marked grading: delivered again",
      gw.public_call("nodeA", "status")["ok"] is True)
write_store(store, "code.list=1,light.sim=3")  # status dropped
check("C1 capability dropped from node: refused",
      raises(lambda: gw.public_call("nodeA", "status"),
             PermissionError))
write_store(store, "status=2,code.list=1,light.sim=3")
os.replace(store, store + ".gone")
check("C1 store unreadable: refused fail-closed",
      raises(lambda: gw.public_call("nodeA", "status"),
             PermissionError))
check("C1 store unreadable: listing empty",
      gw.public_capabilities()["count"] == 0)
os.replace(store + ".gone", store)
# in-flight raise
gw.hq = CountingHQ(hook=lambda: write_store(
    store, "status=3,code.list=1,light.sim=3"))
check("C1 raised to 3 in flight: result suppressed",
      raises(lambda: gw.public_call("nodeA", "status"),
             PermissionError))
write_store(store, "status=2,code.list=1,light.sim=3")
gw.hq = CountingHQ()
check("C1 call by node id resolves marked-by-name row",
      gw.public_call(node_ident.id, "status")["ok"] is True)

# ---- 2: signed entries/devices tamper
gw2, d2, store2 = make_gw("signed", extra_node=True)
nodes, entries = G.Store(store2).load()
gw2.public.copy_entries(entries, {n["id"]: n["name"] for n in nodes})
gw2.public.copy_devices(nodes)
gw2.public.set_enabled(True)
check("signed entry served", gw2.public_entry("note")["text"]
      == "body text")
check("signed devices served", gw2.public_devices()["count"] == 2)
pub2 = os.path.join(d2, "public.db")
con = sqlite3.connect(pub2)
con.execute("UPDATE entries SET text='tampered text'")
con.execute("INSERT INTO entries(node_id,node_name,title,text,"
            "copied_at,sig) VALUES('x','x','injected','fake',0,'')")
con.execute("UPDATE devices SET caps='act1:light.sim=3' "
            "WHERE name='nodeA'")
con.commit(); con.close()
check("tampered entry text not served",
      raises(lambda: gw2.public_entry("note"), PermissionError)
      and gw2.public_search("tampered")["count"] == 0)
check("unsigned injected entry not served/counted",
      gw2.public_search("injected")["total"] == 0
      and gw2.public.status()["entries"] == 0)
devs = gw2.public_devices()["devices"]
check("tampered device row dropped, signed one kept",
      [x["name"] for x in devs] == ["nodeB"])
# alias attack: cap marked for nodeB; unsigned device row tries
# to alias nodeA's name onto nodeB's id
gw2.public.add_cap("nodeB", "status", 2, rate_limit=100)
gw2.hq = CountingHQ()
con = sqlite3.connect(pub2)
con.execute("INSERT OR REPLACE INTO devices"
            "(id,name,caps,status,last_seen,copied_at,sig) "
            "VALUES(?,?,?,?,?,?,?)",
            (node2_ident.id, "nodeA", "act1:status=2", "",
             9999999999, 0, ""))
con.commit(); con.close()
check("unsigned device alias does not widen cap target",
      raises(lambda: gw2.public_call("nodeA", "status"),
             PermissionError) and gw2.hq.n == 0)
check("marked node itself still callable",
      gw2.public_call("nodeB", "status")["ok"] is True)
# legacy unsigned rows (sig blanked) stop being served
gw2.public.copy_entries(entries, {n["id"]: n["name"] for n in nodes})
con = sqlite3.connect(pub2)
con.execute("UPDATE entries SET sig=''")
con.commit(); con.close()
check("legacy/blank-sig entry not served until re-copied",
      gw2.public_search("body")["count"] == 0)
gw2.public.copy_entries(entries, {n["id"]: n["name"] for n in nodes})
check("owner re-copy re-signs and serves again",
      gw2.public_search("body")["count"] == 1)

# ---- 3: caps.key orphan beside empty / schema-only db
d3 = os.path.join(tmp, "orphan")
os.makedirs(d3)
planted = b"B" * 32
key_path = os.path.join(d3, "public.db.caps.key")
with open(key_path, "wb") as f:
    f.write(planted)
os.chmod(key_path, 0o600)
open(os.path.join(d3, "public.db"), "wb").close()  # empty db
db3 = G.PublicDB(os.path.join(d3, "public.db"))
check("planted key + empty public.db: enable refused",
      raises(lambda: db3.set_enabled(True), PermissionError))
check("planted key + empty public.db: copy refused",
      raises(lambda: db3.copy_entries(
          [{"node_id": "n1", "title": "t", "text": "x"}]),
          PermissionError))
check("planted key + empty public.db: add_cap refused",
      raises(lambda: db3.add_cap("nodeA", "status", 2),
             PermissionError))
# schema-only db (plantable tables, no signed state)
con = sqlite3.connect(os.path.join(d3, "public.db"))
con.executescript(
    "CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY,"
    " value TEXT NOT NULL);"
    "CREATE TABLE IF NOT EXISTS entries(node_id TEXT,"
    " node_name TEXT, title TEXT, text TEXT, copied_at INTEGER);"
    "CREATE TABLE IF NOT EXISTS devices(id TEXT PRIMARY KEY,"
    " name TEXT, caps TEXT, status TEXT, last_seen INTEGER,"
    " copied_at INTEGER);"
    "INSERT OR REPLACE INTO meta VALUES('enabled','0');")
con.commit(); con.close()
check("planted key + schema-only public.db: enable refused",
      raises(lambda: db3.set_enabled(True), PermissionError))
check("disable still never blocked",
      db3.set_enabled(False)["enabled"] is False)
check("after disable-write, planted key still not adopted",
      raises(lambda: db3.set_enabled(True), PermissionError))
os.remove(key_path)
check("removing plant: owner enable works",
      db3.set_enabled(True)["enabled"] is True)
# established key survives removing everything + disabling
db3.add_cap("nodeA", "status", 2)
db3.copy_entries([{"node_id": "n1", "title": "t", "text": "x"}])
db3.remove_cap("nodeA", "status")
db3.remove_entries("t")
db3.set_enabled(False)
check("established key: re-enable after full revoke works",
      db3.set_enabled(True)["enabled"] is True)
check("established key: re-mark after full revoke works",
      db3.add_cap("nodeA", "status", 2) == 1)

# ---- 4: switch_id cross-instance atomic claim
gw4, d4, store4 = make_gw("switch")
pub4 = os.path.join(d4, "public.db")
dbs = [G.PublicDB(pub4) for _ in range(20)]
results = []
threads = [threading.Thread(
    target=lambda db=db: results.append(
        db.claim_switch("race-switch-1"))) for db in dbs]
for t in threads:
    t.start()
for t in threads:
    t.join()
check("concurrent claim same switch_id: exactly one wins",
      results.count(True) == 1, str(results))
check("second instance switch_seen after claim",
      G.PublicDB(pub4).switch_seen("race-switch-1") is True)
winner = dbs[results.index(True)]
check("release frees the claim for another instance",
      winner.release_switch("race-switch-1") is True
      and G.PublicDB(pub4).claim_switch("race-switch-1") is True)
# executed switch replayed through a second gateway instance
gw4b = G.Gateway(store4, os.path.join(d4, "tokens.json"),
                 public_path=pub4,
                 collect_path=os.path.join(d4, "collect.db"),
                 ranker="rule")
check("owner enable via instance 1",
      gw4.public_pool_admin(True, "enable", confirm=True,
                            switch_id="exec-switch-1")["enabled"]
      is True)
check("same switch_id via instance 2: replay refused",
      raises(lambda: gw4b.public_pool_admin(
          True, "enable", confirm=True,
          switch_id="exec-switch-1"), PermissionError))
# failed execution releases: bad rate, then retry same id
check("add_cap bad rate raises",
      raises(lambda: gw4.public_pool_admin(
          True, "add_cap", target="nodeA", capability="status",
          rate_limit="x", confirm=True,
          switch_id="retry-switch-9"), ValueError))
check("retry same switch_id after failure works",
      gw4.public_pool_admin(
          True, "add_cap", target="nodeA", capability="status",
          confirm=True, switch_id="retry-switch-9")["ok"] is True)
check("executed add switch_id cannot replay",
      raises(lambda: gw4b.public_pool_admin(
          True, "add_cap", target="nodeA", capability="status",
          confirm=True, switch_id="retry-switch-9"),
          PermissionError))

# ---- 5: in-flight revoke+re-add / disable+re-enable
gw5, d5, store5 = make_gw("inflight")
gw5.public.set_enabled(True)
gw5.public.add_cap("nodeA", "status", 2, rate_limit=100)


def revoke_readd():
    gw5.public.remove_cap("nodeA", "status")
    gw5.public.add_cap("nodeA", "status", 2, rate_limit=100)


gw5.hq = CountingHQ(hook=revoke_readd)
check("revoke+re-add identical row in flight: suppressed",
      raises(lambda: gw5.public_call("nodeA", "status"),
             PermissionError))


def disable_enable():
    gw5.public.set_enabled(False)
    gw5.public.set_enabled(True)


gw5.hq = CountingHQ(hook=disable_enable)
check("disable+re-enable in flight: suppressed",
      raises(lambda: gw5.public_call("nodeA", "status"),
             PermissionError))
gw5.hq = CountingHQ()
check("no in-flight change: delivered",
      gw5.public_call("nodeA", "status")["ok"] is True)

# public rate-key table bound
os.environ["IPIN_GW_PUBLIC_RATE_KEYS_MAX"] = "1"
try:
    gw5.public.add_cap("nodeA", "code.list", 1, rate_limit=100)
    check("rate-key table full: new key refused",
          raises(lambda: gw5.public_call("nodeA", "code.list"),
                 PermissionError))
finally:
    del os.environ["IPIN_GW_PUBLIC_RATE_KEYS_MAX"]

# ---- 6: thread bounds (gateway + collect)
gw6, d6, store6 = make_gw("threads")
os.environ["IPIN_GW_SOCKET_TIMEOUT"] = "2"
srv6 = G._Server(("127.0.0.1", 0), G.make_handler(gw6),
                 max_threads=2)
del os.environ["IPIN_GW_SOCKET_TIMEOUT"]
port6 = srv6.server_address[1]
threading.Thread(target=srv6.serve_forever, daemon=True).start()
drips = []
for _ in range(2):
    sk = socket.create_connection(("127.0.0.1", port6), timeout=5)
    sk.sendall(b"GET /health HTTP/1.1\r\nHost: x")  # never ends
    drips.append(sk)
time.sleep(0.3)
third = socket.create_connection(("127.0.0.1", port6), timeout=5)
third.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n"
              b"Connection: close\r\n\r\n")
third.settimeout(3)
try:
    data = third.recv(4096)
    refused = b"200" not in data
except (ConnectionError, socket.timeout):
    refused = True
check("gateway thread bound: excess connection refused", refused)
third.close()
for sk in drips:
    sk.close()
time.sleep(0.5)
try:
    with urllib.request.urlopen(
            "http://127.0.0.1:%d/health" % port6, timeout=5) as r:
        recovered = r.status == 200
except Exception:
    recovered = False
check("gateway recovers after drips close", recovered)
srv6.shutdown()

cdb6 = C.CollectDB(os.path.join(tmp, "collect-threads.db"))
csrv = C._CollectServer(("127.0.0.1", 0),
                        C.make_handler(cdb6, C.RateLimiter()),
                        max_threads=1)
cport = csrv.server_address[1]
threading.Thread(target=csrv.serve_forever, daemon=True).start()
drip = socket.create_connection(("127.0.0.1", cport), timeout=5)
drip.sendall(b"GET /health HTTP/1.1\r\nHost: x")
time.sleep(0.3)
third = socket.create_connection(("127.0.0.1", cport), timeout=5)
third.sendall(b"GET /health HTTP/1.1\r\nHost: x\r\n"
              b"Connection: close\r\n\r\n")
third.settimeout(3)
try:
    data = third.recv(4096)
    refused = b"200" not in data
except (ConnectionError, socket.timeout):
    refused = True
check("collect thread bound: excess connection refused", refused)
third.close(); drip.close()
csrv.shutdown()
check("collect handler timeout present",
      C.make_handler(cdb6, C.RateLimiter()).timeout > 0)

# ---- 7: WS malformed frames do not crash the server
gw7, d7, store7 = make_gw("ws")
srv7 = G._Server(("127.0.0.1", 0), G.make_handler(gw7))
port7 = srv7.server_address[1]
threading.Thread(target=srv7.serve_forever, daemon=True).start()


def ws_handshake():
    sk = socket.create_connection(("127.0.0.1", port7), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode()
    sk.sendall(("GET /ws HTTP/1.1\r\nHost: x\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Key: %s\r\n"
                "Sec-WebSocket-Version: 13\r\n\r\n" % key).encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sk.recv(4096)
        if not chunk:
            break
        buf += chunk
    return sk, buf


def ws_frame(opcode, payload, fin=True, masked=True, rsv=0):
    head = bytes([(0x80 if fin else 0) | rsv | opcode])
    mask_bit = 0x80 if masked else 0
    if len(payload) < 126:
        head += bytes([mask_bit | len(payload)])
    elif len(payload) < 65536:
        head += bytes([mask_bit | 126]) + struct.pack(
            ">H", len(payload))
    else:
        head += bytes([mask_bit | 127]) + struct.pack(
            ">Q", len(payload))
    if masked:
        mask = b"\x01\x02\x03\x04"
        return head + mask + bytes(
            b ^ mask[i % 4] for i, b in enumerate(payload))
    return head + payload


def ws_read_frame(sk):
    def exact(n):
        data = b""
        while len(data) < n:
            chunk = sk.recv(n - len(data))
            if not chunk:
                return None
            data += chunk
        return data
    head = exact(2)
    if head is None:
        return None
    length = head[1] & 0x7F
    if length == 126:
        length = struct.unpack(">H", exact(2))[0]
    elif length == 127:
        length = struct.unpack(">Q", exact(8))[0]
    return head[0] & 0x0F, exact(length) if length else b""


def ws_closed_after(payload_bytes):
    sk, hs = ws_handshake()
    if b"101" not in hs:
        sk.close()
        return False
    sk.sendall(payload_bytes)
    sk.settimeout(3)
    try:
        frame = ws_read_frame(sk)
        closed = frame is None or frame[0] == 0x8
        if not closed:  # maybe close frame follows an error frame
            frame = ws_read_frame(sk)
            closed = frame is None or frame[0] == 0x8
    except (ConnectionError, socket.timeout):
        closed = True
    sk.close()
    return closed


check("WS unmasked client frame: closed",
      ws_closed_after(ws_frame(0x1, b"hi", masked=False)))
check("WS reserved opcode: closed",
      ws_closed_after(ws_frame(0x3, b"hi")))
check("WS RSV bit set: closed",
      ws_closed_after(ws_frame(0x1, b"hi", rsv=0x40)))
check("WS fragmented control frame: closed",
      ws_closed_after(ws_frame(0x9, b"hi", fin=False)))
check("WS oversized control frame: closed",
      ws_closed_after(ws_frame(0x9, b"x" * 200)))
check("WS continuation without start: closed",
      ws_closed_after(ws_frame(0x0, b"hi")))
check("WS invalid UTF-8 text: closed",
      ws_closed_after(ws_frame(0x1, b"\xff\xfe")))
check("WS truncated extended length: closed",
      ws_closed_after(bytes([0x81, 0xFE, 0x01])))
# malformed op fields: error reply, connection stays usable
sk, hs = ws_handshake()
check("WS handshake still works after malformed spray",
      b"101" in hs)
sk.sendall(ws_frame(0x1, json.dumps(
    {"op": "public_call", "target": 1,
     "capability": "status"}).encode()))
frame = ws_read_frame(sk)
check("WS malformed op fields: error reply not crash",
      frame is not None and frame[0] == 0x1
      and b"error" in frame[1], str(frame))
sk.sendall(ws_frame(0x1, json.dumps(
    {"op": "health"}).encode()))
frame = ws_read_frame(sk)
check("WS connection usable after malformed op",
      frame is not None and b'"status": "ok"' in frame[1],
      str(frame))
sk.close()
try:
    with urllib.request.urlopen(
            "http://127.0.0.1:%d/health" % port7, timeout=5) as r:
        alive = r.status == 200
except Exception:
    alive = False
check("gateway HTTP alive after WS malformed spray", alive)
srv7.shutdown()

# ---- 8: collect limiter bound + validate/owner_ok malformed
lim = C.RateLimiter(per_key=100, window=600, global_cap=100000,
                    attempt_global_cap=100000, keys_max=3)
check("limiter admits up to keys_max distinct keys",
      [lim.allow("k%d" % i) for i in range(3)] == [True] * 3)
check("limiter refuses new key when table full",
      lim.allow("k-new") is False)
check("limiter existing key still allowed when full",
      lim.allow("k0") is True)
for i in range(1000):
    lim.allow("spray-%d" % i)
check("limiter key table stays bounded under spray",
      len(lim._hits) <= 3, str(len(lim._hits)))
lim2 = C.RateLimiter(per_key=100, window=1, global_cap=100000,
                     attempt_global_cap=100000, keys_max=2)
lim2.allow("a"); lim2.allow("b")
check("limiter full before window expiry",
      lim2.allow("c") is False)
time.sleep(1.2)
check("limiter sweeps expired keys, new key admitted",
      lim2.allow("c") is True and len(lim2._hits) <= 2)
check("limiter illegal keys_max fail-closed",
      C.RateLimiter(keys_max=-1).allow("x") is False
      and C.RateLimiter(keys_max="3").allow("x") is False)

good = {"event": "deploy", "ok": True, "system": "linux",
        "machine": "x86_64", "ts": None}
for label, body in [
        ("non-dict", [1]), ("int key", {1: "x", **good}),
        ("event list", {**good, "event": ["deploy"]}),
        ("ok int", {**good, "ok": 1}),
        ("system newline", {**good, "system": "linux\n"}),
        ("machine upper", {**good, "machine": "X86"}),
        ("ts float", {**good, "ts": 1700000000.5}),
        ("ts bool", {**good, "ts": True}),
        ("extra field", {**good, "content": "x"})]:
    check("collect validate %s -> ValueError" % label,
          raises(lambda b=body: C.validate(b), ValueError))
check("collect validate good row still passes",
      C.validate(good)["event"] == "deploy")
check("collect add() re-validates malformed row",
      raises(lambda: cdb6.add({**good, "ok": "yes"}), ValueError))

owner_tok = "ipin_owner-secret"
digest = hashlib.sha256(owner_tok.encode()).hexdigest()
malformed_files = [
    [1, 2], {"tokens": {"a": 1}}, {"tokens": ["x"]},
    {"tokens": [{"owner": "false", "level": 3,
                 "token_hash": digest}]},
    {"tokens": [{"owner": True, "level": 2,
                 "token_hash": digest}]},
    {"tokens": [{"owner": True, "level": 3,
                 "token_hash": 123}]},
    {"tokens": [{"owner": True, "level": "3",
                 "token_hash": digest}]},
    "not json at all",
]
for i, content in enumerate(malformed_files):
    path = os.path.join(tmp, "tokens-bad-%d.json" % i)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content if isinstance(content, str)
                else json.dumps(content))
    check("owner_ok malformed file %d -> False" % i,
          C.owner_ok(path, owner_tok) is False)
path = os.path.join(tmp, "tokens-good.json")
with open(path, "w", encoding="utf-8") as f:
    json.dump({"tokens": [{"owner": True, "level": 3,
                           "token_hash": digest}]}, f)
check("owner_ok genuine owner -> True",
      C.owner_ok(path, owner_tok) is True
      and C.owner_ok(path, "wrong") is False
      and C.owner_ok(path, None) is False
      and C.owner_ok(path, 123) is False)

# ---- 9: MCP invalid JSON answered, not silent
gw9, d9, store9 = make_gw("mcp")
os.environ["IPIN_GW_MCP_MAX_LINE"] = "200"
lines = ["this is not json",
         '{"jsonrpc":"2.0","id":{"x":1},"method":"ping"}',
         "x" * 300,
         '{"jsonrpc":"2.0","id":9,"method":"ping"}']
old_in, old_out = sys.stdin, sys.stdout
sys.stdin = io.StringIO("\n".join(lines) + "\n")
sys.stdout = io.StringIO()
try:
    rc = G.run_mcp(gw9, None)
    out = sys.stdout.getvalue()
finally:
    sys.stdin, sys.stdout = old_in, old_out
    del os.environ["IPIN_GW_MCP_MAX_LINE"]
replies = [json.loads(x) for x in out.strip().splitlines()]
check("MCP invalid JSON -> -32700 parse error reply",
      replies[0].get("error", {}).get("code") == -32700
      and replies[0].get("id") is None, out[:200])
check("MCP invalid id shape -> -32600",
      replies[1].get("error", {}).get("code") == -32600)
check("MCP overlong line -> error, stream continues",
      replies[2].get("error", {}).get("code") == -32600
      and replies[-1].get("id") == 9
      and replies[-1].get("result") == {} and rc == 0)

# ---- 10: TLS handshake does not block other connections
cert = os.path.join(tmp, "cert.pem")
keyf = os.path.join(tmp, "key.pem")
subprocess.run(
    ["openssl", "req", "-x509", "-newkey", "rsa:2048",
     "-keyout", keyf, "-out", cert, "-days", "1", "-nodes",
     "-subj", "/CN=localhost"],
    capture_output=True, timeout=60, check=True)
gw10, d10, store10 = make_gw("tls")
os.environ["IPIN_GW_TLS_HANDSHAKE_TIMEOUT"] = "1"
srv10 = G._Server(("127.0.0.1", 0), G.make_handler(gw10))
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, keyf)
srv10.tls_ctx = ctx
port10 = srv10.server_address[1]
threading.Thread(target=srv10.serve_forever, daemon=True).start()
silent = socket.create_connection(("127.0.0.1", port10), timeout=5)
time.sleep(0.2)  # silent client sits in handshake
try:
    with urllib.request.urlopen(
            "https://127.0.0.1:%d/health" % port10, timeout=5,
            context=ssl._create_unverified_context()) as r:
        tls_ok = r.status == 200
except Exception as e:
    tls_ok = False
    print("tls error", e)
check("HTTPS served while silent handshake held", tls_ok)
silent.settimeout(4)
try:
    closed = silent.recv(1024) == b""
except (ConnectionError, socket.timeout):
    closed = True
check("silent TLS handshake timed out and closed", closed)
silent.close()
srv10.shutdown()
del os.environ["IPIN_GW_TLS_HANDSHAKE_TIMEOUT"]

print("RESULT %d/%d" % (ok, ok + fail))
sys.exit(1 if fail else 0)
