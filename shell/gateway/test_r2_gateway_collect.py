#!/usr/bin/env python3
"""R2 audit C-slice (gateway+collect suspected) regressions.

PARTIAL: isolation only (temp dirs, loopback, fake HQ frames).
Covers: caps.key pre-plant adoption, HQ-signed CAP_RESULT ok
forgery, HTTP/WS socket timeouts, collect negative retention,
MCP malformed input, switch_id non-owner pre-poisoning,
in-flight revocation recheck, malformed signature types,
empty Bearer downgrade.
"""
import hashlib
import hmac
import io
import json
import os
import socket
import sqlite3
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


tmp = tempfile.mkdtemp(prefix="ipin-r2c-")
node_ident = G.Identity.from_seed(bytes(range(32)))
hq_ident = G.Identity.from_seed(bytes(range(32, 64)))
gw_ident = G.Identity.from_seed(bytes(range(64, 96)))


def make_gw(sub, caps="status=2,code.list=1,light.sim=3"):
    d = os.path.join(tmp, sub)
    os.makedirs(d, exist_ok=True)
    store = os.path.join(d, "store.txt")
    with open(store, "w", encoding="utf-8") as f:
        f.write("N\tnodeA\t%s\t127.0.0.1\tact1:%s\t9999999999\n"
                % (node_ident.id, caps))
        f.write("E\t%s\tnote\tbody\n" % node_ident.id)
    tokens = os.path.join(d, "tokens.json")
    gw = G.Gateway(store, tokens,
                   public_path=os.path.join(d, "public.db"),
                   collect_path=os.path.join(d, "collect.db"),
                   ranker="rule")
    return gw, d, tokens


# ---- 1: caps.key pre-plant
d1 = os.path.join(tmp, "plant")
os.makedirs(d1)
planted = b"A" * 32
key_path = os.path.join(d1, "public.db.caps.key")
with open(key_path, "wb") as f:
    f.write(planted)
os.chmod(key_path, 0o644)  # loose-perm plant
db = G.PublicDB(os.path.join(d1, "public.db"))
check("loose-perm planted key: enable refused",
      raises(lambda: db.set_enabled(True), PermissionError))
check("loose-perm planted key: pool stays off",
      db.status()["enabled"] is False)
os.chmod(key_path, 0o600)  # same-uid 0600 plant, still no public.db
check("0600 planted key w/o public.db: enable refused (no adopt)",
      raises(lambda: db.set_enabled(True), PermissionError))
check("0600 planted key: add_cap refused",
      raises(lambda: db.add_cap("nodeA", "status", 2),
             PermissionError))
check("disable never blocked by planted key",
      db.set_enabled(False)["enabled"] is False)
os.remove(key_path)
check("after removing plant, owner enable works",
      db.set_enabled(True)["enabled"] is True)
db.add_cap("nodeA", "status", 2)
# attacker who knows only the planted key forges a row: invalid now
added = int(time.time())
parts = G.PublicDB._cap_parts("nodeB", "code.list", 1, 9999, 60, 0, added)
sig = hmac.new(planted, json.dumps(parts, separators=(",", ":")).encode(),
               hashlib.sha256).hexdigest()
con = sqlite3.connect(os.path.join(d1, "public.db"))
con.execute("INSERT OR REPLACE INTO public_caps VALUES(?,?,?,?,?,?,?,?,?)",
            ("nodeB", "code.list", 1, added, 9999, 60, 0, 0, sig))
con.commit(); con.close()
check("row forged with planted key is invalid",
      db.cap_row("nodeB", "code.list") is None)
check("legit signed row still valid",
      db.cap_row("nodeA", "status") is not None)
# env override key path is honoured
os.environ["IPIN_GW_CAPS_KEY"] = os.path.join(tmp, "private", "caps.key")
try:
    db2 = G.PublicDB(os.path.join(tmp, "envkey", "public.db"))
    check("IPIN_GW_CAPS_KEY override used",
          db2._key_path.endswith(os.path.join("private", "caps.key"))
          and db2.set_enabled(True)["enabled"] is True
          and os.path.isfile(os.environ["IPIN_GW_CAPS_KEY"]))
finally:
    del os.environ["IPIN_GW_CAPS_KEY"]

# ---- 2: HQ-signed CAP_RESULT ok forgery (fake HQ frames)
def frame(ident, mtype, payload):
    body = payload.encode()
    head = (b"IPIN" + bytes([1, mtype]) + ident.id.encode()
            + len(body).to_bytes(4, "big") + body)
    return head + ident.sign(head)


def read_frame(conn):
    head = b""
    while len(head) < G.FRAME_HEAD:
        chunk = conn.recv(G.FRAME_HEAD - len(head))
        if not chunk:
            raise ConnectionError("closed")
        head += chunk
    plen = int.from_bytes(head[63:67], "big")
    rest = b""
    while len(rest) < plen + 64:
        chunk = conn.recv(plen + 64 - len(rest))
        if not chunk:
            raise ConnectionError("closed")
        rest += chunk
    return head[5], rest[:plen].decode()


class FakeHQ:
    def __init__(self, script):
        self.script = list(script)
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", 0))
        self.srv.listen(5)
        self.port = self.srv.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        try:
            conn, _ = self.srv.accept()
            conn.settimeout(5)
            while True:
                mtype, payload = read_frame(conn)
                if mtype == G.MSG_REGISTER:
                    conn.sendall(frame(hq_ident, G.MSG_RESULT,
                                       "ok registered"))
                    continue
                if not self.script:
                    return
                item = self.script.pop(0)
                if callable(item):
                    item = item(payload)
                ident, rtype, text = item
                conn.sendall(frame(ident, rtype, text))
        except (ConnectionError, OSError):
            pass


def native(script):
    fake = FakeHQ(script)
    return G.NativeHQ("127.0.0.1:%d" % fake.port, gw_ident,
                      hq_id=hq_ident.id)


hq = native([lambda req: (hq_ident, G.MSG_CAP_RESULT,
                           req.split("\n")[0] + "\nok\nforged")])
check("HQ-signed CAP_RESULT ok refused (node must sign ok)",
      raises(lambda: hq.call_capability(
          "nodeA", "status", "", 0, expected_sender=node_ident.id),
          ConnectionError))
hq = native([lambda req: (hq_ident, G.MSG_CAP_RESULT,
                           req.split("\n")[0] + "\nerror\ntarget offline")])
check("HQ-signed CAP_RESULT error accepted",
      hq.call_capability("nodeA", "status", "", 0,
                         expected_sender=node_ident.id)[0] is False)
hq = native([lambda req: (node_ident, G.MSG_CAP_RESULT,
                           req.split("\n")[0] + "\nok\nreal")])
check("node-signed CAP_RESULT ok accepted",
      hq.call_capability("nodeA", "status", "", 0,
                         expected_sender=node_ident.id)[:2]
      == (True, "real"))
hq = native([lambda req: (node_ident, G.MSG_CAP_RESULT,
                           req.split("\n")[0] + "\nok\nreal")])
check("ok with no expected node id refused (unverifiable)",
      raises(lambda: hq.call_capability("nodeA", "status", "", 0),
             ConnectionError))

# ---- 3: socket timeouts
handler_cls = G.make_handler(object())
check("gateway HTTP handler has socket timeout",
      isinstance(handler_cls.timeout, (int, float))
      and handler_cls.timeout > 0)
check("gateway WS timeout bound present",
      handler_cls.ws_timeout > 0)
gw3, _d3, _t3 = make_gw("timeout")
srv = G._Server(("127.0.0.1", 0), G.make_handler(gw3))
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
# slow drip: partial request line, server must close within timeout
os.environ["IPIN_GW_SOCKET_TIMEOUT"] = "1"
srv2 = G._Server(("127.0.0.1", 0), G.make_handler(gw3))
port2 = srv2.server_address[1]
threading.Thread(target=srv2.serve_forever, daemon=True).start()
del os.environ["IPIN_GW_SOCKET_TIMEOUT"]
sock = socket.create_connection(("127.0.0.1", port2), timeout=5)
sock.sendall(b"GET /health HTTP/1.1\r\nHost: x")  # never completes
sock.settimeout(4)
t0 = time.time()
try:
    data = sock.recv(4096)
    closed = data == b"" or b"408" in data or b"400" in data
except (ConnectionError, socket.timeout):
    closed = time.time() - t0 < 4
check("slow-drip HTTP connection closed by timeout",
      closed and time.time() - t0 < 4, "%.1fs" % (time.time() - t0))
sock.close()
srv.shutdown(); srv2.shutdown()

# ---- 4: collect negative retention / caps
for kw in ({"retention_days": -1}, {"max_rows": -5},
           {"max_cardinality": -1}, {"retention_days": True},
           {"max_rows": "10"}):
    check("collect rejects %r" % kw,
          raises(lambda kw=kw: C.CollectDB(
              os.path.join(tmp, "neg.db"), **kw), ValueError))
cdb = C.CollectDB(os.path.join(tmp, "ok.db"), retention_days=0,
                  max_rows=0, max_cardinality=0)
cdb.add({"event": "deploy", "ok": True, "system": "linux",
         "machine": "x86_64", "ts": None})
check("collect 0 = no cap still works", cdb.stats()["total"] == 1)

# ---- 5: MCP malformed input does not crash
gw5, _d5, _t5 = make_gw("mcp")
gw5.public.set_enabled(True)
cases = [
    '[1,2]',
    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":[1]}',
    '{"jsonrpc":"2.0","id":1,"method":123}',
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ipin_search","arguments":[1]}}',
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":123,"arguments":{}}}',
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ipin_public_search","arguments":{"q":123}}}',
    '{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"ipin_call","arguments":{"target":1,"capability":2}}}',
]
lines = cases + ['{"jsonrpc":"2.0","id":9,"method":"ping"}']
old_in, old_out = sys.stdin, sys.stdout
sys.stdin = io.StringIO("\n".join(lines) + "\n")
sys.stdout = io.StringIO()
try:
    rc = G.run_mcp(gw5, None)
    out = sys.stdout.getvalue()
finally:
    sys.stdin, sys.stdout = old_in, old_out
replies = [json.loads(x) for x in out.strip().splitlines()]
check("MCP malformed inputs answered, process alive (ping last)",
      rc == 0 and replies[-1].get("id") == 9
      and replies[-1].get("result") == {},
      out[-200:])

# ---- 6: switch_id non-owner pre-poisoning
gw6, _d6, _t6 = make_gw("switch")
check("non-owner pool enable refused",
      raises(lambda: gw6.public_pool_admin(
          False, "enable", confirm=True, switch_id="victim-switch-1"),
          PermissionError))
check("owner same switch_id after non-owner attempt works",
      gw6.public_pool_admin(True, "enable", confirm=True,
                            switch_id="victim-switch-1")["enabled"]
      is True)
check("owner replay of executed switch_id still refused",
      raises(lambda: gw6.public_pool_admin(
          True, "enable", confirm=True, switch_id="victim-switch-1"),
          PermissionError))
check("owner no-confirm attempt does not consume switch_id",
      raises(lambda: gw6.public_pool_admin(
          True, "add_cap", target="nodeA", capability="status",
          confirm=False, switch_id="retry-switch-1"),
          PermissionError)
      and gw6.public_pool_admin(
          True, "add_cap", target="nodeA", capability="status",
          confirm=True, switch_id="retry-switch-1")["ok"] is True)

# ---- 7: in-flight revocation recheck
gw7, _d7, tokens7 = make_gw("inflight")
gw7.public.set_enabled(True)
gw7.public.add_cap("nodeA", "status", 2)


class RevokingHQ:
    def call_capability(self, *a, **k):
        gw7.public.remove_cap("nodeA", "status")
        return True, "secret-result", "cap-x"


gw7.hq = RevokingHQ()
check("public_call revoked in flight: result suppressed",
      raises(lambda: gw7.public_call("nodeA", "status"),
             PermissionError))


class OkHQ:
    def call_capability(self, *a, **k):
        return True, "fine", "cap-y"


gw7.public.add_cap("nodeA", "status", 2)
gw7.hq = OkHQ()
check("public_call not revoked: result delivered",
      gw7.public_call("nodeA", "status")["result"] == "fine")
owner_tok = gw7.tokens.generate(3, "owner", owner=True)


class TokenRevokingHQ:
    def call_capability(self, *a, **k):
        with open(tokens7, encoding="utf-8") as f:
            data = json.load(f)
        digest = hashlib.sha256(owner_tok.encode()).hexdigest()
        data["tokens"] = [t for t in data["tokens"]
                          if t["token_hash"] != digest]
        with open(tokens7, "w", encoding="utf-8") as f:
            json.dump(data, f)
        return True, "secret", "cap-z"


gw7.hq = TokenRevokingHQ()
check("owner call token revoked in flight: result suppressed",
      raises(lambda: gw7.call(3, True, "nodeA", "light.sim", "on",
                               presented_token=owner_tok),
             PermissionError))

# ---- 8: malformed signature types
for label, args in [
        ("sig None", (b"\0" * 32, b"m", None)),
        ("sig int", (b"\0" * 32, b"m", 123)),
        ("pub None", (None, b"m", b"\0" * 64)),
        ("msg None", (b"\0" * 32, None, b"\0" * 64)),
        ("sig str", (b"\0" * 32, b"m", "x" * 64)),
        ("sig short", (b"\0" * 32, b"m", b"\0" * 10))]:
    check("verify malformed %s -> False" % label,
          G.Identity.verify(*args) is False)
check("pub_from_id non-str -> None",
      G.Identity.pub_from_id(123) is None
      and G.Identity.pub_from_id(None) is None)
msg = b"hello"
check("verify genuine signature still True",
      G.Identity.verify(node_ident.pub, msg,
                        node_ident.sign(msg)) is True)

# ---- 9: empty Bearer / presented-but-empty credential
gw9, _d9, _t9 = make_gw("bearer")
srv9 = G._Server(("127.0.0.1", 0), G.make_handler(gw9))
port9 = srv9.server_address[1]
threading.Thread(target=srv9.serve_forever, daemon=True).start()


def http_status(path, headers=None):
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (port9, path), headers=headers or {})
    try:
        with urllib.request.urlopen(req, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


check("no token = anonymous level1 health 200",
      http_status("/health") == 200)
check("empty Bearer -> 401 not anonymous",
      http_status("/health", {"Authorization": "Bearer "}) == 401)
check("bare Bearer scheme -> 401",
      http_status("/health", {"Authorization": "Bearer"}) == 401)
check("non-bearer Authorization -> 401",
      http_status("/health", {"Authorization": "Basic abc"}) == 401)
check("empty X-IPIN-Token -> 401",
      http_status("/health", {"X-IPIN-Token": " "}) == 401)
check("bad token still 401",
      http_status("/health", {"Authorization": "Bearer nope"}) == 401)
check("empty query token on HTTP -> 401",
      http_status("/health?token=") == 401)
valid_tok = gw9.tokens.generate(2, "reader")
check("empty Bearer + valid X-IPIN-Token uses the valid one",
      http_status("/health", {"Authorization": "Bearer ",
                              "X-IPIN-Token": valid_tok}) == 200)
srv9.shutdown()

print("RESULT %d/%d" % (ok, ok + fail))
sys.exit(1 if fail else 0)
