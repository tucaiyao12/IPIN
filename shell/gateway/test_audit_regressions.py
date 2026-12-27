#!/usr/bin/env python3
"""Audit adversarial regressions (2026-12-27, PARTIAL).

Covers gateway audit items 1/6 (level-3 never public, signed
public.db cap rows, field clamps), 14 (legacy level-3 token
binding, overlong refusal), 15 (NativeHQ pinned identity +
strict reply grammar), 16 (WS/MCP per-request token recheck),
plus token-field clamps and switch replay truncation.
Temp dirs + loopback only; no real seed/network/device.
"""
import base64
import hashlib
import json
import os
import socket
import sqlite3
import struct
import subprocess
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_gateway as G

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


tmp = tempfile.mkdtemp(prefix="ipin-gw-audit-")
store = os.path.join(tmp, "store.txt")
tokens_path = os.path.join(tmp, "tokens.json")
public = os.path.join(tmp, "public.db")
owner_ident = G.Identity.from_seed(bytes(range(32)))
with open(store, "w", encoding="utf-8") as f:
    f.write("N\tnodeA\t%s\t127.0.0.1\tsensor;act1:status=2,light.sim=3,code.list=1\t9999999999\n"
            % owner_ident.id)
    f.write("E\tnodeA\tshared note\tpublic body\n")
    f.write("E\tnodeB\tshared note\tother node body\n")

gw = G.Gateway(store, tokens_path, public_path=public, ranker="rule")
gw.public.set_enabled(True)

# ---- 1: level-3 never public, any flag
for cap in ("light.sim", "code.run", "code.write"):
    check("add_cap %s level3 hard refused" % cap,
          raises(lambda c=cap: gw.public.add_cap("nodeA", c, 3),
                 PermissionError))
    check("add_cap %s l3_enabled=True still refused" % cap,
          raises(lambda c=cap: gw.public.add_cap(
              "nodeA", c, 3, l3_enabled=True), PermissionError))
    check("public_call %s refused before row lookup" % cap,
          raises(lambda c=cap: gw.public_call("nodeA", c, "on"),
                 PermissionError))
check("pool admin enable_level3 does not authorize light.sim",
      raises(lambda: gw.public_pool_admin(
          True, "add_cap", target="nodeA", capability="light.sim",
          confirm=True, switch_id="switch-0001",
          enable_level3=True), PermissionError))

# signed level-2 row works as a row (no HQ -> ConnectionError,
# which proves it passed the pool gate), rate budget in memory
gw.public.add_cap("nodeA", "status", 2, rate_limit=2, window_sec=600)
check("signed level2 cap row visible",
      gw.public.cap_row("nodeA", "status") is not None)
check("public status passes gate (no HQ)",
      raises(lambda: gw.public_call("nodeA", "status"),
             ConnectionError))
check("public status second call passes gate",
      raises(lambda: gw.public_call("nodeA", "status"),
             ConnectionError))
# delete executed log rows: in-memory budget must still refuse
con = sqlite3.connect(public)
con.execute("DELETE FROM public_call_log")
con.commit()
check("rate budget survives log deletion in-process",
      raises(lambda: gw.public_call("nodeA", "status"),
             PermissionError))

# ---- 6: tampered / unsigned rows fail closed
now = int(time.time())
con.execute(
    "INSERT OR REPLACE INTO public_caps(target,capability,level,"
    "added_at,rate_limit,window_sec,expires_at,l3_enabled,sig) "
    "VALUES('nodeA','files.list',2,?,30,60,0,0,'')", (now,))
con.execute(
    "INSERT OR REPLACE INTO public_caps(target,capability,level,"
    "added_at,rate_limit,window_sec,expires_at,l3_enabled,sig) "
    "VALUES('nodeA','light.sim',3,?,30,-5,0,1,'')", (now,))
con.execute(
    "UPDATE public_caps SET rate_limit=9999 "
    "WHERE capability='status'")
con.commit()
check("unsigned level2 row invisible",
      gw.public.cap_row("nodeA", "files.list") is None)
check("unsigned level3 row invisible",
      gw.public.cap_row("nodeA", "light.sim") is None)
check("tampered signed row (rate) invisible",
      gw.public.cap_row("nodeA", "status") is None)
check("caps() lists no tampered/unsigned rows",
      gw.public.caps()["count"] == 0)
# negative window on a fresh signed row via tamper
gw.public.add_cap("nodeA", "code.list", 1, rate_limit=5,
                  window_sec=60)
con.execute("UPDATE public_caps SET window_sec=-1 "
            "WHERE capability='code.list'")
con.commit()
check("negative window row fail-closed",
      gw.public.cap_row("nodeA", "code.list") is None)
con.execute("UPDATE public_caps SET window_sec=60, level=3 "
            "WHERE capability='code.list'")
con.commit()
check("level raised to 3 by tamper fail-closed",
      gw.public.cap_row("nodeA", "code.list") is None)
# enabled flag tamper: unsigned enable reads as disabled
con.execute("UPDATE meta SET value='1' WHERE key='enabled'")
con.execute("DELETE FROM meta WHERE key='enabled_sig'")
con.commit()
con.close()
check("unsigned enabled flag reads disabled",
      gw.public.cap_row("nodeA", "code.list") is None
      and gw.public.caps()["count"] == 0)
gw.public.set_enabled(True)
gw.public.add_cap("nodeA", "code.list", 1, rate_limit=5,
                  window_sec=60)
check("owner re-mark restores signed row",
      gw.public.cap_row("nodeA", "code.list") is not None)

# ---- switch replay: overlong refused, replay refused,
# log deletion does not revive in-process
check("overlong switch_id refused",
      raises(lambda: gw.public_pool_admin(
          True, "enable", confirm=True, switch_id="x" * 200),
          PermissionError))
gw.public_pool_admin(True, "enable", confirm=True,
                     switch_id="switch-replay-1")
check("switch replay refused",
      raises(lambda: gw.public_pool_admin(
          True, "enable", confirm=True,
          switch_id="switch-replay-1"), PermissionError))
con = sqlite3.connect(public)
con.execute("DELETE FROM public_call_log")
con.commit()
con.close()
check("switch replay refused after log deletion",
      raises(lambda: gw.public_pool_admin(
          True, "enable", confirm=True,
          switch_id="switch-replay-1"), PermissionError))

# ---- token field clamps (malformed records unusable, no crash)
bad_tokens = os.path.join(tmp, "bad_tokens.json")
plain = "tok-plain-123"
digest = hashlib.sha256(plain.encode()).hexdigest()
variants = [
    {"level": "3"}, {"level": True}, {"level": 3.0},
    {"level": 1, "owner": True}, {"level": 3, "owner": "yes"},
    {"level": 3, "label": "x" * 200},
    {"level": 3, "node_id": "nodeA"},
    {"level": 3, "node_id": "nodeA", "owner_id": "not-an-id"},
    {"level": 9},
]
all_bad = True
for v in variants:
    rec = {"token_hash": digest, "level": 3, "owner": False,
           "label": "t", "created": 1, "node_id": "",
           "owner_id": ""}
    rec.update(v)
    with open(bad_tokens, "w", encoding="utf-8") as f:
        json.dump({"tokens": [rec]}, f)
    if G.Tokens(bad_tokens).resolve_full(plain) is not None:
        all_bad = False
check("malformed token records all fail closed", all_bad)
check("overlong presented token refused",
      G.Tokens(bad_tokens).resolve_full("y" * 300) is None)

# ---- 14: legacy level-3 binding + overlong refusal
unbound = gw.tokens.generate(3, "unbound")
check("unbound level3 legacy write refused",
      raises(lambda: gw.write(3, "write", "t1", "body"),
             PermissionError))
bound_a = gw.tokens.generate(3, "bound-a", node_id="nodeA",
                             owner_id=owner_ident.id)
rec = gw.tokens.resolve_full(bound_a)
check("bound token carries node+owner",
      rec["node_id"] == "nodeA"
      and rec["owner_id"] == owner_ident.id)
check("bound write to own node ok",
      gw.write(3, "write", "bound note", "hello",
               token_node_id="nodeA",
               token_owner_id=owner_ident.id)["ok"])
check("bound token cross-node write refused",
      raises(lambda: gw.write(
          3, "write", "x", "y", node_id="nodeB",
          token_node_id="nodeA", token_owner_id=owner_ident.id),
          PermissionError))
check("bound delete only own node (same title survives)",
      gw.write(3, "delete", "shared note", None,
               token_node_id="nodeA",
               token_owner_id=owner_ident.id)["ok"]
      and "other node body" in open(store, encoding="utf-8").read())
check("overlong title refused not truncated",
      raises(lambda: gw.write(
          3, "write", "t" * 200, "y", token_node_id="nodeA",
          token_owner_id=owner_ident.id), ValueError))
check("overlong text refused not truncated",
      raises(lambda: gw.write(
          3, "write", "t", "y" * 600, token_node_id="nodeA",
          token_owner_id=owner_ident.id), ValueError))
check("tab/newline fields refused",
      raises(lambda: gw.write(
          3, "write", "a\tb", "y", token_node_id="nodeA",
          token_owner_id=owner_ident.id), ValueError))

# ---- 15: NativeHQ pinned identity + strict grammar
hq_ident = G.Identity.from_seed(bytes(range(64, 96)))
evil_ident = G.Identity.from_seed(bytes(range(96, 128)))
gw_ident = G.Identity.from_seed(bytes(range(128, 160)))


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
        rest += conn.recv(plen + 64 - len(rest))
    return head[5], head[6:63].decode(), rest[:plen].decode()


class FakeHQ:
    """Replies: register ok from hq_ident, then scripted replies
    (identity, mtype, payload) per request."""

    def __init__(self, script):
        self.script = list(script)
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            threading.Thread(target=self._conn, args=(conn,),
                             daemon=True).start()

    def _conn(self, conn):
        try:
            while True:
                mtype, _sender, _payload = read_frame(conn)
                if mtype == G.MSG_REGISTER:
                    conn.sendall(frame(hq_ident, G.MSG_RESULT,
                                       "ok registered"))
                    continue
                if not self.script:
                    return
                item = self.script.pop(0)
                if callable(item):
                    item = item(_payload)
                ident, rtype, payload = item
                conn.sendall(frame(ident, rtype, payload))
        except (ConnectionError, OSError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass


def native(script, hq_id=hq_ident.id):
    fake = FakeHQ(script)
    return G.NativeHQ("127.0.0.1:%d" % fake.port, gw_ident,
                      hq_id=hq_id)


hq = native([(hq_ident, G.MSG_RESULT, "ok reported evil")])
check("substring fake ok reported refused",
      raises(lambda: hq.write_entry("t", "x"), ConnectionError))
hq = native([(hq_ident, G.MSG_RESULT,
              "ok reported eid=0123456789abcdef +1 dedup=1 total=2")])
check("inconsistent added+dedup refused",
      raises(lambda: hq.write_entry("t", "x"), ConnectionError))
hq = native([(hq_ident, G.MSG_RESULT,
              "ok reported eid=0123456789abcdef +1 dedup=0 total=2")])
check("strict ok reported accepted",
      hq.write_entry("t", "x")[0] is True)
hq = native([(evil_ident, G.MSG_RESULT, "ok reported")])
check("reply from unpinned identity refused",
      raises(lambda: hq.write_entry("t", "x"), ConnectionError))
hq = native([(hq_ident, G.MSG_RESULT, "ok deleted 1 total=2 evil")])
check("substring fake ok deleted refused",
      raises(lambda: hq.delete_entry("t", None), ConnectionError))
hq = native([lambda req: (hq_ident, G.MSG_CAP_RESULT,
                           req.split("\n")[0]
                           + "\nsuccess\nlight=on")])
check("cap result bogus status refused",
      raises(lambda: hq.call_capability("nodeA", "light.sim",
                                        "on", 1),
             ConnectionError))

# ---- 16: WS per-message token recheck
reader = gw.tokens.generate(2, "ws-reader")
srv = G._Server(("127.0.0.1", 0), G.make_handler(gw))
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()


def ws_connect(token):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    key = base64.b64encode(os.urandom(16)).decode()
    sock.sendall(("GET /ws?token=%s HTTP/1.1\r\nHost: x\r\n"
                  "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                  "Sec-WebSocket-Key: %s\r\n"
                  "Sec-WebSocket-Version: 13\r\n\r\n"
                  % (token, key)).encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        resp += sock.recv(4096)
    return sock, resp.partition(b"\r\n\r\n")[2]


def ws_send(sock, text):
    payload = text.encode()
    mask = os.urandom(4)
    head = bytes([0x81, 0x80 | len(payload)])
    sock.sendall(head + mask + bytes(
        b ^ mask[i % 4] for i, b in enumerate(payload)))


def ws_recv(sock, buf=b""):
    def need(n, buf):
        while len(buf) < n:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("closed")
            buf += chunk
        return buf[:n], buf[n:]
    head, buf = need(2, buf)
    opcode, length = head[0] & 0x0F, head[1] & 0x7F
    if length == 126:
        raw, buf = need(2, buf)
        length = struct.unpack(">H", raw)[0]
    payload, buf = need(length, buf)
    return opcode, payload, buf


sock, buf = ws_connect(reader)
ws_send(sock, json.dumps({"op": "search", "q": "shared"}))
opcode, payload, buf = ws_recv(sock, buf)
check("WS search works before revoke", opcode == 1
      and b"error" not in payload[:20])
# revoke: rewrite tokens file without the reader record
with open(tokens_path, encoding="utf-8") as f:
    data = json.load(f)
digest = hashlib.sha256(reader.encode()).hexdigest()
data["tokens"] = [t for t in data["tokens"]
                  if t["token_hash"] != digest]
with open(tokens_path, "w", encoding="utf-8") as f:
    json.dump(data, f)
ws_send(sock, json.dumps({"op": "search", "q": "shared"}))
opcode, payload, buf = ws_recv(sock, buf)
check("WS revoked token refused mid-session",
      b"revoked" in payload)
sock.close()

# ---- 16: MCP per-request token recheck (subprocess)
mcp_token = gw.tokens.generate(2, "mcp-reader")
proc = subprocess.Popen(
    [sys.executable,
     os.path.join(os.path.dirname(os.path.abspath(__file__)),
                  "ipin_gateway.py"),
     "mcp", "--store", store, "--tokens", tokens_path,
     "--token", mcp_token],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True)


def mcp_send(obj):
    proc.stdin.write(json.dumps(obj) + "\n")
    proc.stdin.flush()
    if "id" not in obj:
        return None
    return json.loads(proc.stdout.readline())


mcp_send({"jsonrpc": "2.0", "id": 1, "method": "initialize",
          "params": {}})
mcp_send({"jsonrpc": "2.0", "method": "notifications/initialized"})
reply = mcp_send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": "ipin_search",
                             "arguments": {"q": "shared"}}})
check("MCP search works before revoke", "result" in reply)
with open(tokens_path, encoding="utf-8") as f:
    data = json.load(f)
digest = hashlib.sha256(mcp_token.encode()).hexdigest()
data["tokens"] = [t for t in data["tokens"]
                  if t["token_hash"] != digest]
with open(tokens_path, "w", encoding="utf-8") as f:
    json.dump(data, f)
reply = mcp_send({"jsonrpc": "2.0", "id": 3, "method": "tools/call",
                  "params": {"name": "ipin_search",
                             "arguments": {"q": "shared"}}})
check("MCP revoked token refused mid-session (-32001)",
      reply.get("error", {}).get("code") == -32001)
proc.stdin.close()
proc.wait(timeout=10)

print("RESULT %d/%d" % (ok, ok + fail))
sys.exit(1 if fail else 0)
