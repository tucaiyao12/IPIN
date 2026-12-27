#!/usr/bin/env python3
"""End-to-end test for ipin_gateway.py against a real native HQ + node.

Proves the three forms in parallel on the same data:
  native signed frames (shell/linux/ipin hq/node/search)
  HTTP API + Token, MCP stdio, WebSocket, HTTPS (openssl self-signed)
Result is PARTIAL by design: see UNVERIFIED at the end. No third-party deps.
"""
import base64
import hashlib
import json
import os
import socket
import ssl
import stat
import struct
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
IPIN = os.path.join(HERE, "..", "linux", "ipin")
GW = os.path.join(HERE, "ipin_gateway.py")
KEYWORD = "gatewayprobe"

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
    r = subprocess.run(cmd, capture_output=True, text=True,
                       env=env, timeout=timeout)
    return r


def http(port, path, token=None, method="GET", body=None, tls=False):
    url = "%s://127.0.0.1:%d%s" % ("https" if tls else "http", port, path)
    data = json.dumps(body).encode() if body is not None else None
    req = urllib.request.Request(url, data=data, method=method)
    if token:
        req.add_header("Authorization", "Bearer " + token)
    if data:
        req.add_header("Content-Type", "application/json")
    ctx = ssl._create_unverified_context() if tls else None
    try:
        with urllib.request.urlopen(req, timeout=5, context=ctx) as resp:
            return resp.status, json.loads(resp.read().decode())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read().decode() or "{}")


def wait_http(port, tls=False, seconds=10):
    end = time.time() + seconds
    while time.time() < end:
        try:
            code, _ = http(port, "/health", tls=tls)
            if code == 200:
                return True
        except Exception:
            time.sleep(0.1)
    return False


# ------------------------------------------------------------ WS test client
def ws_connect(port, token=None, tls=False):
    sock = socket.create_connection(("127.0.0.1", port), timeout=5)
    if tls:
        sock = ssl._create_unverified_context().wrap_socket(
            sock, server_hostname="127.0.0.1")
    key = base64.b64encode(os.urandom(16)).decode()
    path = "/ws" + ("?token=" + token if token else "")
    sock.sendall(("GET %s HTTP/1.1\r\nHost: 127.0.0.1:%d\r\n"
                  "Upgrade: websocket\r\nConnection: Upgrade\r\n"
                  "Sec-WebSocket-Key: %s\r\nSec-WebSocket-Version: 13\r\n\r\n"
                  % (path, port, key)).encode())
    resp = b""
    while b"\r\n\r\n" not in resp:
        chunk = sock.recv(4096)
        if not chunk:
            break
        resp += chunk
    head, _, rest = resp.partition(b"\r\n\r\n")
    expect = base64.b64encode(hashlib.sha1(
        (key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").encode()).digest()).decode()
    ok = b"101" in head.split(b"\r\n")[0] and expect.encode() in head
    return sock, ok, rest


def ws_send(sock, text, opcode=0x1):
    payload = text.encode() if isinstance(text, str) else text
    mask = os.urandom(4)
    head = bytes([0x80 | opcode])
    if len(payload) < 126:
        head += bytes([0x80 | len(payload)])
    elif len(payload) < 65536:
        head += bytes([0x80 | 126]) + struct.pack(">H", len(payload))
    else:
        head += bytes([0x80 | 127]) + struct.pack(">Q", len(payload))
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(head + mask + masked)


def ws_recv(sock, buf=b""):
    def need(n, buf):
        while len(buf) < n:
            chunk = sock.recv(4096)
            if not chunk:
                raise ConnectionError("ws closed")
            buf += chunk
        return buf[:n], buf[n:]
    head, buf = need(2, buf)
    opcode, length = head[0] & 0x0F, head[1] & 0x7F
    if length == 126:
        raw, buf = need(2, buf)
        length = struct.unpack(">H", raw)[0]
    elif length == 127:
        raw, buf = need(8, buf)
        length = struct.unpack(">Q", raw)[0]
    payload, buf = need(length, buf)
    return opcode, payload, buf


# ----------------------------------------------------------------- MCP client
def mcp_session(store, tokens, token, calls):
    cmd = [sys.executable, GW, "mcp", "--store", store, "--tokens", tokens]
    if token:
        cmd += ["--token", token]
    lines = [json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                         "params": {"protocolVersion": "2024-11-05",
                                    "capabilities": {},
                                    "clientInfo": {"name": "test",
                                                   "version": "0"}}}),
             json.dumps({"jsonrpc": "2.0",
                         "method": "notifications/initialized"}),
             json.dumps({"jsonrpc": "2.0", "id": 2, "method": "tools/list"})]
    for i, (name, args) in enumerate(calls):
        lines.append(json.dumps({
            "jsonrpc": "2.0", "id": 10 + i, "method": "tools/call",
            "params": {"name": name, "arguments": args}}))
    r = subprocess.run(cmd, input="\n".join(lines) + "\n",
                       capture_output=True, text=True, timeout=15)
    replies = {}
    for line in r.stdout.splitlines():
        if line.strip():
            msg = json.loads(line)
            replies[msg["id"]] = msg
    return replies


def mcp_result(replies, idx):
    msg = replies.get(10 + idx, {})
    result = msg.get("result", {})
    return result.get("structuredContent"), result.get("isError")


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-gw-test-")
    hq_home, node_home, share = (os.path.join(tmp, d)
                                 for d in ("hq", "node", "share"))
    for d in (hq_home, node_home, share):
        os.makedirs(d)
    store = os.path.join(hq_home, "store.txt")
    tokens = os.path.join(tmp, "tokens.json")
    hq_port, gw_port, tls_port = free_port(), free_port(), free_port()
    procs = []
    print("tmp=%s hq_port=%d gw_port=%d tls_port=%d"
          % (tmp, hq_port, gw_port, tls_port))
    try:
        # ---- native form: HQ + node report + native QUERY search
        with open(os.path.join(share, "note.txt"), "w") as f:
            f.write("%s alpha bravo native node content\n" % KEYWORD)
        env_hq = dict(os.environ, IPIN_HOME=hq_home)
        env_node = dict(os.environ, IPIN_HOME=node_home)
        print(run([IPIN, "init", "hqtest"], env_hq).stdout.strip())
        print(run([IPIN, "init", "nodetest"], env_node).stdout.strip())
        # layered approval: pre-approve the test node for node->mid
        node_id = run([IPIN, "id"], env_node).stdout.split()[-1]
        env_hq["IPIN_JOIN_APPROVED_IDS"] = node_id
        hq_log = open(os.path.join(tmp, "hq.log"), "w")
        procs.append(subprocess.Popen(
            [IPIN, "hq", str(hq_port), "--role", "mid"],
                                      env=env_hq, stdout=hq_log,
                                      stderr=subprocess.STDOUT))
        time.sleep(0.5)
        r = run([IPIN, "node", "127.0.0.1:%d" % hq_port, share, "--once"],
                env_node)
        print("node:", r.stdout.strip().replace("\n", " | "))
        check("native node register+report", "ok reported" in r.stdout)
        r = run([IPIN, "search", "127.0.0.1:%d" % hq_port, KEYWORD], env_node)
        print("native search:", r.stdout.strip().replace("\n", " | "))
        check("native QUERY finds reported entry",
              KEYWORD in r.stdout and "hits=" in r.stdout
              and not r.stdout.startswith("hits=0"))
        with open(store) as f:
            store_text = f.read()
        print("store.txt lines=%d bytes=%d"
              % (len(store_text.splitlines()), len(store_text)))
        check("HQ wrote store.txt with node+entry",
              "\nnodetest\t" not in store_text and "nodetest" in store_text
              and KEYWORD in store_text)

        # ---- tokens
        tok = {}
        # Legacy level-3 write tokens must be bound node+owner
        # (audit item 14); writer/owner bind to gateway/node_id.
        bind = ["--node-id", "gateway", "--owner-id", node_id]
        for level, label, extra in ((1, "guest", []), (2, "reader", []),
                                    (3, "writer", bind),
                                    (3, "owner", ["--owner"] + bind)):
            r = run([sys.executable, GW, "gen-token", "--level", str(level),
                     "--label", label, "--tokens", tokens] + extra)
            tok[label] = r.stdout.strip()
            check("gen-token %s level=%d" % (label, level),
                  r.returncode == 0 and tok[label].startswith("ipin_"),
                  r.stderr.strip())
        mode = stat.S_IMODE(os.stat(tokens).st_mode)
        check("tokens.json mode 0600", mode == 0o600, oct(mode))
        with open(tokens) as f:
            check("tokens.json stores hashes only",
                  all(t not in f.read() for t in tok.values()))

        # ---- HTTP gateway
        gw_log = open(os.path.join(tmp, "gw.log"), "w")
        procs.append(subprocess.Popen(
            [sys.executable, GW, "serve", "--host", "127.0.0.1",
             "--port", str(gw_port), "--store", store, "--tokens", tokens],
            stdout=gw_log, stderr=subprocess.STDOUT))
        check("gateway http up", wait_http(gw_port))

        code, body = http(gw_port, "/health")
        check("HTTP no-token health is level1 presence only",
              code == 200 and body.get("level") == 1
              and "nodes" not in body and "entries" not in body,
              json.dumps(body))
        code, body = http(gw_port, "/devices")
        devs = body.get("devices", [])
        check("HTTP no-token devices online-flags only (no private L2)",
              code == 200 and devs
              and all(set(d) == {"online"} for d in devs),
              json.dumps(body)[:200])
        code, body = http(gw_port, "/search?q=" + KEYWORD)
        check("HTTP no-token private search refused 403",
              code == 403, json.dumps(body)[:200])
        code, body = http(gw_port,
                          "/search?q=%s&token=%s" % (KEYWORD, tok["reader"]))
        check("HTTP query-string token refused 401 (WS only)",
              code == 401, json.dumps(body)[:200])
        code, body = http(gw_port, "/health", tok["reader"])
        check("health leaks no path/address",
              code == 200 and not ({"store", "hq", "gateway_id"}
                                   & set(body))
              and body.get("tfidf_index") in (True, False)
              and tmp not in json.dumps(body), json.dumps(body)[:300])
        code, body = http(gw_port, "/entries", method="POST",
                          body={"action": "write", "title": "x", "text": "y"})
        check("HTTP no-token write refused 403", code == 403, str(code))

        code, body = http(gw_port, "/health", tok["guest"])
        check("HTTP level1 health presence only",
              code == 200 and body.get("level") == 1 and "nodes" not in body,
              json.dumps(body))
        code, body = http(gw_port, "/devices", tok["guest"])
        devs = body.get("devices", [])
        check("HTTP level1 devices online-flags only, no content",
              code == 200 and devs and all(set(d) == {"online"} for d in devs),
              json.dumps(body))
        code, _ = http(gw_port, "/search?q=" + KEYWORD, tok["guest"])
        check("HTTP level1 search refused 403", code == 403, str(code))
        code, _ = http(gw_port, "/entries", tok["guest"], "POST",
                       {"action": "write", "title": "x", "text": "y"})
        check("HTTP level1 write refused 403", code == 403, str(code))

        code, body = http(gw_port, "/search?q=" + KEYWORD, tok["reader"])
        check("HTTP level2 search ok", code == 200 and body.get("count", 0) >= 1)
        for action in ("write", "delete"):
            code, _ = http(gw_port, "/entries", tok["reader"], "POST",
                           {"action": action, "title": "note.txt", "text": "y"})
            check("HTTP level2 %s refused 403" % action, code == 403, str(code))

        code, body = http(gw_port, "/entries", tok["writer"], "POST",
                          {"action": "write", "title": "gwentry",
                           "text": "written via gateway uniqueword"})
        check("HTTP level3 write ok", code == 200 and body.get("added") is True,
              json.dumps(body))
        code, body = http(gw_port, "/entries", tok["writer"], "POST",
                          {"action": "write", "title": "gwentry",
                           "text": "written via gateway uniqueword"})
        check("HTTP level3 duplicate write deduped",
              code == 200 and body.get("added") is False, json.dumps(body))
        code, body = http(gw_port, "/search?q=uniqueword", tok["reader"])
        check("HTTP gateway-written entry searchable",
              code == 200 and body.get("count") == 1, json.dumps(body)[:200])
        code, body = http(gw_port, "/entries", tok["writer"], "POST",
                          {"action": "delete", "title": "gwentry",
                           "text": "written via gateway uniqueword"})
        check("HTTP level3 delete ok",
              code == 200 and body.get("removed") == 1, json.dumps(body))
        code, body = http(gw_port, "/search?q=uniqueword", tok["reader"])
        check("HTTP deleted entry gone", code == 200 and body.get("count") == 0)

        code, body = http(gw_port, "/health", tok["owner"])
        check("HTTP owner token highest (level3+owner)",
              code == 200 and body.get("level") == 3
              and body.get("owner") is True, json.dumps(body))
        code, body = http(gw_port, "/entries", tok["owner"], "POST",
                          {"action": "write", "title": "ownerentry",
                           "text": "owner write"})
        check("HTTP owner write ok", code == 200 and body.get("added") is True)
        http(gw_port, "/entries", tok["owner"], "POST",
             {"action": "delete", "title": "ownerentry", "text": "owner write"})
        code, _ = http(gw_port, "/health", "ipin_bogus-token")
        check("HTTP invalid token 401 (not downgraded)", code == 401, str(code))
        code, _ = http(gw_port, "/nope", tok["reader"])
        check("HTTP unknown path 404", code == 404, str(code))

        # ---- MCP stdio
        replies = mcp_session(store, tokens, tok["guest"], [
            ("ipin_devices", {}), ("ipin_search", {"q": KEYWORD}),
            ("ipin_write", {"title": "m", "text": "m"})])
        check("MCP initialize+tools/list",
              replies.get(1, {}).get("result", {}).get("serverInfo", {})
              .get("name") == "ipin-gateway"
              and [t["name"] for t in
                   replies.get(2, {}).get("result", {}).get("tools", [])]
              == ["ipin_devices", "ipin_search", "ipin_public_search",
                   "ipin_capabilities", "ipin_call", "ipin_public_capabilities",
                   "ipin_public_call", "ipin_write"])
        result, is_err = mcp_result(replies, 0)
        check("MCP level1 devices online-only",
              not is_err and result["devices"]
              and all(set(d) == {"online"} for d in result["devices"]),
              json.dumps(result))
        _, is_err = mcp_result(replies, 1)
        check("MCP level1 search refused", is_err is True)
        _, is_err = mcp_result(replies, 2)
        check("MCP level1 write refused", is_err is True)

        replies = mcp_session(store, tokens, tok["reader"], [
            ("ipin_search", {"q": KEYWORD}),
            ("ipin_write", {"title": "m", "text": "m"})])
        result, is_err = mcp_result(replies, 0)
        check("MCP level2 search finds native entry",
              not is_err and result.get("count", 0) >= 1, json.dumps(result)[:160])
        _, is_err = mcp_result(replies, 1)
        check("MCP level2 write refused", is_err is True)

        replies = mcp_session(store, tokens, tok["writer"], [
            ("ipin_write", {"action": "write", "title": "mcpentry",
                            "text": "written via mcp"}),
            ("ipin_search", {"q": "mcpentry"})])
        result, is_err = mcp_result(replies, 0)
        check("MCP level3 write ok",
              not is_err and result.get("added") is True, json.dumps(result))
        result, is_err = mcp_result(replies, 1)
        check("MCP level3 search finds own write",
              not is_err and result.get("count") == 1)
        replies = mcp_session(store, tokens, None,
                              [("ipin_search", {"q": KEYWORD})])
        result, is_err = mcp_result(replies, 0)
        check("MCP no-token is level1, private search refused",
              is_err is True)
        http(gw_port, "/entries", tok["writer"], "POST",
             {"action": "delete", "title": "mcpentry",
              "text": "written via mcp"})

        # ---- WebSocket on same port
        sock, ok, buf = ws_connect(gw_port, tok["reader"])
        check("WS handshake 101 + accept key", ok)
        ws_send(sock, json.dumps({"op": "search", "q": KEYWORD}))
        opcode, payload, buf = ws_recv(sock, buf)
        body = json.loads(payload.decode())
        check("WS level2 search reply",
              opcode == 0x1 and body.get("count", 0) >= 1,
              payload.decode()[:160])
        ws_send(sock, KEYWORD)  # plain text = query
        opcode, payload, buf = ws_recv(sock, buf)
        check("WS plain-text query reply",
              json.loads(payload.decode()).get("count", 0) >= 1)
        ws_send(sock, "pingdata", opcode=0x9)
        opcode, payload, buf = ws_recv(sock, buf)
        check("WS ping->pong", opcode == 0xA and payload == b"pingdata")
        ws_send(sock, b"", opcode=0x8)
        sock.close()

        sock, ok, buf = ws_connect(gw_port, tok["guest"])
        ws_send(sock, json.dumps({"op": "search", "q": KEYWORD}))
        opcode, payload, buf = ws_recv(sock, buf)
        check("WS level1 search refused",
              ok and "error" in json.loads(payload.decode()),
              payload.decode()[:160])
        ws_send(sock, json.dumps({"op": "devices"}))
        opcode, payload, buf = ws_recv(sock, buf)
        body = json.loads(payload.decode())
        check("WS level1 devices online-only",
              body.get("devices")
              and all(set(d) == {"online"} for d in body["devices"]))
        sock.close()

        # ---- HTTPS with openssl self-signed cert (+ WSS on same port)
        cert, key = os.path.join(tmp, "cert.pem"), os.path.join(tmp, "key.pem")
        r = run(["openssl", "req", "-x509", "-newkey", "rsa:2048",
                 "-keyout", key, "-out", cert, "-days", "1", "-nodes",
                 "-subj", "/CN=127.0.0.1"])
        check("openssl self-signed cert generated", r.returncode == 0,
              r.stderr.strip().splitlines()[-1] if r.stderr.strip() else "")
        tls_log = open(os.path.join(tmp, "gw-tls.log"), "w")
        procs.append(subprocess.Popen(
            [sys.executable, GW, "serve", "--host", "127.0.0.1",
             "--port", str(tls_port), "--store", store, "--tokens", tokens,
             "--tls", cert, key],
            stdout=tls_log, stderr=subprocess.STDOUT))
        check("gateway https up", wait_http(tls_port, tls=True))
        code, body = http(tls_port, "/search?q=" + KEYWORD, tok["reader"],
                          tls=True)
        check("HTTPS level2 search finds native entry",
              code == 200 and body.get("count", 0) >= 1,
              json.dumps(body)[:160])
        code, _ = http(tls_port, "/search?q=" + KEYWORD, tok["guest"], tls=True)
        check("HTTPS level1 search refused 403", code == 403, str(code))
        sock, ok, buf = ws_connect(tls_port, tok["reader"], tls=True)
        ws_send(sock, json.dumps({"op": "search", "q": KEYWORD}))
        opcode, payload, buf = ws_recv(sock, buf)
        check("WSS search reply on https port",
              ok and json.loads(payload.decode()).get("count", 0) >= 1)
        sock.close()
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
    print("PARTIAL - this run is legacy store-file mode (no --hq); "
          "native-frame writes/concurrency/ranker/MCP-SDK covered by "
          "test_gateway2.py + test_mcp_client.py. UNVERIFIED: public "
          "443/real CA cert, browser WS client, token revocation/"
          "rotation, IPv6, owner powers beyond level3+flag")
    return 0 if ok_count == len(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
