#!/usr/bin/env python3
"""Same-task comparison, loopback, 2026-12-26. PARTIAL.
Task T: from zero, make one old-device-class endpoint's data item
AI-queryable under owner permission; query returns the marker.
Routes measured locally: IPIN native, manual HTTP+token (no IPIN),
MQTT broker+pub+hand-written subscriber, hand-rolled minimal MCP
stdio server for one device. Home Assistant: not installed here,
step enumeration only, labelled not measured.
"""
import json, os, socket, statistics, subprocess, sys, tempfile, time, urllib.request

ROOT = os.path.expanduser("~/workspace/device-server")
IPIN = os.path.join(ROOT, "shell/linux/ipin")
BRIDGES = os.path.join(ROOT, "shell/bridges/ipin_bridges.py")
MARK = "comparemarker20261226"

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

def run(cmd, env=None, timeout=20):
    r = subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=timeout)
    return r.returncode, (r.stdout + r.stderr).strip()

# ---------- Route 1: IPIN native ----------
def ipin_once():
    tmp = tempfile.mkdtemp(prefix="cmp-ipin-"); procs = []; steps = 0
    t0 = time.time()
    try:
        hq, node, share = tmp+"/hq", tmp+"/node", tmp+"/share"
        os.makedirs(share)
        open(share+"/note.txt", "w").write(MARK + " tablet note")
        env = lambda h: dict(os.environ, IPIN_HOME=h)
        steps += 1; rc, out = run([IPIN, "init", "cmp-hq"], env(hq)); assert rc == 0, out
        steps += 1; rc, out = run([IPIN, "init", "cmp-tablet"], env(node)); assert rc == 0, out
        rc, node_id = run([IPIN, "id"], env(node)); node_id = node_id.split()[-1]
        port = free_port(); addr = "127.0.0.1:%d" % port
        steps += 1
        procs.append(subprocess.Popen([IPIN, "hq", str(port), "--role", "mid"],
                     env=env(hq), stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.5)
        steps += 1; rc, out = run([IPIN, "node", addr, share, "--once"], env(node))
        assert "pending" in out, out          # unapproved: level-1 only
        steps += 1; rc, out = run([IPIN, "join", addr, "node", "mid", "--id", "join-compare-0001"], env(node))
        steps += 1; rc, out = run([IPIN, "approve", addr, "join-compare-0001", node_id,
                                   "node", "mid", "approve", "--yes"], env(hq))
        assert rc == 0, out
        steps += 1; rc, out = run([IPIN, "node", addr, share, "--once"], env(node))
        steps += 1; rc, out = run([IPIN, "search", addr, MARK], env(hq))
        ok = MARK in out
        return ok, steps, time.time() - t0, out.splitlines()[-1] if out else ""
    finally:
        for p in procs: p.kill()

# ---------- Route 2: manual HTTP+token, no IPIN ----------
HTTP_SERVER = '''
import http.server, sys
TOKEN = "owner-secret"
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        if self.headers.get("Authorization") != "Bearer " + TOKEN:
            self.send_response(401); self.end_headers(); return
        body = open(sys.argv[2], "rb").read()
        self.send_response(200); self.send_header("Content-Length", str(len(body)))
        self.end_headers(); self.wfile.write(body)
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", int(sys.argv[1])), H).serve_forever()
'''
def http_once():
    tmp = tempfile.mkdtemp(prefix="cmp-http-"); steps = 0; t0 = time.time()
    data = tmp + "/note.txt"; open(data, "w").write(MARK + " tablet note")
    srv = tmp + "/server.py"; open(srv, "w").write(HTTP_SERVER)
    steps += 1  # write server code (LOC counted separately)
    port = free_port()
    p = subprocess.Popen([sys.executable, srv, str(port), data],
                         stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.4); steps += 1  # start server, choose port+token
        req = urllib.request.Request("http://127.0.0.1:%d/" % port,
              headers={"Authorization": "Bearer owner-secret"})
        steps += 1  # query with token (custom client code / header)
        body = urllib.request.urlopen(req, timeout=5).read().decode()
        return MARK in body, steps, time.time() - t0, body.strip()
    finally:
        p.kill()

# ---------- Route 3: MQTT broker+pub+hand-written subscriber ----------
MQTT_SUB = '''
import socket, sys
def enc(n):
    out = b""
    while True:
        d = n % 128; n //= 128
        out += bytes([d | (0x80 if n else 0)])
        if not n: return out
def pkt(t, body): return bytes([t]) + enc(len(body)) + body
def s(x): b = x.encode(); return len(b).to_bytes(2, "big") + b
sk = socket.create_connection(("127.0.0.1", int(sys.argv[1])))
sk.sendall(pkt(0x10, s("MQTT") + bytes([4, 2, 0, 60]) + s("cmp-sub")))
assert sk.recv(4)[0] == 0x20
sk.sendall(pkt(0x82, b"\\x00\\x01" + s("device/tablet/note") + b"\\x01"))
buf = b""
while b"comparemarker20261226" not in buf:
    chunk = sk.recv(4096)
    if not chunk: break
    buf += chunk
print(buf.decode("utf-8", "replace"))
'''
def mqtt_once():
    tmp = tempfile.mkdtemp(prefix="cmp-mqtt-"); steps = 0; t0 = time.time()
    sub = tmp + "/sub.py"; open(sub, "w").write(MQTT_SUB)
    steps += 1  # write subscriber code (no query API in MQTT itself)
    port = free_port()
    broker = subprocess.Popen([sys.executable, BRIDGES, "mqtt-broker",
              "--port", str(port), "--run-seconds", "15"],
              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.6); steps += 1  # start+configure broker
        subp = subprocess.Popen([sys.executable, sub, str(port)],
               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(0.4)
        steps += 1  # publish from device with topic+payload convention
        rc, out = run([sys.executable, BRIDGES, "mqtt-pub", "--broker",
                       "127.0.0.1:%d" % port, "--device", "tablet",
                       "--text", MARK + " tablet note"], timeout=10)
        # NOTE bundled pub uses topic ipin/report/<device>; subscriber above
        # listens device/tablet/note -> mismatch is itself the convention cost.
        try:
            out_sub, _ = subp.communicate(timeout=3)
        except subprocess.TimeoutExpired:
            subp.kill(); out_sub, _ = subp.communicate()
        return MARK in out_sub, steps, time.time() - t0, \
            "pub rc=%d topic-convention mismatch demo" % rc
    finally:
        broker.kill()

def mqtt_once_matched():
    """Same, subscriber topic aligned to ipin/report/tablet."""
    tmp = tempfile.mkdtemp(prefix="cmp-mqtt2-"); steps = 0; t0 = time.time()
    sub = tmp + "/sub.py"
    open(sub, "w").write(MQTT_SUB.replace("device/tablet/note", "ipin/report/tablet"))
    steps += 1
    port = free_port()
    broker = subprocess.Popen([sys.executable, BRIDGES, "mqtt-broker",
              "--port", str(port), "--run-seconds", "15"],
              stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.6); steps += 1
        subp = subprocess.Popen([sys.executable, sub, str(port)],
               stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        time.sleep(0.4); steps += 1
        rc, out = run([sys.executable, BRIDGES, "mqtt-pub", "--broker",
                       "127.0.0.1:%d" % port, "--device", "tablet",
                       "--text", MARK + " tablet note"], timeout=10)
        try:
            out_sub, _ = subp.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            subp.kill(); out_sub, _ = subp.communicate()
        return MARK in out_sub, steps, time.time() - t0, "matched topic"
    finally:
        broker.kill()

# ---------- Route 4: hand-rolled minimal MCP stdio, one device ----------
MCP_SERVER = '''
import json, sys
DATA = {"tablet-note": "comparemarker20261226 tablet note"}
for line in sys.stdin:
    req = json.loads(line); mid = req.get("id")
    if mid is None: continue
    m = req.get("method")
    if m == "initialize":
        res = {"protocolVersion": "2025-11-25", "capabilities": {},
               "serverInfo": {"name": "tablet-mcp", "version": "0.1"}}
    elif m == "tools/list":
        res = {"tools": [{"name": "tablet_note", "description": "read tablet note",
                "inputSchema": {"type": "object", "properties": {}}}]}
    elif m == "tools/call":
        res = {"content": [{"type": "text", "text": DATA["tablet-note"]}]}
    else:
        res = {}
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": mid, "result": res}) + "\\n")
    sys.stdout.flush()
'''
def mcp_once():
    tmp = tempfile.mkdtemp(prefix="cmp-mcp-"); steps = 0; t0 = time.time()
    srv = tmp + "/tablet_mcp.py"; open(srv, "w").write(MCP_SERVER)
    steps += 1  # write per-device MCP server code
    steps += 1  # register server in AI client config (command+args)
    p = subprocess.Popen([sys.executable, srv], stdin=subprocess.PIPE,
                         stdout=subprocess.PIPE, text=True)
    try:
        def call(i, method, params=None):
            p.stdin.write(json.dumps({"jsonrpc": "2.0", "id": i,
                "method": method, "params": params or {}}) + "\n"); p.stdin.flush()
            return json.loads(p.stdout.readline())
        steps += 1  # initialize handshake
        call(1, "initialize")
        steps += 1  # tools/list discovery
        call(2, "tools/list")
        steps += 1  # tools/call query
        r = call(3, "tools/call", {"name": "tablet_note", "arguments": {}})
        txt = r["result"]["content"][0]["text"]
        return MARK in txt, steps, time.time() - t0, txt
    finally:
        p.kill()

def bench(name, fn, n=5):
    oks, steps, times = [], None, []
    for _ in range(n):
        ok, steps, dt, note = fn(); oks.append(ok); times.append(dt)
    print("%-28s ok=%d/%d steps=%d median=%.2fs times=%s" %
          (name, sum(oks), n, steps, statistics.median(times),
           ["%.2f" % t for t in times]))
    return sum(oks), steps, statistics.median(times)

print("task: one device data item AI-queryable under owner permission, loopback")
print("date: 2026-12-26 Asia/Shanghai; n=5 per route; PARTIAL")
bench("IPIN native", ipin_once)
bench("manual HTTP+token", http_once)
bench("MQTT matched-topic", mqtt_once_matched)
ok, st, dt, note = mqtt_once()
print("%-28s ok=%s steps=%d time=%.2fs (%s)" % ("MQTT topic-mismatch", ok, st, dt, note))
bench("MCP one-device hand-rolled", mcp_once)
print("custom LOC: http-server=%d mqtt-subscriber=%d mcp-server=%d ipin=0" % (
    len([l for l in HTTP_SERVER.splitlines() if l.strip()]),
    len([l for l in MQTT_SUB.splitlines() if l.strip()]),
    len([l for l in MCP_SERVER.splitlines() if l.strip()])))
print("Home Assistant: NOT installed on this machine, not measured; "
      "documented route needs HA install+account+integration/device "
      "support check; old tablet without integration cannot enroll.")
