#!/usr/bin/env python3
"""Local test for the IPIN ecosystem pack (loopback only, temp dirs).

Covers: AI config generation + MCP spawn-from-config, compat self-check
+ opt-in report upload to a local sink, dev examples (python/node/curl/
mcp), public-pool demo. Node/curl examples are skipped (reported) if
the runtime is absent. PARTIAL: specific AI hosts not tested.
"""
import json, os, shutil, subprocess, sys, tempfile, threading
from http.server import BaseHTTPRequestHandler, HTTPServer

HERE = os.path.dirname(os.path.abspath(__file__))
GW = os.path.normpath(os.path.join(HERE, "..", "gateway"))
sys.path.insert(0, GW)
import ipin_gateway as G  # noqa: E402

ok = fail = skip = 0
def check(name, cond):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name)
    ok, fail = ok + bool(cond), fail + (not cond)

tmp = tempfile.mkdtemp(prefix="ipin-ecosystem-")
store = os.path.join(tmp, "store.txt")
tokens = os.path.join(tmp, "tokens.json")
with open(store, "w", encoding="utf-8") as f:
    f.write("N\teco-pc\tipin1ecodevice\t127.0.0.1\tserver\t9999999999\n")
    f.write("E\tipin1ecodevice\teco note\tecosystem-marker shared\n")
    f.write("E\tipin1ecodevice\tprivate diary\tsecret shared diary\n")

gw = G.Gateway(store, tokens, public_path=os.path.join(tmp, "public.db"),
               ranker="rule")
nodes, entries = G.Store(store).load()
gw.public.copy_entries([e for e in entries if e["title"] == "eco note"],
                       {n["id"]: n["name"] for n in nodes})
gw.public.set_enabled(True)
srv = G._Server(("127.0.0.1", 0), G.make_handler(gw))
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % srv.server_address[1]
env = dict(os.environ, IPIN_BASE=base)

def run(cmd, **kw):
    return subprocess.run(cmd, capture_output=True, text=True,
                          timeout=60, env=env, **kw)

# 1 AI one-click: generate configs, spawn MCP from generated config
out = os.path.join(tmp, "ai")
r = run([sys.executable, os.path.join(HERE, "ai", "ai_connect.py"),
         "--store", store, "--tokens", tokens, "--out", out,
         "--http-base", base, "--check", "ecosystem-marker"])
check("ai_connect generates configs + MCP check hits",
      r.returncode == 0 and "ipin_search" in r.stdout
      and "check search count: 1" in r.stdout)
for name in ("claude-desktop.json", "claude-code.mcp.json",
             "cursor.mcp.json", "generic-mcp.json", "http-api.txt"):
    p = os.path.join(out, name)
    check("ai config %s exists mode 0600" % name,
          os.path.isfile(p) and (os.stat(p).st_mode & 0o777) == 0o600)
cfg = json.load(open(os.path.join(out, "generic-mcp.json")))
check("ai config shape mcpServers.ipin stdio",
      cfg["mcpServers"]["ipin"]["args"][1] == "mcp")

# 2 compat self-check + opt-in upload to local sink only
received = []
class Sink(BaseHTTPRequestHandler):
    def do_POST(self):
        received.append(json.loads(self.rfile.read(
            int(self.headers["Content-Length"]))))
        self.send_response(200); self.end_headers()
    def log_message(self, *a):
        pass
sink = HTTPServer(("127.0.0.1", 0), Sink)
threading.Thread(target=sink.serve_forever, daemon=True).start()
r = run([sys.executable, os.path.join(HERE, "compat", "ipin_compat.py"),
         "--gateway", base, "--data-dir", tmp])
rep = json.loads(r.stdout)
by_name = {c["name"]: c["ok"] for c in rep["checks"]}
# loopback-udp may honestly fail in sandboxed VMs (observed 2026-12-26:
# UDP sendto Operation not permitted); the tool must report, not hide it.
check("compat self-check reports truthfully with gateway",
      by_name.get("gateway-health") and by_name.get("public-pool")
      and by_name.get("loopback-tcp")
      and rep["passed"] >= rep["total"] - 1
      and "not uploaded" in r.stderr and not received)
check("compat report carries no hostname/content",
      "ecosystem-marker" not in r.stdout and "secret" not in r.stdout)
r = run([sys.executable, os.path.join(HERE, "compat", "ipin_compat.py"),
         "--gateway", base, "--data-dir", tmp,
         "--report-url", "http://127.0.0.1:%d/report" % sink.server_address[1]])
check("compat opt-in upload reaches local sink",
      len(received) == 1
      and received[0]["schema"] == "ipin-compat/1")
sink.shutdown()

# 3 dev examples against the live local gateway
r = run([sys.executable, os.path.join(HERE, "dev", "examples", "http_python.py"),
         "ecosystem-marker"])
check("dev http_python example", r.returncode == 0
      and "ecosystem-marker" in r.stdout and "secret" not in r.stdout.split("public")[1])
r = run([sys.executable, os.path.join(HERE, "dev", "examples", "mcp_python.py"),
         "--store", store, "--tokens", tokens, "ecosystem-marker"])
check("dev mcp_python example", r.returncode == 0
      and "ipin_public_search" in r.stdout and "ecosystem-marker" in r.stdout)
if shutil.which("node"):
    r = run(["node", os.path.join(HERE, "dev", "examples", "http_node.mjs"),
             "ecosystem-marker"])
    check("dev http_node example", r.returncode == 0
          and "ecosystem-marker" in r.stdout)
else:
    skip += 1; print("SKIP dev http_node example (node absent)")
if shutil.which("curl"):
    r = run(["sh", os.path.join(HERE, "dev", "examples", "curl.sh"),
             "ecosystem-marker"])
    check("dev curl example", r.returncode == 0
          and "ecosystem-marker" in r.stdout)
else:
    skip += 1; print("SKIP dev curl example (curl absent)")

# 4 public-pool demo (own temp stack)
r = run([sys.executable, os.path.join(HERE, "public-pool", "public_pool_demo.py")])
check("public-pool demo 9/9", r.returncode == 0 and "9/9" in r.stdout)

srv.shutdown()
print("ecosystem: %d ok, %d fail, %d skip" % (ok, fail, skip))
raise SystemExit(1 if fail else 0)
