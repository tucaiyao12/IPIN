#!/usr/bin/env python3
"""R5 mid-severity regressions, C slice (gateway/collect, 2026-12-27).

G1 anchor-serve: connection cap + socket timeout (slow drip)
G2 HTTP anchor reply signature verified
G3 file anchor: lock failure raises (no silent unlocked advance)
G5 status not cached stale with a stat-less (HTTP) anchor
G6 public-call anchor wait capped (slow anchor does not stall)
G7 /collect/stats rate-limited
G8 MCP notification (no id) never executed as a request
Run: python3 shell/gateway/test_r5_mids.py
"""
import io
import json
import os
import socket
import sys
import tempfile
import threading
import time
import urllib.request
import urllib.error

os.environ["IPIN_ANCHOR_PUBLIC_TIMEOUT_MS"] = "200"
os.environ["IPIN_ANCHOR_MAX_CONNS"] = "2"
os.environ["IPIN_ANCHOR_HTTP_TIMEOUT_S"] = "1"
os.environ["IPIN_COLLECT_STATS_RATE"] = "2"

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ipin_gateway as G
import ipin_collect as C

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name,
          "" if cond else str(detail)[:260])
    return cond


def raises(fn, exc=Exception):
    try:
        fn()
        return False
    except exc:
        return True


tmp = tempfile.mkdtemp(prefix="ipin-r5c2-")


class ToggleAnchor:
    """External anchor without a local path (HTTP-like)."""

    def __init__(self):
        self.recs = {}
        self.fail = False
        self.fail_read = False
        self.bad_reply = False
        self.timeout = 10.0
        self.seen_timeouts = []

    def read(self, stream):
        if self.fail_read:
            raise G.ExternalAnchorError("anchor read down (test)")
        return self.recs.get(stream)

    def advance(self, rec):
        self.seen_timeouts.append(self.timeout)
        if self.fail:
            raise G.ExternalAnchorError("anchor advance down (test)")
        if self.bad_reply:
            bad = dict(rec)
            bad["seq"] = rec["seq"] + 3
            bad["digest"] = "0" * 64
            bad["sig"] = "0" * 64
            return bad
        self.recs[rec["stream"]] = rec
        return rec


# ---------------- G1 anchor-serve limits ----------------
ad = os.path.join(tmp, "anchor")
os.makedirs(ad)
anchor_file = os.path.join(ad, "anchor.json")
store = G.FileExternalAnchor(anchor_file)
rec = {"v": 1, "stream": "s1", "seq": 1, "digest": "a" * 64,
       "sig": "b" * 64}
store.advance(rec)
srv = G.serve_anchor_http(store, "127.0.0.1", 0)
aport = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
r = urllib.request.urlopen(
    "http://127.0.0.1:%d/anchor/s1" % aport, timeout=3)
check("G1 anchor-serve normal GET works",
      r.status == 200 and json.loads(r.read())["seq"] == 1)
r.close()
# slow-drip: partial request line, no CRLF terminator -> server times out
drip = socket.create_connection(("127.0.0.1", aport), timeout=5)
drip.sendall(b"GET /anchor/s1 HTTP/1.1\r\n")
t0 = time.time()
drip.settimeout(4)
try:
    got = drip.recv(1024)
except (socket.timeout, OSError):
    got = b""
dt = time.time() - t0
drip.close()
check("G1 slow-drip connection closed by handler timeout",
      got == b"" and dt < 3.5, (got[:20], round(dt, 2)))
# connection cap: occupy MAX_CONNS=2 slots with idle sockets (their
# handlers wait up to the 1s socket timeout), the 3rd is refused
time.sleep(0.2)
s1 = socket.create_connection(("127.0.0.1", aport), timeout=5)
s2 = socket.create_connection(("127.0.0.1", aport), timeout=5)
time.sleep(0.15)
s3 = socket.create_connection(("127.0.0.1", aport), timeout=5)
s3.settimeout(2)
try:
    s3.sendall(b"GET /anchor/s1 HTTP/1.1\r\nHost: x\r\n\r\n")
    got3 = s3.recv(200)
except (socket.timeout, OSError):
    got3 = b""
check("G1 over connection cap is closed (no new handler thread)",
      got3 == b"", got3[:40])
for s in (s1, s2, s3):
    s.close()
time.sleep(1.4)  # slots released after the idle handlers time out
try:
    r2 = urllib.request.urlopen(
        "http://127.0.0.1:%d/anchor/s1" % aport, timeout=4)
    ok_after = r2.status == 200
    r2.close()
except Exception:
    ok_after = False
check("G1 anchor-serve serves again after slots free", ok_after)
srv.shutdown()
srv.server_close()

# ---------------- G2 anchor reply signature / G6 cap ----------------
ta = ToggleAnchor()
pubd = os.path.join(tmp, "g2")
os.makedirs(pubd)
db = G.PublicDB(os.path.join(pubd, "public.db"), external_anchor=ta,
                external_anchor_stream="s2")
db.set_enabled(True)
db.add_cap("node-a", "status", 2, rate_limit=50, window_sec=60)
seq_before = ta.recs["s2"]["seq"]
ta.bad_reply = True
check("G2 anchor reply with bad signature refused",
      raises(lambda: db.log_call("node-a", "status", True, "",
                                 executed=True), G.ExternalAnchorError))
check("G2 bad reply did not move the anchor record",
      ta.recs["s2"]["seq"] == seq_before)
ta.bad_reply = False
db.log_call("node-a", "status", True, "", executed=True)
# G6: log_call (public call / pool-switch anchor rows) is capped;
# other mutations (add_cap) keep the full anchor timeout
check("G6 log_call anchor advance uses capped timeout",
      abs(ta.seen_timeouts[-1] - 0.2) < 1e-6, ta.seen_timeouts[-3:])
db.add_cap("node-b", "status", 2, rate_limit=5, window_sec=60)
check("G6 non-public anchor advance keeps full timeout",
      ta.seen_timeouts[-1] == 10.0, ta.seen_timeouts[-3:])
# ... and the public_call path uses the capped timeout
td = os.path.join(tmp, "g6")
os.makedirs(td)
storep = os.path.join(td, "store.txt")
with open(storep, "w", encoding="utf-8") as f:
    f.write("N\towner-pc\tipin1ownernode\t127.0.0.1\t"
            "server,sensor;act1:status=2\t9999999999\n")
    f.write("E\tipin1ownernode\tpublic weather\troom temp shared\n")
tah = ToggleAnchor()
gwp = G.Gateway(storep, os.path.join(td, "tokens.json"),
                public_path=os.path.join(td, "public.db"),
                ranker="rule", external_anchor=tah,
                external_anchor_stream="gw-s6")
gwp.public.set_enabled(True)
gwp.public.add_cap("owner-pc", "status", 2, rate_limit=50, window_sec=60)


class _OkHQ:
    def call_capability(self, *a, **k):
        return True, "status ok", "cid-1"


gwp.hq = _OkHQ()
res = gwp.public_call("owner-pc", "status", "")
check("G6 public call succeeds with capped anchor wait",
      res.get("ok") is True and tah.seen_timeouts
      and abs(tah.seen_timeouts[-1] - 0.2) < 1e-6,
      tah.seen_timeouts[-3:])
check("G6 anchor timeout restored after the public call",
      tah.timeout == 10.0, tah.timeout)

# ---------------- G5 status cache with stat-less anchor ----------------
st1 = db.status()
check("G5 baseline status ok with healthy anchor",
      st1.get("external_anchor") == "ok" and not st1.get("blocked"),
      st1.get("external_anchor"))
ta.fail_read = True
st2 = db.status()
check("G5 down anchor not masked by status cache (blocked reported)",
      bool(st2.get("blocked")) or st2.get("external_anchor") == "blocked",
      (st2.get("external_anchor"), st2.get("blocked")))
ta.fail_read = False

# ---------------- G3 file anchor lock failure not silent ----------------
fa = G.FileExternalAnchor(os.path.join(ad, "lock-anchor.json"))
ok_rec = {"v": 1, "stream": "sl", "seq": 1, "digest": "c" * 64,
          "sig": "d" * 64}
fa.advance(ok_rec)
ok_rec2 = dict(ok_rec, seq=2)
orig_acq = G._acquire_lock_fd
G._acquire_lock_fd = lambda p, timeout=30.0: (_ for _ in ()).throw(
    G.ExternalAnchorError("simulated lock unavailable"))


def _adv_lock():
    fa.advance(ok_rec2)


check("G3 file anchor lock unavailable raises (not silent unlocked)",
      raises(_adv_lock, G.ExternalAnchorError))
G._acquire_lock_fd = orig_acq
fa.advance(ok_rec2)
check("G3 after lock restored advance works",
      fa.read("sl")["seq"] == 2)

# ---------------- G7 collect stats rate limit ----------------
cdb = C.CollectDB(os.path.join(tmp, "collect.db"))
ctoks = os.path.join(tmp, "ctokens.json")
owner = G.Tokens(ctoks).generate(3, "owner", owner=True)
limiter = C.RateLimiter(per_key=50, window=600)


class _Srv(__import__("http.server", fromlist=["ThreadingHTTPServer"]
                      ).ThreadingHTTPServer):
    pass


csrv = _Srv(("127.0.0.1", 0), C.make_handler(cdb, limiter, ctoks))
cport = csrv.server_address[1]
threading.Thread(target=csrv.serve_forever, daemon=True).start()


def get_stats():
    rq = urllib.request.Request(
        "http://127.0.0.1:%d/collect/stats" % cport,
        headers={"Authorization": "Bearer " + owner})
    try:
        with urllib.request.urlopen(rq, timeout=5) as rr:
            return rr.status
    except urllib.error.HTTPError as e:
        return e.code


codes = [get_stats() for _ in range(4)]
check("G7 /collect/stats rate-limited (2 ok then 429)",
      codes == [200, 200, 429, 429], codes)
csrv.shutdown()

# ---------------- G8 MCP notification not executed ----------------
mt = os.path.join(tmp, "mcp")
os.makedirs(mt)
mstore = os.path.join(mt, "store.txt")
with open(mstore, "w", encoding="utf-8") as f:
    f.write("N\tmcp-pc\tipin1mcpnode\t127.0.0.1\tserver;act1:status=2\t"
            "9999999999\n")
    f.write("E\tipin1mcpnode\tnote\talpha beta shared\n")
mgw = G.Gateway(mstore, os.path.join(mt, "tokens.json"),
                public_path=os.path.join(mt, "public.db"), ranker="rule")
mtok = G.Tokens(os.path.join(mt, "tokens.json")).generate(2, "ai")
old_in, old_out = sys.stdin, sys.stdout
try:
    sys.stdin = io.StringIO(
        json.dumps({"jsonrpc": "2.0", "method": "tools/call",
                    "params": {"name": "ipin_devices", "arguments": {}}})
        + "\n"
        + json.dumps({"jsonrpc": "2.0", "id": 7, "method": "tools/call",
                      "params": {"name": "ipin_devices",
                                 "arguments": {}}}) + "\n")
    sys.stdout = io.StringIO()
    G.run_mcp(mgw, mtok)
    out = sys.stdout.getvalue()
finally:
    sys.stdin, sys.stdout = old_in, old_out
lines = [ln for ln in out.splitlines() if ln.strip()]
check("G8 MCP notification (no id): no reply, no execution",
      len(lines) == 1, out[:200])
if lines:
    msg = json.loads(lines[0])
    check("G8 MCP request with id still answered normally",
          msg.get("id") == 7 and "result" in msg, msg)

print("r5 gateway mids: %d ok / %d fail" % (
    sum(1 for _n, c in CHECKS if c),
    sum(1 for _n, c in CHECKS if not c)))
sys.exit(0 if all(c for _n, c in CHECKS) else 1)
