#!/usr/bin/env python3
"""Dual-database attack test (2026-12-26).

Private store = default, three levels/owner unchanged.
Public DB = separate SQLite copy file, no private key, fixed level 2,
AI reads with no token.  Owner copies one-way; revoke deletes copy.
Attacks: legacy mark tampering, public-DB tampering, symlink/same-file
swap, public write/delete verbs, private changes after copy.
"""
import json, os, sqlite3, subprocess, sys, tempfile, threading
import urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_gateway as G

ok = fail = 0
def check(name, cond):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name)
    ok, fail = ok + bool(cond), fail + (not cond)

tmp = tempfile.mkdtemp(prefix="ipin-dualdb-")
store = os.path.join(tmp, "store.txt")          # private database
tokens = os.path.join(tmp, "tokens.json")
public = os.path.join(tmp, "public.db")        # separate public database
legacy = os.path.join(tmp, "public.json")       # old mark file (ignored)
now = 9999999999
with open(store, "w", encoding="utf-8") as f:
    f.write(f"N\towner-pc\tipin1ownernode\t127.0.0.1\tserver,sensor;act1:status=2\t{now}\n")
    f.write("E\tipin1ownernode\tpublic weather\troom temperature 21C shared\n")
    f.write("E\tipin1ownernode\tprivate diary\tsecret shared word diary\n")

gw = G.Gateway(store, tokens, public_path=public, ranker="rule")
# cap proof (F1): exact core format/binding; wrong args/mode fail verify
_signer = G.Identity.from_seed(bytes(range(32)))
_caller = G.Identity.from_seed(bytes(range(32, 64)))
_proof = _signer.cap_proof(2, "cap-test-0001", "owner-pc",
                           "light.sim", _caller.id, "on",
                           expiry=2000000000)
_parts = _proof.split(":")
def _proof_ok(mode, args):
    msg = ("IPIN-CAP-PROOF-1\n%d\ncap-test-0001\nowner-pc\n"
           "light.sim\n%s\n2000000000\n%s"
           % (mode, _caller.id, args)).encode()
    return G.Identity.verify(_signer.pub, msg,
                             bytes.fromhex(_parts[3]))
check("cap proof format proof1:signer:expiry:sig128",
      len(_parts) == 4 and _parts[0] == "proof1"
      and _parts[1] == _signer.id and _parts[2] == "2000000000"
      and len(_parts[3]) == 128)
check("cap proof verifies for bound mode/args", _proof_ok(2, "on"))
check("cap proof binding rejects moved args/mode",
      not _proof_ok(2, "off") and not _proof_ok(1, "on"))
srv = G._Server(("127.0.0.1", 0), G.make_handler(gw))
port = srv.server_address[1]
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = f"http://127.0.0.1:{port}"

def req(path, method="GET", token=None, body=None):
    r = urllib.request.Request(base + path, method=method,
                               data=body)
    if token: r.add_header("Authorization", "Bearer " + token)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

# 1 default: no public.db -> off, nothing public, no token
code, r = req("/public/search?q=shared")
check("default off: public search empty", code == 200 and r["count"] == 0)
code, r = req("/public/entry?title=public%20weather")
check("default off: entry refused 403", code == 403)
code, r = req("/public/devices")
check("default off: no public devices", code == 200 and r["count"] == 0)

# 2 attack: tamper legacy marks to name the private entry -> ignored
with open(legacy, "w", encoding="utf-8") as f:
    json.dump({"enabled": True, "node_id": "",
               "titles": ["private diary", "public weather"],
               "caps": True}, f)
gw_legacy = G.Gateway(store, tokens, public_path=legacy, ranker="rule")
check("legacy public.json marks ignored (fail closed)",
      gw_legacy.public_search("diary")["count"] == 0
      and gw_legacy.public.status()["legacy_marks_ignored"] is True)

# 3 owner one-way copy: selected entry + device capability only
nodes, entries = G.Store(store).load()
chosen = [e for e in entries if e["title"] == "public weather"]
check("owner copy writes separate public.db",
      gw.public.copy_entries(chosen, {n["id"]: n["name"] for n in nodes}) == 1
      and os.path.isfile(public) and public != store)
gw.public.copy_devices(nodes)
gw.public.set_enabled(True)
code, r = req("/public/search?q=shared")
check("copied: no-token search hits copy only, level 2",
      code == 200 and r["count"] == 1
      and r["hits"][0]["title"] == "public weather" and r["level"] == 2)
code, r = req("/public/entry?title=public%20weather")
check("copied: no-token entry read", code == 200 and "21C" in r["text"])
code, r = req("/public/devices")
check("copied caps: device capability public",
      code == 200 and r["count"] == 1 and "sensor" in r["devices"][0]["caps"])
code, r = req("/public/entry?title=private%20diary")
check("un-copied private: entry refused 403", code == 403)
code, r = req("/public/search?q=diary")
check("un-copied private: search absent", code == 200 and r["count"] == 0)

# 4 snapshot isolation: private changes do not leak into public copy
with open(store, "a", encoding="utf-8") as f:
    f.write("E\tipin1ownernode\tpublic weather\tNEW PRIVATE 99C shared\n")
    f.write("E\tipin1ownernode\tprivate diary\tsecond secret shared\n")
code, r = req("/public/search?q=shared")
check("private edits after copy do not leak (snapshot only)",
      code == 200 and r["count"] == 1 and "21C" in r["hits"][0]["text"]
      and "99C" not in json.dumps(r) and "secret" not in json.dumps(r))

# 5 public path never opens private store: remove it, copy still reads
os.rename(store, store + ".gone")
code, r = req("/public/entry?title=public%20weather")
check("public read works with private store absent (copy only)",
      code == 200 and "21C" in r["text"])
os.rename(store + ".gone", store)

# 6 attack: tamper public.db rows -> unsigned rows are not
# served at all (R3: entries/devices are HMAC-signed), and
# private text never appears either
con = sqlite3.connect(public)
con.execute("INSERT OR REPLACE INTO entries"
            "(node_id,node_name,title,text,copied_at) VALUES(?,?,?,?,0)",
            ("attacker", "attacker", "private diary", "fake injected"))
con.commit(); con.close()
code, r = req("/public/entry?title=private%20diary")
check("public.db tamper: unsigned injected entry not served",
      code == 403 and "fake injected" not in json.dumps(r)
      and "secret" not in json.dumps(r))
code, r = req("/public/search?q=injected")
check("public.db tamper: unsigned row absent from search",
      code == 200 and r["count"] == 0 and r["total"] == 0)
con = sqlite3.connect(public)
con.execute("DELETE FROM entries WHERE node_id='attacker'")
con.commit(); con.close()

# 7 attack: symlink / same-file public path -> fail closed
link = os.path.join(tmp, "link-public.db")
os.symlink(store, link)
gw_link = G.Gateway(store, tokens, public_path=link, ranker="rule")
check("symlink public.db -> private store refused",
      gw_link.public_search("shared")["count"] == 0)
gw_same = G.Gateway(store, tokens, public_path=store, ranker="rule")
check("same-file public/private refused",
      gw_same.public_search("shared")["count"] == 0
      and "blocked" in gw_same.public.status())
with open(store, encoding="utf-8") as f:
    check("private store intact after swap attacks",
          "private diary" in f.read())

# 8 public surface write/delete refused for every verb, copy survives
for method in ("POST", "PUT", "PATCH", "DELETE"):
    code, r = req("/public/entry?title=public%20weather",
                  method=method, body=b"{}" if method != "DELETE" else None)
    check(f"public {method} refused 403 level2", code == 403
          and r.get("level") == 2)
code, r = req("/public/entry?title=public%20weather")
check("copy survives public write/delete attacks", code == 200)

# 9 revoke deletes the copy; caps-off deletes device copy; off = empty
check("revoke deletes public copy",
      gw.public.remove_entries("public weather") == 1)
code, r = req("/public/entry?title=public%20weather")
check("revoked copy: refused 403", code == 403)
gw.public.remove_devices()
code, r = req("/public/devices")
check("caps revoked: no public devices", code == 200 and r["count"] == 0)
gw.public.copy_entries(chosen, {n["id"]: n["name"] for n in nodes})
gw.public.set_enabled(False)
code, r = req("/public/search?q=shared")
check("pool off: search empty even with copy present",
      code == 200 and r["count"] == 0)
gw.public.set_enabled(True)

# 10 MCP ipin_public_search: no token, public copy only
msgs = "\n".join(json.dumps(m) for m in [
    {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
    {"jsonrpc": "2.0", "id": 2, "method": "tools/call",
     "params": {"name": "ipin_public_search", "arguments": {"q": "shared"}}},
]) + "\n"
out = subprocess.run([sys.executable,
                      os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                   "ipin_gateway.py"),
                      "mcp", "--store", store, "--tokens", tokens,
                      "--public", public],
                     input=msgs, capture_output=True, text=True, timeout=30)
check("MCP public search no token, copy only",
      "public weather" in out.stdout and "private diary" not in out.stdout
      and "secret" not in out.stdout)

# 11 shared-pool hardening regressions (checkB round 1)
import stat as _stat
check("public.db mode 0600",
      _stat.S_IMODE(os.stat(public).st_mode) == 0o600)
st = gw.public.status()
check("caps_shared truthful (devices copied, no caps -> False)",
      st["caps_shared"] is False and st["caps_count"] == 0)
missing = os.path.join(tmp, "never", "public.db")
gw_missing = G.Gateway(store, tokens, public_path=missing,
                       ranker="rule")
for _ in range(3):
    try:
        gw_missing.public_call("owner-pc", "code.run", "x.py")
    except PermissionError:
        pass
check("denied public call creates no public.db",
      not os.path.exists(missing))
check("remove_cap on missing db is 0 and creates nothing",
      gw_missing.public.remove_cap("owner-pc", "light.sim") == 0
      and not os.path.exists(missing))
for bad_args, label in (
        (("owner-pc", "totally.unknown", 2), "unknown capability"),
        (("owner-pc", "light.sim", 1), "level below floor"),
        (("owner-pc", "light.sim", 3), "rate_limit not int")):
    kw = {"rate_limit": "2"} if label == "rate_limit not int" else {}
    try:
        gw.public.add_cap(*bad_args, **kw)
        refused = False
    except (ValueError, PermissionError):
        refused = True
    check("add_cap validation: " + label, refused)
# level-3 item is hard-refused publicly, enable flag or not
for kw in ({}, {"l3_enabled": True}):
    try:
        gw.public.add_cap("owner-pc", "light.sim", 3,
                          rate_limit=2, window_sec=60, **kw)
        refused = False
    except PermissionError:
        refused = True
    check("add_cap L3 hard refused kw=%s" % kw, refused)
# failed executed calls consume the rate budget; remove by id works
gw.public.add_cap("owner-pc", "status", 2,
                  rate_limit=2, window_sec=60)
check("caps_shared true once a cap is shared",
      gw.public.status()["caps_shared"] is True)
class _FailHQ:
    def __init__(self):
        self.n = 0
    def call_capability(self, *a, **k):
        self.n += 1
        return False, "node offline", "cid%d" % self.n
gw.hq = _FailHQ()
for _ in range(4):
    try:
        gw.public_call("owner-pc", "status", "")
    except PermissionError:
        pass
check("failed public calls count toward rate limit (2 attempts)",
      gw.hq.n == 2)
removed = gw.public_pool_admin(
    True, "remove_cap", target="ipin1ownernode",
    capability="status")["removed"]
check("remove_cap by node id revokes add-by-name item",
      removed == 1 and gw.public_capabilities()["count"] == 0)
# deny log is bounded and never grows past its cap
for i in range(50):
    gw.public.log_call("spam%d" % i, "status", False, "denied")
con = sqlite3.connect(public)
deny_rows = con.execute(
    "SELECT COUNT(*) FROM public_call_log "
    "WHERE capability<>'pool-switch' AND executed=0").fetchone()[0]
con.close()
check("deny log rows bounded by cap",
      deny_rows <= G.PublicDB.LOG_CAPS["deny"])
# Codex round 3: denied calls never write SQLite (memory only)
check("deny calls not written to SQLite",
      deny_rows == 0 and gw.public._deny_total >= 50
      and len(gw.public._deny_ring)
          <= G.PublicDB.DENY_RING_MAX
      and gw.public.status()["pool_deny_total"]
          == gw.public._deny_total)

srv.shutdown()
print(f"dual database: {ok}/{ok + fail} OK")
sys.exit(1 if fail else 0)
