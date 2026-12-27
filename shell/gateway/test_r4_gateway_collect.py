#!/usr/bin/env python3
"""R4 C-slice adversarial regressions (gateway/collect).

C-1 public.db whole-file rollback anchor (monotonic signed seq +
external signed anchor; single delete/corrupt fail-closed),
duplicate capability declarations, node name=id ambiguity,
public_caps scan bound, caps.key/anchor/tokens FIFO, public_call
args type confusion, slow-drip total deadlines, store cache ctime,
collect sqlite-error surfaces. Isolated tmp only; PARTIAL scope.
"""
import hashlib, hmac, json, os, socket, sqlite3, sys, tempfile
import threading, time, urllib.request, urllib.error
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_gateway as G
import ipin_collect as C

ok = fail = 0
def check(name, cond):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name)
    ok, fail = ok + bool(cond), fail + (not cond)

def raises(fn, exc=(PermissionError, ValueError)):
    try:
        fn(); return False
    except exc:
        return True

tmp = tempfile.mkdtemp(prefix="ipin-r4c-")
def fresh(name):
    d = os.path.join(tmp, name); os.makedirs(d)
    return os.path.join(d, "public.db")

def anchor_seq(path):
    with open(path + ".anchor", encoding="utf-8") as f:
        return json.load(f)["seq"]

def snapshot(path):
    with open(path, "rb") as f:
        return f.read()

def restore(path, data):
    with open(path, "wb") as f:
        f.write(data)

# ---------- C-1: rollback resurrects nothing ----------
pub = fresh("rollback")
db = G.PublicDB(pub)
db.set_enabled(True)
db.add_cap("node-a", "status", 2)
db.copy_entries([{"node_id": "ipin1a", "title": "shared t",
                  "text": "shared body"}], {"ipin1a": "node-a"})
check("anchor created, seq monotonic",
      os.path.isfile(pub + ".anchor") and anchor_seq(pub) >= 3)
snap = snapshot(pub)
seq_at_snap = anchor_seq(pub)
check("pre-rollback cap served", db.cap_row("node-a", "status"))
db.remove_cap("node-a", "status")
db.remove_entries("shared t")
db.set_enabled(False)
check("revoke+disable advance anchor", anchor_seq(pub) > seq_at_snap)
restore(pub, snap)  # whole-file rollback to enabled+cap+entry
db2 = G.PublicDB(pub)  # fresh process view
st = db2.status()
check("rollback: status blocked + disabled",
      st["enabled"] is False and "rollback anchor" in st.get("blocked", ""))
check("rollback: caps/search/entry fail closed",
      db2.caps()["count"] == 0
      and db2.search("shared")["count"] == 0
      and raises(lambda: db2.entry("shared t"), PermissionError)
      and db2.cap_row("node-a", "status") is None)
check("rollback: switch/rate fail closed",
      db2.switch_seen("switch-1234") is True
      and db2.claim_switch("switch-5678") is False
      and db2.recent_calls("node-a", "status", 60) == float("inf"))
check("rollback: dangerous owner ops refused",
      raises(lambda: db2.set_enabled(True))
      and raises(lambda: db2.add_cap("node-a", "status", 2))
      and raises(lambda: db2.copy_entries(
          [{"node_id": "ipin1a", "title": "x", "text": "y"}])))
seq_before_safe = anchor_seq(pub)
db2.set_enabled(False)  # safe direction still runs
db2.remove_cap("node-a", "status")
check("rollback: safe ops run but never bless anchor",
      anchor_seq(pub) == seq_before_safe
      and db2.status()["enabled"] is False
      and "blocked" in db2.status())
# owner reset: db + anchor + caps.key, then fresh start works
for suffix in ("", ".anchor", ".caps.key"):
    os.unlink(pub + suffix)
db3 = G.PublicDB(pub)
check("reset: fresh enable works after db+anchor+key removal",
      db3.set_enabled(True)["enabled"] is True
      and os.path.isfile(pub + ".anchor"))

# ---------- C-1: single delete / corrupt / missing db ----------
pub = fresh("delete-anchor")
db = G.PublicDB(pub); db.set_enabled(True)
db.add_cap("node-a", "status", 2)
os.unlink(pub + ".anchor")
check("anchor single-delete fail-closed",
      G.PublicDB(pub).status()["enabled"] is False
      and "blocked" in G.PublicDB(pub).status()
      and raises(lambda: G.PublicDB(pub).set_enabled(True)))

pub = fresh("corrupt-anchor")
db = G.PublicDB(pub); db.set_enabled(True)
restore(pub + ".anchor", b"garbage{")
check("anchor corrupt fail-closed",
      "blocked" in G.PublicDB(pub).status()
      and G.PublicDB(pub).caps()["count"] == 0)
# valid shape, bad signature
restore(pub + ".anchor", json.dumps(
    {"v": 1, "seq": 999, "sig": "0" * 64}).encode())
os.chmod(pub + ".anchor", 0o600)
check("anchor bad-sig fail-closed",
      "blocked" in G.PublicDB(pub).status())

pub = fresh("missing-db")
db = G.PublicDB(pub); db.set_enabled(True)
os.unlink(pub)
db2 = G.PublicDB(pub)
check("db deleted beside anchor fail-closed, disable creates nothing",
      "blocked" in db2.status()
      and db2.claim_switch("switch-1234") is False
      and db2.set_enabled(False)["enabled"] is False
      and not os.path.exists(pub)
      and raises(lambda: db2.set_enabled(True)))

# stripped meta markers + deleted anchor: signed rows still block
pub = fresh("stripped")
db = G.PublicDB(pub); db.set_enabled(True)
db.add_cap("node-a", "status", 2)
con = sqlite3.connect(pub)
con.execute("DELETE FROM meta WHERE key IN ('enabled_sig','cap_gen',"
            "'cap_gen_sig','signed_state','anchor_seq',"
            "'anchor_seq_sig')")
con.commit(); con.close()
os.unlink(pub + ".anchor")
check("stripped markers + no anchor: signed rows block re-enable",
      "blocked" in G.PublicDB(pub).status()
      and raises(lambda: G.PublicDB(pub).set_enabled(True)))

# crash window: DB seq ahead of anchor heals, not blocked
pub = fresh("heal")
db = G.PublicDB(pub); db.set_enabled(True)
db.add_cap("node-a", "status", 2)
with open(pub + ".caps.key", "rb") as f:
    key = f.read()
old = anchor_seq(pub) - 1
restore(pub + ".anchor", json.dumps(
    {"v": 1, "seq": old,
     "sig": G.PublicDB._hmac_parts(
         key, ["IPIN-PUBLIC-ANCHOR-1", old])}).encode())
os.chmod(pub + ".anchor", 0o600)
db2 = G.PublicDB(pub)
check("db ahead of anchor (crash window) served + healed on write",
      db2.status()["enabled"] is True
      and db2.cap_row("node-a", "status") is not None)
db2.remove_cap("node-a", "status")
check("heal: anchor advanced past db seq", anchor_seq(pub) > old + 1)

# switch claim anchored: rollback cannot resurrect spent id
pub = fresh("switch")
db = G.PublicDB(pub); db.set_enabled(True)
snap = snapshot(pub)
check("claim ok", db.claim_switch("switch-abcd1234") is True)
restore(pub, snap)
db2 = G.PublicDB(pub)
check("claim rollback: blocked, id stays spent",
      "blocked" in db2.status()
      and db2.claim_switch("switch-abcd1234") is False
      and db2.switch_seen("switch-abcd1234") is True
      and db2.release_switch("switch-abcd1234") is False)

# executed log anchored; denied/non-consumed audit not anchored
pub = fresh("log")
db = G.PublicDB(pub); db.set_enabled(True)
s0 = anchor_seq(pub)
db.log_call("node-a", "status", False, "denied")
db.log_call("-", "pool-switch", False, "- enable - not-owner")
check("denied/audit rows do not advance anchor",
      anchor_seq(pub) == s0)
db.log_call("node-a", "status", True, "", executed=True)
check("executed log advances anchor", anchor_seq(pub) == s0 + 1)

# concurrent claim across instances: exactly one wins
pub = fresh("claim-race")
G.PublicDB(pub).set_enabled(True)
results = []
threads = [threading.Thread(
    target=lambda: results.append(
        G.PublicDB(pub).claim_switch("switch-race1234")))
    for _ in range(6)]
[t.start() for t in threads]; [t.join() for t in threads]
check("concurrent claim exactly one", results.count(True) == 1)

# unsigned/schema-only db establishes; planted key still refused
pub = fresh("schema-only")
con = sqlite3.connect(pub)
con.executescript("CREATE TABLE meta(key TEXT PRIMARY KEY,"
                  " value TEXT NOT NULL);"
                  "CREATE TABLE entries(node_id TEXT,node_name TEXT,"
                  "title TEXT,text TEXT,copied_at INTEGER,sig TEXT);"
                  "CREATE TABLE devices(id TEXT,name TEXT,caps TEXT,"
                  "status TEXT,last_seen INTEGER,copied_at INTEGER,"
                  "sig TEXT);")
con.commit(); con.close()
check("schema-only db establishes anchor on first owner write",
      G.PublicDB(pub).set_enabled(True)["enabled"] is True
      and os.path.isfile(pub + ".anchor"))
pub = fresh("planted-key")
con = sqlite3.connect(pub)
con.executescript("CREATE TABLE meta(key TEXT PRIMARY KEY,"
                  " value TEXT NOT NULL);"
                  "CREATE TABLE entries(node_id TEXT,node_name TEXT,"
                  "title TEXT,text TEXT,copied_at INTEGER,sig TEXT);"
                  "CREATE TABLE devices(id TEXT,name TEXT,caps TEXT,"
                  "status TEXT,last_seen INTEGER,copied_at INTEGER,"
                  "sig TEXT);")
con.commit(); con.close()
fd = os.open(pub + ".caps.key", os.O_WRONLY | os.O_CREAT, 0o600)
os.write(fd, os.urandom(32)); os.close(fd)
check("planted key + schema db still refused, no anchor minted",
      raises(lambda: G.PublicDB(pub).set_enabled(True))
      and not os.path.exists(pub + ".anchor"))

# anchor env override
pub = fresh("anchor-env")
alt = os.path.join(os.path.dirname(pub), "private", "anchor.json")
os.environ["IPIN_GW_PUBLIC_ANCHOR"] = alt
try:
    db = G.PublicDB(pub); db.set_enabled(True)
    check("anchor env override used, default not created",
          os.path.isfile(alt) and not os.path.exists(pub + ".anchor")
          and db.status()["enabled"] is True)
finally:
    del os.environ["IPIN_GW_PUBLIC_ANCHOR"]

# ---------- FIFO: caps.key / anchor / tokens / collect ----------
if hasattr(os, "mkfifo"):
    pub = fresh("fifo-key")
    os.mkfifo(pub + ".caps.key")
    t0 = time.monotonic()
    check("caps.key FIFO refuses without hanging",
          raises(lambda: G.PublicDB(pub).set_enabled(True))
          and time.monotonic() - t0 < 5)
    pub = fresh("fifo-anchor")
    db = G.PublicDB(pub); db.set_enabled(True)
    os.unlink(pub + ".anchor"); os.mkfifo(pub + ".anchor")
    t0 = time.monotonic()
    check("anchor FIFO blocked without hanging",
          "blocked" in G.PublicDB(pub).status()
          and time.monotonic() - t0 < 5)
    tok = os.path.join(tmp, "fifo-tokens.json"); os.mkfifo(tok)
    t0 = time.monotonic()
    check("tokens FIFO fail-closed without hanging",
          G.Tokens(tok).resolve_full("x" * 32) is None
          and C.owner_ok(tok, "x" * 32) is False
          and time.monotonic() - t0 < 5)
    cdb = os.path.join(tmp, "fifo-collect.db"); os.mkfifo(cdb)
    check("collect db FIFO refused at startup",
          raises(lambda: C.CollectDB(cdb), ValueError))

# ---------- duplicate capability declarations ----------
check("dup caps rejected both orders + same level",
      G.parse_capabilities("act1:status=3,status=2") == []
      and G.parse_capabilities("act1:status=2,status=3") == []
      and G.parse_capabilities("act1:status=2,status=2") == []
      and G.parse_capabilities("act1:status=2;act1:status=2") == []
      and G.parse_capabilities("act1:status=2,code.list=1")
      == [{"name": "status", "level": 2},
          {"name": "code.list", "level": 1}]
      and G.parse_capabilities(None) == []
      and G.parse_capabilities(123) == [])

# ---------- gateway fixture: ambiguity / grading / args ----------
gdir = os.path.join(tmp, "gw"); os.makedirs(gdir)
store = os.path.join(gdir, "store.txt")
tokens = os.path.join(gdir, "tokens.json")
now = int(time.time())
with open(store, "w", encoding="utf-8") as f:
    f.write("N\talpha\tipin1alpha\t127.0.0.1\t;act1:status=2,code.list=1\t%d\n" % now)
    f.write("N\tbeta\talpha\t127.0.0.1\t;act1:status=2\t%d\n" % now)
    f.write("N\tdup\tipin1dup\t127.0.0.1\t;act1:status=3,status=2\t%d\n" % now)
    f.write("N\tplain\tipin1plain\t127.0.0.1\t;act1:status=2\t%d\n" % now)
gw = G.Gateway(store, tokens, public_path=os.path.join(gdir, "public.db"),
               ranker="rule")
check("ambiguous target grading fail-closed",
      gw._current_grading(("alpha",), "status") == (None, None))
check("dup declaration grading fail-closed",
      gw._current_grading(("dup",), "status")[1] is None)
check("unambiguous grading ok",
      gw._current_grading(("plain",), "status")[1] == 2)
check("admin add ambiguous refused",
      raises(lambda: gw.public_pool_admin(
          True, "add_cap", "alpha", "status", confirm=True,
          switch_id="switch-amb12345"), ValueError))
check("admin add dup-declared refused",
      raises(lambda: gw.public_pool_admin(
          True, "add_cap", "dup", "status", confirm=True,
          switch_id="switch-dup12345"), ValueError))
check("call ambiguous refused",
      raises(lambda: gw.call(2, False, "alpha", "status"), ValueError))
# ambiguous remove revokes every matching alias
gw.public.set_enabled(True)
gw.public.add_cap("alpha", "status", 2)
gw.public.add_cap("beta", "status", 2)
gw.public.add_cap("plain", "status", 2)
# "alpha" is ambiguous (alpha's name, beta's id) and hidden;
# "beta" itself is unambiguous and stays listed.
check("ambiguous cap hidden from public list",
      {c["target"] for c in gw.public_capabilities()["capabilities"]}
      == {"beta", "plain"})
out = gw.public_pool_admin(True, "remove_cap", "alpha", "status")
check("ambiguous remove revokes both nodes' caps",
      out["removed"] == 2
      and {c["target"] for c in gw.public.caps()["capabilities"]}
      == {"plain"})
# args type confusion
for bad in (False, 0, [], {}, None, 123):
    check("public_call args %r rejected" % (bad,),
          raises(lambda b=bad: gw.public_call("plain", "status", b),
                 ValueError))
    check("call args %r rejected" % (bad,),
          raises(lambda b=bad: gw.call(2, False, "plain", "status", b),
                 ValueError))
check("cap_args_ok type strict",
      G.cap_args_ok("status", "") is True
      and G.cap_args_ok("status", False) is False
      and G.cap_args_ok("status", None) is False
      and G.cap_args_ok(None, "") is False)

# ---------- public_caps scan bound ----------
os.environ["IPIN_GW_PUBLIC_SCAN_MAX"] = "5"
try:
    pub = fresh("scan")
    db = G.PublicDB(pub); db.set_enabled(True)
    db.add_cap("zzz", "status", 2)
    con = sqlite3.connect(pub)
    for i in range(20):
        con.execute("INSERT INTO public_caps(target,capability,level,"
                    "added_at,rate_limit,window_sec,expires_at,"
                    "l3_enabled,sig) VALUES(?,?,?,?,?,?,?,?,?)",
                    ("aaa%02d" % i, "status", 2, now, 30, 60, 0, 0,
                     "0" * 64))
    con.commit(); con.close()
    caps = db.caps()
    check("public_caps scan bounded + truncated flag",
          caps.get("scan_truncated") is True
          and caps["count"] == 0  # junk crowds out: fail closed
          and db.status().get("scan_truncated") is True)
finally:
    del os.environ["IPIN_GW_PUBLIC_SCAN_MAX"]

# ---------- store cache ctime ----------
sdir = os.path.join(tmp, "store-ctime"); os.makedirs(sdir)
spath = os.path.join(sdir, "store.txt")
with open(spath, "w", encoding="utf-8") as f:
    f.write("N\talpha\tipin1a\t127.0.0.1\t;act1:status=2\t%d\n" % now)
st_obj = G.Store(spath)
check("store view initial", st_obj.view()[0][0]["name"] == "alpha")
st_before = os.stat(spath)
with open(spath, "w", encoding="utf-8") as f:  # same size
    f.write("N\talphx\tipin1a\t127.0.0.1\t;act1:status=2\t%d\n" % now)
os.utime(spath, ns=(st_before.st_atime_ns, st_before.st_mtime_ns))
check("store cache sees same-size/same-mtime edit via ctime",
      st_obj.view()[0][0]["name"] == "alphx")

# ---------- collect sqlite errors -> 503 ----------
cpath = os.path.join(tmp, "collect.db")
cdb = C.CollectDB(cpath)
cdb.add({"event": "deploy", "ok": True, "system": "linux",
         "machine": "x86_64"})
check("collect add/stats ok", cdb.stats()["total"] == 1)
def boom(*a, **k):
    raise sqlite3.Error("disk gone")
cdb.stats = boom; cdb.add = boom
limiter = C.RateLimiter()
srv = C._CollectServer(("127.0.0.1", 0),
                       C.make_handler(cdb, limiter, None))
threading.Thread(target=srv.serve_forever, daemon=True).start()
port = srv.server_address[1]
try:
    req = urllib.request.Request(
        "http://127.0.0.1:%d/collect" % port, method="POST",
        data=json.dumps({"event": "deploy", "ok": True,
                         "system": "linux",
                         "machine": "x86_64"}).encode(),
        headers={"Content-Type": "application/json"})
    try:
        urllib.request.urlopen(req, timeout=5)
        code = 200
    except urllib.error.HTTPError as e:
        code = e.code
    check("collect sqlite error -> 503 not crash", code == 503)
finally:
    srv.shutdown()

# ---------- slow-drip total deadline (gateway + collect) ----------
def drip(port, path, budget_env, budget_val):
    os.environ[budget_env] = str(budget_val)
    try:
        sock = socket.create_connection(("127.0.0.1", port), timeout=5)
        sock.sendall(("POST %s HTTP/1.1\r\nHost: x\r\n"
                      "Content-Length: 40\r\n"
                      "Content-Type: application/json\r\n\r\n{"
                      % path).encode())
        t0 = time.monotonic()
        sock.settimeout(6)
        data = b""
        try:
            while b"\r\n\r\n" not in data:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                data += chunk
        except (socket.timeout, ConnectionError):
            pass
        elapsed = time.monotonic() - t0
        sock.close()
        return data, elapsed
    finally:
        del os.environ[budget_env]

srv = G._Server(("127.0.0.1", 0), G.make_handler(gw))
threading.Thread(target=srv.serve_forever, daemon=True).start()
data, elapsed = drip(srv.server_address[1], "/public/call",
                     "IPIN_GW_BODY_TIMEOUT", 1)
check("gateway body drip bounded by total deadline",
      elapsed < 4 and (b"400" in data or data == b""))
srv.shutdown()

cdb2 = C.CollectDB(os.path.join(tmp, "collect2.db"))
srv = C._CollectServer(("127.0.0.1", 0),
                       C.make_handler(cdb2, C.RateLimiter(), None))
threading.Thread(target=srv.serve_forever, daemon=True).start()
data, elapsed = drip(srv.server_address[1], "/collect",
                     "IPIN_COLLECT_BODY_TIMEOUT", 1)
check("collect body drip bounded by total deadline",
      elapsed < 4 and (b"400" in data or data == b""))
srv.shutdown()

# anchor write never regresses; same-instance status sees deletion
pub = fresh("no-regress")
db = G.PublicDB(pub); db.set_enabled(True)
db.add_cap("node-a", "status", 2)
seq_now = anchor_seq(pub)
with open(pub + ".caps.key", "rb") as f:
    key = f.read()
db._write_anchor((1, key))  # stale writer from a racing mutation
check("stale anchor write does not regress seq",
      anchor_seq(pub) == seq_now)
check("same-instance status enabled before anchor delete",
      db.status()["enabled"] is True)
os.unlink(pub + ".anchor")
check("same-instance status blocked after anchor delete",
      db.status()["enabled"] is False
      and "blocked" in db.status())
check("copy_devices dup declaration refused",
      raises(lambda: G.PublicDB(fresh("dupdev")).copy_devices(
          [{"id": "ipin1x", "name": "x",
            "caps": ";act1:status=3,status=2", "status": "",
            "last_seen": now}]), ValueError))
check("limit type strict",
      raises(lambda: gw.public_search("x", True), ValueError)
      and raises(lambda: gw.public_search("x", "5"), ValueError)
      and raises(lambda: gw.search(2, "x", limit=1.5), ValueError)
      and G._parse_limit(True) == 50
      and G._parse_limit("5") == 5)

print("RESULT %d/%d" % (ok, ok + fail))
sys.exit(1 if fail else 0)
