#!/usr/bin/env python3
"""IPIN Grid R4 audit A-slice (tool+grid) adversarial regressions.
Isolated temp roots only; no production/Meizu/Samsung/real seed,
no deploy, no push. PARTIAL.
Run: python3 shell/tool/test_r4_audit_a.py"""
import base64, getpass, json, os, sqlite3, subprocess, sys
import tempfile, threading, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "grid"))
os.environ["IPIN_COLLECT_URL"] = "off"
import ipin_tool as T  # noqa: E402
import ipin_grid as GR  # noqa: E402

ok = fail = 0
def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name, extra)
    ok, fail = ok + bool(cond), fail + (not cond)

def refused(fn):
    try:
        fn(); return False
    except SystemExit:
        return True

def raises(fn):
    try:
        fn(); return False
    except Exception:
        return True

tmp = tempfile.mkdtemp(prefix="ipin-r4-a-")

def fresh_root(name, node):
    root = os.path.join(tmp, name); os.makedirs(root)
    T.safe_init(T.app_dir(root), node)
    T.D.write_private(os.path.join(root, ".ipin-install"), b"install\n")
    return root

# ---- A-N1: signed switch parallel replay (threads + processes) ----
root = fresh_root("n1", "n1-node")
code = T.D.owner_code(T._seed(root))
entries = T._switch_entries(root)
payload = {"seq": T._command_seq_max(entries) + 1,
           "ts": int(time.time()), "nonce": "r4nonce12345",
           "action": "switch", "item": "pool", "value": "on",
           "prev": "external"}
cmd = dict(payload); cmd["sig"] = T._sign_switch(root, payload)
results = []
def apply_once():
    try:
        T.apply_switch_command(root, dict(cmd)); results.append("ok")
    except SystemExit:
        results.append("refused")
ths = [threading.Thread(target=apply_once) for _ in range(6)]
[t.start() for t in ths]; [t.join() for t in ths]
ext = [e for e in T._switch_entries(root) if e.get("external")]
check("N1 same signed command 6 threads: exactly one executes",
      results.count("ok") == 1 and results.count("refused") == 5
      and len(ext) == 1 and T.load_public(root)["enabled"] is True
      and T.verify_switch_log(root)["ok"],
      "%s ext=%d log=%s" % (results, len(ext),
                            T.verify_switch_log(root)))

root1b = fresh_root("n1proc", "n1p-node")
payload = {"seq": 1, "ts": int(time.time()),
           "nonce": "r4procnonce12", "action": "switch",
           "item": "pool", "value": "on", "prev": "external"}
cmd = dict(payload); cmd["sig"] = T._sign_switch(root1b, payload)
env = dict(os.environ, IPIN_COLLECT_URL="off")
procs = [subprocess.Popen(
    [sys.executable, os.path.join(HERE, "ipin_tool.py"),
     "--root", root1b, "switch-apply", json.dumps(cmd)],
    stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
    env=env) for _ in range(4)]
codes = [p.wait() for p in procs]
ext = [e for e in T._switch_entries(root1b) if e.get("external")]
check("N1 same signed command 4 processes: exactly one executes",
      codes.count(0) == 1 and len(ext) == 1
      and T.verify_switch_log(root1b)["ok"],
      "codes=%s ext=%d" % (codes, len(ext)))

root1c = fresh_root("n1rec", "n1r-node")
ths = [threading.Thread(
    target=lambda i=i: T._switch_record(root1c, "switch",
                                        "telemetry",
                                        "on" if i % 2 else "off"))
    for i in range(20)]
[t.start() for t in ths]; [t.join() for t in ths]
seqs = [e["seq"] for e in T._switch_entries(root1c)]
check("N1 parallel switch records: unique seq, chain verifies",
      len(seqs) == 20 and len(set(seqs)) == 20
      and T.verify_switch_log(root1c)["ok"], str(seqs))

# ---- A-N2: menu password confirm uses fresh envelope ----
root2 = fresh_root("n2", "n2-node")
code2 = T.D.owner_code(T._seed(root2))
T.do_grid(root2, "setup", "", "OldPass99x", code=code2)
real_getpass = getpass.getpass
def getpass_change_then_old(prompt=""):
    T.do_grid(root2, "change-password", password="OldPass99x",
              new_password="NewPass99x")
    return "OldPass99x"
getpass.getpass = getpass_change_then_old
try:
    confirmed_old = T._menu_owner_confirm("en", root2, "x", "x")
finally:
    getpass.getpass = real_getpass
check("N2 old password changed during prompt no longer confirms",
      confirmed_old is False)
getpass.getpass = lambda prompt="": "NewPass99x"
try:
    confirmed_new = T._menu_owner_confirm("en", root2, "x", "x")
finally:
    getpass.getpass = real_getpass
check("N2 new password confirms", confirmed_new is True)

# parallel change-password: exactly one wins
res2 = []
def change_to(pw):
    try:
        T.do_grid(root2, "change-password", password="NewPass99x",
                  new_password=pw); res2.append("ok")
    except SystemExit:
        res2.append("refused")
ths = [threading.Thread(target=change_to, args=(pw,))
       for pw in ("ThirdPass99", "FourthPass99")]
[t.start() for t in ths]; [t.join() for t in ths]
check("parallel change-password: exactly one wins",
      sorted(res2) == ["ok", "refused"], str(res2))

# ---- A-N3: recover/restore identity binding + force confirm ----
seed3 = bytes(range(32, 64))
short3 = GR.new_short_address()
fake_env = GR.wrap_seed(short3.lower(), "Correct Horse", seed3,
                        "ipin1" + "a" * 52, short_address=short3)
root3 = os.path.join(tmp, "n3rec"); os.makedirs(root3)
check("N3 recover fake long address refused, no seed written",
      refused(lambda: T.do_grid(root3, "recover",
                                password="Correct Horse",
                                address=short3, envelope=fake_env))
      and T._seed(root3) is None
      and not os.path.exists(os.path.join(T.app_dir(root3),
                                          "state.json")))

root3b = fresh_root("n3restore", "n3-node")
seed_before = T._seed(root3b)
blob = {"format": "ipin-identity-backup-v1",
        "seed_b64": base64.b64encode(seed3).decode(),
        "state": {"name": "evil", "id": "ipin1" + "b" * 52},
        "config": {"perm": 3, "public": True, "telemetry": True,
                   "hq": "attacker.example.org:8093",
                   "iface": {"native": True, "mcp": True,
                             "api": True}}}
bp = os.path.join(tmp, "backup-fake.json")
open(bp, "w").write(json.dumps(blob))
check("N3 restore fake state id refused, identity untouched",
      refused(lambda: T.do_restore(root3b, bp, force=True,
                                   confirm="RESTORE"))
      and T._seed(root3b) == seed_before)
blob["state"] = {"name": "n3-node",
                 "id": T._bound_identity_id(seed3, "")}
open(bp, "w").write(json.dumps(blob))
check("N3 restore --force without typed confirm refused",
      refused(lambda: T.do_restore(root3b, bp, force=True))
      and T._seed(root3b) == seed_before)
T.do_switch(root3b, "pool", "on",
            code=T.D.owner_code(seed_before))
out = T.do_restore(root3b, bp, force=True, confirm="RESTORE")
cfg3 = T.load_cfg(root3b)
check("N3 restore with confirm: perm capped, telemetry/public off",
      T._seed(root3b) == seed3 and cfg3["perm"] == 2
      and cfg3["hq"] == ""
      and cfg3["telemetry"] is False and cfg3["public"] is False
      and out["public_disabled"] is True
      and T.load_public(root3b)["enabled"] is False,
      str(out.get("restored_config")))

# ---- A-N4: purge failure downgrade does not resurrect ----
root4 = fresh_root("n4", "n4-node")
code4 = T.D.owner_code(T._seed(root4))
T.do_switch(root4, "cap:status", "on", code=code4, target="n4-node")
T.do_switch(root4, "pool", "on", code=code4)
con = sqlite3.connect(T.public_path(root4))
con.execute("CREATE TRIGGER no_del BEFORE DELETE ON public_caps "
            "BEGIN SELECT RAISE(ABORT,'no'); END")
con.commit(); con.close()
out = T.do_cap_level(root4, "status", 3, code=code4)
check("N4 raise3 purge blocked: pool off, row tombstoned",
      out["purge_error"] and out["public_on"] is False
      and T.load_public(root4)["shared_caps"] == []
      and T.load_public(root4)["blocked_public_caps"],
      str(out))
out = T.do_cap_level(root4, "status", 0, code=code4)
pool4 = T.load_public(root4)
check("N4 downgrade does not resurrect old public row",
      pool4["shared_caps"] == [] and pool4["enabled"] is False
      and pool4["blocked_public_caps"], str(pool4))
check("N4 pool-on refused while withdrawn row remains",
      refused(lambda: T.do_switch(root4, "pool", "on", code=code4))
      and T.load_public(root4)["enabled"] is False)
con = sqlite3.connect(T.public_path(root4))
con.execute("DROP TRIGGER no_del"); con.commit(); con.close()
pool4 = T.load_public(root4)  # purge now really deletes the row
check("N4 purge succeeds once DB writable, tombstone cleared",
      pool4["shared_caps"] == []
      and pool4["blocked_public_caps"] == []
      and pool4["purge_error"] is None, str(pool4))
T.do_switch(root4, "cap:status", "on", code=code4, target="n4-node")
T.do_switch(root4, "pool", "on", code=code4)
check("N4 explicit re-mark + pool-on makes it live again",
      len(T.load_public(root4)["shared_caps"]) == 1
      and T.load_public(root4)["enabled"] is True)

# ---- A-N5: manifest directory expire/status + chunk real delete ----
now = int(time.time()); old = now - 11 * 86400
bk = os.path.join(tmp, "n5bk")
st = GR.BackupStore(bk, seed3, chunk_size=8)
st.put({"a": b"old-data-here"}, now=old)
mp = os.path.join(bk, "manifests", "00000001.enc")
os.remove(mp); os.makedirs(mp)
open(os.path.join(mp, "junk"), "w").write("junk")
os.utime(mp, (old, old))
for fn in os.listdir(os.path.join(bk, "chunks")):
    os.utime(os.path.join(bk, "chunks", fn), (old, old))
status5 = st.status(now=now)
check("N5 manifest directory: status reports failed, no crash",
      status5["state"] == "failed", str(status5))
check("N5 manifest directory: expire deletes manifest+chunks",
      st.expire(now=now) == []
      and os.listdir(os.path.join(bk, "chunks")) == []
      and os.listdir(os.path.join(bk, "manifests")) == []
      and not os.path.exists(os.path.join(bk, "head.json")))

# expire symlink residue: link deleted, target intact
bk5b = os.path.join(tmp, "n5link")
st5b = GR.BackupStore(bk5b, seed3, chunk_size=8)
st5b.put({"a": b"data"}, now=old)
outside = os.path.join(tmp, "outside-target")
open(outside, "w").write("keep")
for fn in os.listdir(os.path.join(bk5b, "manifests")):
    os.remove(os.path.join(bk5b, "manifests", fn))
    os.symlink(outside, os.path.join(bk5b, "manifests", fn))
    os.utime(os.path.join(bk5b, "manifests", fn), (old, old),
             follow_symlinks=False)
st5b.expire(now=now)
check("expire symlink manifest residue deleted, target intact",
      os.listdir(os.path.join(bk5b, "manifests")) == []
      and open(outside).read() == "keep")

# ---- A-N6: status fake backed_up verified by hash ----
bk6 = os.path.join(tmp, "n6bk")
st6 = GR.BackupStore(bk6, seed3, chunk_size=8)
st6.put({"a": b"hello world hello"})
check("N6 sync backed_up", st6.sync_to(bk6 + "-copy") == "backed_up"
      and st6.status()["state"] == "backed_up")
chunk = os.listdir(os.path.join(bk6, "chunks"))[0]
cp = os.path.join(bk6, "chunks", chunk)
data = bytearray(open(cp, "rb").read()); data[0] ^= 1
open(cp, "wb").write(bytes(data))
check("N6 corrupt chunk downgrades backed_up to failed",
      st6.status()["state"] == "failed"
      and st6.status()["measured"]["chunks_corrupt"] >= 1,
      str(st6.status()))

# sync_to failure must not mutate destination
bk6b = os.path.join(tmp, "n6sync")
st6b = GR.BackupStore(bk6b, seed3, chunk_size=8)
st6b.put({"a": b"sync-data-here"})
dst6 = os.path.join(tmp, "n6dst")
check("sync setup ok", st6b.sync_to(dst6) == "backed_up")
stale = os.path.join(dst6, "chunks", "f" * 64)
open(stale, "wb").write(b"stale")
chunk = os.listdir(os.path.join(bk6b, "chunks"))[0]
open(os.path.join(bk6b, "chunks", chunk), "wb").write(b"corrupt!")
check("sync_to corrupt source: failed, destination untouched",
      st6b.sync_to(dst6) == "failed" and os.path.exists(stale))

# ---- A-N7: iface/telemetry/owner-code confirm + log ----
root7 = fresh_root("n7", "n7-node")
code7 = T.D.owner_code(T._seed(root7))
T.do_iface(root7, "api", "off")
check("N7 iface on without owner code refused",
      refused(lambda: T.do_iface(root7, "api", "on"))
      and T.load_cfg(root7)["iface"]["api"] is False)
out = T.do_iface(root7, "api", "on", code=code7)
check("N7 iface on with code + signed log",
      out["iface"]["api"] is True
      and any(e.get("item") == "iface:api"
              for e in T._switch_entries(root7))
      and T.verify_switch_log(root7)["ok"])
T.do_telemetry(root7, "off")
check("N7 telemetry on without owner code refused",
      refused(lambda: T.do_telemetry(root7, "on"))
      and T.load_cfg(root7)["telemetry"] is False)
r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                    "--root", root7, "owner-code",
                    "--confirm-export", "OWNER-CODE"],
                   capture_output=True, text=True, env=env)
check("N7 owner-code shown only with confirm + logged",
      r.returncode == 0 and code7 in r.stdout
      and any(e.get("action") == "owner-code:shown"
              for e in T._switch_entries(root7))
      and code7 not in open(T._switch_log_path(root7)).read())

# ---- A-N8: RemoteLogin bounds / enumeration ----
short8 = GR.new_short_address()
env8 = GR.wrap_seed("tutu", "Correct Horse", seed3,
                    "ipin1" + "c" * 52, short_address=short8)
rl = GR.RemoteLogin(max_sessions_per_identity=2)
rl.register(env8, "Correct Horse")
msgs = set()
for kw in ({"name": "x" * 5000}, {"name": "bad name!"},
           {"address": "z" * 5000}, {"name": "nobody"},
           {"name": "tutu"}):
    try:
        rl.login("WrongPass99", "dev", now=1000, **kw)
    except GR.GridError as e:
        msgs.add(str(e))
check("N8 malformed/unknown/wrong login indistinguishable",
      msgs == {"invalid credentials"}, str(msgs))
for i in range(3):
    rl.login("Correct Horse", "dev%d" % i, now=2000 + i, name="tutu")
check("N8 sessions per identity bounded",
      len([s for s in rl.sessions.values()
           if not s.get("revoked")]) == 2)
rl1 = GR.RemoteLogin(max_accounts=1)
rl1.register(env8, "Correct Horse")
env8b = GR.wrap_seed("other", "Correct Horse", bytes(range(64, 96)),
                     "ipin1" + "d" * 52,
                     short_address=GR.new_short_address())
check("N8 registry accounts bounded per process",
      raises(lambda: rl1.register(env8b, "Correct Horse")))
sess = rl.login("Correct Horse", "devx", now=3000, name="tutu")
env8c = GR.wrap_seed("tutu", "NewPass99x", seed3,
                     "ipin1" + "c" * 52, short_address=short8)
rl.register(env8c, "NewPass99x")
check("N8 password change re-register revokes old sessions",
      raises(lambda: rl.refresh(sess["token"], now=3001)))

# ---- A-N9: malformed config ----
root9 = fresh_root("n9", "n9-node")
open(T.cfg_path(root9), "w").write(json.dumps(
    {"perm": "3", "public": "false", "telemetry": "false",
     "cap_levels": ["status"], "iface": {"api": "off"},
     "hq": 12345}))
cfg9 = T.load_cfg(root9)
check("N9 malformed config falls back safely, no crash",
      cfg9["perm"] == 2 and cfg9["public"] is False
      and cfg9["cap_levels"] == {} and cfg9["hq"] == "")
os.remove(T.cfg_path(root9)); os.makedirs(T.cfg_path(root9))
check("N9 config directory does not crash",
      T.load_cfg(root9)["perm"] == 2)

# ---- lows: envelope v=True, telemetry symlink, wipe root link ----
bad_env = dict(env8); bad_env["v"] = True
check("envelope v=True refused",
      GR.envelope_shape_ok(bad_env) is False)
root10 = fresh_root("low", "low-node")
outside_t = os.path.join(tmp, "outside-telemetry")
open(outside_t, "w").write("keep\n")
os.symlink(outside_t, T._telemetry_path(root10))
rec = T.record_telemetry(root10, "deploy", True)
check("telemetry symlink queue not appended through",
      rec["recorded"] is False
      and open(outside_t).read() == "keep\n")
link_root = os.path.join(tmp, "wipe-link-root")
os.symlink(root10, link_root)
check("wipe symlinked root refused, target intact",
      refused(lambda: T.do_wipe(link_root, None, "WIPE"))
      and os.path.isdir(root10))

# purge_if_due: repeat request does not push deadline
bk11 = os.path.join(tmp, "purge11")
st11 = GR.BackupStore(bk11, seed3)
st11.put({"a": b"data"})
st11.sync_to(bk11 + "-copy")
first = st11.request_delete(now=1000, delay=100)
again = st11.request_delete(now=1050, delay=10000)
check("purge request repeat does not push deadline",
      again["purge_after"] == first["purge_after"])
check("purge_if_due really purges incl sync-state",
      st11.purge_if_due(now=2000) is True
      and os.listdir(os.path.join(bk11, "chunks")) == []
      and not os.path.exists(os.path.join(bk11, "sync-state.json"))
      and st11.status(now=2000)["state"] != "backed_up")

print("r4 audit A probes: %d ok / %d fail (PARTIAL)" % (ok, fail))
sys.exit(1 if fail else 0)
