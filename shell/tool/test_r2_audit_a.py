#!/usr/bin/env python3
"""IPIN Grid R2 audit A-slice (tool+grid) adversarial regressions.
Isolated temp roots only; no production/Meizu/Samsung/real seed,
no deploy, no push. PARTIAL.
Run: python3 shell/tool/test_r2_audit_a.py"""
import json, os, subprocess, sys, tempfile, time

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

tmp = tempfile.mkdtemp(prefix="ipin-r2-a-")

def fresh_root(name, node):
    root = os.path.join(tmp, name); os.makedirs(root)
    T.safe_init(T.app_dir(root), node)
    T.D.write_private(os.path.join(root, ".ipin-install"), b"install\n")
    return root

# ---- G1: raise to level 3 synchronously withdraws public row ----
root = fresh_root("g1", "g1-node")
code = T.D.owner_code(T._seed(root))
T.do_switch(root, "cap:status", "on", code=code, target="g1-node")
T.do_switch(root, "pool", "on", code=code)
pool = T.load_public(root)
check("G1 setup: status public at level 2, pool on",
      pool["enabled"] and [c["capability"] for c in pool["shared_caps"]]
      == ["status"], str(pool["shared_caps"]))
out = T.do_cap_level(root, "status", 3, code=code)
pool = T.load_public(root)
check("G1 raise to 3 withdraws public row + pool off",
      out["level"] == 3 and len(out["public_rows_withdrawn"]) == 1
      and pool["shared_caps"] == [] and T._shared_caps(root) == []
      and pool["enabled"] is False and out["public_on"] is False,
      str(out) + str(pool["shared_caps"]))
check("G1 switches page shows status not on",
      not any(i["on"] for i in T.switches_page(root, "g1-node")["items"]
              if i["id"] == "cap:status"))
# lowering back does not resurrect the public row
T.do_cap_level(root, "status", 0, code=code)
check("G1 reset to floor does not resurrect public row",
      T._shared_caps(root) == [] and T.load_public(root)["enabled"] is False)
# stock row: config edited to 3 behind the tool's back, row planted
T.do_switch(root, "cap:status", "on", code=code, target="g1-node")
T.do_switch(root, "pool", "on", code=code)
cfg = T.load_cfg(root); cfg["cap_levels"]["status"] = 3
T.save_cfg(root, cfg)
pool = T.load_public(root)
check("G1 stock level-3 row purged by load_public re-check",
      pool["shared_caps"] == [] and T._shared_caps(root) == []
      and len(pool["purged_stale_level3_caps"]) == 1
      and pool["enabled"] is False, str(pool))
# public title survives a cap purge (pool stays on for the title)
cfg = T.load_cfg(root); cfg["cap_levels"].pop("status", None)
T.save_cfg(root, cfg)
store = os.path.join(tmp, "store.txt")
owner_id = T._owner_node_id(root)
with open(store, "w", encoding="utf-8") as f:
    f.write("N\tg1-node\t%s\t127.0.0.1\tserver\t9999999999\n" % owner_id)
    f.write("E\t%s\tshared note\tbody\n" % owner_id)
T.do_mark(root, "public", "shared note", store=store, code=code)
T.do_switch(root, "cap:status", "on", code=code, target="g1-node")
T.do_cap_level(root, "status", 3, code=code)
pool = T.load_public(root)
check("G1 cap purge keeps public title + pool on",
      pool["titles"] == ["shared note"] and pool["enabled"]
      and pool["shared_caps"] == [], str(pool["titles"]))
T.do_cap_level(root, "status", 0, code=code)
T.do_mark(root, "unmark", "shared note")

# ---- fake-ok hook tightened ----
saved_env = {k: os.environ.get(k) for k in
             ("IPIN_DEBUG", "IPIN_SYSTEM_CONFIRM", "IPIN_TEST_CONFIRM_ROOT")}
try:
    # audit R3: hook also needs a marker planted by the test
    open(os.path.join(root, ".ipin-test-confirm"), "w").write("test\n")
    os.environ.update(IPIN_DEBUG="1", IPIN_SYSTEM_CONFIRM="fake-ok",
                      IPIN_TEST_CONFIRM_ROOT=root)
    check("fake-ok works only bound+temp root",
          T.system_confirm("zh", "x", "x", root=root)[0] is True)
    check("fake-ok inert on home test-named root",
          T.system_confirm("zh", "x", "x",
                           root="/home/user/test-install")[0] is False)
    check("fake-ok inert on unbound temp root",
          T.system_confirm("zh", "x", "x",
                           root=os.path.join(tmp, "other"))[0] is False)
    os.environ["IPIN_DEBUG"] = "yes"
    check("fake-ok inert without exact IPIN_DEBUG=1",
          T.system_confirm("zh", "x", "x", root=root)[0] is False)
finally:
    for k, v in saved_env.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
if os.name != "nt":
    okc, detail = T.system_confirm("zh", "x", "x", root=root)
    check("non-Windows confirm labelled deferred, fail closed",
          okc is False and "延期" in detail, detail)

# ---- switch log: forged denied/external, denied seq spam ----
root2 = fresh_root("log", "log-node")
code2 = T.D.owner_code(T._seed(root2))
T.do_telemetry(root2, "off"); T.do_telemetry(root2, "on", code=code2)
check("switch log verifies clean", T.verify_switch_log(root2)["ok"],
      str(T.verify_switch_log(root2)))
entries = T._switch_entries(root2)
cmd_seq = T._command_seq_max(entries) + 1
payload = {"seq": cmd_seq, "ts": int(time.time()),
           "nonce": "r2cmdnonce12345", "action": "switch",
           "item": "pool", "value": "on", "prev": "external"}
cmd = dict(payload); cmd["sig"] = T._sign_switch(root2, payload)
# denied spam (distinct items) must not block the pre-signed command
for i in range(5):
    refused(lambda i=i: T.require_owner(root2, "XXXX-XXXX",
                                        "spam-%d" % i))
check("denied spam does not advance command seq",
      T._command_seq_max(T._switch_entries(root2)) == cmd_seq - 1)
out = T.apply_switch_command(root2, cmd)
check("pre-signed command still applies after denied spam",
      T.load_public(root2)["enabled"] is True)
T.do_switch(root2, "pool", "off")
check("log with signed denied + external verifies",
      T.verify_switch_log(root2)["ok"],
      str(T.verify_switch_log(root2)))
# forged denied line appended by hand must not verify
forged = {"seq": None, "audit_seq": 999, "ts": int(time.time()),
          "nonce": "forgednonce123", "action": "denied",
          "item": "wipe", "value": "owner-confirmation-failed",
          "prev": "x", "sig": {"alg": "none", "sig": ""}}
with open(T._switch_log_path(root2), "a", encoding="utf-8") as f:
    f.write(json.dumps(forged) + "\n")
    f.write(json.dumps({"seq": 9999, "ts": int(time.time()),
                        "nonce": "forgedext12345", "action": "switch",
                        "item": "pool", "value": "on",
                        "prev": "external", "external": True,
                        "sig": {"alg": "ed25519", "id": 123,
                                "sig": ["not", "hex"]}}) + "\n")
    f.write("[1,2,3]\n")
v = T.verify_switch_log(root2)
check("forged denied/external/malformed lines do not verify, no crash",
      v["ok"] is False and len(v["bad"]) >= 3, str(v))

# ---- seed corrupt: status/menu10/wipe recovery, no crash ----
root3 = fresh_root("corrupt", "corrupt-node")
with open(os.path.join(T.app_dir(root3), "seed"), "wb") as f:
    f.write(b"truncated")
check("corrupt seed state explicit", T._seed_state(root3)[0] == "corrupt"
      and T._seed(root3) is None)
st = T.do_status(root3)
check("status with corrupt seed does not crash, labelled",
      st["identity_card"]["identity_state"] == "corrupt")
check("require_owner corrupt seed gives recovery path",
      refused(lambda: T.require_owner(root3, "XXXX-XXXX", "x")))
def menu_run(root_, inp):
    env = dict(os.environ, IPIN_COLLECT_URL="off")
    for k in ("IPIN_DEBUG", "IPIN_SYSTEM_CONFIRM",
              "IPIN_TEST_CONFIRM_ROOT"):
        env.pop(k, None)
    r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                        "--root", root_, "--lang", "zh"],
                       input=inp, capture_output=True, text=True, env=env)
    return r.stdout + r.stderr
out = menu_run(root3, "10\nWIPE\n0\n")
check("menu10 corrupt seed wipe recovery path works",
      "已抹除" in out and not os.path.exists(
          os.path.join(T.app_dir(root3), "seed")), out[-300:])

# ---- envelope foreign/corrupt: status honest + repair ----
root4 = fresh_root("env", "env-node")
code4 = T.D.owner_code(T._seed(root4))
other = fresh_root("other", "other-node")
T.do_grid(other, "setup", "", "Correct Horse",
          code=T.D.owner_code(T._seed(other)))
foreign_env = json.load(open(T.grid_envelope_path(other)))
foreign_short = foreign_env["short_address"]
with open(T.grid_envelope_path(root4), "w") as f:
    json.dump(foreign_env, f)
st = T.do_grid(root4, "status")
check("foreign envelope not password_set, foreign short not shown",
      st["password_set"] is False
      and st["envelope_state"] == "foreign"
      and st["short_address"] != foreign_short
      and "envelope_repair" in st, str(st.get("short_address")))
check("change-password on foreign envelope refused cleanly",
      refused(lambda: T.do_grid(root4, "change-password",
                                password="Correct Horse",
                                new_password="NewPass99x")))
check("setup over foreign envelope refused with repair hint",
      refused(lambda: T.do_grid(root4, "setup", "", "Correct Horse",
                                code=code4)))
check("reset-envelope needs RESET confirm",
      refused(lambda: T.do_grid(root4, "reset-envelope", code=code4))
      and os.path.exists(T.grid_envelope_path(root4)))
check("reset-envelope needs owner code",
      refused(lambda: T.do_grid(root4, "reset-envelope",
                                confirm="RESET", code="XXXX-XXXX"))
      and os.path.exists(T.grid_envelope_path(root4)))
out = T.do_grid(root4, "reset-envelope", confirm="RESET", code=code4)
check("reset-envelope deletes only envelope, identity unchanged",
      out["envelope_reset"] and out["identity"] == "unchanged"
      and not os.path.exists(T.grid_envelope_path(root4))
      and T._seed(root4) is not None)
with open(T.grid_envelope_path(root4), "w") as f:
    f.write("{corrupt")
st = T.do_grid(root4, "status")
check("corrupt envelope status honest, no crash",
      st["password_set"] is False
      and st["envelope_state"] == "corrupt")
T.do_grid(root4, "reset-envelope", confirm="RESET", code=code4)
out = T.do_grid(root4, "setup", "", "Correct Horse", code=code4)
check("setup after repair works",
      T.do_grid(root4, "status")["password_set"] is True)

root6 = fresh_root("envmenu", "envmenu-node")
with open(T.grid_envelope_path(root6), "w") as f:
    json.dump(foreign_env, f)
out = menu_run(root6, "16\n6\nRESET\n0\n0\n")
check("menu16 pick6 repairs foreign envelope, identity kept",
      not os.path.exists(T.grid_envelope_path(root6))
      and T._seed(root6) is not None, out[-300:])

# ---- password rate limit + log (change-password) ----
check("wrong old password refused + counted + logged",
      refused(lambda: T.do_grid(root4, "change-password",
                                password="WrongPass99",
                                new_password="NewPass99x"))
      and T._pw_attempts(root4)["count"] == 1
      and any(e.get("action") == "denied" and
              e.get("item") == "grid:change-password"
              for e in T._switch_entries(root4)))
# seed the counter at the lock threshold: even the right
# password is refused before KDF work while locked
T.D.write_private(T._pw_attempts_path(root4), json.dumps(
    {"count": 5, "locked_until": int(time.time()) + 300}).encode())
check("locked: correct password refused during lockout",
      refused(lambda: T.do_grid(root4, "change-password",
                                password="Correct Horse",
                                new_password="NewPass99x"))
      and T.do_grid(root4, "status")
      ["password_locked_remaining_sec"] > 0)
T._pw_ok(root4)
out = T.do_grid(root4, "change-password", password="Correct Horse",
                new_password="NewPass99x")
check("change-password after lock clears counter + logs",
      out["grid_password"] == "changed"
      and T._pw_attempts(root4)["count"] == 0
      and any(e.get("action") == "grid:change-password"
              for e in T._switch_entries(root4)))

# ---- 10-day expiry trigger on status (main + copy) ----
root5 = fresh_root("expire", "expire-node")
seed5 = T._seed(root5)
old = int(time.time()) - 11 * 86400
for sub in ("grid-backup", "grid-backup-copy"):
    store = GR.BackupStore(os.path.join(root5, sub), seed5,
                           chunk_size=8)
    store.put({"a.txt": b"old-data-here"}, now=old)
check("expired backup present before status",
      os.listdir(os.path.join(root5, "grid-backup", "chunks")))
st = T.do_status(root5)
check("status expire really deletes expired main+copy",
      st["backup_expire"]["checked"]
      and os.listdir(os.path.join(root5, "grid-backup", "chunks")) == []
      and os.listdir(os.path.join(
          root5, "grid-backup-copy", "chunks")) == []
      and st["identity_card"]["seed_backup"]["state"] in
      ("none", "pending", "failed", "expired"),
      str(st["backup_expire"]))

# ---- grid subdir symlink ----
outside = os.path.join(tmp, "outside"); os.makedirs(outside)
with open(os.path.join(outside, "keep.txt"), "w") as f:
    f.write("keep")
bk = os.path.join(tmp, "bk-link"); os.makedirs(bk)
os.symlink(outside, os.path.join(bk, "chunks"))
check("BackupStore refuses symlinked chunks subdir",
      raises(lambda: GR.BackupStore(bk, bytes(range(32))))
      and open(os.path.join(outside, "keep.txt")).read() == "keep")
bk2 = os.path.join(tmp, "bk2")
store = GR.BackupStore(bk2, bytes(range(32)), chunk_size=8)
store.put({"a": b"data1234"}, now=int(time.time()))
dst = os.path.join(tmp, "bk2-copy"); os.makedirs(dst)
os.symlink(outside, os.path.join(dst, "chunks"))
check("sync_to symlinked dst chunks fails, outside untouched",
      store.sync_to(dst) == "failed"
      and open(os.path.join(outside, "keep.txt")).read() == "keep"
      and sorted(os.listdir(outside)) == ["keep.txt"])
# swap subdir for a link after init: put/expire refuse
import shutil as _sh
_sh.rmtree(os.path.join(bk2, "manifests"))
os.symlink(outside, os.path.join(bk2, "manifests"))
check("put/expire refuse swapped-in manifests symlink",
      raises(lambda: store.put({"a": b"x"}))
      and raises(lambda: store.expire())
      and open(os.path.join(outside, "keep.txt")).read() == "keep")

# ---- KDF weak floor ----
check("KDF below OWASP floor refused (65536)",
      raises(lambda: GR.derive_key("x", b"0" * 16,
                                  {"n": 65536, "r": 8, "p": 1})))
env = GR.wrap_seed("tutu", "Correct Horse", bytes(range(32)),
                   "ipin1" + "a" * 52)
weak = dict(env, kdf_params={"n": 65536, "r": 8, "p": 1})
check("weak envelope shape rejected + unwrap refused",
      GR.envelope_shape_ok(weak) is False
      and GR.envelope_shape_ok(env) is True
      and raises(lambda: GR.unwrap_seed(weak, "Correct Horse")))

# ---- RemoteLogin revoke malformed + expiry cleanup ----
rl = GR.RemoteLogin()
rl.register(env, "Correct Horse")
s = rl.login("Correct Horse", "dev1", now=1000, name="tutu")
check("revoke malformed tokens return False, no crash",
      rl.revoke(["unhashable"], now=1001) is False
      and rl.revoke({"x": 1}, now=1001) is False
      and rl.revoke(None, now=1001) is False
      and rl.revoke(12345, now=1001) is False
      and rl.revoke("zz" * 32, now=1001) is False)
check("revoke live session True, again False",
      rl.revoke(s["token"], now=1002) is True
      and rl.revoke(s["token"], now=1003) is False)
s2 = rl.login("Correct Horse", "dev2", now=2000, name="tutu")
rl.revoke("0" * 64, now=2000 + 8 * 86400)
check("expired sessions purged",
      s2["token"] not in rl.sessions)
check("register malformed envelope refused, no crash",
      raises(lambda: rl.register({"name": "x"}))
      and raises(lambda: rl.register(["nope"])))

print("r2 audit A regressions: %d ok / %d fail (PARTIAL)" % (ok, fail))
sys.exit(1 if fail else 0)
