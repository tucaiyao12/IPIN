#!/usr/bin/env python3
"""IPIN Grid R3 audit A-slice (tool+grid) new adversarial probes.
Isolated temp roots only; no production/Meizu/Samsung/real seed,
no deploy, no push. PARTIAL.
Run: python3 shell/tool/test_r3_audit_a.py"""
import json, os, sqlite3, subprocess, sys, tempfile, threading, time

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

tmp = tempfile.mkdtemp(prefix="ipin-r3-a-")

def fresh_root(name, node):
    root = os.path.join(tmp, name); os.makedirs(root)
    T.safe_init(T.app_dir(root), node)
    T.D.write_private(os.path.join(root, ".ipin-install"), b"install\n")
    return root

# ---- 1. raise to 3: purge blocked is reported, not fake success ----
root = fresh_root("purgefail", "pf-node")
code = T.D.owner_code(T._seed(root))
T.do_switch(root, "cap:status", "on", code=code, target="pf-node")
T.do_switch(root, "pool", "on", code=code)
con = sqlite3.connect(T.public_path(root))
con.execute("CREATE TRIGGER no_del BEFORE DELETE ON public_caps "
            "BEGIN SELECT RAISE(ABORT,'no'); END")
con.commit(); con.close()
out = T.do_cap_level(root, "status", 3, code=code)
check("raise3 blocked purge surfaces purge_error+warning",
      out["level"] == 3 and out["purge_error"]
      and "warning" in out and out["public_on"] is False
      and T.load_public(root)["shared_caps"] == [], str(out))
for lv in (True, 2.9, "3", 3.0):
    check("cap level type %r refused" % (lv,),
          refused(lambda lv=lv: T.do_cap_level(root, "status", lv,
                                               code=code)))

# ---- 2. fake-ok: TMPDIR env trick without marker is inert ----
home = os.path.join(tmp, "fakehome"); os.makedirs(home)
inst = os.path.join(home, ".ipin-tool"); os.makedirs(inst)
saved = {k: os.environ.get(k) for k in
         ("IPIN_DEBUG", "IPIN_SYSTEM_CONFIRM",
          "IPIN_TEST_CONFIRM_ROOT", "TMPDIR")}
try:
    os.environ.update(IPIN_DEBUG="1", IPIN_SYSTEM_CONFIRM="fake-ok",
                      IPIN_TEST_CONFIRM_ROOT=inst, TMPDIR=home)
    tempfile.tempdir = None
    check("fake-ok TMPDIR trick inert without marker",
          T.system_confirm("zh", "x", "x", root=inst)[0] is False)
finally:
    for k, v in saved.items():
        if v is None:
            os.environ.pop(k, None)
        else:
            os.environ[k] = v
    tempfile.tempdir = None

# ---- 3. seed corrupt menu10 (seed is a directory) + wipe links ----
root3 = fresh_root("seeddir", "seeddir-node")
os.remove(os.path.join(T.app_dir(root3), "seed"))
os.makedirs(os.path.join(T.app_dir(root3), "seed"))
env = dict(os.environ, IPIN_COLLECT_URL="off")
for k in ("IPIN_DEBUG", "IPIN_SYSTEM_CONFIRM",
          "IPIN_TEST_CONFIRM_ROOT"):
    env.pop(k, None)
r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                    "--root", root3, "--lang", "zh"],
                   input="10\nWIPE\n0\n", capture_output=True,
                   text=True, env=env)
check("menu10 seed-is-directory wipe recovery, no crash",
      "已抹除" in r.stdout and "Traceback" not in r.stderr
      and not os.path.exists(T.app_dir(root3)), r.stderr[-200:])
outside = os.path.join(tmp, "outside-app"); os.makedirs(outside)
with open(os.path.join(outside, "seed"), "wb") as f:
    f.write(b"truncated-outside-seed")
root3b = os.path.join(tmp, "wipelink"); os.makedirs(root3b)
os.symlink(outside, os.path.join(root3b, "app"))
T.D.write_private(os.path.join(root3b, ".ipin-install"), b"x")
T.do_wipe(root3b, None, "WIPE")
check("wipe symlinked app dir does not shred outside seed",
      open(os.path.join(outside, "seed"), "rb").read()
      == b"truncated-outside-seed"
      and not os.path.lexists(os.path.join(root3b, "app")))

# ---- 4. password rate limit: tamper clamp + parallel gate ----
root4 = fresh_root("pw", "pw-node")
code4 = T.D.owner_code(T._seed(root4))
T.do_grid(root4, "setup", "", "Correct Horse", code=code4)
for rec, label in (({"count": -100, "locked_until": 0}, "neg"),
                   ({"count": True, "locked_until": 0}, "bool"),
                   ({"count": 5, "locked_until": 9999999999}, "far")):
    T.D.write_private(T._pw_attempts_path(root4),
                      json.dumps(rec).encode())
    att = T._pw_attempts(root4)
    check("pw attempts tamper %s clamped" % label,
          0 <= att["count"] <= 1000
          and att["locked_until"] <= int(time.time()) + 3600,
          str(att))
T._pw_ok(root4)
results = []
def wrong_change():
    results.append(refused(lambda: T.do_grid(
        root4, "change-password", password="WrongPass99",
        new_password="NewPass99x")))
ths = [threading.Thread(target=wrong_change) for _ in range(8)]
[t.start() for t in ths]
[t.join() for t in ths]
check("parallel wrong change-password: only 5 KDF guesses counted",
      all(results) and T._pw_attempts(root4)["count"] == 5
      and T._pw_locked_remaining(root4) > 0,
      str(T._pw_attempts(root4)))
# malformed recover address does not count toward lockout
root4b = fresh_root("rec", "rec-node")
code4b = T.D.owner_code(T._seed(root4b))
T.do_grid(root4b, "setup", "", "Correct Horse", code=code4b)
for _ in range(3):
    refused(lambda: T.do_grid(root4b, "recover",
                              address="XXXXX-XXXXX-X",
                              password="Correct Horse"))
check("recover malformed address not counted",
      T._pw_attempts(root4b)["count"] == 0)
# owner code: 10 alternating failures lock + log coalesced
root4c = fresh_root("own", "own-node")
code4c = T.D.owner_code(T._seed(root4c))
for i in range(10):
    refused(lambda i=i: T.require_owner(
        root4c, "XXXX-XXXX", "wipe" if i % 2 else "cap-level:status"))
denied = [e for e in T._switch_entries(root4c)
          if e.get("action") == "denied"]
check("owner-code guessing locks after 10, log coalesced",
      refused(lambda: T.require_owner(root4c, code4c, "x"))
      and len(denied) <= 2, "denied=%d" % len(denied))

# ---- 5. 10-day real deletion: corrupt/orphan/head/future ----
seed = bytes(range(32)); now = int(time.time()); old = now - 11 * 86400
bk = os.path.join(tmp, "bkcorrupt")
st = GR.BackupStore(bk, seed, chunk_size=8)
st.put({"a": b"old-data-here"}, now=old)
mp = os.path.join(bk, "manifests", "00000001.enc")
open(mp, "wb").write(b"corrupt!")
for d in ("manifests", "chunks"):
    for fn in os.listdir(os.path.join(bk, d)):
        os.utime(os.path.join(bk, d, fn), (old, old))
check("expire deletes corrupt expired manifest+chunks",
      st.expire(now=now) == []
      and os.listdir(os.path.join(bk, "chunks")) == []
      and not os.path.exists(os.path.join(bk, "head.json")))
bk2 = os.path.join(tmp, "bkorphan")
st2 = GR.BackupStore(bk2, seed, chunk_size=8)
st2.put({"a": b"data1234"}, now=old)
os.remove(os.path.join(bk2, "manifests", "00000001.enc"))
os.remove(os.path.join(bk2, "head.json"))
for fn in os.listdir(os.path.join(bk2, "chunks")):
    os.utime(os.path.join(bk2, "chunks", fn), (old, old))
check("expire deletes orphan chunks past retention",
      st2.expire(now=now) == []
      and os.listdir(os.path.join(bk2, "chunks")) == [])
bk3 = os.path.join(tmp, "bkkeep")
st3 = GR.BackupStore(bk3, seed, chunk_size=8, keep_versions=2)
for i in range(3):
    st3.put({"a": ("data%d" % i).encode()}, now=now)
vs = st3.versions()
open(os.path.join(bk3, "manifests", "%08d.enc" % vs[0]),
     "wb").write(b"bad")
check("keep-versions prune survives corrupt oldest",
      st3.put({"a": b"data9"}, now=now)[0] == 4
      and len(st3.versions()) == 2, str(st3.versions()))
bk4 = os.path.join(tmp, "bkfuture")
st4 = GR.BackupStore(bk4, seed, chunk_size=8)
st4.put({"a": b"data1234"}, now=now + 365 * 86400)
check("future-dated backup labelled failed, restore refused",
      st4.status(now=now)["state"] == "failed"
      and raises(lambda: st4.restore(now=now)))
bk5 = os.path.join(tmp, "bkhead")
st5 = GR.BackupStore(bk5, seed, chunk_size=8)
st5.put({"a": b"old-data"}, now=old)
open(os.path.join(bk5, "head.json"), "w").write("{bad")
check("expire with corrupt head removes head+chunks",
      st5.expire(now=now) == []
      and not os.path.exists(os.path.join(bk5, "head.json"))
      and os.listdir(os.path.join(bk5, "chunks")) == [])

# ---- 6. envelope fingerprint / shape ----
root6 = fresh_root("env", "env-node")
code6 = T.D.owner_code(T._seed(root6))
short6 = T.ensure_short_address(root6)
diff = GR.new_short_address()
env_diff = GR.wrap_seed(diff.lower(), "Correct Horse", T._seed(root6),
                        "", short_address=diff)
json.dump(env_diff, open(T.grid_envelope_path(root6), "w"))
st6 = T.do_grid(root6, "status")
check("same-seed envelope with other short = mismatch, not set",
      st6["envelope_state"] == "mismatch"
      and st6["password_set"] is False
      and st6["short_address"] == short6
      and "envelope_repair" in st6, str(st6["envelope_state"]))
T.do_grid(root6, "reset-envelope", confirm="RESET", code=code6)
check("mismatch envelope reset repair works",
      not os.path.exists(T.grid_envelope_path(root6)))
env_ok = GR.wrap_seed("tutu", "Correct Horse", seed,
                      "ipin1" + "a" * 52)
for label, mut in (("v999", {"v": 999}),
                   ("huge blob", {"blob": GR._b64(b"x" * 100000)}),
                   ("huge salt", {"salt": GR._b64(b"s" * 10000)}),
                   ("bad address", {"address": "not-an-address"}),
                   ("noncanonical name", {"name": "TuTu"})):
    bad = dict(env_ok); bad.update(mut)
    check("envelope shape rejects %s" % label,
          GR.envelope_shape_ok(bad) is False
          and raises(lambda bad=bad: GR.unwrap_seed(
              bad, "Correct Horse")))
check("envelope shape accepts real envelope",
      GR.envelope_shape_ok(env_ok) is True)

# ---- 7. switch log: symlink/dir/denied-action command ----
root7 = fresh_root("loglink", "log-node")
outside_log = os.path.join(tmp, "outside.log")
open(outside_log, "w").write("keep\n")
os.symlink(outside_log, T._switch_log_path(root7))
check("switch-log symlink: append refused, outside untouched, "
      "verify bad",
      refused(lambda: T.do_telemetry(root7, "off"))
      and open(outside_log).read() == "keep\n"
      and T.verify_switch_log(root7)["ok"] is False)
root7b = fresh_root("logdir", "logdir-node")
code7b = T.D.owner_code(T._seed(root7b))
os.makedirs(T._switch_log_path(root7b))
check("switch-log directory: cap-level refused before mutation",
      refused(lambda: T.do_cap_level(root7b, "status", 3,
                                     code=code7b))
      and T.cap_level_of(root7b, "status") == 2)
root7c = fresh_root("cmd", "cmd-node")
T.do_telemetry(root7c, "off")
seq = T._command_seq_max(T._switch_entries(root7c)) + 1
for label, payload in (
        ("denied-action", {"seq": seq, "ts": int(time.time()),
                           "nonce": "nonce-denied-1",
                           "action": "denied", "item": "pool",
                           "value": "on", "prev": "external"}),
        ("dict-value", {"seq": seq, "ts": int(time.time()),
                        "nonce": "nonce-dict-12",
                        "action": "switch", "item": "pool",
                        "value": {"x": 1}, "prev": "external"})):
    cmd = dict(payload); cmd["sig"] = T._sign_switch(root7c, payload)
    check("signed command %s refused, seq not consumed" % label,
          refused(lambda cmd=cmd: T.apply_switch_command(root7c, cmd))
          and T.load_public(root7c)["enabled"] is False)
payload = {"seq": seq, "ts": int(time.time()),
           "nonce": "nonce-valid-12", "action": "switch",
           "item": "pool", "value": "on", "prev": "external"}
cmd = dict(payload); cmd["sig"] = T._sign_switch(root7c, payload)
check("valid signed command still applies at same seq",
      T.apply_switch_command(root7c, cmd) is not None
      and T.load_public(root7c)["enabled"] is True
      and T.verify_switch_log(root7c)["ok"])

# ---- 8. symlinks: public.db / grid-backup / ForceWipe ----
root8 = fresh_root("publink", "pub-node")
code8 = T.D.owner_code(T._seed(root8))
outside_db = os.path.join(tmp, "outside.db")
os.symlink(outside_db, T.public_path(root8))
pool8 = T.load_public(root8)
out8 = T.do_cap_level(root8, "status", 3, code=code8)
check("public.db symlink not followed, purge error surfaced",
      pool8["purge_error"] and pool8["enabled"] is False
      and out8["purge_error"] and not os.path.exists(outside_db))
root8b = fresh_root("bklink", "bk-node")
os.makedirs(os.path.join(tmp, "bk-outside"))
os.symlink(os.path.join(tmp, "bk-outside"),
           os.path.join(root8b, "grid-backup"))
check("grid-backup symlink: status failed, backup-now clean refuse",
      T.do_grid(root8b, "status")["backup"]["state"] == "failed"
      and refused(lambda: T.do_grid(root8b, "backup-now"))
      and os.listdir(os.path.join(tmp, "bk-outside")) == [])
fw_out = os.path.join(tmp, "fw-outside"); os.makedirs(fw_out)
open(os.path.join(fw_out, "keep.txt"), "w").write("keep")
fw_link = os.path.join(tmp, "fw-link"); os.symlink(fw_out, fw_link)
check("ForceWipe refuses symlinked local dir, target intact",
      raises(lambda: GR.ForceWipe(
          fw_link, os.path.join(tmp, "fw-backup"),
          os.path.join(tmp, "fw-state")))
      and open(os.path.join(fw_out, "keep.txt")).read() == "keep")

# ---- 9. KDF ceiling ----
for label, params in (("512MiB", {"n": 524288, "r": 8, "p": 1}),
                      ("p16", {"n": 131072, "r": 8, "p": 16}),
                      ("extra key", {"n": 131072, "r": 8, "p": 1,
                                     "x": 1})):
    bad = dict(env_ok); bad["kdf_params"] = params
    check("KDF ceiling rejects %s" % label,
          GR.envelope_shape_ok(bad) is False
          and raises(lambda params=params: GR.derive_key(
              "x", b"0" * 16, params)))

# ---- 10. RemoteLogin alias lock / stale alias / mutation / ctor ----
short_r = GR.new_short_address()
env_r = GR.wrap_seed("tutu", "Correct Horse", seed,
                     "ipin1" + "a" * 52, short_address=short_r)
rl = GR.RemoteLogin(); rl.register(env_r, "Correct Horse")
for _ in range(5):
    raises(lambda: rl.login("WrongPass99", "dev", now=1000,
                            name="tutu"))
check("alias counters unified: short/long locked with name",
      raises(lambda: rl.login("Correct Horse", "dev", now=1001,
                              address=short_r))
      and raises(lambda: rl.login("Correct Horse", "dev", now=1001,
                                  address="ipin1" + "a" * 52)))
rl2 = GR.RemoteLogin(); rl2.register(env_r, "Correct Horse")
env_r2 = GR.wrap_seed("tutu", "NewPass99x", seed,
                      "ipin1" + "a" * 52,
                      short_address=GR.new_short_address())
rl2.register(env_r2, "NewPass99x")
check("re-register drops stale short+old password",
      raises(lambda: rl2.login("Correct Horse", "dev", now=2000,
                               address=short_r))
      and rl2.login("NewPass99x", "dev", now=2000,
                    name="tutu")["level"] == "read_only")
rl3 = GR.RemoteLogin(); env_m = dict(env_r); rl3.register(env_m, "Correct Horse")
env_m["blob"] = GR._b64(b"x" * 89)
check("caller mutation after register does not break login",
      rl3.login("Correct Horse", "dev", now=3000,
                name="tutu")["level"] == "read_only")
for kw in ({"delay": -1}, {"session_ttl": 0},
           {"max_failures": 0}, {"lockout": -5}):
    check("RemoteLogin ctor rejects %s" % kw,
          raises(lambda kw=kw: GR.RemoteLogin(**kw)))
rl4 = GR.RemoteLogin(); rl4.register(env_r, "Correct Horse")
res4 = []
def wrong_login():
    res4.append(raises(lambda: rl4.login(
        "WrongPass99", "dev", now=5000, name="tutu")))
ths = [threading.Thread(target=wrong_login) for _ in range(8)]
[t.start() for t in ths]
[t.join() for t in ths]
check("parallel RemoteLogin guesses serialized at lockout",
      all(res4) and list(rl4.failures.values())[0][0] == 5,
      str(rl4.failures))
check("login now type validated",
      raises(lambda: rl4.login("Correct Horse", "dev", now="5000",
                               name="tutu")))

print("r3 audit A probes: %d ok / %d fail (PARTIAL)" % (ok, fail))
sys.exit(1 if fail else 0)
