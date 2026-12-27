#!/usr/bin/env python3
"""Audit 2026-12-27 tool+grid adversarial regressions (PARTIAL).
Isolated temp roots only; no production/Meizu/Samsung/real seed.
Run: python3 shell/tool/test_audit_regressions.py"""
import json, os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ["IPIN_COLLECT_URL"] = "off"
import ipin_tool as T  # noqa: E402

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

tmp = tempfile.mkdtemp(prefix="ipin-audit-reg-")
root = os.path.join(tmp, "tool"); os.makedirs(root)
T.safe_init(T.app_dir(root), "audit-node")
T.D.write_private(os.path.join(root, ".ipin-install"), b"install\n")
seed = T._seed(root); code = T.D.owner_code(seed)
owner_id = T._owner_node_id(root)

# 1. level-3 never public (cap, switch, legacy row blocked)
check("light.sim cap-add refused with owner code",
      refused(lambda: T.do_public(root, "cap-add", code=code,
                                  target="audit-node",
                                  capability="light.sim"))
      and T._shared_caps(root) == [])
check("cap pool_eligible false for all L3",
      all(not c["pool_eligible"] for c in T.cap_levels(root)
          if c["level"] >= 3))
# legacy L3 row planted directly in public.db is not reported live
db = T._public_db(root)
try:
    db.add_cap("audit-node", "light.sim", 3, 30, 60, 0, l3_enabled=True)
    planted = True
except Exception:
    planted = False
pool = T.load_public(root)
check("legacy L3 row blocked in status (gateway add may also refuse)",
      pool["shared_caps"] == [] and
      (not planted or len(pool["blocked_legacy_level3_caps"]) == 1),
      str(pool.get("blocked_legacy_level3_caps")))
check("switches page L3 never on",
      T.switches_page(root, "audit-node")["shared_by_level"]["3"] == [])

# mark public ownership / level
store = os.path.join(tmp, "store.txt")
with open(store, "w", encoding="utf-8") as f:
    f.write("N\tother\tipin1othernode\t127.0.0.1\tserver\t9999999999\n")
    f.write("E\tipin1othernode\ttheir note\tbody\n")
    f.write("N\taudit-node\t%s\t127.0.0.1\tserver\t9999999999\n" % owner_id)
    f.write("E\t%s\tmy note\tbody\n" % owner_id)
check("mark other node's entry refused",
      refused(lambda: T.do_mark(root, "public", "their note",
                                store=store, code=code))
      and T.do_mark(root, "list")["marked_public"] == [])
check("cap-add for other target refused",
      refused(lambda: T.do_public(root, "cap-add", code=code,
                                  target="someone-else",
                                  capability="status")))

# 2. self-signed switch command from another identity refused
other_root = os.path.join(tmp, "other"); os.makedirs(other_root)
T.safe_init(T.app_dir(other_root), "attacker")
entries = T._switch_entries(root)
payload = {"seq": T._command_seq_max(entries) + 50,
           "ts": int(time.time()), "nonce": "attackernonce123",
           "action": "switch", "item": "pool", "value": "on",
           "prev": "external"}
cmd = dict(payload); cmd["sig"] = T._sign_switch(other_root, payload)
check("self-signed switch (other owner id) refused",
      refused(lambda: T.apply_switch_command(root, cmd))
      and T.load_public(root)["enabled"] is False, str(cmd["sig"])[:80])
check("malformed switch command refused, no crash",
      refused(lambda: T.apply_switch_command(
          root, {"seq": "x", "ts": None, "nonce": 1})))
r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                    "--root", root, "switch-apply", "{not json"],
                   capture_output=True, text=True)
check("CLI malformed switch JSON refused cleanly",
      r.returncode == 2 and "Traceback" not in r.stderr)

# 3/4. menu10 confirm not overridden; menu16 setup needs confirm
def menu_run(inp, root_=None, extra=None):
    env = dict(os.environ, IPIN_COLLECT_URL="off")
    env.pop("IPIN_DEBUG", None); env.pop("IPIN_SYSTEM_CONFIRM", None)
    env.update(extra or {})
    r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                        "--root", root_ or root, "--lang", "zh"],
                       input=inp, capture_output=True, text=True, env=env)
    return r.stdout + r.stderr

out = menu_run("10\nWIPE\n0\n")
check("menu10 without system confirm deletes nothing, no false wiped",
      T._seed(root) is not None and "已抹除" not in out
      and "什么都没删" in out, out[-300:])
# fake-ok hook must not work on a non-temp-looking root name
fake_root = os.path.join(tmp, "realinstall"); os.makedirs(fake_root)
# (tmp path contains tmp segment, so use direct API check instead)
ok_fake, _ = T.system_confirm("zh", "x", "x", root="/home/user/.ipin-tool")
check("fake-ok hook inert on real root (env unset here)", ok_fake is False)

# grid setup: no confirm / wrong code / race / readback
check("grid setup no code refused",
      refused(lambda: T.do_grid(root, "setup", "", "Correct Horse"))
      and not os.path.exists(T.grid_envelope_path(root)))
check("grid setup wrong code refused",
      refused(lambda: T.do_grid(root, "setup", "", "Correct Horse",
                                code="XXXX-XXXX"))
      and not os.path.exists(T.grid_envelope_path(root)))
out = T.do_grid(root, "setup", "", "Correct Horse", code=code)
check("grid setup truth labels",
      out["remote_recovery_connected"] is False
      and out["short_address_registered"] is False
      and "NOT connected" in out["note"])
check("grid setup second time refused, envelope unchanged",
      refused(lambda: T.do_grid(root, "setup", "", "OtherPass99",
                                code=code)))
env = json.load(open(T.grid_envelope_path(root)))
check("envelope fingerprint bound to this seed",
      env["fingerprint"] == T.GR.identity_fingerprint(seed))
st = T.do_grid(root, "status")
check("grid status: not connected, same disk, unregistered",
      st["remote_recovery_connected"] is False
      and st["backup_same_disk"] is True
      and st["short_address_registered"] is False
      and st["backup"]["state"] in ("none", "pending", "failed",
                                    "backed_up", "expired"))

# short address: corrupt record not silently replaced
sp = T.short_address_path(root)
orig_short = T.ensure_short_address(root)
# envelope holds the short; corrupt the side record in a fresh root
root2 = os.path.join(tmp, "tool2"); os.makedirs(root2)
T.safe_init(T.app_dir(root2), "node2")
short2 = T.ensure_short_address(root2)
with open(T.short_address_path(root2), "w") as f:
    f.write("{corrupt")
info = T.short_address_info(root2)
check("corrupt short record reported, not silently swapped",
      info["state"] == "corrupt" and info["short_address"] == ""
      and open(T.short_address_path(root2)).read() == "{corrupt")
check("short address unregistered explicit",
      T.short_address_info(root)["registered"] is False
      and orig_short)

# CLI owner-code / backup export confirmation
r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                    "--root", root, "owner-code"],
                   capture_output=True, text=True)
check("CLI owner-code without confirm refused, code not shown",
      r.returncode == 2 and code not in r.stdout)
dest = os.path.join(tmp, "seed-backup.json")
r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                    "--root", root, "backup", dest],
                   capture_output=True, text=True)
check("CLI backup without confirm refused, no file",
      r.returncode == 2 and not os.path.exists(dest))

# HQ cwd implantation ignored
plant = os.path.join(tmp, "planted"); os.makedirs(plant)
with open(os.path.join(plant, "ipin-tool.local.json"), "w") as f:
    json.dump({"hq": "attacker.example.org:9999"}, f)
cwd = os.getcwd()
try:
    os.chdir(plant)
    hq = T.resolve_hq(root2)
finally:
    os.chdir(cwd)
check("cwd HQ preset ignored", "attacker" not in hq, hq)
check("malformed HQ rejected", T._valid_hq("http://x:1") is False
      and T._valid_hq("host:99999") is False
      and T._valid_hq("host.example:8093") is True)

# status JSON leaks: no root path, long id, name, seed path
blob = json.dumps(T.do_status(root), ensure_ascii=False)
check("status JSON no path/long-id/name leak",
      root not in blob and owner_id not in blob
      and "audit-node" not in blob and "seed" not in blob.lower()
      .replace("seed_present", "").replace("seed_backup", "")
      .replace("seed_reminder", "").replace("seed_backup_entry", "")
      .replace("seed_custody", ""), blob[:200])

# wipe residuals honest: unknown file remains -> wiped False
root3 = os.path.join(tmp, "tool3"); os.makedirs(root3)
T.safe_init(T.app_dir(root3), "node3")
T.D.write_private(os.path.join(root3, ".ipin-install"), b"install\n")
with open(os.path.join(root3, "unknown-keep.txt"), "w") as f:
    f.write("keep")
out = T.do_wipe(root3, T.D.owner_code(T._seed(root3)), "WIPE")
check("wipe with unknown residual not reported wiped",
      out["wiped"] is False and "unknown-keep.txt" in out["residuals"]
      and out["identity_gone"] is True, str(out["residuals"]))
check("wipe wording: remote recovery not connected",
      "NOT connected" in out["reinstall"])

# menu16 wording truth (no 远程恢复已开)
out = menu_run("16\n4\n0\n")
check("menu16 status truth wording",
      "未接通" in out and "远程恢复已开" not in out
      and "未登记" in out, out[-400:])

print("audit regressions: %d ok / %d fail (PARTIAL)" % (ok, fail))
sys.exit(1 if fail else 0)
