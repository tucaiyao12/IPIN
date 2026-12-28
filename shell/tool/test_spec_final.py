#!/usr/bin/env python3
"""Final-spec tool test (2026-12-26, PARTIAL): one-page switches,
per-item grading, shared pool item-by-item, owner confirmation,
signed anti-replay switch commands, collection consent, wipe and
forgot-password paths. Isolated temp roots only; production pool,
Meizu survival and Yeshu untouched.
Run: python3 shell/tool/test_spec_final.py
"""
import json, os, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ["IPIN_COLLECT_URL"] = "off"  # tests never upload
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

tmp = tempfile.mkdtemp(prefix="ipin-spec-final-")
root = os.path.join(tmp, "tool")
os.makedirs(root)
state = T.safe_init(T.app_dir(root), "spec-node")
T.D.write_private(os.path.join(root, ".ipin-install"), b"install\n")
seed = T._seed(root)
code = T.D.owner_code(seed)
fp1 = T.D.fingerprint(seed)
check("identity deployed isolated", bool(seed), state.get("id", ""))

# Menu 1-11 basic; 12-16 behind A, labelled half-finished
# (2026-12-27 owner decision). No paper mention.
for lang, words, half in (
        ("zh", ["试用", "安装", "状态", "权限", "接口", "备份",
                "设备互联", "查数据", "设备能力", "卸载抹除", "公开"],
         ["跨设备安装（半成品）", "一页开关（半成品）",
          "收集同意（半成品）", "恢复帮助（半成品）",
          "可选：远程恢复（半成品）"]),
        ("en", ["Sandbox", "Install", "Status", "Permission",
                "Interfaces", "Backup", "Mesh", "Find data",
                "Capabilities", "Uninstall / Wipe", "Public"],
         ["Cross-device install (half-finished)",
          "Switches (half-finished)",
          "Collection (half-finished)",
          "Recovery help (half-finished)",
          "Optional: remote recovery (half-finished)"])):
    r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                        "--root", root, "--lang", lang],
                       input="0\n", capture_output=True, text=True)
    r2 = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                         "--root", root, "--lang", lang],
                        input="A\n0\n", capture_output=True, text=True)
    check("menu %s items" % lang,
          all(w in r.stdout for w in words)
          and not any(w in r.stdout for w in half)
          and all(w in r2.stdout for w in half)
          and "论文" not in r.stdout and "paper" not in r.stdout.lower())
    # Default path: no seed / owner code / password setup / pool.
    bad = ["种子", "确认码", "设置密码", "密码设置", "共享池",
           "seed", "owner code", "password", "shared pool"]
    check("default menu %s hides internals" % lang,
          not any(w in r.stdout.lower() for w in bad), r.stdout)

# D toggles result detail (menu descriptions always shown,
# 2026-12-27 ordinary-user menu)
env = {k: v for k, v in os.environ.items() if k != "IPIN_DEBUG"}
for inp, want_msg in (
        ("0\n", None),
        ("D\n0\n", "详情已开"),
        ("D\nD\n0\n", "详情已关")):
    r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                        "--root", root, "--lang", "zh"],
                       input=inp, capture_output=True, text=True, env=env)
    check("menu D toggle %r" % inp,
          "第一次用选这个，自动装好" in r.stdout
          and (want_msg is None or want_msg in r.stdout))

page = T.switches_page(root, "spec-node")
items = {i["id"]: i for i in page["items"]}
check("switches default safe off",
      page["pool_on"] is False
      and not any(i["on"] for i in page["items"]
                  if i["id"].startswith("cap:"))
      and page["shared_by_level"] == {"1": [], "2": [], "3": []}
      and page["data_level3_shared"] is False)
check("telemetry default consent on", items["telemetry"]["on"] is True)
check("per-item grading floors",
      {c["name"]: c["level"] for c in T.cap_levels(root)} ==
      {"code.list": 1, "status": 2, "files.list": 2, "code.read": 2,
       "light.sim": 3, "code.run": 3, "code.write": 3})

# mistaken / unauthorised opens refused, state unchanged
check("open pool no code refused",
      refused(lambda: T.do_switch(root, "pool", "on"))
      and T.load_public(root)["enabled"] is False)
check("open pool wrong code refused",
      refused(lambda: T.do_switch(root, "pool", "on", code="XXXX-XXXX"))
      and T.load_public(root)["enabled"] is False)
check("open L3 cap wrong code refused",
      refused(lambda: T.do_switch(root, "cap:light.sim", "on",
                                  code="XXXX-XXXX", target="spec-node"))
      and T._shared_caps(root) == [])
check("change grading wrong code refused",
      refused(lambda: T.do_cap_level(root, "status", 3, code="XXXX-XXXX"))
      and T.cap_level_of(root, "status") == 2)
check("never-pool code.run refused even with owner code",
      refused(lambda: T.do_switch(root, "cap:code.run", "on",
                                  code=code, target="spec-node")))
check("never-pool data.delete refused",
      refused(lambda: T.do_public(root, "cap-add", code=code,
                                  target="spec-node",
                                  capability="data.delete")))

# owner grading: raise ok, lower below floor refused, reset ok
out = T.do_cap_level(root, "status", 3, code=code)
check("owner raises grading", out["level"] == 3)
check("lower below floor refused",
      refused(lambda: T.do_cap_level(root, "light.sim", 2, code=code)))
out = T.do_cap_level(root, "status", 0, code=code)
check("grading reset to floor", out["level"] == 2)

# level-3 cap can NEVER be marked public, even by owner (audit)
check("L3 light.sim public refused even with owner code",
      refused(lambda: T.do_switch(root, "cap:light.sim", "on",
                                  code=code, target="spec-node"))
      and T._shared_caps(root) == [])
# owner opens L2 item + pool item-by-item; closing needs no code
T.do_switch(root, "cap:status", "on", code=code, target="spec-node")
T.do_switch(root, "pool", "on", code=code)
page = T.switches_page(root, "spec-node")
check("L2 item shared by level page, L3 never",
      page["pool_on"] and page["shared_by_level"]["2"] == ["cap:status"]
      and page["shared_by_level"]["3"] == [])
T.do_switch(root, "cap:status", "off", target="spec-node")
check("close item no code, immediate",
      T._shared_caps(root) == [])
T.do_switch(root, "pool", "off")
check("close pool no code", T.load_public(root)["enabled"] is False)

# data item: owner copy one entry, revoke without code
store = os.path.join(tmp, "store.txt")
owner_id = T._owner_node_id(root)
with open(store, "w", encoding="utf-8") as f:
    f.write("N\tspec-node\t%s\t127.0.0.1\tserver\t9999999999\n" % owner_id)
    f.write("E\t%s\tshared note\tshared-body\n" % owner_id)
    f.write("E\t%s\tprivate note\tprivate-body\n" % owner_id)
check("data add wrong code refused",
      refused(lambda: T.do_public(root, "add", title="shared note",
                                  store=store, code="XXXX-XXXX")))
T.do_public(root, "add", title="shared note", store=store, code=code)
check("data item copied one by one",
      T.load_public(root)["titles"] == ["shared note"])
T.do_public(root, "remove", title="shared note")
check("data revoke no code", T.load_public(root)["titles"] == [])

# mark public one step + legacy compat + unmark strictness
out = T.do_mark(root, "public", "shared note", store=store, code=code)
check("mark public one step enables+copies",
      out["marked_public"] == ["shared note"] and out["public_on"])
out = T.do_mark(root, "unmark", "shared note")
check("unmark deletes copy", out["marked_public"] == [])
check("unmark again refused, not false success",
      refused(lambda: T.do_mark(root, "unmark", "shared note")))
check("mark wrong code refused",
      refused(lambda: T.do_mark(root, "public", "shared note",
                                store=store, code="XXXX-XXXX"))
      and T.do_mark(root, "list")["marked_public"] == [])

# ordinary-user menus: status one screen, 6/10/11/15/16 wording
import re as _re, shutil as _sh
root_m = os.path.join(tmp, "menu-root"); os.makedirs(root_m)
T.safe_init(T.app_dir(root_m), "menu-node")
T.D.write_private(os.path.join(root_m, ".ipin-install"), b"install\n")
with open(os.path.join(root_m, "store.txt"), "w", encoding="utf-8") as f:
    mid = T._owner_node_id(root_m)
    f.write("N\tmenu-node\t%s\t127.0.0.1\tserver\t9999999999\n" % mid)
    f.write("E\t%s\tshared note\tshared-body\n" % mid)
def menu_run(inp, extra=None):
    env = dict(os.environ, IPIN_COLLECT_URL="off")
    env.pop("IPIN_DEBUG", None); env.update(extra or {})
    r = subprocess.run([sys.executable, os.path.join(HERE, "ipin_tool.py"),
                        "--root", root_m, "--lang", "zh"],
                       input=inp, capture_output=True, text=True, env=env)
    return r.stdout + r.stderr
out = menu_run("3\n0\n")
check("status one screen: short address only",
      _re.search(r"IPIN地址：[0-9A-Z]{5}-[0-9A-Z]{5}-[0-9A-Z]", out)
      and "ipin1" not in out and "menu-node" not in out
      and not any(w in out for w in
                  ("种子", "确认码", "密码", "共享池")), out)
out = menu_run("6\n0\n")
check("menu6 backup 10 days, no seed/location",
      "10天" in out and not any(w in out for w in
                                ("种子", "U盘", "路径")), out)
out = menu_run("15\n0\n")
check("menu15 recovery help hides internals",
      "IPIN地址" in out and not any(w in out for w in
                                    ("种子", "确认码")), out)
out = menu_run("10\n0\n0\n")
check("menu10 wipe wording, no owner code, confirm not overridden",
      "还没接通" in out and "确认码" not in out
      and "已抹除" not in out
      and T._seed(root_m) is not None, out)
out = menu_run("16\n0\n0\n")
check("menu16 optional, password only, no name",
      "可选" in out and "只设密码" in out and "名字" not in out, out)
open(os.path.join(root_m, ".ipin-test-confirm"), "w").write("test\n")
out = menu_run("11\n1\nshared note\n0\n",
               {"IPIN_DEBUG": "1", "IPIN_SYSTEM_CONFIRM": "fake-ok",
                "IPIN_TEST_CONFIRM_ROOT": root_m})
check("menu11 mark public one key (system confirm)",
      T.do_mark(root_m, "list")["marked_public"] == ["shared note"], out)
out = menu_run("11\n2\nshared note\n0\n")
check("menu11 unmark one key",
      T.do_mark(root_m, "list")["marked_public"] == [], out)

# Grid: password only on opt-in, short address, wipe + recover
fp_m = T.D.fingerprint(T._seed(root_m))
check("grid default zero-password",
      T.do_grid(root_m, "status")["password_required"] is False
      and T.do_grid(root_m, "status")["password_set"] is False)
check("grid setup without owner confirm refused (no first-come bind)",
      refused(lambda: T.do_grid(root_m, "setup", "", "Correct Horse"))
      and not os.path.exists(T.grid_envelope_path(root_m)))
out = T.do_grid(root_m, "setup", "", "Correct Horse",
                code=T.D.owner_code(T._seed(root_m)))
check("grid setup truth: remote not connected",
      out["remote_recovery_connected"] is False
      and out["short_address_registered"] is False)
short = out["short_address"]
check("grid setup shows short address only",
      _re.fullmatch(r"[0-9A-Z]{5}-[0-9A-Z]{5}-[0-9A-Z]", short)
      and "name" not in out, str(out))
envelope = json.load(open(T.grid_envelope_path(root_m)))
out = T.do_wipe(root_m, T.D.owner_code(T._seed(root_m)), "WIPE")
check("wipe erases local grid envelope/backup",
      out["wiped"] and T._seed(root_m) is None
      and not os.path.exists(T.grid_envelope_path(root_m)),
      str(out))
check("recover wrong password refused",
      refused(lambda: T.do_grid(root_m, "recover", password="nope",
                                address=short, envelope=envelope)))
out = T.do_grid(root_m, "recover", password="Correct Horse",
                address=short.lower(), envelope=envelope)
check("recover by short address + password, same identity",
      out["recovered"] and out["short_address"] == short
      and T.D.fingerprint(T._seed(root_m)) == fp_m, str(out))

# telemetry: whitelist fields only, off clears + stops, on resumes
T.record_telemetry(root, "deploy", True)
T.record_telemetry(root, "survival", True)
rows = [json.loads(x) for x in open(T._telemetry_path(root))]
check("telemetry fields whitelist",
      rows and all(set(r) == {"ts", "event", "ok", "system", "machine"}
                   for r in rows)
      and {r["event"] for r in rows} == {"deploy", "survival"})
out = T.do_telemetry(root, "off")
check("telemetry off clears queue",
      out["consent"] is False and out["queued_local"] == 0
      and T.record_telemetry(root, "deploy", True)["recorded"] is False)
T.do_telemetry(root, "on", code=code)
check("telemetry back on records",
      T.record_telemetry(root, "deploy", False)["recorded"] is True)

# signed switch command: valid applies, replay/forged/stale refused
entries = T._switch_entries(root)
payload = {"seq": T._command_seq_max(entries) + 100,
           "ts": int(time.time()), "nonce": "testnonce1234567",
           "action": "switch", "item": "pool", "value": "on",
           "prev": "external"}
cmd = dict(payload); cmd["sig"] = T._sign_switch(root, payload)
out = T.apply_switch_command(root, cmd)
check("signed switch command applies",
      T.load_public(root)["enabled"] is True)
check("replayed switch command refused",
      refused(lambda: T.apply_switch_command(root, cmd)))
forged = dict(cmd); forged["seq"] += 100; forged["nonce"] = "forgednonce12345"
forged["sig"] = {"alg": "ed25519", "id": cmd["sig"].get("id", ""),
                 "sig": "00" * 64}
check("forged switch command refused",
      refused(lambda: T.apply_switch_command(root, forged)))
stale = dict(cmd); stale["seq"] += 200; stale["nonce"] = "stalenonce123456"
stale["ts"] = int(time.time()) - 10000
stale["sig"] = T._sign_switch(root, {k: stale[k] for k in payload})
check("stale switch command refused",
      refused(lambda: T.apply_switch_command(root, stale)))
T.do_switch(root, "pool", "off")
log = T.verify_switch_log(root)
check("switch log chain+signatures verify", log["ok"], str(log))

# forgot: backup -> wipe guards -> restore same identity
backup = os.path.join(tmp, "backup.json")
check("backup export without confirm refused",
      refused(lambda: T.do_backup(root, backup))
      and not os.path.exists(backup))
T.do_backup(root, backup, code=code, confirm_export="EXPORT-SEED")
check("forgot explain: no backdoor",
      T.do_forgot(root)["backdoor"] is False)
check("wipe no second confirmation refused",
      refused(lambda: T.do_wipe(root, code, ""))
      and T._seed(root) is not None)
check("wipe wrong code refused, nothing deleted",
      refused(lambda: T.do_wipe(root, "XXXX-XXXX", "WIPE"))
      and T._seed(root) is not None)
out = T.do_wipe(root, code, "WIPE")
check("wipe erases identity/data/pool",
      out["wiped"] and out["identity_gone"]
      and not os.path.exists(os.path.join(root, "public.db"))
      and not os.path.exists(os.path.join(root, "config.json")),
      str(out))
out = T.do_forgot(root, backup)
check("forgot restore from seed backup same identity",
      T.D.fingerprint(T._seed(root)) == fp1, out.get("path", ""))
# wipe again, reinstall = new identity, old code invalid
T.do_wipe(root, code, "抹除")
state2 = T.safe_init(T.app_dir(root), "spec-node-2")
fp2 = T.D.fingerprint(T._seed(root))
check("reinstall after wipe is new identity", fp2 != fp1)
check("old owner code invalid for new identity",
      refused(lambda: T.do_wipe(root, code, "WIPE")))

# deploy path: seed reminder + telemetry rows (isolated, no guard)
root2 = os.path.join(tmp, "deploy-root")
out = T.do_deploy(root2, "deploy-node", guard=False)
check("deploy reminder: address+password, 10-day backup",
      "10天" in out["seed_reminder"]["zh"]
      and "10-day" in out["seed_reminder"]["en"]
      and "种子" not in out["seed_reminder"]["zh"])
rows = [json.loads(x) for x in open(T._telemetry_path(root2))]
check("deploy telemetry deploy+survival",
      {r["event"] for r in rows} == {"deploy", "survival"})
code2 = T.D.owner_code(T._seed(root2))
T.do_wipe(root2, code2, "WIPE")
check("deploy root wiped clean", T._seed(root2) is None)

print("spec-final tool: %d ok, %d fail" % (ok, fail))
raise SystemExit(1 if fail else 0)
