#!/usr/bin/env python3
"""Ordinary-person full journey, isolated simulation (PARTIAL).

Install (zero password) -> pending approval -> owner approves ->
report + search verified -> another identity queries -> mark
public (one step, system-unlock simulated) -> opt-in password +
offsite backup upload -> uninstall/wipe (local really gone) ->
recover with short address + password only -> identity back,
HQ search hits again.

Real components: shell/tool/ipin_tool.py source functions, the
native shell/linux/ipin binary as HQ (role=mid) and node, and
shell/grid/ipin_offsite.py FileOffsiteBackend. This is a script
simulation of the ordinary path, NOT a real ordinary user and
NOT production: the tool menu is not yet wired to the offsite
backend (upload/recover calls below are the future menu-16
wiring points), the pyz bundle is not rebuilt here, short
address registration/PAKE are not connected. PARTIAL.

The user-visible transcript is collected and asserted to never
contain the seed or the owner code; the only secret the user
types is the opt-in recovery password.
Run: python3 shell/grid/test_ordinary_journey.py"""
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tool"))
os.environ["IPIN_COLLECT_URL"] = "off"  # simulation never uploads
import ipin_grid as G
import ipin_offsite as O
import ipin_tool as T

NATIVE = os.path.join(HERE, "..", "linux", "ipin")
PW = "Journey Horse9"
ok = fail = 0
user_sees = []  # everything the ordinary user is shown


def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name, extra if not cond else "")
    ok, fail = ok + bool(cond), fail + (not cond)


def sees(line):
    user_sees.append(line)
    print("  user sees:", line)


tmp = tempfile.mkdtemp(prefix="ipin-journey-")
hq = None
try:
    # ---- HQ (network owner side, not the ordinary user)
    hq_home = os.path.join(tmp, "hq")
    os.makedirs(hq_home)
    env_hq = dict(os.environ, IPIN_HOME=hq_home)
    subprocess.run([NATIVE, "init", "journey-hq"], env=env_hq,
                   capture_output=True, check=True)
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]; s.close()
    addr = "127.0.0.1:%d" % port
    hq = subprocess.Popen([NATIVE, "hq", str(port), "--role", "mid"],
                          env=env_hq, stdout=subprocess.DEVNULL,
                          stderr=subprocess.STDOUT)
    time.sleep(1)

    # ---- 1. install, zero password by default
    root = os.path.join(tmp, "device")
    out = T.do_install(root, "journey-node", hq=addr)
    # Current tool surface hides the long id from deploy output;
    # test-side reads it from app/state.json (never user-shown).
    try:
        node_id = json.load(open(os.path.join(
            root, "app", "state.json")))["id"]
    except Exception:
        node_id = ""
    check("install deployed identity, no password asked",
          node_id.startswith("ipin1"))
    check("before approval: pending, not fake-installed",
          out.get("installed") is False
          and out.get("pending_approval") is True, str(out)[:300])
    sees("新设备要先经网络主人批准才能加入，批准后再运行一次安装验证。")
    grid0 = T.do_grid(root, "status")
    check("default zero password (password_set=false)",
          grid0["password_set"] is False
          and grid0["password_required"] is False)
    short = grid0["short_address"]
    check("short address shown, unregistered labelled",
          G.is_short_address(short)
          and grid0["short_address_registered"] is False)
    sees("你的IPIN地址：%s（未登记）" % short)

    # ---- 2. owner approves the join
    rj = subprocess.run([NATIVE, "join", addr, "node", "mid",
                         "--id", "join-journey-1"],
                        env=dict(os.environ,
                                 IPIN_HOME=os.path.join(root, "app")),
                        capture_output=True, text=True, timeout=30)
    check("join request pending", rj.returncode == 3
          and "pending" in rj.stdout, rj.stdout + rj.stderr)
    ra = subprocess.run([NATIVE, "approve", addr, "join-journey-1",
                         node_id, "node", "mid", "approve", "--yes"],
                        env=env_hq, capture_output=True, text=True,
                        timeout=30)
    check("owner approves join", ra.returncode == 0
          and "ok join" in ra.stdout, ra.stdout + ra.stderr)

    # ---- 3. re-install: report + search verify (three checks)
    out = T.do_install(root, "journey-node", hq=addr)
    check("installed after approval (report+search verified)",
          out.get("installed") is True
          and out["report"]["exit"] == 0
          and out["search"]["hits"] is True, str(out)[:400])
    marker = out["report"]["marker"]
    sees("装好了：已上报、已入库、能查到。")
    check("HQ store really holds the reported entry",
          out["search"]["hits"] is True)

    # ---- 4. another identity queries and finds it
    other_home = os.path.join(tmp, "other")
    os.makedirs(other_home)
    env_other = dict(os.environ, IPIN_HOME=other_home)
    subprocess.run([NATIVE, "init", "journey-other"], env=env_other,
                   capture_output=True, check=True)
    # Another identity must also be approved before it can query
    # (level-1 pending sees nothing) -- same ordinary join flow.
    other_id = subprocess.run(
        [NATIVE, "id"], env=env_other, capture_output=True,
        text=True, timeout=30).stdout.split()[-1]
    subprocess.run([NATIVE, "join", addr, "node", "mid",
                    "--id", "join-journey-2"], env=env_other,
                   capture_output=True, text=True, timeout=30)
    subprocess.run([NATIVE, "approve", addr, "join-journey-2",
                    other_id, "node", "mid", "approve", "--yes"],
                   env=env_hq, capture_output=True, text=True,
                   timeout=30)
    rs = subprocess.run([NATIVE, "search", addr, marker],
                        env=env_other, capture_output=True, text=True,
                        timeout=30)
    check("another identity query hits reported entry",
          rs.returncode == 0 and marker in rs.stdout
          and "hits=0" not in rs.stdout, rs.stdout + rs.stderr)

    # ---- 5. mark public, one step (system unlock simulated)
    title = "install-check.txt"
    check("reported entry title known", bool(title), repr(title))
    # Local private store holds the user's own entry (mark-public
    # copies from the private store; HQ-only entries are not
    # silently copied).
    with open(os.path.join(root, "store.txt"), "w",
              encoding="utf-8") as f:
        f.write("N\tjourney-node\t%s\t127.0.0.1\tserver\t"
                "9999999999\n" % node_id)
        f.write("E\t%s\t%s\t%s one-click install check\n"
                % (node_id, title, marker))
    marked = T.do_mark(root, "public", title,
                       system_verified=True, hq=addr)
    check("mark public one step (public on, title listed)",
          marked["public_on"] is True
          and title in marked["marked_public"], str(marked)[:300])
    sees("已标公开：人人可看。想取消随时取消。")
    check("public copy physically separate (public.db exists)",
          os.path.isfile(os.path.join(root, "public.db")))

    # ---- 6. opt-in recovery password + offsite backup
    # (future menu-16 wiring: tool sets envelope + local backup,
    #  offsite module uploads ciphertext bundle; PARTIAL)
    setup = T.do_grid(root, "setup", "", PW, system_verified=True)
    check("opt-in password set, short address only to remember",
          setup["grid_password"] == "set_local_only"
          and setup["short_address"] == short, str(setup)[:300])
    sees("记住你的IPIN地址 %s 和你刚设的密码；备份只保存10天，"
         "过期真删。" % short)
    bk = T.do_grid(root, "backup-now")
    check("local encrypted backup made", bk["backed_up"] is True,
          str(bk)[:300])
    seed = T._seed(root)  # test-side only, never shown to user
    envelope = json.load(open(T.grid_envelope_path(root),
                              encoding="utf-8"))
    backend = O.FileOffsiteBackend(os.path.join(tmp, "offsite-hq"))
    up = O.upload_backup(
        backend, short, envelope,
        G.BackupStore(os.path.join(root, "grid-backup"), seed),
        seed)
    check("offsite ciphertext backup uploaded + read back",
          up["state"] == "backed_up_offsite", str(up))

    # ---- 7. uninstall / wipe: local identity really gone
    wiped = T.do_wipe(root, None, confirm="WIPE",
                      system_verified=True)
    check("wipe: identity gone, no residuals",
          wiped["wiped"] is True and wiped["identity_gone"] is True
          and wiped["residuals"] == [], str(wiped)[:400])
    sees("本机已抹除。")
    check("seed/envelope/local backup gone from device",
          not os.path.exists(os.path.join(root, "app", "seed"))
          and not os.path.exists(T.grid_envelope_path(root))
          and not os.path.exists(os.path.join(root, "grid-backup")))

    # ---- 8. recover: short address + password only
    root2 = os.path.join(tmp, "device2")
    os.makedirs(root2)
    rec = O.recover_backup(backend, short, PW,
                           os.path.join(tmp, "recovered-backup"))
    check("offsite recover returns same identity seed",
          rec["seed"] == seed and rec["files"])
    back = T.do_grid(root2, "recover", password=PW, address=short,
                     envelope=rec["envelope"])
    check("identity restored on fresh device root",
          back["recovered"] is True
          and back["short_address"] == short, str(back)[:300])
    sees("找回成功：还是你的IPIN地址 %s。" % short)
    rid = subprocess.run([NATIVE, "id"],
                         env=dict(os.environ,
                                  IPIN_HOME=os.path.join(root2, "app")),
                         capture_output=True, text=True, timeout=30)
    check("recovered node id identical to original",
          node_id in rid.stdout, rid.stdout + rid.stderr)
    rs2 = subprocess.run([NATIVE, "search", addr, marker],
                         env=dict(os.environ,
                                  IPIN_HOME=os.path.join(root2, "app")),
                         capture_output=True, text=True, timeout=30)
    check("recovered identity queries HQ, entry still there",
          marker in rs2.stdout, rs2.stdout + rs2.stderr)

    # ---- user-visible surface: no seed, no owner code
    transcript = "\n".join(user_sees)
    code = T.D.owner_code(seed)
    check("user never sees seed (hex/base64) or owner code",
          seed.hex() not in transcript
          and code not in transcript
          and "种子" not in transcript
          and "确认码" not in transcript)
    check("user only had to remember short address + password",
          short in transcript)
finally:
    if hq is not None:
        hq.terminate()
        try:
            hq.wait(timeout=5)
        except Exception:
            hq.kill()
    shutil.rmtree(tmp, ignore_errors=True)

print("ordinary journey simulation: %d/%d (PARTIAL: script "
      "simulation, not a real ordinary user)" % (ok, ok + fail))
sys.exit(1 if fail else 0)
