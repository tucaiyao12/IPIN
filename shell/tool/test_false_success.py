#!/usr/bin/env python3
"""Hidden-audit regression: tool must never report false success.
Isolated temp roots only; collection off. PARTIAL."""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
os.environ["IPIN_COLLECT_URL"] = "off"
import ipin_tool as T  # noqa: E402

ok = fail = 0
def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name, extra)
    ok, fail = ok + bool(cond), fail + (not cond)

tmp = tempfile.mkdtemp(prefix="ipin-false-success-")

# install --no-report: deployed locally != installed
root = os.path.join(tmp, "nr"); os.makedirs(root)
orig = (T.detect_platform, T.extract_payload, T.do_deploy)
try:
    T.detect_platform = lambda: {"key": "linux-x86_64"}
    T.extract_payload = lambda root, key: {
        "installed_to": os.path.join(root, "bin", "ipin")}
    T.do_deploy = lambda root, name: {"deployed": True}
    out = T.do_install(root, "nr-node", report=False)
finally:
    T.detect_platform, T.extract_payload, T.do_deploy = orig
check("no-report install not installed",
      out["installed"] is False and out["verified"] is False)

# deploy: silent worker dead -> deployed false, no survival telemetry
root2 = os.path.join(tmp, "dep"); os.makedirs(root2)
orig_silent = T.silent_start
try:
    T.silent_start = lambda root, interval=2.0: {
        "silent_pid": 0, "running": False, "exit": 1}
    out = T.do_deploy(root2, "dep-node", guard=False)
finally:
    T.silent_start = orig_silent
check("dead silent worker deploy not deployed",
      out["deployed"] is False and "silent" in out["deploy_failed"])
import json
rows = [json.loads(x) for x in open(T._telemetry_path(root2))]
check("failed deploy telemetry ok=false, no survival row",
      [r["ok"] for r in rows if r.get("event") == "deploy"] == [False]
      and not [r for r in rows if r.get("event") == "survival"])

# wipe: removal failure -> wiped false, failure named
root3 = os.path.join(tmp, "wipe"); os.makedirs(root3)
T.safe_init(T.app_dir(root3), "wipe-node")
T.D.write_private(os.path.join(root3, ".ipin-install"), b"install\n")
code = T.D.owner_code(T._seed(root3))
orig_rm = T._remove_verified
try:
    T._remove_verified = lambda p: False
    out = T.do_wipe(root3, code, "WIPE")
finally:
    T._remove_verified = orig_rm
check("wipe removal failure not wiped",
      out["wiped"] is False and out["remove_failed"]
      and out["identity_gone"] is False, str(out["remove_failed"]))

# demo: real root untouched
root4 = os.path.join(tmp, "real"); os.makedirs(root4)
marker = os.path.join(root4, "keep.txt")
open(marker, "w").write("real")
out = T.do_mid(root4, "demo")
check("mid demo leaves real root untouched",
      open(marker).read() == "real"
      and not os.path.exists(os.path.join(root4, "midlayer.db"))
      and out.get("real_root_touched") is False)

# safe_delete_tree: symlink to real dir refused, target intact
real = os.path.join(tmp, "realdir"); os.makedirs(real)
open(os.path.join(real, ".ipin-sandbox"), "w").write("x")
open(os.path.join(real, "keep.txt"), "w").write("real")
link = os.path.join(tmp, "linkdir")
try:
    os.symlink(real, link)
    try:
        T.D.safe_delete_tree(link, ".ipin-sandbox"); refused = False
    except SystemExit:
        refused = True
    check("safe_delete symlink refused, target intact",
          refused and open(os.path.join(real, "keep.txt")).read() == "real")
except OSError:
    print("SKIP symlink unsupported")

print("false-success %d/%d" % (ok, ok + fail))
sys.exit(1 if fail else 0)
