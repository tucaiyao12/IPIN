#!/usr/bin/env python3
"""One-click install test: detection table + real Linux install
against a local HQ. Layered approval: the freshly installed node
starts pending (report/search refused), the HQ owner approves its
join, then a re-install reports and the marker search hits.
PARTIAL."""
import importlib.util, json, os, shutil, socket, subprocess, sys
import tempfile, time
os.environ["IPIN_COLLECT_URL"] = "off"  # tests never upload
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "ipin_tool", os.path.join(here, "ipin_tool.py"))
T = importlib.util.module_from_spec(spec); spec.loader.exec_module(T)
fails = []
def check(name, cond, extra=""):
    print(("OK  " if cond else "FAIL"), name, extra)
    if not cond: fails.append(name)

table = [(("Windows", "AMD64"), "windows-x86_64"),
         (("Linux", "x86_64"), "linux-x86_64"),
         (("Linux", "aarch64"), "linux-aarch64"),
         (("Linux", "armv7l"), "linux-arm"),
         (("Linux", "riscv64"), "linux-riscv64"),
         (("Darwin", "arm64"), "macos-arm64"),
         (("Darwin", "x86_64"), "macos-x86_64"),
         (("FreeBSD", "x86_64"), None)]
for (sysname, mach), want in table:
    got = T.detect_platform(sysname, mach)["key"]
    check(f"detect {sysname}/{mach}", got == want, f"-> {got}")

pyz = os.path.join(here, "ipin-tool.pyz")
man = json.loads(subprocess.run([sys.executable, pyz, "payload"],
                 capture_output=True, text=True).stdout)
for k in ("windows-x86_64", "linux-x86_64", "linux-aarch64",
          "macos-arm64", "macos-x86_64", "android-arm64",
          "android-apk", "wasm", "mini-thumb", "mini-riscv32"):
    check(f"payload {k}", k in man)

# payload extract: atomic + symlink-safe
_sym_tmp = tempfile.mkdtemp(prefix="ipin-payload-symlink-")
_victim = os.path.join(_sym_tmp, "victim")
open(_victim, "w").write("keep-me")
os.makedirs(os.path.join(_sym_tmp, "root", "bin"))
os.symlink(_victim, os.path.join(_sym_tmp, "root", "bin", "ipin"))
try:
    T.extract_payload(os.path.join(_sym_tmp, "root"), "linux-x86_64")
    _refused = False
except SystemExit:
    _refused = True
check("payload extract refuses symlink dest, victim untouched",
      _refused and open(_victim).read() == "keep-me")
shutil.rmtree(_sym_tmp, ignore_errors=True)

# --no-report: local deploy only, install unverified -> no install
# success telemetry row (deploy rows from do_deploy are separate)
_nr_root = tempfile.mkdtemp(prefix="ipin-noreport-")
_orig = (T.detect_platform, T.extract_payload, T.do_deploy)
try:
    T.detect_platform = lambda *a, **k: {"key": "linux-x86_64"}
    T.extract_payload = lambda root, key: {
        "installed_to": os.path.join(root, "bin", "ipin")}
    T.do_deploy = lambda root, name: {"deployed": True}
    _nr = T.do_install(_nr_root, "noreport-node", report=False)
finally:
    T.detect_platform, T.extract_payload, T.do_deploy = _orig
_nr_rows = []
if os.path.exists(T._telemetry_path(_nr_root)):
    _nr_rows = [json.loads(x) for x in open(T._telemetry_path(_nr_root))]
check("--no-report records no install success telemetry",
      _nr["telemetry"]["recorded"] is False
      and not [r for r in _nr_rows if r.get("event") == "install"],
      str((_nr.get("telemetry"), _nr_rows)))
shutil.rmtree(_nr_root, ignore_errors=True)

# local HQ (current native build, role=mid), then install via pyz
tmp = tempfile.mkdtemp(prefix="ipin-install-test-")
hq_home, root = os.path.join(tmp, "hq"), os.path.join(tmp, "tool")
os.makedirs(hq_home)
native = os.path.join(here, "..", "linux", "ipin")
env = dict(os.environ, IPIN_HOME=hq_home)
subprocess.run([native, "init", "install-test-hq"], env=env,
               capture_output=True)
s = socket.socket(); s.bind(("127.0.0.1", 0))
port = s.getsockname()[1]; s.close()
hq = subprocess.Popen([native, "hq", str(port), "--role", "mid"], env=env,
                      stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                      text=True)
try:
    time.sleep(1)
    r = subprocess.run([sys.executable, pyz, "--root", root,
                        "install", "--name", "install-test-linux",
                        "--hq", f"127.0.0.1:{port}"],
                       capture_output=True, text=True, timeout=120)
    print(r.stdout[-2000:], r.stderr[-500:])
    out = json.loads(r.stdout)
    check("install detected linux-x86_64",
          out["detect"]["key"] == "linux-x86_64")
    check("payload sha verified+extracted",
          os.path.isfile(out["payload"]["installed_to"]))
    node_id = out["deploy"]["identity"].get("id", "")
    check("deployed native identity", node_id.startswith("ipin1"))
    # unapproved stranger: report refused pending, no search hit
    check("report pending before approval",
          out["report"]["exit"] != 0
          and "pending join approval" in " ".join(out["report"]["tail"]),
          str(out["report"]))
    check("pending install reports installed=false",
          out.get("installed") is False, str(out.get("installed")))
    check("pending_approval prompt before approval",
          out.get("pending_approval") is True
          and "approve" in out.get("next_step", ""), str(out)[:400])
    check("search no hit before approval",
          not out.get("search", {}).get("hits"), str(out.get("search")))
    _rows = [json.loads(x) for x in
             open(os.path.join(root, "telemetry.jsonl"))]
    check("pending install telemetry ok=false, not success",
          [r["ok"] for r in _rows if r.get("event") == "install"]
          == [False], str(_rows))
    # owner approves the join (node requests, HQ identity decides)
    addr = f"127.0.0.1:{port}"
    rj = subprocess.run([native, "join", addr, "node", "mid",
                         "--id", "join-install-test-1"],
                        env=dict(os.environ,
                                 IPIN_HOME=os.path.join(root, "app")),
                        capture_output=True, text=True, timeout=30)
    check("join request pending", rj.returncode == 3
          and "pending" in rj.stdout, rj.stdout + rj.stderr)
    ra = subprocess.run([native, "approve", addr, "join-install-test-1",
                         node_id, "node", "mid", "approve", "--yes"],
                        env=env, capture_output=True, text=True,
                        timeout=30)
    check("owner approve join", ra.returncode == 0
          and "ok join" in ra.stdout, ra.stdout + ra.stderr)
    # re-install (identity kept): report + search now verify
    r = subprocess.run([sys.executable, pyz, "--root", root,
                        "install", "--name", "install-test-linux",
                        "--hq", addr],
                       capture_output=True, text=True, timeout=120)
    print(r.stdout[-2000:], r.stderr[-500:])
    out = json.loads(r.stdout)
    check("report exit 0 after approval", out["report"]["exit"] == 0,
          str(out["report"]))
    check("search marker hit after approval",
          out["search"]["hits"] is True, str(out.get("search")))
    # menu walkthrough: status then exit (bilingual menu kept)
    r2 = subprocess.run([sys.executable, pyz, "--root", root],
                        input="3\n0\n", capture_output=True, text=True,
                        timeout=60)
    check("menu bilingual numbered", " 2 安装" in r2.stdout
          and "11 公开" in r2.stdout
          and "共享池" not in r2.stdout
          and "种子" not in r2.stdout
          and "确认码" not in r2.stdout)
finally:
    hq.terminate()
    shutil.rmtree(tmp, ignore_errors=True)
print("FAILURES", len(fails), fails)
sys.exit(1 if fails else 0)
