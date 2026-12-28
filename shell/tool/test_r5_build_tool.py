#!/usr/bin/env python3
"""R5 regression: build_tool refuses to build a partial package.

R5 mid / J-4: a missing payload platform used to only print WARN
and still write a pyz (405KB partial shipped as release). Now every
missing platform is reported and nothing is written; a complete
payload tree builds and the manifest lists every platform.
Run: python3 shell/tool/test_r5_build_tool.py
"""
import json
import os
import shutil
import subprocess
import sys
import tempfile
import zipfile

HERE = os.path.dirname(os.path.abspath(__file__))
SRC = os.path.join(HERE, "build_tool.py")
CHECKS = []

PAYLOADS = [
    "windows/ipin.exe", "linux/ipin-static-opt",
    "mini/build/ipin-mini-aarch64-linux-musl",
    "mini/build/ipin-mini-arm-linux-musleabihf",
    "mini/build/ipin-mini-riscv64-linux-musl",
    "macos/ipin-aarch64-macos-opt", "macos/ipin-x86_64-macos-opt",
    "android/ipin-android-opt", "apk/ipin.apk", "wasm/ipin.wasm",
]
KEYS = ["windows-x86_64", "linux-x86_64", "linux-aarch64",
        "linux-arm", "linux-riscv64", "macos-arm64", "macos-x86_64",
        "android-arm64", "android-apk", "wasm"]


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name,
          "" if cond else str(detail)[:300])
    return cond


def make_tree(root, payloads):
    shell = os.path.join(root, "shell")
    for sub in ("tool", "deploy", "gateway", "midlayer", "grid"):
        os.makedirs(os.path.join(shell, sub))
    shutil.copy(SRC, os.path.join(shell, "tool", "build_tool.py"))
    for rel in ("tool/ipin_tool.py", "deploy/ipin_deploy.py",
                "gateway/ipin_gateway.py", "gateway/ipin_collect.py",
                "midlayer/ipin_midlayer.py", "grid/ipin_grid.py"):
        with open(os.path.join(shell, rel), "w", encoding="utf-8") as f:
            f.write("# stub\n")
    for rel in payloads:
        p = os.path.join(shell, rel)
        os.makedirs(os.path.dirname(p), exist_ok=True)
        with open(p, "wb") as f:
            f.write(b"stub-" + rel.encode())
    return shell


tmp = tempfile.mkdtemp(prefix="ipin-r5-build-")
try:
    # case A: payloads missing -> exit non-zero, lists them, no pyz
    shell_a = make_tree(os.path.join(tmp, "a"), PAYLOADS[:2])
    r = subprocess.run(
        [sys.executable, os.path.join(shell_a, "tool", "build_tool.py")],
        capture_output=True, text=True, timeout=120)
    out = (r.stdout or "") + (r.stderr or "")
    check("build_tool missing payload: non-zero exit",
          r.returncode != 0, r.returncode)
    check("build_tool missing payload: names the missing platforms",
          "macos-arm64" in out and "windows-x86_64" not in out
          or ("macos-arm64" in out and "android-apk" in out), out[-300:])
    check("build_tool missing payload: no pyz written",
          not os.path.exists(os.path.join(shell_a, "tool",
                                          "ipin-tool.pyz")))

    # case B: complete payload tree -> builds, manifest lists all
    shell_b = make_tree(os.path.join(tmp, "b"), PAYLOADS)
    r2 = subprocess.run(
        [sys.executable, os.path.join(shell_b, "tool", "build_tool.py")],
        capture_output=True, text=True, timeout=120)
    out2 = (r2.stdout or "") + (r2.stderr or "")
    pyz = os.path.join(shell_b, "tool", "ipin-tool.pyz")
    check("build_tool complete tree: exit 0 and pyz written",
          r2.returncode == 0 and os.path.isfile(pyz), out2[-300:])
    if os.path.isfile(pyz):
        with zipfile.ZipFile(pyz) as z:
            names = z.namelist()
            manifest = json.loads(z.read("payload/manifest.json"))
        check("build_tool complete: every platform payload present",
              all(("payload/" + k) in names for k in KEYS)
              and all(k in manifest for k in KEYS),
              sorted(set(KEYS) - {n[len("payload/"):] for n in names}))
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("r5 build_tool tests: %d ok / %d fail" % (
    sum(1 for _n, c in CHECKS if c),
    sum(1 for _n, c in CHECKS if not c)))
sys.exit(0 if all(c for _n, c in CHECKS) else 1)
