#!/usr/bin/env python3
"""Bundle ipin_tool + deploy + gateway + midlayer + payload builds
into ONE file ipin-tool.pyz (one-click install, 2026-12-26).

Payload (tool may grow, base stays tiny): mini + common device/system
native builds; tool auto-detects system/arch and installs matching
build. No GUI. manifest.json carries sha256 per build; install
refuses on mismatch.
Default: ipin-tool.pyz (verbatim sources). --opt: minified sources.
Payload binaries are stripped copies in a temp staging dir; sources
on disk are never modified."""
import ast, glob, hashlib, io, json, os, shutil, subprocess, sys
import tempfile, zipfile
here = os.path.dirname(os.path.abspath(__file__))
shell = os.path.normpath(os.path.join(here, ".."))
FILES = [("__main__.py", os.path.join(here, "ipin_tool.py")),
         ("ipin_deploy.py", os.path.join(shell, "deploy", "ipin_deploy.py")),
         ("ipin_gateway.py", os.path.join(shell, "gateway", "ipin_gateway.py")),
         ("ipin_collect.py", os.path.join(shell, "gateway", "ipin_collect.py")),
         ("ipin_midlayer.py", os.path.join(shell, "midlayer", "ipin_midlayer.py")),
         ("ipin_grid.py", os.path.join(shell, "grid", "ipin_grid.py"))]
# payload key -> source relative to shell/
PAYLOAD = {
 "windows-x86_64": "windows/ipin.exe",
 "linux-x86_64": "linux/ipin-static-opt",
 "linux-aarch64": "mini/build/ipin-mini-aarch64-linux-musl",
 "linux-arm": "mini/build/ipin-mini-arm-linux-musleabihf",
 "linux-riscv64": "mini/build/ipin-mini-riscv64-linux-musl",
 "macos-arm64": "macos/ipin-aarch64-macos-opt",
 "macos-x86_64": "macos/ipin-x86_64-macos-opt",
 "android-arm64": "android/ipin-android-opt",
 "android-apk": "apk/ipin.apk",
 "wasm": "wasm/ipin.wasm",
}
# mini freestanding objects per low-end arch + mini source (ESP32 etc.)
MINI_OBJECTS = {"mini-thumb": "*-thumb-freestanding.o",
                "mini-arm": "*-arm-freestanding.o",
                "mini-riscv32": "*-riscv32-freestanding.o"}
MINI_SRC = ["mini/ipin_mini.c", "mini/ipin_mini.h",
            "mini/example_esp32.c", "mini/example_posix.c",
            "mini/README.md"]

def minify(src):
    tree = ast.parse(src)
    if tree.body and isinstance(tree.body[0], ast.Expr) and \
            isinstance(tree.body[0].value, ast.Constant) and \
            isinstance(tree.body[0].value.value, str):
        tree.body[0].value.value = tree.body[0].value.value.splitlines()[0]
    for node in ast.walk(tree):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            if node.body and isinstance(node.body[0], ast.Expr) and \
                    isinstance(node.body[0].value, ast.Constant) and \
                    isinstance(node.body[0].value.value, str):
                node.body = node.body[1:] or [ast.Pass()]
    return ast.unparse(tree) + "\n"

def stripped_copy(src, stage, debug_only=False):
    """Copy + strip when a stripper works; else copy verbatim.
    Cross-arch payloads (riscv64/aarch64/arm) need llvm-objcopy:
    host strip cannot read them and zig objcopy errors on riscv64
    (2026-12-26: riscv64 payload shipped 2167512B with debug_info,
    llvm-objcopy --strip-all -> 113448B). debug_only keeps symbols
    for relocatable mini .o files (still linkable)."""
    dst = os.path.join(stage, os.path.basename(src))
    shutil.copy(src, dst)
    flag = "--strip-debug" if debug_only else "--strip-all"
    for tool in ("llvm-objcopy-23", "llvm-objcopy", "strip"):
        try:
            r = subprocess.run([tool, flag, dst, dst + ".s"],
                               capture_output=True, timeout=60)
            if r.returncode == 0 and os.path.exists(dst + ".s") \
                    and 0 < os.path.getsize(dst + ".s") <= os.path.getsize(dst):
                os.replace(dst + ".s", dst)
                break
            if os.path.exists(dst + ".s"):
                os.remove(dst + ".s")
        except (OSError, subprocess.TimeoutExpired):
            pass
    return dst

def payload_entries(stage):
    """Yield (arcname, bytes); build manifest with sha256.

    R5 mid + J-4: a missing payload platform is a build ERROR.
    The old code only printed WARN and still wrote a pyz without
    that platform (a 405KB pyz shipped missing every other
    platform and looked like a release). Every missing platform
    is listed together and nothing is written."""
    manifest, entries, missing = {}, [], []
    for key, rel in PAYLOAD.items():
        src = os.path.join(shell, rel)
        if not os.path.isfile(src):
            missing.append("%s (%s)" % (key, rel))
            continue
        data = open(stripped_copy(src, stage), "rb").read() \
            if not key.endswith(("apk", "wasm")) else open(src, "rb").read()
        entries.append(("payload/" + key, data))
        manifest[key] = {"file": rel, "bytes": len(data),
                         "sha256": hashlib.sha256(data).hexdigest()}
    if missing:
        raise SystemExit(
            "build_tool: missing payload platform(s); refusing to "
            "build a partial package:\n  " + "\n  ".join(missing))
    for key, pat in MINI_OBJECTS.items():
        objs = sorted(glob.glob(os.path.join(shell, "mini/build", pat)))
        total = 0
        for o in objs:
            data = open(stripped_copy(o, stage, debug_only=True),
                        "rb").read(); total += len(data)
            entries.append((f"payload/{key}/{os.path.basename(o)}", data))
        manifest[key] = {"file": f"mini/build/{pat}", "objects": len(objs),
                         "bytes": total}
    for rel in MINI_SRC:
        p = os.path.join(shell, rel)
        if os.path.isfile(p):
            entries.append(("payload/mini-src/" + os.path.basename(rel),
                            open(p, "rb").read()))
    manifest["mini-src"] = {"file": "mini/ source for ESP32/low-end"}
    entries.append(("payload/manifest.json",
                    json.dumps(manifest, indent=1).encode()))
    return entries

opt = "--opt" in sys.argv
stage = tempfile.mkdtemp()
buf = io.BytesIO()
def _writestr(z, arc, data):
    # Deterministic bundle: fixed zip timestamp/attrs so a repack of
    # identical content yields an identical sha256 (E-drive copy check).
    info = zipfile.ZipInfo(arc, date_time=(1980, 1, 1, 0, 0, 0))
    info.compress_type = zipfile.ZIP_DEFLATED
    info.external_attr = 0o644 << 16
    z.writestr(info, data, compresslevel=9)
with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as z:
    for arc, path in FILES:
        src = open(path, encoding="utf-8").read()
        _writestr(z, arc, minify(src) if opt else src)
    for arc, data in payload_entries(stage):
        _writestr(z, arc, data)
out = os.path.join(here, "ipin-tool-opt.pyz" if opt else "ipin-tool.pyz")
with open(out, "wb") as f:
    f.write(b"#!/usr/bin/env python3\n" + buf.getvalue())
os.chmod(out, 0o755)
print(out, os.path.getsize(out), "bytes")
