#!/usr/bin/env python3
"""Sample stack test: detached start -> independent HTTP/MCP/mid checks
-> stop -> pack -> extract elsewhere -> demo from extracted bundle.

Run: python3 shell/sample/test_sample.py
PARTIAL sample; not released. No network beyond 127.0.0.1.
"""
import json
import os
import subprocess
import sys
import tarfile
import tempfile
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
LAUNCHER = os.path.join(HERE, "ipin_sample.py")
sys.path.insert(0, HERE)
from ipin_sample import Sample, PRIVATE_MARKER, PUBLIC_MARKER  # noqa: E402

CHECKS = []


def check(ok, label):
    CHECKS.append((bool(ok), label))
    print("%s %s" % ("OK  " if ok else "FAIL", label), flush=True)


def run(argv, **kw):
    return subprocess.run(argv, capture_output=True, text=True,
                          timeout=180, **kw)


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-sample-test-")
    data = os.path.join(tmp, "data")
    sample = Sample(data, hq_port=0, gw_port=0, mid_port=0)
    try:
        r = run([sys.executable, LAUNCHER, "start", "--detach",
                 "--data-dir", data,
                 "--hq-port", str(sample.hq_port),
                 "--gw-port", str(sample.gw_port),
                 "--mid-port", str(sample.mid_port)])
        check(r.returncode == 0, "one-command detached start rc=0")
        if r.returncode != 0:
            print(r.stdout[-2000:], r.stderr[-2000:])
            return 1
        check("AI configs" in r.stdout, "start banner lists AI configs")
        # Independent HTTP checks (not via launcher check()).
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/public/search?q=%s"
                % (sample.gw_port, PUBLIC_MARKER), timeout=10) as resp:
            body = resp.read().decode()
        check(PUBLIC_MARKER in body, "public search no-token hits copy")
        with urllib.request.urlopen(
                "http://127.0.0.1:%d/public/search?q=%s"
                % (sample.gw_port, PRIVATE_MARKER), timeout=10) as resp:
            body = resp.read().decode()
        # Response echoes the query string; assert on hits only.
        check(not json.loads(body).get("hits"),
              "private absent from public")
        check(os.path.isfile(sample.public_db)
              and os.path.isfile(sample.store)
              and os.path.abspath(sample.public_db)
              != os.path.abspath(sample.store),
              "dual DB: separate store.txt + public.db files")
        # AI configs: exist, 0600, reader token only (never owner).
        tokens = sample.ensure_tokens()
        for name in ("claude-desktop.json", "claude-code.mcp.json",
                     "cursor.mcp.json", "generic-mcp.json"):
            path = os.path.join(sample.ai_dir, name)
            mode = oct(os.stat(path).st_mode & 0o777)
            text = open(path, encoding="utf-8").read()
            cfg = json.loads(text)
            check(mode == "0o600"
                  and cfg["mcpServers"]["ipin"]["env"]["IPIN_TOKEN"]
                  == tokens["reader"]
                  and tokens["owner"] not in text,
                  "AI config %s 0600 reader-only" % name)
        # MCP spawned from generated config, as an AI client would.
        res = sample.mcp_call_via_config(
            os.path.join(sample.ai_dir, "cursor.mcp.json"),
            [("ipin_search", {"q": PRIVATE_MARKER}),
             ("ipin_public_search", {"q": PUBLIC_MARKER})])
        check(PRIVATE_MARKER in json.dumps(res["ipin_search"]),
              "MCP ipin_search via generated config finds private")
        check(PUBLIC_MARKER in json.dumps(res["ipin_public_search"]),
              "MCP ipin_public_search finds public copy")
        # Launcher's own full check against the running stack.
        r = run([sys.executable, LAUNCHER, "check", "--data-dir", data])
        print(r.stdout)
        check(r.returncode == 0 and "FAIL" not in r.stdout,
              "launcher check all OK on running stack")
    finally:
        r = run([sys.executable, LAUNCHER, "stop", "--data-dir", data])
        check(r.returncode == 0, "stop rc=0")
    # Ports closed after stop.
    import socket
    closed = True
    for port in (sample.hq_port, sample.gw_port, sample.mid_port):
        s = socket.socket()
        s.settimeout(1)
        if s.connect_ex(("127.0.0.1", port)) == 0:
            closed = False
        s.close()
    check(closed, "all sample ports closed after stop")

    # Pack, extract elsewhere, demo from the bundle alone.
    bundle = os.path.join(tmp, "ipin-sample.tar.gz")
    r = run([sys.executable, LAUNCHER, "pack", "--out", bundle])
    check(r.returncode == 0 and os.path.getsize(bundle) > 0,
          "pack bundle (%d bytes)" % os.path.getsize(bundle))
    with tarfile.open(bundle) as tar:
        names = tar.getnames()
    for want in ("ipin-sample/ipin_sample.py", "ipin-sample/start.sh",
                 "ipin-sample/bin/ipin", "ipin-sample/README.md",
                 "ipin-sample/gateway/ipin_gateway.py",
                 "ipin-sample/gateway/ipin_ranker.py",
                 "ipin-sample/midlayer/ipin_midlayer.py",
                 "ipin-sample/MANIFEST.txt"):
        check(want in names, "bundle contains " + want)
    check(not any("tokens" in n or n.endswith(".db")
                  or n.endswith("store.txt") for n in names),
          "bundle contains no tokens/data")
    extract = os.path.join(tmp, "extract")
    os.makedirs(extract)
    with tarfile.open(bundle) as tar:
        tar.extractall(extract)
    r = run([sys.executable,
             os.path.join(extract, "ipin-sample", "ipin_sample.py"),
             "demo"], cwd=extract)
    print(r.stdout[-3000:])
    check(r.returncode == 0 and "FAIL" not in r.stdout,
          "extracted bundle demo all OK")
    failed = [l for ok, l in CHECKS if not ok]
    print("sample test: %d/%d OK" % (len(CHECKS) - len(failed), len(CHECKS)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
