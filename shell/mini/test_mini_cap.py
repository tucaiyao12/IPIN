#!/usr/bin/env python3
"""IPIN mini capability serving, isolated (PARTIAL).

Real HQ (shell/linux/ipin) + real mini POSIX example + real CLI
callers on loopback. Checks: CAP_DECLARE recorded, level-2 status
query, stranger refused (HQ join gate), HQ-approved but not in
mini's own approved list refused by mini itself, level-3 without
owner proof refused, owner-confirmed light.sim (SIMULATED) ok,
replay call_id refused, shared-pool confirm=2 refused (pool off).
Run: python3 test_mini_cap.py (needs shell/linux/ipin built;
builds build/ipin-mini-host with cc if missing/stale sources)."""
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SHELL = os.path.dirname(HERE)
IPIN = os.path.join(SHELL, "linux", "ipin")
MINI = os.path.join(HERE, "build", "ipin-mini-host")
CORE = ["ipin_core", "ipin_proto", "ipin_cap", "fe", "ge", "sc",
        "sha512", "verify", "sign", "keypair", "add_scalar",
        "key_exchange"]

checks = []


def check(name, ok, detail=""):
    checks.append(ok)
    print(("ok  " if ok else "FAIL"), name, detail if not ok else "")


def build_mini():
    srcs = [os.path.join(HERE, "example_posix.c"),
            os.path.join(HERE, "ipin_mini.c")] + [
        os.path.join(SHELL, "..", "core", c + ".c") for c in CORE]
    defs = os.environ.get("IPIN_MINI_DEFS", "").split()
    if not defs and os.path.exists(MINI) and all(
            os.path.getmtime(MINI) >= os.path.getmtime(s) for s in srcs):
        return
    os.makedirs(os.path.join(HERE, "build", "tmp"), exist_ok=True)
    env = dict(os.environ, TMPDIR=os.path.join(HERE, "build", "tmp"))
    r = subprocess.run(["cc", "-O2", "-Wall", "-Wextra"] + defs + ["-o", MINI] + srcs,
                       capture_output=True, text=True, env=env)
    assert r.returncode == 0, r.stdout + r.stderr


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(home, *args, env_extra=None):
    env = dict(os.environ, IPIN_HOME=home, **(env_extra or {}))
    r = subprocess.run([IPIN] + list(args), env=env,
                       capture_output=True, text=True, timeout=20)
    return r.returncode, (r.stdout + r.stderr).strip()


def init(home, name):
    os.makedirs(home, exist_ok=True)
    rc, out = run(home, "init", name)
    assert rc == 0, out
    rc, out = run(home, "id")
    return out.split()[-1]


def main():
    build_mini()
    base = os.path.join(HERE, "build", "test-tmp")
    os.makedirs(base, exist_ok=True)
    tmp = tempfile.mkdtemp(prefix="ipin-mini-cap-", dir=base)
    procs = []
    try:
        hq_home = tmp + "/hq"
        caller_home, caller2_home = tmp + "/caller", tmp + "/caller2"
        owner_home, stranger_home = tmp + "/owner", tmp + "/stranger"
        init(hq_home, "hq-mini")
        caller_id = init(caller_home, "mini-caller")
        caller2_id = init(caller2_home, "mini-caller2")
        owner_id = init(owner_home, "mini-owner")
        init(stranger_home, "mini-stranger")
        seed = tmp + "/mini.seed"
        # first run against a dead port: creates seed, prints id
        r = subprocess.run([MINI, "mini-node", "127.0.0.1", "1", "1"],
                           env=dict(os.environ, IPIN_MINI_SEED=seed),
                           capture_output=True, text=True, timeout=20)
        mini_id = [ln.split()[-1] for ln in r.stdout.splitlines()
                   if ln.startswith("id:")][0]
        port = free_port()
        addr = "127.0.0.1:%d" % port
        approved = ",".join([mini_id, caller_id, caller2_id, owner_id])
        procs.append(subprocess.Popen(
            [IPIN, "hq", str(port)],
            env=dict(os.environ, IPIN_HOME=hq_home,
                     IPIN_JOIN_APPROVED_IDS=approved,
                     IPIN_CAP_LEVEL3_IDS=owner_id,
                     IPIN_CAP_OWNER_IDS=owner_id),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.7)
        mini_log = open(tmp + "/mini.log", "w")
        procs.append(subprocess.Popen(
            [MINI, "mini-node", "127.0.0.1", str(port), "-1", "200"],
            env=dict(os.environ, IPIN_MINI_SEED=seed,
                     IPIN_MINI_OWNER_ID=owner_id,
                     IPIN_MINI_APPROVED_IDS=caller_id + "," + owner_id,
                     IPIN_MINI_L3="light.sim"),
            stdout=mini_log, stderr=subprocess.STDOUT))
        declared = False
        for _ in range(50):
            time.sleep(0.2)
            with open(tmp + "/mini.log") as f:
                if "capabilities declared" in f.read():
                    declared = True
                    break
        check("mini registered+reported+CAP_DECLARE ok", declared)

        rc, out = run(caller_home, "search", addr, "capability")
        check("level-2 search finds mini report",
              rc == 0 and "mini" in out, out)
        rc, out = run(caller_home, "call", addr, "mini-node", "status")
        check("level-2 status call ok",
              rc == 0 and "mini status" in out and "off" in out, out)
        rc, out = run(stranger_home, "call", addr, "mini-node", "status")
        check("stranger (unapproved) refused",
              rc != 0 and "pending" in out, out)
        rc, out = run(caller2_home, "call", addr, "mini-node", "status")
        check("HQ-approved but not mini-approved refused by mini",
              rc != 0 and "stranger" in out, out)
        rc, out = run(caller_home, "call", addr, "mini-node", "light.sim",
                      "on", "--confirm", "--yes")
        check("level-3 non-owner proof refused",
              rc != 0 and "denied" in out, out)
        rc, out = run(owner_home, "call", addr, "mini-node", "light.sim",
                      "on")
        check("level-3 owner without confirm refused",
              rc != 0 and "denied" in out, out)
        rc, out = run(owner_home, "call", addr, "mini-node", "light.sim",
                      "on", "--confirm", "--yes", "--id", "mini-l3-0001")
        check("level-3 owner-confirmed light.sim ok (simulated)",
              rc == 0 and "light.sim=on (simulated)" in out, out)
        rc, out = run(caller_home, "call", addr, "mini-node", "status")
        check("level-2 status reflects L3 change",
              rc == 0 and "light.sim=on" in out, out)
        rc, out = run(owner_home, "call", addr, "mini-node", "light.sim",
                      "off", "--confirm", "--yes", "--id", "mini-l3-0001")
        check("replay call_id refused",
              rc != 0 and "duplicate" in out, out)
        rc, out = run(caller_home, "call", addr, "mini-node", "status",
                      "--pool")
        check("shared-pool confirm=2 refused (pool off)",
              rc != 0 and "denied" in out, out)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
    print("mini cap: %d/%d" % (sum(checks), len(checks)))
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
