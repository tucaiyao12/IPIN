#!/usr/bin/env python3
"""Isolation tests: platform-independent audit fixes 2026-12-27.
Items 10/11 + medium/low generic logic. Windows DPAPI/ACL, Android
Keystore/debuggable, macOS: DEFERRED by owner decision, not tested
here and not claimed. Usage: IPIN_TEST_BIN=/tmp/ipin-test python3
test_audit_platform_2026_12_27.py  (binary built from linux/ipin.c)
PARTIAL until run; prints counts, exit 1 on any failure."""
import os, socket, stat, subprocess, sys, tempfile, time
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_deploy as d

BIN = os.environ.get("IPIN_TEST_BIN", "/tmp/ipin-test")
ok = bad = 0
def check(name, cond, extra=""):
    global ok, bad
    if cond: ok += 1; print(f"ok {name}")
    else: bad += 1; print(f"FAIL {name} {extra}")

def run(home, *args, inp=None):
    env = dict(os.environ, IPIN_HOME=home)
    return subprocess.run([BIN, *args], env=env, input=inp,
                          capture_output=True, text=True, timeout=20)

with tempfile.TemporaryDirectory() as td:
    # --- deploy: ensure_dir tighten + symlink refuse (11)
    loose = os.path.join(td, "loose"); os.makedirs(loose)
    os.chmod(loose, 0o777)
    d.ensure_dir(loose)
    check("ensure_dir tightens 0777->0700",
          stat.S_IMODE(os.lstat(loose).st_mode) == 0o700)
    link = os.path.join(td, "linkdir"); os.symlink(loose, link)
    try:
        d.ensure_dir(link); check("ensure_dir refuses symlink", False)
    except OSError:
        check("ensure_dir refuses symlink", True)

    # --- deploy: write_private tmp-symlink hijack (11)
    home = os.path.join(td, "home"); d.ensure_dir(home)
    victim = os.path.join(td, "victim"); open(victim, "w").write("keep")
    os.symlink(victim, os.path.join(home, "seed.tmp"))
    os.symlink(victim, os.path.join(home, ".seed.tmp-planted"))
    d.write_private(os.path.join(home, "seed"), b"A" * 32)
    check("write_private ignores planted tmp symlink",
          open(victim).read() == "keep"
          and open(os.path.join(home, "seed"), "rb").read() == b"A" * 32)
    check("write_private mode 0600",
          stat.S_IMODE(os.lstat(os.path.join(home, "seed")).st_mode) == 0o600)
    check("no tmp residue", not [n for n in os.listdir(home)
                                 if ".tmp-" in n
                                 and n != ".seed.tmp-planted"])

    # --- deploy: custody not magic-only / read_seed bounds
    check("custody plaintext", d.seed_custody(home) == "plaintext")
    check("host_trust T1 private plaintext", d.host_trust(home) == "T1")
    fake = os.path.join(td, "fake"); d.ensure_dir(fake)
    d.write_private(os.path.join(fake, "seed"),
                    d.SEED_DPAPI_MAGIC + b"x" * 40)
    check("custody magic-only not dpapi on posix",
          d.seed_custody(fake) == "dpapi-foreign")
    check("host_trust T0 for unverified custody",
          d.host_trust(fake) == "T0")
    big = os.path.join(td, "big"); d.ensure_dir(big)
    d.write_private(os.path.join(big, "seed"), b"B" * 9000)
    try:
        d.read_seed(big); check("read_seed size cap", False)
    except ValueError:
        check("read_seed size cap", True)
    slink = os.path.join(td, "slink"); d.ensure_dir(slink)
    os.symlink(os.path.join(home, "seed"), os.path.join(slink, "seed"))
    try:
        d.read_seed(slink); check("read_seed refuses symlink", False)
    except (ValueError, OSError):
        check("read_seed refuses symlink", True)
    st = d.status(home)
    check("status shows custody+host_trust",
          st.get("seed_custody") == "plaintext"
          and st.get("host_trust") == "T1")
    os.environ["IPIN_DEVICE_CLASS"] = "esp32"
    pr = d.probe()
    check("probe env cannot raise firmware",
          pr["chosen_layer"] != "firmware"
          and pr["host_trust"]["declared"] == "T0")
    del os.environ["IPIN_DEVICE_CLASS"]

    # --- deploy: delivered.log no plaintext title
    d.outbox_enqueue(home, "secret-title-xyz", "secret body")
    d.outbox_flush(home, ["internet"])
    log = open(os.path.join(home, "delivered.log")).read()
    check("delivered.log no plaintext title/body",
          "secret-title-xyz" not in log and "secret body" not in log
          and "title_sha256" in log)

    # --- deploy: uninstall residual honesty + symlink layer
    root = os.path.join(td, "inst")
    app = os.path.join(root, "app"); d.ensure_dir(app)
    d.write_seed(app, os.urandom(32))
    code = d.owner_code(d.read_seed(app))
    outside = os.path.join(td, "outside"); os.makedirs(outside)
    open(os.path.join(outside, "keep.txt"), "w").write("keep")
    os.symlink(outside, os.path.join(root, "system"))
    open(os.path.join(root, ".ipin-install"), "w").write("x")
    open(os.path.join(root, "stray.txt"), "w").write("stray")
    res = d.specialised_uninstall(root, code)
    check("uninstall symlink layer not followed",
          open(os.path.join(outside, "keep.txt")).read() == "keep")
    check("uninstall residual reported, not wiped",
          res["wiped"] is False and res["root_left"] == ["stray.txt"])

    # --- deploy: pidfile reuse guard
    check("_stop_pid refuses foreign pid",
          d._stop_pid(os.getpid(), "_guard-worker") == "not-ours")

    if not os.path.isfile(BIN):
        print(f"SKIP native tests: {BIN} missing")
    else:
        # --- native: loose home tightened, symlink home refused (11)
        nh = os.path.join(td, "nhome"); os.makedirs(nh)
        os.chmod(nh, 0o777)
        r = run(nh, "init", "t1")
        check("native init in loose home tightens 0700",
              r.returncode == 0
              and stat.S_IMODE(os.lstat(nh).st_mode) == 0o700,
              r.stdout + r.stderr)
        seed1 = open(os.path.join(nh, "seed"), "rb").read()
        check("native seed 0600",
              stat.S_IMODE(os.lstat(os.path.join(nh, "seed")).st_mode)
              == 0o600)
        # planted seed.tmp symlink must not redirect guardian/init writes
        victim2 = os.path.join(td, "victim2")
        open(victim2, "w").write("keep2")
        os.symlink(victim2, os.path.join(nh, "seed.tmp"))
        r = run(nh, "status")
        check("native status custody/host_trust",
              "seed_custody=plaintext" in r.stdout
              and "host_trust=T1" in r.stdout, r.stdout)
        lh = os.path.join(td, "linkhome"); os.symlink(nh, lh)
        r = run(lh, "init", "evil")
        check("native symlink home refused", r.returncode != 0,
              r.stdout + r.stderr)
        r = run(os.path.join(td, "nope"), "id")
        check("native id uninitialized rc!=0", r.returncode != 0)
        # classify stdin
        r = subprocess.run([BIN, "classify", "-"], input="hello world",
                           capture_output=True, text=True, timeout=20)
        check("classify stdin mode", r.stdout.startswith("class="),
              r.stdout + r.stderr)

        # --- native guardian identity compare (10): swap valid seed
        # while HQ runs, trigger accept, expect restore of MY_SEED.
        port = 18931
        env = dict(os.environ, IPIN_HOME=nh)
        hq = subprocess.Popen([BIN, "hq", str(port)], env=env,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, text=True)
        try:
            for _ in range(50):
                try:
                    socket.create_connection(("127.0.0.1", port), 0.2).close()
                    break
                except OSError:
                    time.sleep(0.1)
            other = os.path.join(td, "other")
            run(other, "init", "other")
            seed_other = open(os.path.join(other, "seed"), "rb").read()
            assert seed_other != seed1
            with open(os.path.join(nh, "seed"), "wb") as f:
                f.write(seed_other)
            os.chmod(os.path.join(nh, "seed"), 0o600)
            socket.create_connection(("127.0.0.1", port), 2).close()
            time.sleep(0.5)
            now_seed = open(os.path.join(nh, "seed"), "rb").read()
            check("guardian restores swapped seed (memcmp MY_SEED)",
                  now_seed == seed1)
            check("planted seed.tmp symlink target untouched",
                  open(victim2).read() == "keep2")
        finally:
            hq.terminate()
            try: hq.wait(timeout=5)
            except subprocess.TimeoutExpired: hq.kill()

        # --- native wipe residual honesty: deep tree + symlink out
        wh = os.path.join(td, "whome")
        run(wh, "init", "wipee")
        deep = wh
        for i in range(10):
            deep = os.path.join(deep, f"d{i}"); os.makedirs(deep)
        open(os.path.join(deep, "f.txt"), "w").write("x" * 200000)
        os.symlink(outside, os.path.join(wh, "outlink"))
        r = run(wh, "wipe", inp="CONFIRM\nWIPE wipee\n")
        check("wipe deep tree complete, symlink target kept",
              r.returncode == 0 and "residual=0" in r.stdout
              and not os.path.exists(wh)
              and open(os.path.join(outside, "keep.txt")).read()
              == "keep", r.stdout + r.stderr)

print(f"{ok} ok, {bad} fail")
sys.exit(1 if bad else 0)
