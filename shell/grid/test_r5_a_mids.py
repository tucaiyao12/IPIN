#!/usr/bin/env python3
"""R5 mid-severity regressions, A slice (tool/grid), part 1.

T4 registry persist failure must not report success / must not
   leave memory ahead of disk (revoke would revive after restart).
T6 ssh target option injection refused; command uses `--`.
Run: python3 shell/grid/test_r5_a_mids.py
"""
import os
import shutil
import sys
import tempfile

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tool"))
os.environ["IPIN_COLLECT_URL"] = "off"
import ipin_grid as G
import ipin_registry as R
from ipin_pake import _load_identity_cls

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name,
          "" if cond else str(detail)[:240])
    return cond


def raises(fn, exc=Exception):
    try:
        fn()
        return False
    except exc:
        return True


tmp = tempfile.mkdtemp(prefix="ipin-r5a2-")
try:
    Identity = _load_identity_cls()
    reg_id = Identity.from_seed(bytes([30]) * 32)
    alice = Identity.from_seed(bytes([31]) * 32)
    path = os.path.join(tmp, "reg.json")
    reg = R.ShortAddressRegistry(bytes([30]) * 32, path=path)
    NOW = int(__import__("time").time())
    ch = reg.challenge(alice.id, NOW)
    sig = alice.sign(R.allocate_msg(alice.id, ch["nonce"])).hex()
    b = reg.allocate(alice.id, ch["nonce"], sig, NOW)
    short = b["short_address"]

    # --- T4a: allocate with failing persist -> error, no binding
    bob = Identity.from_seed(bytes([32]) * 32)
    orig_save = reg._save

    def boom():
        raise OSError("disk full (test)")

    reg._save = boom
    ch2 = reg.challenge(bob.id, NOW)
    sig2 = bob.sign(R.allocate_msg(bob.id, ch2["nonce"])).hex()
    check("T4 failed persist on allocate raises",
          raises(lambda: reg.allocate(bob.id, ch2["nonce"], sig2, NOW),
                 OSError))
    check("T4 failed allocate left no in-memory binding",
          reg.lookup(short, caller="test", now=NOW) is not None
          and not any(x.get("long_id") == bob.id
                      for x in reg.bindings.values()),
          list(reg.bindings.values())[-1:])
    # --- T4b: revoke with failing persist -> error, binding stays
    rsig = alice.sign(
        R.revoke_msg(G.normalize_short_address(short), alice.id)).hex()
    check("T4 failed persist on revoke raises",
          raises(lambda: reg.revoke(short, rsig, now=NOW), OSError))
    reg._save = orig_save
    check("T4 failed revoke rolled back (binding alive, no tombstone)",
          reg.lookup(short, caller="test", now=NOW) is not None
          and short not in reg.tombstones,
          (short in reg.bindings, short in reg.tombstones))

    # --- T6 ssh target option injection ---
    import ipin_tool as T
    for bad in ("ssh:-oProxyCommand=calc.exe", "ssh:user@-oProxyCommand=x",
                "ssh:host -oProxyCommand=x", "ssh:user@host;rm -rf /",
                "ssh:user@host:99999", "ssh:@host", "ssh:-host",
                "ssh:host-oProxyCommand=x"):
        check("T6 ssh target refused: %r" % (bad,),
              raises(lambda b=bad: T.parse_ssh_target(b), Exception))
    ok1 = T.parse_ssh_target("ssh:alice@example.com:2222")
    check("T6 normal ssh target accepted",
          ok1 == ("alice@example.com", 2222), ok1)
    seen = {}
    orig_run = T._run
    T._run = lambda cmd, timeout=60: seen.setdefault("cmd", cmd) and (0, "")
    try:
        T._ssh_cmd("ssh:alice@example.com", "uname -s", 5)
    finally:
        T._run = orig_run
    cmd = seen.get("cmd") or []
    check("T6 ssh command uses -- before host",
          "--" in cmd and cmd[cmd.index("--") + 1] == "alice@example.com",
          cmd)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("r5 A-mids tests: %d ok / %d fail" % (
    sum(1 for _n, c in CHECKS if c),
    sum(1 for _n, c in CHECKS if not c)))
sys.exit(0 if all(c for _n, c in CHECKS) else 1)
