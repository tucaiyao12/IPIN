#!/usr/bin/env python3
"""Gateway seed-rotation drill (isolated, PARTIAL).

Old blockers (2026-12-26 drill): gateway name hardcoded "gateway"
with no CLI option, old node record permanent -> approved successor
identity hit NAME_CONFLICT and writes broke; revoke was one-way
(re-approve denied verdict=5 by replay/mismatch both ways).

Fixed paths drilled here against a real isolated HQ:
A. same-name rotation: approve successor while old still approved
   -> NAME_CONFLICT (no hijack); owner revokes old -> node record
   removed (entries kept, attributed to old id); successor writes
   under the same name "gateway".
B. rollback: revoke successor, re-approve old identity with a
   FRESH decision id (no re-request needed) -> old gateway writes
   again; replaying the ORIGINAL approve is still refused.
C. pending-request strictness kept: approve with a mismatched
   join_id for a merely pending request is still refused.
D. rename path: successor as --name gateway2 writes in parallel
   while the old gateway is still approved.
Production is NOT touched; no seed is rotated anywhere real.
Run: python3 test_gateway_rotation.py (needs shell/linux/ipin built)
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
IPIN = os.path.join(HERE, "linux", "ipin")
sys.path.insert(0, os.path.join(HERE, "gateway"))
from ipin_gateway import Gateway, Identity  # noqa: E402

checks = []


def check(name, ok, detail=""):
    checks.append(ok)
    print(("ok  " if ok else "FAIL"), name, detail if not ok else "")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def run(home, *args):
    env = dict(os.environ, IPIN_HOME=home)
    r = subprocess.run([IPIN] + list(args), env=env,
                       capture_output=True, text=True, timeout=20)
    return r.returncode, (r.stdout + r.stderr).strip()


def init(home, name):
    os.makedirs(home, exist_ok=True)
    rc, out = run(home, "init", name)
    assert rc == 0, out
    rc, out = run(home, "id")
    return out.split()[-1]


def store_nodes(path):
    nodes = {}
    entries = []
    with open(path, encoding="utf-8", errors="replace") as f:
        for line in f:
            parts = line.rstrip("\n").split("\t")
            if parts[0] == "N" and len(parts) >= 3:
                nodes[parts[1]] = parts[2]
            elif parts[0] == "E" and len(parts) >= 4:
                entries.append((parts[1], parts[2]))
    return nodes, entries


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-gwrot-")
    procs = []
    try:
        hq_home = tmp + "/hq"
        init(hq_home, "hq-rot")
        port = free_port()
        addr = "127.0.0.1:%d" % port
        procs.append(subprocess.Popen(
            [IPIN, "hq", str(port), "--role", "mid"],
            env=dict(os.environ, IPIN_HOME=hq_home),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.7)
        store = hq_home + "/store.txt"
        tokens = tmp + "/tokens.json"

        def approve(jid, subject, decision):
            return run(hq_home, "approve", addr, jid, subject,
                       "node", "mid", decision, "--yes")

        def gateway(seed, name=None):
            return Gateway(store, tokens, hq_addr=addr,
                           seed_path=seed, ranker="rule",
                           public_path=tmp + "/public.db", name=name)

        def writes(gw, title):
            try:
                r = gw.write(3, "write", title, "rotation drill " + title)
                return bool(r.get("ok")), str(r)
            except Exception as e:  # noqa: BLE001 - drill reports it
                return False, "%s: %s" % (type(e).__name__, e)

        # ---- A. same-name rotation --------------------------------
        old_seed, new_seed = tmp + "/gw-old.seed", tmp + "/gw-new.seed"
        old_id, new_id = Identity(old_seed).id, Identity(new_seed).id
        rc, out = approve("rot-old-approve-1", old_id, "approve")
        check("approve old gateway", rc == 0 and "ok join" in out, out)
        gw_old = gateway(old_seed)
        ok, detail = writes(gw_old, "before-rotation")
        check("old gateway writes as gateway", ok, detail)
        nodes, _ = store_nodes(store)
        check("store node gateway=old id", nodes.get("gateway") == old_id,
              str(nodes))

        rc, out = approve("rot-new-approve-1", new_id, "approve")
        check("approve successor identity", rc == 0, out)
        gw_new = gateway(new_seed)  # same default name "gateway"
        ok, detail = writes(gw_new, "too-early")
        check("successor same name refused while old approved "
              "(no hijack)", not ok and "name_conflict" in detail.lower(),
              detail)

        rc, out = approve("rot-old-revoke-1", old_id, "revoke")
        check("revoke old removes node record",
              rc == 0 and "node_removed=1" in out, out)
        nodes, entries = store_nodes(store)
        check("gateway name freed, old entries kept",
              "gateway" not in nodes
              and (old_id, "before-rotation") in entries,
              "%s %s" % (nodes, entries))
        ok, detail = writes(gw_new, "after-rotation")
        check("successor writes same name after revoke", ok, detail)
        nodes, entries = store_nodes(store)
        check("store node gateway=new id, both entries present",
              nodes.get("gateway") == new_id
              and (old_id, "before-rotation") in entries
              and (new_id, "after-rotation") in entries,
              "%s %s" % (nodes, entries))
        ok, detail = writes(gw_old, "old-should-fail")
        check("revoked old gateway cannot write", not ok, detail)

        # ---- B. rollback: re-approve after revoke ------------------
        rc, out = approve("rot-new-revoke-1", new_id, "revoke")
        check("revoke successor removes node record",
              rc == 0 and "node_removed=1" in out, out)
        rc, out = approve("rot-old-approve-1", old_id, "approve")
        check("replay of original approve still refused",
              "denied" in out, out)
        rc, out = approve("rot-old-reapprove-2", old_id, "approve")
        check("re-approve after revoke with fresh decision id",
              rc == 0 and "ok join" in out, out)
        ok, detail = writes(gw_old, "rollback-write")
        check("old gateway writes again after re-approve", ok, detail)
        nodes, _ = store_nodes(store)
        check("store node gateway=old id again",
              nodes.get("gateway") == old_id, str(nodes))

        # ---- C. pending mismatch still refused ---------------------
        stranger_home = tmp + "/stranger"
        stranger_id = init(stranger_home, "rot-stranger")
        rc, out = run(stranger_home, "join", addr, "node", "mid",
                      "--id", "rot-pending-0001")
        check("stranger join pending", rc == 3 and "pending" in out, out)
        rc, out = approve("rot-pending-WRONG", stranger_id, "approve")
        check("approve mismatched pending join_id refused",
              "denied" in out, out)
        rc, out = approve("rot-pending-0001", stranger_id, "approve")
        check("approve matching pending join_id ok", rc == 0, out)
        rc, out = approve("rot-stranger-revoke", stranger_id, "revoke")
        check("revoke stranger ok", rc == 0, out)
        rc, out = approve("rot-stranger-reapprove", stranger_id,
                          "approve")
        check("stranger re-approve after revoke ok", rc == 0, out)

        # ---- D. rename path in parallel ----------------------------
        gw2_seed = tmp + "/gw2.seed"
        gw2_id = Identity(gw2_seed).id
        rc, out = approve("rot-gw2-approve-1", gw2_id, "approve")
        check("approve gateway2 identity", rc == 0, out)
        gw2 = gateway(gw2_seed, name="gateway2")
        check("gateway --name taken", gw2.name == "gateway2", gw2.name)
        ok, detail = writes(gw2, "gateway2-write")
        check("gateway2 writes while old gateway approved", ok, detail)
        nodes, _ = store_nodes(store)
        check("both gateway and gateway2 nodes present",
              nodes.get("gateway") == old_id
              and nodes.get("gateway2") == gw2_id, str(nodes))
        try:
            gateway(tmp + "/gw-bad.seed", name="bad\tname")
            check("bad gateway name refused", False, "no error")
        except ValueError:
            check("bad gateway name refused", True)
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except Exception:
                p.kill()
    print("%d/%d %s" % (sum(checks), len(checks),
                         "ALL PASS" if all(checks) else "FAILURES"))
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
