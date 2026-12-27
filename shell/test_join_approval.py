#!/usr/bin/env python3
"""Layered join approval end-to-end (isolated, PARTIAL).

node->mid needs approval, mid->high needs approval, node->high
direct works once approved and is marked index=none. Unapproved
strangers cannot read level-2 private data; shared-pool calls
stay open read-only. Approver-signed decisions, replay refused.
Run: python3 test_join_approval.py (needs shell/linux/ipin built)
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
from ipin_gateway import Identity  # noqa: E402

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


def raw_frame(port, ident, mtype, payload):
    """One signed native frame -> reply payload text."""
    body = payload.encode()
    head = (b"IPIN" + bytes([1, mtype]) + ident.id.encode()
            + len(body).to_bytes(4, "big") + body)
    with socket.create_connection(("127.0.0.1", port), timeout=10) as sk:
        sk.sendall(head + ident.sign(head))
        buf = b""
        while len(buf) < 67:
            chunk = sk.recv(65536)
            if not chunk:
                break
            buf += chunk
        if len(buf) < 67:
            return ""
        plen = int.from_bytes(buf[63:67], "big")
        while len(buf) < 67 + plen + 64:
            chunk = sk.recv(65536)
            if not chunk:
                break
            buf += chunk
        return buf[67:67 + plen].decode("utf-8", "replace")


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-join-")
    procs = []
    try:
        # ---------- mid layer: node join needs approval ----------
        hq_home, node_home = tmp + "/hq", tmp + "/node"
        stranger_home, share = tmp + "/stranger", tmp + "/share"
        os.makedirs(share)
        with open(share + "/note.txt", "w") as f:
            f.write("joinmarker2026 private note")
        hq_id = init(hq_home, "hq-mid")
        node_id = init(node_home, "join-node")
        stranger_id = init(stranger_home, "stranger")
        port = free_port()
        addr = "127.0.0.1:%d" % port
        gw_seed = tmp + "/gw.seed"
        gw_id = Identity(gw_seed).id
        procs.append(subprocess.Popen(
            [IPIN, "hq", str(port), "--role", "mid"],
            env=dict(os.environ, IPIN_HOME=hq_home,
                     IPIN_CAP_LEVEL3_IDS=gw_id,
                     IPIN_CAP_OWNER_IDS=gw_id,
                     IPIN_CAP_POOL_IDS=gw_id),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.7)

        rc, out = run(node_home, "node", addr, share, "--once")
        check("unapproved node register pending", "pending" in out, out)
        rc, out = run(stranger_home, "search", addr, "joinmarker2026")
        check("stranger level-2 search denied",
              "pending join approval" in out and "joinmarker" not in out
              .replace("pending join approval", ""), out)
        rc, out = run(node_home, "join", addr, "node", "mid",
                      "--id", "join-test-0001")
        check("node join request pending", rc == 3 and "pending" in out, out)
        # stranger cannot approve itself
        rc, out = run(stranger_home, "approve", addr, "join-test-0001",
                      node_id, "node", "mid", "approve", "--yes")
        check("stranger self-approve denied", "denied" in out, out)
        # owner (HQ identity) approves
        rc, out = run(hq_home, "approve", addr, "join-test-0001",
                      node_id, "node", "mid", "approve", "--yes")
        check("owner approve node->mid", rc == 0 and "ok join" in out, out)
        rc, out = run(hq_home, "approve", addr, "join-test-0001",
                      node_id, "node", "mid", "approve", "--yes")
        check("approve replay denied", "denied" in out, out)
        rc, out = run(node_home, "node", addr, share, "--once")
        check("approved node reports", "ok registered" in out, out)
        rc, out = run(node_home, "search", addr, "joinmarker2026")
        check("approved node search hits index=mid",
              "joinmarker2026" in out and "index=mid" in out, out)
        rc, out = run(stranger_home, "search", addr, "joinmarker2026")
        check("stranger still denied after node approved",
              "pending join approval" in out, out)

        procs.append(subprocess.Popen(
            [IPIN, "node", addr, share],
            env=dict(os.environ, IPIN_HOME=node_home,
                     IPIN_CAP_LEVEL3_IDS=gw_id,
                     IPIN_CAP_OWNER_IDS=gw_id,
                     IPIN_CAP_POOL_IDS=gw_id),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(2.0)
        # shared pool stays open read-only via gateway, no token,
        # even though the caller never joined the layer
        import json as _json
        import urllib.request as _rq
        gw_port = free_port()
        tokens = tmp + "/tokens.json"
        r = subprocess.run([sys.executable,
                            os.path.join(HERE, "gateway", "ipin_gateway.py"),
                            "gen-token", "--owner", "--tokens", tokens],
                           capture_output=True, text=True)
        owner_token = r.stdout.strip().splitlines()[0]
        rc, out = run(hq_home, "approve", addr, "join-gateway-01",
                      gw_id, "node", "mid", "approve", "--yes")
        check("pre-approve gateway identity", rc == 0, out)
        procs.append(subprocess.Popen(
            [sys.executable, os.path.join(HERE, "gateway", "ipin_gateway.py"),
             "serve", "--port", str(gw_port), "--store",
             hq_home + "/store.txt", "--tokens", tokens, "--hq", addr,
             "--seed", gw_seed, "--ranker", "rule",
             "--public", hq_home + "/public.db"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(1.2)

        def http(method, path, token=None, body=None):
            req = _rq.Request("http://127.0.0.1:%d%s" % (gw_port, path),
                              data=_json.dumps(body).encode() if body else None,
                              headers={"Content-Type": "application/json",
                                       **({"Authorization": "Bearer " + token}
                                          if token else {})},
                              method=method)
            try:
                with _rq.urlopen(req, timeout=10) as resp:
                    return resp.status, _json.loads(resp.read())
            except Exception as e:
                return getattr(e, "code", 0), {}

        code, r = http("POST", "/public-pool", owner_token,
                       {"action": "enable", "confirm": True,
                        "switch_id": "sw-join-pool-0001"})
        code2, r2 = http("POST", "/public-pool", owner_token,
                         {"action": "add_cap", "target": "join-node",
                          "capability": "status", "confirm": True,
                          "switch_id": "sw-join-pool-0002"})
        check("owner opens shared pool status",
              code == 200 and code2 == 200, str((code, code2)))
        code, r = http("POST", "/public/call", None,
                       {"target": "join-node", "capability": "status"})
        check("stranger shared-pool read-only call ok",
              code == 200 and r.get("ok"), str((code, r))[:200])
        # strict confirm field: "\n2\n" inside args with confirm=0
        # must not pass the join gate as shared-pool mode 2
        raw_id = Identity(tmp + "/raw.seed")
        reply = raw_frame(port, raw_id, 27,
                          "call-strict-001\njoin-node\nstatus\n0\nx\n2\ny")
        check("confirm substring in args denied pending",
              "pending join approval" in reply, reply)
        # Codex-1 + H3 merged: unapproved confirm=2 self-report
        # must not bypass the join gate into level-2 capability.
        # HQ exempts only a verified owner/HQ/pool proof; no proof
        # (or a stranger self-signed proof) stays pending, and the
        # node still re-decides pool membership finally.
        for i, cap in enumerate(("status", "files.list", "code.read")):
            reply = raw_frame(port, raw_id, 27,
                              "call-pool-bypass-%d\njoin-node\n%s\n2\n%s"
                              % (i, cap, "note.txt" if cap == "code.read"
                                 else ""))
            check("unapproved confirm=2 %s denied pending" % cap,
                  "pending join approval" in reply
                  and "ok" not in reply.splitlines()[1:2], reply)
        reply = raw_frame(port, raw_id, 27,
                          "call-pool-noproof\njoin-node\nstatus\n2\n")
        check("unapproved confirm=2 no proof denied (no L2 bypass)",
              "pending join approval" in reply
              and "light.sim=" not in reply, reply)
        _self_proof = raw_id.cap_proof(
            2, "call-pool-selfproof", "join-node", "status",
            raw_id.id, "")
        reply = raw_frame(port, raw_id, 27,
                          "call-pool-selfproof\njoin-node\nstatus\n2\n\n"
                          + _self_proof)
        check("unapproved confirm=2 self-signed proof denied",
              "pending join approval" in reply
              and "light.sim=" not in reply, reply)
        # gateway confirm strict: only JSON true, never truthy strings
        for bad in ("false", 1, ["true"]):
            code, r = http("POST", "/public-pool", owner_token,
                           {"action": "enable", "confirm": bad,
                            "switch_id": "sw-join-pool-bad"})
            check("pool confirm %r denied" % (bad,), code == 403,
                  str((code, r))[:160])

        # revoke: same join_id, different decision (composite key)
        rc, out = run(hq_home, "approve", addr, "join-test-0001",
                      node_id, "node", "mid", "revoke", "--yes")
        check("owner revoke node", rc == 0 and "ok join" in out, out)
        rc, out = run(node_home, "search", addr, "joinmarker2026")
        check("revoked node search denied",
              "pending join approval" in out, out)

        # ---------- high layer: direct node + mid joins ----------
        high_home, mid_home = tmp + "/high", tmp + "/mid"
        init(high_home, "hq-high")
        mid_id = init(mid_home, "mid-1")
        hport = free_port()
        haddr = "127.0.0.1:%d" % hport
        procs.append(subprocess.Popen(
            [IPIN, "serve", str(hport), "--role", "high"],
            env=dict(os.environ, IPIN_HOME=high_home),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.7)
        rc, out = run(node_home, "join", haddr, "node", "high",
                      "--id", "join-direct-01")
        check("node direct join high pending", rc == 3, out)
        rc, out = run(high_home, "approve", haddr, "join-direct-01",
                      node_id, "node", "high", "approve", "--yes")
        check("approve node->high index=none",
              rc == 0 and "index=none" in out, out)
        rc, out = run(node_home, "node", haddr, share, "--once")
        check("direct node reports to high", "ok registered" in out, out)
        rc, out = run(node_home, "search", haddr, "joinmarker2026")
        check("direct node search index=none honestly",
              "joinmarker2026" in out and "index=none" in out, out)
        rc, out = run(mid_home, "join", haddr, "mid", "high",
                      "--id", "join-mid-00001")
        check("mid join high pending", rc == 3, out)
        rc, out = run(mid_home, "search", haddr, "joinmarker2026")
        check("unapproved mid search denied",
              "pending join approval" in out, out)
        rc, out = run(high_home, "approve", haddr, "join-mid-00001",
                      mid_id, "mid", "high", "approve", "--yes")
        check("approve mid->high", rc == 0 and "ok join" in out, out)
        rc, out = run(mid_home, "search", haddr, "joinmarker2026")
        check("approved mid search hits", "joinmarker2026" in out, out)
        # wrong layer: node->mid request to a high server refused
        rc, out = run(stranger_home, "join", haddr, "node", "mid",
                      "--id", "join-wrong-001")
        check("wrong layer join refused", "wrong layer" in out, out)
        # reject path
        rc, out = run(stranger_home, "join", haddr, "node", "high",
                      "--id", "join-reject-01")
        rc, out = run(high_home, "approve", haddr, "join-reject-01",
                      stranger_id, "node", "high", "reject")
        check("owner reject stranger", rc == 0 and "ok join" in out, out)
        rc, out = run(stranger_home, "search", haddr, "joinmarker2026")
        check("rejected stranger denied",
              "pending join approval" in out, out)
        # ---------- REGISTER/REPORT flood limits (isolated HQ) ----
        rate_home = tmp + "/rate-hq"; init(rate_home, "hq-rate")
        rport = free_port()
        flood = Identity(tmp + "/flood.seed")
        flood2 = Identity(tmp + "/flood2.seed")
        procs.append(subprocess.Popen(
            [IPIN, "hq", str(rport), "--role", "mid"],
            env=dict(os.environ, IPIN_HOME=rate_home,
                     IPIN_JOIN_APPROVED_IDS=flood.id + "," + flood2.id,
                     IPIN_RATE_REGISTER_PER_MIN="3",
                     IPIN_RATE_REPORT_PER_MIN="10",
                     IPIN_RATE_REPORT_ENTRIES_PER_MIN="3",
                     IPIN_RATE_GLOBAL_REPORT_PER_MIN="10",
                     IPIN_RATE_GLOBAL_REPORT_ENTRIES_PER_MIN="4",
                     IPIN_RATE_MUTATION_PER_MIN="3"),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL))
        time.sleep(0.7)
        regs = [raw_frame(rport, flood, 1,
                          "flood-node\n127.0.0.1\nserver")
                for _ in range(4)]
        check("register flood rate limited",
              all("ok registered" in x for x in regs[:3])
              and "rate limited" in regs[3], str(regs))
        rep1 = raw_frame(rport, flood, 2,
                         "rate-a\tfirst\nrate-b\tsecond")
        rep2 = raw_frame(rport, flood, 2,
                         "rate-c\tthird\nrate-d\tfourth")
        rep3 = raw_frame(rport, flood, 2, "rate-e\tfifth")
        beats = [raw_frame(rport, flood, 3, "") for _ in range(4)]
        check("heartbeat mutation flood rate limited",
              all("ok alive" in x for x in beats[:3])
              and "rate limited" in beats[3], str(beats))
        check("report entry flood rate limited, no partial",
              "ok reported" in rep1 and "rate limited" in rep2
              and "ok reported" in rep3,
              str((rep1, rep2, rep3)))
        # GLOBAL report cap: a second identity with a fresh
        # per-sender budget is still bounded by the aggregate
        # (3 entries already counted globally, cap is 4)
        grep1 = raw_frame(rport, flood2, 2,
                          "grate-a\tsixth\ngrate-b\tseventh")
        grep2 = raw_frame(rport, flood2, 2, "grate-c\teighth")
        check("report global entry cap binds second identity",
              "rate limited" in grep1 and "ok reported" in grep2,
              str((grep1, grep2)))
    finally:
        for p in procs:
            p.terminate()
    print("join approval: %d/%d ok" % (sum(checks), len(checks)))
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
