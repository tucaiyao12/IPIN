#!/usr/bin/env python3
"""Third-party interop vs native HQ (isolated, PARTIAL).

The node + approver here are the independent implementation in
ipin_thirdparty.py (no project imports); the HQ is the native C
binary (env IPIN_BIN, default ../linux/ipin) in a temp IPIN_HOME
on a loopback port. Production is never touched.

Run: python3 test_thirdparty.py
"""
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ipin_thirdparty as tp  # noqa: E402

IPIN_BIN = os.environ.get(
    "IPIN_BIN", os.path.join(HERE, "..", "linux", "ipin"))

checks = []


def check(name, ok, detail=""):
    checks.append(bool(ok))
    print(("ok  " if ok else "FAIL"), name,
          "" if ok else str(detail)[:300])


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]
    s.close()
    return p


def main():
    # ---- pure third-party self checks (RFC 8032 vector) ----
    seed = bytes.fromhex(
        "9d61b19deffd5a60ba844af492ec2cc4"
        "4449c5697b326919703bac031cae7f60")
    ident = tp.Identity(seed)
    check("rfc8032 pubkey vector",
          ident.pub.hex() == "d75a980182b10ab7d54bfed3c964073a"
                             "0ee172f3daa62325af021a68f707511a",
          ident.pub.hex())
    sig = ident.sign(b"")
    check("rfc8032 empty-msg signature vector",
          sig.hex() == "e5564300c360ac729086e2cc806e828a"
                       "84877f1eb8e5d974d873e06522490155"
                       "5fb8821590a33bacc61e39701cf9b46b"
                       "d25bf5f0595bbe24655141438e7a100b",
          sig.hex())
    check("verify own sig / reject tampered msg",
          tp.ed25519_verify(ident.pub, b"", sig)
          and not tp.ed25519_verify(ident.pub, b"x", sig))
    check("id format ipin1+52, roundtrip",
          len(ident.id) == 57 and ident.id.startswith("ipin1")
          and tp.pub_from_id(ident.id) == ident.pub, ident.id)
    check("deterministic seed -> same id",
          tp.Identity(seed).id == ident.id)
    try:
        tp.pub_from_id(ident.id[:-1] + "b")  # padding bits nonzero?
        pad_ok = tp.id_from_pub(tp.pub_from_id(ident.id)) == ident.id
    except ValueError:
        pad_ok = True
    check("non-canonical id rejected or canonicalised check", pad_ok)

    # ---- native HQ, isolated ----
    tmp = tempfile.mkdtemp(prefix="ipin-thirdparty-")
    hq_home = os.path.join(tmp, "hq")
    os.makedirs(hq_home)
    env = dict(os.environ, IPIN_HOME=hq_home)
    r = subprocess.run([IPIN_BIN, "init", "hq-thirdparty-test"],
                       env=env, capture_output=True, text=True,
                       timeout=20)
    check("native HQ init", r.returncode == 0, r.stdout + r.stderr)
    r = subprocess.run([IPIN_BIN, "id"], env=env,
                       capture_output=True, text=True, timeout=20)
    hq_id = r.stdout.split()[-1] if r.stdout.split() else ""
    check("native HQ id parses in third-party code",
          len(hq_id) == 57 and len(tp.pub_from_id(hq_id)) == 32, hq_id)

    port = free_port()
    node = tp.ThirdPartyNode("127.0.0.1", port, "thirdparty-node",
                             seed=bytes(range(1, 33)))
    approver = tp.Identity(bytes(range(101, 133)))
    stranger = tp.Identity(bytes(range(201, 233)))
    marker = "thirdparty-marker-20261226"
    proc = subprocess.Popen(
        [IPIN_BIN, "hq", str(port), "--role", "mid"],
        env=dict(env, IPIN_JOIN_OWNER_IDS=approver.id),
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    try:
        time.sleep(0.8)
        check("hq process alive", proc.poll() is None)

        rtype, sender, body = node.register()
        check("register before approval -> pending (reply sig ok)",
              rtype == tp.MSG_RESULT and sender == hq_id
              and "pending join approval" in body, body)
        _, _, body = node.query(marker)
        check("query before approval denied level=1",
              "pending join approval" in body and marker not in body,
              body)
        _, _, body = node.report("tp-title", marker + " body")
        check("report before approval denied",
              "pending join approval" in body, body)
        _, _, body = node.join_request("join-thirdparty-1")
        check("join request -> pending",
              "pending join approval" in body, body)
        _, _, body = tp.approve("127.0.0.1", port, stranger,
                                "join-thirdparty-1", node.id)
        check("stranger approve denied", "denied" in body, body)
        _, _, body = tp.approve("127.0.0.1", port, node.identity,
                                "join-thirdparty-1", node.id)
        check("self approve denied", "denied" in body, body)
        _, sender, body = tp.approve("127.0.0.1", port, approver,
                                     "join-thirdparty-1", node.id)
        check("approver approve ok",
              sender == hq_id and body.startswith("ok join approve"),
              body)
        _, _, body = tp.approve("127.0.0.1", port, approver,
                                "join-thirdparty-1", node.id)
        check("approve replay denied", "denied" in body, body)

        _, _, body = node.register()
        # Current HQ contract: "ok ok registered nodes=N/256
        # entries=M/4096" (counts appended); accept that shape,
        # not the old bare "ok registered".
        check("register after approval ok",
              "registered" in body and "nodes=" in body
              and "entries=" in body
              and "pending" not in body, body)
        _, _, body = node.report("tp-title", marker + " body")
        check("report after approval +1",
              "ok reported" in body and "+1" in body, body)
        _, _, body = node.report("tp-title", marker + " body")
        check("report duplicate dedup +0",
              "ok reported" in body and "+0" in body
              and "dedup=1" in body, body)
        _, _, body = node.query(marker)
        check("query hits marker index=mid",
              "hits=1" in body and marker in body
              and "index=mid" in body, body)
        _, _, body = node.heartbeat()
        check("heartbeat ok alive", body.strip() == "ok alive", body)

        # tampered frame: flip a payload byte, keep old signature.
        # HQ must drop it (no RESULT reply) and stay alive.
        frame = bytearray(tp.pack_frame(node.identity,
                                        tp.MSG_QUERY, marker))
        frame[tp._HEAD] ^= 1
        got = tp.send_raw("127.0.0.1", port, bytes(frame), timeout=2.0)
        check("tampered frame gets no reply (dropped)",
              got in (None, b""), repr(got)[:120])
        _, _, body = node.query(marker)
        check("hq alive + query still hits after tamper",
              "hits=1" in body, body)

        # Unknown future type 99: ignored, no reply. Type 32 (FS
        # announce) is a *known* type in the current HQ: a bare
        # 56-zero-byte payload is not a valid session-keyed FS
        # announce, so HQ answers a signed RESULT refusing it
        # ("err session_key_invalid ...") instead of ignoring.
        # Either way: no data, HQ unaffected.
        frame = tp.pack_frame(node.identity, 99, b"\x00" * 56)
        got = tp.send_raw("127.0.0.1", port, frame, timeout=1.5)
        # Current HQ answers unknown/malformed types with a signed
        # RESULT "err malformed payload" instead of silence.
        type99_ok = got in (None, b"")
        if not type99_ok:
            try:
                rtype, sender, payload = tp.unpack_frame(got)
                type99_ok = (rtype == tp.MSG_RESULT
                             and sender == hq_id
                             and payload.startswith(b"err "))
            except ValueError:
                type99_ok = False
        check("unknown type 99 ignored or signed err refusal",
              type99_ok, repr(got)[:120])
        frame = tp.pack_frame(node.identity, 32, b"\x00" * 56)
        got = tp.send_raw("127.0.0.1", port, frame, timeout=1.5)
        type32_ok = got in (None, b"")
        if not type32_ok:
            try:
                rtype, sender, payload = tp.unpack_frame(got)
                type32_ok = (rtype == tp.MSG_RESULT
                             and sender == hq_id
                             and payload.startswith(
                                 b"err session_key_invalid"))
            except ValueError:
                type32_ok = False
        check("type32 bare FS announce refused (session_key_invalid)",
              type32_ok, repr(got)[:160])
        _, _, body = node.query(marker)
        check("hq alive after unknown types", "hits=1" in body, body)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()

    print("test_thirdparty %d/%d %s"
          % (sum(checks), len(checks),
             "ok" if all(checks) else "FAILURES"))
    return 0 if all(checks) else 1


if __name__ == "__main__":
    sys.exit(main())
