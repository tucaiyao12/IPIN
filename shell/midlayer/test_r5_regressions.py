#!/usr/bin/env python3
"""R5 audit regressions (B midlayer/federation, 2026-12-27).

B-H1 concurrent fetch/query replies on ONE connection must never
cross (fetch keyed by echoed eid, query/label ack keyed by client
rid the server echoes; federation the same).
B-H2 dual-instance revoke: A revokes, B must refuse queries.
B-H3 eid_verified marker on query hits and fetch replies;
federation passes it through.
Isolation only: loopback, temp dirs, synthetic identities.
Run: python3 shell/midlayer/test_r5_regressions.py
"""
import json
import os
import shutil
import socket
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "..", "gateway"))
sys.path.insert(0, os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "..", "highlayer"))
import ipin_midlayer as M
from ipin_gateway import Identity

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name,
          "" if cond else str(detail)[:300])
    return cond


def ident(b):
    return Identity.from_seed(bytes([b]) * 32)


tmp = tempfile.mkdtemp(prefix="ipin-r5b-")
try:
    mid_id, owner, caller = ident(1), ident(2), ident(3)
    node = ident(4)

    # ---------------- B-H1: concurrent fetch on ONE connection --
    mid = M.MidLayer(":memory:")
    srv = M.MidServer(
        mid, mid_id, owners={owner.id}, levels={caller.id: 2},
        approved={node.id: ("node", "mid"),
                  caller.id: ("node", "mid")})
    port = srv.start_background()

    slow_pkt = M.make_label_packet(
        mid, node.id, "n1", "own", "slow.txt",
        "slowbody zebra apple", min_level=2)
    fast_pkt = M.make_label_packet(
        mid, node.id, "n1", "own", "fast.txt",
        "fastbody mango pear", min_level=2)
    bodies = {
        slow_pkt["eid"]: {"title": "slow.txt",
                          "text": "slowbody zebra apple"},
        fast_pkt["eid"]: {"title": "fast.txt",
                          "text": "fastbody mango pear"},
    }

    def node_fetch(eid):
        if eid == slow_pkt["eid"]:
            time.sleep(0.8)  # slow answer arrives AFTER fast one
        return bodies.get(eid, {"title": "", "text": ""})

    nodec = M.MidClient("127.0.0.1", port, node,
                        expected_mid_id=mid_id.id,
                        fetch_handler=node_fetch)
    a1 = nodec.label_report(slow_pkt)
    a2 = nodec.label_report(fast_pkt)
    assert a1.get("ok") and a2.get("ok"), (a1, a2)

    cl = M.MidClient("127.0.0.1", port, caller,
                     expected_mid_id=mid_id.id)
    got = {}

    def call_fetch(tag, eid):
        try:
            got[tag] = cl.fetch(eid, timeout=10)
        except Exception as e:  # noqa: BLE001
            got[tag] = {"ok": False, "error": repr(e)}

    ts = threading.Thread(target=call_fetch,
                          args=("slow", slow_pkt["eid"]))
    tf = threading.Thread(target=call_fetch,
                          args=("fast", fast_pkt["eid"]))
    ts.start()
    time.sleep(0.08)  # slow request is queued FIRST
    tf.start()
    ts.join(20)
    tf.join(20)
    check("B-H1 slow caller gets the slow body (no cross-talk)",
          got.get("slow", {}).get("ok") is True
          and got["slow"].get("title") == "slow.txt"
          and "slowbody" in got["slow"].get("text", ""),
          got.get("slow"))
    check("B-H1 fast caller gets the fast body (no cross-talk)",
          got.get("fast", {}).get("ok") is True
          and got["fast"].get("title") == "fast.txt"
          and "fastbody" in got["fast"].get("text", ""),
          got.get("fast"))

    # concurrent label_query on ONE connection: every reply must
    # be the answer to the query that asked (reply["query"] == q)
    bad = []

    def q_run(i, word):
        for _ in range(4):
            try:
                r = cl.label_query(word, limit=5, timeout=10)
            except Exception as e:  # noqa: BLE001
                bad.append((word, repr(e)))
                continue
            if not r.get("ok") or r.get("query") != word:
                bad.append((word, r.get("query"), r.get("ok")))
            hits = r.get("hits") or []
            if hits and hits[0].get("eid") not in (
                    slow_pkt["eid"], fast_pkt["eid"]):
                bad.append((word, "foreign hit"))

    qs = [threading.Thread(target=q_run, args=(i, w))
          for i, w in enumerate(["zebra", "mango", "apple",
                                 "pear"])]
    for t in qs:
        t.start()
    for t in qs:
        t.join(30)
    check("B-H1 concurrent queries on one conn: each reply is "
          "its own query (20 replies)", not bad, bad[:4])

    # timed-out waiter must not swallow the next reply (keyed
    # unmatched reply is dropped, the new waiter still gets its
    # own answer)
    nodec2 = M.MidClient("127.0.0.1", port, node,
                         expected_mid_id=mid_id.id)
    # same caller conn: a fetch that times out (slow node handler
    # 0.8s > timeout 0.2) then a normal one must still be correct
    try:
        cl.fetch(slow_pkt["eid"], timeout=0.2)
        timed_out = False
    except TimeoutError:
        timed_out = True
    r_after = cl.fetch(fast_pkt["eid"], timeout=10)
    check("B-H1 timed-out fetch does not poison the next fetch",
          timed_out and r_after.get("ok") is True
          and r_after.get("title") == "fast.txt", r_after)

    cl.close()
    nodec.close()
    nodec2.close()
    srv.sock.close()

    # ---------------- B-H2: dual-instance revoke ----------------
    ddir = os.path.join(tmp, "b2")
    os.makedirs(ddir)
    js = os.path.join(ddir, "join.state")
    node2 = ident(7)
    mida = M.MidLayer(":memory:")
    midb = M.MidLayer(":memory:")
    cfg = dict(levels={node2.id: 2, caller.id: 2},
               owners={owner.id},
               approved={node2.id: ("node", "mid"),
                         caller.id: ("node", "mid")},
               join_state=js)
    srva = M.MidServer(mida, mid_id, **cfg)
    srvb = M.MidServer(midb, mid_id, **cfg)
    pkt2 = M.make_label_packet(
        mida, node2.id, "n2", "own", "b2.txt",
        "zebra alpha beta", min_level=2)
    ins2 = M.validate_label_packet(pkt2, node2.id)
    mida.upsert_packet(ins2)
    midb.upsert_packet(ins2)
    porta = srva.start_background()
    portb = srvb.start_background()
    c_node_b = M.MidClient("127.0.0.1", portb, node2,
                           expected_mid_id=mid_id.id)
    c_call_b = M.MidClient("127.0.0.1", portb, caller,
                           expected_mid_id=mid_id.id)
    before = c_call_b.label_query("zebra", timeout=5)
    check("B-H2 before revoke: B serves the label",
          before.get("ok") is True and before.get("count") == 1,
          before)
    okr, errr = srva.decide_join("b2-rev", "revoke",
                                 subject=node2.id)
    check("B-H2 instance A revoke ok", okr, errr)
    # SAME existing connections on B: revoke must be effective
    # without a restart or a new connection
    after_caller = c_call_b.label_query("zebra", timeout=5)
    after_node = c_node_b.label_query("zebra", timeout=5)
    f_after = c_call_b.fetch(pkt2["eid"], timeout=5)
    check("B-H2 B adopts revoke: other caller no longer finds "
          "the labels",
          after_caller.get("count", 0) == 0
          or after_caller.get("denied") is True, after_caller)
    check("B-H2 B adopts revoke: revoked node query refused/empty",
          after_node.get("count", 0) == 0
          or after_node.get("denied") is True
          or after_node.get("ok") is False, after_node)
    check("B-H2 B adopts revoke: fetch of revoked node's label "
          "denied", f_after.get("ok") is False, f_after)
    check("B-H2 B revoked set updated", node2.id in srvb.revoked,
          list(srvb.revoked))
    c_node_b.close()
    c_call_b.close()
    srva.sock.close()
    srvb.sock.close()

    # ---------------- B-H3: eid_verified marker ----------------
    mid3 = M.MidLayer(":memory:")
    node_v = ident(8)   # real owner
    node_s = ident(9)   # first-reporter squatter
    srv3 = M.MidServer(
        mid3, mid_id, owners={owner.id},
        levels={caller.id: 2, node_v.id: 2, node_s.id: 2},
        approved={node_v.id: ("node", "mid"),
                  node_s.id: ("node", "mid"),
                  caller.id: ("node", "mid")})
    p3 = srv3.start_background()
    real_title, real_text = "secret.txt", "realbody alpha"
    eid3 = M.entry_id(node_v.id, real_title)
    fake_text = "fakebody alpha"
    # squatter claims the real eid with its own body (no proof)
    sq_pkt = {"eid": eid3, "node_name": "squatter", "owner": "x",
              "category": "other", "keywords": ["alpha"],
              "vector": None, "min_level": 2,
              "content_hash": M.content_hash(real_title, fake_text)}
    c_sq = M.MidClient(
        "127.0.0.1", p3, node_s, expected_mid_id=mid_id.id,
        fetch_handler=lambda eid: {"title": real_title,
                                   "text": fake_text})
    ack = c_sq.label_report(sq_pkt)
    check("B-H3 squatter first claim accepted provisionally",
          ack.get("ok") is True, ack)
    c_caller = M.MidClient("127.0.0.1", p3, caller,
                           expected_mid_id=mid_id.id)
    q_fake = c_caller.label_query("alpha", timeout=5)
    hit_fake = (q_fake.get("hits") or [{}])[0]
    check("B-H3 squatted hit carries eid_verified=false",
          hit_fake.get("eid") == eid3
          and hit_fake.get("eid_verified") is False, hit_fake)
    f_fake = c_caller.fetch(eid3, timeout=5)
    check("B-H3 fetched squatted body marked eid_verified=false",
          f_fake.get("ok") is True and "fakebody" in f_fake.get("text", "")
          and f_fake.get("eid_verified") is False, f_fake)

    # real owner proves ownership -> binding verified
    real_pkt = M.make_label_packet(
        mid3, node_v.id, "realowner", "own", real_title,
        real_text, min_level=2, eid_proof=True)
    c_real = M.MidClient(
        "127.0.0.1", p3, node_v, expected_mid_id=mid_id.id,
        fetch_handler=lambda eid: {"title": real_title,
                                   "text": real_text})
    ack2 = c_real.label_report(real_pkt)
    check("B-H3 valid eid_proof displaces the squatter",
          ack2.get("ok") is True, ack2)
    q_real = c_caller.label_query("alpha", timeout=5)
    hit_real = (q_real.get("hits") or [{}])[0]
    check("B-H3 verified hit carries eid_verified=true",
          hit_real.get("eid") == eid3
          and hit_real.get("eid_verified") is True, hit_real)
    f_real = c_caller.fetch(eid3, timeout=5)
    check("B-H3 verified fetch marked eid_verified=true, real body",
          f_real.get("ok") is True
          and "realbody" in f_real.get("text", "")
          and f_real.get("eid_verified") is True, f_real)
    c_sq.close()
    c_real.close()
    c_caller.close()
    srv3.sock.close()

    # ---------------- B-H1 federation: keyed replies -----------
    import ipin_federation as F
    high = ident(50)
    sh_ids = [ident(51), ident(52)]
    fed_shards = []
    for i, sid in enumerate(sh_ids):
        smid = M.MidLayer(":memory:")
        srv_i = M.MidServer(smid, sid, levels={high.id: 3},
                            owners=[high.id], approved={})
        sport = srv_i.start_background()
        node_i = ident(60 + i)
        nclient = M.MidClient(
            "127.0.0.1", sport, node_i,
            expected_mid_id=sid.id,
            fetch_handler=(lambda eid, i=i: {
                "title": "doc%d.txt" % i,
                "text": "fedbody%d word%d" % (i, i)}))
        pkt = M.make_label_packet(
            smid, node_i.id, "fn%d" % i, "o", "doc%d.txt" % i,
            "fedbody %s harvest" % (
                "alpha" if i == 0 else "beta",), min_level=2)
        srv_i.approved[node_i.id] = ("node", "mid")
        a = nclient.label_report(pkt)
        assert a.get("ok"), a
        fed_shards.append((sid, sport, pkt, nclient, srv_i))
    fed = F.FederationServer(
        high, levels={caller.id: 2}, owners=[owner.id],
        preapproved_shards={
            sid.id: ("s%d" % i, "127.0.0.1", p)
            for i, (sid, p, _pk, _n, _s) in enumerate(fed_shards)},
        bloom=False)
    fport = fed.start_background()
    fc = F.FedClient("127.0.0.1", fport, caller,
                     expected_high_id=high.id)
    q0 = fc.query("alpha")
    check("B-H1 federation query ok, reply echoes rid",
          q0.get("ok") is True and q0.get("query") == "alpha"
          and isinstance(q0.get("rid"), str), q0.get("error"))
    fh0 = (q0.get("hits") or [{}])[0]
    check("B-H3 federation hit passes eid_verified through "
          "(false: label reported without proof)",
          q0.get("count", 0) >= 1
          and fh0.get("eid_verified") is False, fh0)

    # fake high that answers two in-flight queries in reverse
    # order: each reply must reach the waiter that asked
    lsock = socket.socket()
    lsock.bind(("127.0.0.1", 0))
    lsock.listen(5)
    lport = lsock.getsockname()[1]

    def fake_high_query():
        conn, _ = lsock.accept()
        try:
            _m1, _s1, o1 = M.recv_frame(conn, first_frame_timeout=5)
            _m2, _s2, o2 = M.recv_frame(conn, first_frame_timeout=5)
            for o in (o2, o1):  # reverse order
                out = {"ok": True, "hits": [], "count": 0,
                       "query": o.get("q")}
                if o.get("rid"):
                    out["rid"] = o["rid"]
                M.send_all(conn, M.pack_frame(
                    high, M.MSG_LABEL_RESULT, out))
            time.sleep(0.2)
            # fetch: two requests, answered in reverse order too
            _m3, _s3, f1 = M.recv_frame(conn, first_frame_timeout=5)
            _m4, _s4, f2 = M.recv_frame(conn, first_frame_timeout=5)
            for f in (f2, f1):
                out = {"ok": True, "eid": f.get("eid"),
                       "title": "t-" + str(f.get("eid")),
                       "text": "body-" + str(f.get("eid")),
                       "source": "fake"}
                M.send_all(conn, M.pack_frame(
                    high, M.MSG_FETCH_RESULT, out))
        finally:
            try:
                conn.close()
            except OSError:
                pass

    fk = threading.Thread(target=fake_high_query, daemon=True)
    fk.start()
    fc2 = F.FedClient("127.0.0.1", lport, caller,
                      expected_high_id=high.id)
    qres = {}

    def fq(tag, q):
        try:
            qres[tag] = fc2.query(q, timeout=10)
        except Exception as e:  # noqa: BLE001
            qres[tag] = {"ok": False, "error": repr(e)}

    t1 = threading.Thread(target=fq, args=("alpha", "alpha"))
    t2 = threading.Thread(target=fq, args=("beta", "beta"))
    t1.start()
    time.sleep(0.08)
    t2.start()
    t1.join(20)
    t2.join(20)
    check("B-H1 FedClient out-of-order query replies matched "
          "to their own waiter",
          qres.get("alpha", {}).get("query") == "alpha"
          and qres.get("beta", {}).get("query") == "beta",
          qres)
    fres = {}

    def ff(tag, eid):
        try:
            fres[tag] = fc2.fetch(eid, timeout=10)
        except Exception as e:  # noqa: BLE001
            fres[tag] = {"ok": False, "error": repr(e)}

    t1 = threading.Thread(target=ff, args=("e1", "1" * 16))
    t2 = threading.Thread(target=ff, args=("e2", "2" * 16))
    t1.start()
    time.sleep(0.08)
    t2.start()
    t1.join(20)
    t2.join(20)
    fk.join(20)
    check("B-H1 FedClient out-of-order fetch replies matched "
          "by eid",
          fres.get("e1", {}).get("eid") == "1" * 16
          and fres.get("e2", {}).get("eid") == "2" * 16, fres)
    fc2.close()
    lsock.close()
    fc.close()
    fed.sock.close()

    # ---------------- B-H2 federation: dual-instance revoke ----
    fdir = os.path.join(tmp, "b2fed")
    os.makedirs(fdir)
    fstate = os.path.join(fdir, "fed.state")
    sid0, sport0, pkt0, nc0, sv0 = fed_shards[0]
    fedA = F.FederationServer(
        high, levels={caller.id: 2}, owners=[owner.id],
        preapproved_shards={sid0.id: ("s0", "127.0.0.1", sport0)},
        state_path=fstate, bloom=False)
    fedB = F.FederationServer(
        high, levels={caller.id: 2}, owners=[owner.id],
        preapproved_shards={sid0.id: ("s0", "127.0.0.1", sport0)},
        state_path=fstate, bloom=False)
    pa = fedA.start_background()
    pb = fedB.start_background()
    cb = F.FedClient("127.0.0.1", pb, caller,
                     expected_high_id=high.id)
    before = cb.query("alpha")
    check("B-H2 fed: before revoke B answers through shard0",
          before.get("ok") is True and before.get("count", 0) >= 1,
          before)
    ownA = F.FedClient("127.0.0.1", pa, owner,
                       expected_high_id=high.id)
    rep = ownA.decision("b2-fed-rev", sid0.id, "revoke")
    check("B-H2 fed: instance A revoke shard ok",
          rep.startswith("ok"), rep)
    after = cb.query("alpha")
    check("B-H2 fed: instance B stops serving the revoked shard",
          after.get("count", 0) == 0 and not after.get("hits"),
          after.get("count"))
    check("B-H2 fed: B dropped revoked shard from its registry",
          sid0.id not in fedB.shards, list(fedB.shards))
    ownA.close()
    cb.close()
    fedA.sock.close()
    fedB.sock.close()
    for _sid, _p, _pk, nc, sv in fed_shards:
        nc.close()
        sv.sock.close()

    # ---------------- R5 mid: eid_proof strict bool / levels -----
    midx = M.MidLayer(":memory:")
    nx = ident(70)
    for bad in ("false", 1, None, "yes", 0):
        try:
            M.make_label_packet(midx, nx.id, "n", "o", "t.txt",
                                "text alpha", min_level=2,
                                eid_proof=bad)
            refused = False
        except ValueError:
            refused = True
        check("mid eid_proof=%r refused (strict bool)" % (bad,),
              refused)
    pk_t = M.make_label_packet(midx, nx.id, "n", "o", "t.txt",
                               "text alpha", min_level=2,
                               eid_proof=True)
    check("mid eid_proof=True attaches {v:1,title} proof",
          pk_t.get("eid_proof") == {"v": 1, "title": "t.txt"}, pk_t)
    pk_d = M.make_label_packet(midx, nx.id, "n", "o", "t.txt",
                               "text alpha", min_level=2)
    check("mid eid_proof default off (no title/proof in packet)",
          "eid_proof" not in pk_d and "title" not in pk_d)
    for badlev in ({"x": 9}, {"x": "2"}, {"x": True}, {1: 2},
                   {"": 2}):
        try:
            F.FederationServer(high, levels=badlev,
                               owners=[owner.id], bloom=False)
            refused = False
        except ValueError:
            refused = True
        check("fed levels %r refused" % (badlev,), refused)
    f_ok = F.FederationServer(high, levels={caller.id: 2},
                              owners=[owner.id], bloom=False)
    check("fed valid levels accepted", caller.id in f_ok.levels)
    f_ok.sock.close() if getattr(f_ok, "sock", None) else None

finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("r5 midlayer tests: %d ok / %d fail" % (
    sum(1 for _n, c in CHECKS if c),
    sum(1 for _n, c in CHECKS if not c)))
sys.exit(0 if all(c for _n, c in CHECKS) else 1)
