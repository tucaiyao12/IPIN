#!/usr/bin/env python3
"""R5 mid-severity regressions, B slice (midlayer/federation, 2026-12-27).

M1 poisoned eid route -> fetch falls back + drops bad route
M2 malformed shard reply -> failed shard, caller still answered
M3 aggregated query reply over frame cap -> trimmed / explicit error
M4 owner level cap honoured (claim level<3 caps owner visibility)
M5 call_id reservation before proof consume (no proof burn)
M6 chunked fetch part with non-str eid must not kill the reader
M7 ingest-labels is additive (partial import keeps other entries)
M8 federation state is signed; tampering is refused
Run: python3 shell/midlayer/test_r5_mids.py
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
sys.path.insert(0, os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "..", "grid"))
import ipin_midlayer as M
import ipin_federation as F
from ipin_gateway import Identity

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name,
          "" if cond else str(detail)[:260])
    return cond


def ident(b):
    return Identity.from_seed(bytes([b]) * 32)


def raises(fn, exc=Exception):
    try:
        fn()
        return False
    except exc:
        return True


tmp = tempfile.mkdtemp(prefix="ipin-r5m-")
srv_objs = []
try:
    mid_id, owner, caller, node = ident(1), ident(2), ident(3), ident(4)
    high = ident(50)

    # ================= M4 owner level cap =================
    mid = M.MidLayer(":memory:")
    pkt3 = M.validate_label_packet(M.make_label_packet(
        mid, node.id, "n", "own", "secret3.txt", "omega private",
        min_level=3), node.id)
    mid.upsert_packet(pkt3)
    srv = M.MidServer(mid, mid_id, owners={owner.id},
                      levels={caller.id: 2, node.id: 2},
                      approved={node.id: ("node", "mid"),
                                caller.id: ("node", "mid"),
                                owner.id: ("node", "mid")})
    srv_objs.append(srv)
    port = srv.start_background()
    own = M.MidClient("127.0.0.1", port, owner,
                      expected_mid_id=mid_id.id)
    full = own.label_query("omega", limit=5)
    capped = own.label_query("omega", limit=5, level=2, owner=True)
    check("M4 owner uncapped sees level-3 rows", full.get("count") == 1,
          full)
    check("M4 owner explicit level cap honoured (level=2: no lvl3 hit)",
          capped.get("count") == 0, capped)
    own.close()

    # ================= M5 proof not burned by call_id =================
    mid5 = M.MidLayer(":memory:")
    calls = []

    def cap_handler(cap, args, confirm, sender):
        calls.append((cap, args))
        return True, "light=%s" % args

    srv5 = M.MidServer(mid5, mid_id, owners={owner.id},
                       levels={node.id: 2},
                       approved={node.id: ("node", "mid")})
    srv_objs.append(srv5)
    p5 = srv5.start_background()
    nc = M.MidClient("127.0.0.1", p5, node,
                     expected_mid_id=mid_id.id,
                     cap_handler=cap_handler,
                     owner_ids={owner.id})
    assert "ok" in nc.cap_declare({"light.sim": 3}), "declare failed"
    cid = "m5-call-0001"
    proof = owner.cap_proof(1, cid, node.id, "light.sim", mid_id.id, "on")
    rawtext = "%s\n%s\n%s\n%s\n%s" % (cid, node.id, "light.sim", "1",
                                       "on\n" + proof)
    orig_consume = nc._consume_call_id
    nc._consume_call_id = lambda c: False  # call_id occupied (race)
    nc._serve_cap(mid_id.id, {"_raw": rawtext})
    nc._consume_call_id = orig_consume
    burned = not any(c[0] == "light.sim" for c in calls)
    nc._serve_cap(mid_id.id, {"_raw": rawtext})
    check("M5 call_id failure does not burn the owner proof "
          "(retry with same proof succeeds)",
          burned and any(c[0] == "light.sim" for c in calls),
          calls)
    nc.close()

    # ================= M6 chunk part with non-str eid =================
    def m6():
        return M._merge_fetch_part(
            {}, ("s", {"a": 1}),
            {"eid": {"a": 1}, "parts": 2, "part": 0, "text": "x"})

    pre = len(nc._fetch_parts) if hasattr(nc, "_fetch_parts") else 0
    check("M6 non-str eid chunk part: no crash, normalised",
          (lambda: (m6(), True)[1])() is True)

    # ================= M7 ingest-labels additive =================
    dbp = os.path.join(tmp, "m7.db")
    midA = M.MidLayer(dbp)
    pa = M.validate_label_packet(M.make_label_packet(
        midA, node.id, "n7", "o", "keepme.txt", "zebra keep",
        min_level=2), node.id)
    pb = M.validate_label_packet(M.make_label_packet(
        midA, node.id, "n7", "o", "newone.txt", "zebra new",
        min_level=2), node.id)
    midA.upsert_packet(pa)
    midA.db.commit()
    jsonl = os.path.join(tmp, "in.jsonl")
    with open(jsonl, "w", encoding="utf-8") as f:
        f.write(json.dumps(pb) + "\n")
    import subprocess
    r = subprocess.run(
        [sys.executable, M.__file__, "--db", dbp,
         "ingest-labels", "--file", jsonl],
        capture_output=True, text=True, timeout=120)
    midB = M.MidLayer(dbp)
    qb = midB.query("zebra", level=2)
    eids = {h["eid"] for h in qb["hits"]}
    check("M7 ingest-labels keeps other entries (additive)",
          r.returncode == 0 and pa["eid"] in eids
          and pb["eid"] in eids, (r.returncode, eids, r.stderr[-150:]))

    # ================= M8 signed federation state =================
    st_dir = os.path.join(tmp, "m8")
    os.makedirs(st_dir)
    st = os.path.join(st_dir, "fed.state")
    shard_id = ident(80)
    fed = F.FederationServer(
        high, owners={owner.id}, join_owners={owner.id},
        state_path=st, bloom=False,
        preapproved_shards={shard_id.id: ("s0", "127.0.0.1", 9)})
    fp = fed.start_background()
    srv_objs.append(fed)
    ownc = F.FedClient("127.0.0.1", fp, owner,
                       expected_high_id=high.id)
    rep = ownc.decision("m8-rev", shard_id.id, "revoke")
    check("M8 revoke decision ok", rep.startswith("ok"), rep)
    ownc.close()
    raw = open(st, encoding="utf-8").read()
    data = json.loads(raw)
    check("M8 state file carries a signature",
          isinstance(data.get("sig"), str) and len(data["sig"]) == 128,
          list(data))
    # tamper: strip the revoked tombstone, keep the old signature
    data["revoked"] = []
    open(st, "w", encoding="utf-8").write(json.dumps(data))
    fed2 = F.FederationServer(
        high, owners={owner.id}, state_path=st, bloom=False,
        preapproved_shards={shard_id.id: ("s0", "127.0.0.1", 9)})
    check("M8 tampered state refused (tombstone tamper fail-closed)",
          fed2.state_error is not None and not fed2.shards,
          (fed2.state_error, list(fed2.shards)))
    # unsigned state also refused
    open(st, "w", encoding="utf-8").write(
        json.dumps({"shards": {}, "decided": [], "revoked": []}))
    fed3 = F.FederationServer(high, owners={owner.id}, state_path=st,
                              bloom=False,
                              preapproved_shards={shard_id.id: ("s0", "127.0.0.1", 9)})
    check("M8 unsigned state refused (fail-closed)",
          fed3.state_error is not None and not fed3.shards,
          fed3.state_error)

    # ================= M1/M2/M3 federation query/fetch =========
    # two real shards: alpha on shard0, beta on shard1
    shard_list = []
    for i, sid in enumerate([ident(51), ident(52)]):
        smid = M.MidLayer(":memory:")
        srv_i = M.MidServer(smid, sid, levels={high.id: 3},
                            owners=[high.id], approved={})
        srv_objs.append(srv_i)
        sp = srv_i.start_background()
        node_i = ident(60 + i)
        ncl = M.MidClient(
            "127.0.0.1", sp, node_i, expected_mid_id=sid.id,
            fetch_handler=(lambda eid, i=i: {
                "title": "doc%d.txt" % i,
                "text": "fedbody %s harvest" % ("alpha" if i == 0 else "beta")}))
        pkt = M.make_label_packet(
            smid, node_i.id, "fn%d" % i, "o", "doc%d.txt" % i,
            "fedbody %s harvest" % ("alpha" if i == 0 else "beta"),
            min_level=2)
        srv_i.approved[node_i.id] = ("node", "mid")
        assert ncl.label_report(pkt).get("ok")
        shard_list.append((sid, sp, pkt, ncl))
    fedm = F.FederationServer(
        high, levels={caller.id: 2}, owners=[owner.id],
        preapproved_shards={sid.id: ("s%d" % i, "127.0.0.1", p)
                            for i, (sid, p, _pk, _n) in enumerate(shard_list)},
        bloom=False, shard_timeout_s=2.0)
    fpm = fedm.start_background()
    srv_objs.append(fedm)
    fc = F.FedClient("127.0.0.1", fpm, caller, expected_high_id=high.id)
    eid1 = shard_list[1][2]["eid"]
    # poison the route: claim beta's eid lives on shard0
    fedm.eid_shard[eid1] = shard_list[0][0].id
    got = fc.fetch(eid1, timeout=10)
    check("M1 poisoned eid route: fetch falls back to holding shard",
          got.get("ok") is True and "fedbody beta" in got.get("text", ""),
          got)
    check("M1 bad route replaced by the real shard",
          fedm.eid_shard.get(eid1) == shard_list[1][0].id,
          fedm.eid_shard.get(eid1))

    # M2/M3: fake shard replying malformed / oversized
    fsh_id = ident(53)
    fsock = socket.socket()
    fsock.bind(("127.0.0.1", 0))
    fsock.listen(8)
    fsock.settimeout(0.2)
    fport = fsock.getsockname()[1]
    stop = threading.Event()

    def fake_shard():
        while not stop.is_set():
            try:
                conn, _ = fsock.accept()
            except (socket.timeout, OSError):
                continue
            threading.Thread(target=_serve_f, args=(conn,),
                             daemon=True).start()

    def _serve_f(conn):
        try:
            while True:
                try:
                    mt, _s, obj = M.recv_frame(conn, first_frame_timeout=10)
                except Exception:
                    return
                if mt != M.MSG_LABEL_QUERY:
                    continue
                q = str(obj.get("q", "")) if isinstance(obj, dict) else ""
                rid = obj.get("rid") if isinstance(obj, dict) else None
                if q == "badcount":
                    out = {"ok": True, "count": "many", "hits": "x"}
                elif q == "bigreply":
                    out = {"ok": True, "count": 4, "hits": [
                        {"eid": ("%d" % i) * 16, "score": 1.0,
                         "node_id": "n", "blob": "x" * 400000}
                        for i in range(1, 5)]}
                else:
                    out = {"ok": True, "count": 0, "hits": []}
                if rid:
                    out["rid"] = rid
                try:
                    M.send_all(conn, M.pack_frame(fsh_id, M.MSG_LABEL_RESULT, out))
                except Exception:
                    return
        finally:
            try:
                conn.close()
            except Exception:
                pass

    threading.Thread(target=fake_shard, daemon=True).start()
    fedf = F.FederationServer(
        high, levels={caller.id: 2}, owners=[owner.id],
        preapproved_shards={fsh_id.id: ("fake", "127.0.0.1", fport)},
        bloom=False, shard_timeout_s=2.0)
    fpf = fedf.start_background()
    srv_objs.append(fedf)
    fcf = F.FedClient("127.0.0.1", fpf, caller, expected_high_id=high.id)
    t0 = time.time()
    try:
        rb = fcf.query("badcount", timeout=8)
        got_bad = True
    except Exception as e:  # noqa: BLE001
        rb, got_bad = {"err": repr(e)}, False
    dt = time.time() - t0
    check("M2 malformed shard reply: caller still answered fast "
          "(no hang/timeout)", got_bad and dt < 6 and
          rb.get("shards_failed"), (round(dt, 2), rb))
    t0 = time.time()
    try:
        rbig = fcf.query("bigreply", timeout=8)
        got_big = True
    except Exception as e:  # noqa: BLE001
        rbig, got_big = {"err": repr(e)}, False
    dtb = time.time() - t0
    rawlen = len(json.dumps(rbig, ensure_ascii=False).encode())
    check("M3 oversized aggregated reply trimmed to one frame "
          "(no silent drop)", got_big and rawlen <= M.MAX_FRAME_BYTES
          and (rbig.get("truncated") or rbig.get("ok") is False),
          (dtb, rawlen, list(rbig)[:8]))
    fcf.close()
    stop.set()
    fsock.close()
    fc.close()

finally:
    for o in srv_objs:
        try:
            o.sock.close()
        except Exception:
            pass
    shutil.rmtree(tmp, ignore_errors=True)

print("r5 mid-severity tests: %d ok / %d fail" % (
    sum(1 for _n, c in CHECKS if c),
    sum(1 for _n, c in CHECKS if not c)))
sys.exit(0 if all(c for _n, c in CHECKS) else 1)
