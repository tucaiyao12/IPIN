#!/usr/bin/env python3
"""Label-frame protocol test (types 16-22), local loopback.

Node -> LABEL_REPORT -> mid catalog (labels only) -> LABEL_QUERY
-> FETCH_REQUEST forwarded to live node -> FETCH_RESULT original.
Permission levels are mapped server-side from sender id.
"""
import json
import os
import socket
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "..", "gateway"))
import ipin_midlayer as M
from ipin_gateway import Identity

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name, detail)
    return cond


def seed_file(directory, name, byte):
    path = os.path.join(directory, name)
    with open(path, "wb") as f:
        f.write(bytes([byte]) * 32)
    return path


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-midframe-")
    mid = M.MidLayer(os.path.join(tmp, "mid.db"))
    ident = lambda name, b: Identity(seed_file(tmp, name, b))
    mid_ident = ident("mid-seed", 1)
    node_ident = ident("node-seed", 2)
    node2_ident = ident("node2-seed", 3)
    l1 = ident("l1-seed", 4)
    l2 = ident("l2-seed", 5)
    l3 = ident("l3-seed", 6)
    owner = ident("owner-seed", 7)
    server = M.MidServer(mid, mid_ident,
                         levels={l1.id: 1, l2.id: 2, l3.id: 3},
                         owners={owner.id},
                         approved={node_ident.id: ("node", "mid")})
    port = server.start_background()
    print("mid listening 127.0.0.1:%d id=%s" % (port, mid_ident.id))

    title = "exam-notes.txt"
    text = ("english exam study notes bodymarkerframe2026 "
            "vocabulary review plan")
    secret_title = "private-health.txt"
    secret_text = "health doctor sleep secretmarkerframe2026"
    files = {M.entry_id(node_ident.id, title): (title, text),
             M.entry_id(node_ident.id, secret_title):
                 (secret_title, secret_text)}
    node = M.MidClient("127.0.0.1", port, node_ident,
                       fetch_handler=lambda eid: {
                           "title": files[eid][0],
                           "text": files[eid][1]},
                       expected_mid_id=mid_ident.id)
    pkt = M.make_label_packet(mid, node_ident.id, "frame-node",
                              "owner-a", title, text, min_level=2)
    check("packet has no title/body fields",
          "title" not in pkt and "text" not in pkt
          and "bodymarker" not in json.dumps(pkt))
    ack = node.label_report(pkt)
    check("label report added", ack.get("ok") and ack.get("added"),
          str(ack))
    ack2 = node.label_report(pkt)
    check("label report resend unchanged", ack2.get("unchanged"),
          str(ack2))
    pkt_secret = M.make_label_packet(mid, node_ident.id, "frame-node",
                                     "owner-a", secret_title,
                                     secret_text, min_level=3)
    ack3 = node.label_report(pkt_secret)
    check("level3 label added", ack3.get("added"), str(ack3))

    # body/title must not be in catalog DB bytes (checkpoint WAL
    # first so the scan covers everything committed)
    mid.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
    raw = open(os.path.join(tmp, "mid.db"), "rb").read()
    check("catalog DB has no body marker",
          b"bodymarkerframe2026" not in raw
          and b"secretmarkerframe2026" not in raw)
    check("catalog DB has no title", b"exam-notes" not in raw
          and b"private-health" not in raw)

    # packet carrying body is rejected
    bad = dict(pkt)
    bad["text"] = text
    ack_bad = node.label_report(bad)
    check("packet with body rejected", ack_bad.get("ok") is False,
          str(ack_bad))

    # another node cannot relabel / remove this eid
    node2 = M.MidClient("127.0.0.1", port, node2_ident, expected_mid_id=mid_ident.id)
    spoof = dict(pkt)
    ack_spoof = node2.label_report(spoof)
    check("eid collision by other node rejected",
          ack_spoof.get("ok") is False, str(ack_spoof))
    ack_rm_spoof = node2.label_remove(pkt["eid"])
    check("remove by other node rejected",
          ack_rm_spoof.get("ok") is False, str(ack_rm_spoof))

    # query by level
    c1 = M.MidClient("127.0.0.1", port, l1, expected_mid_id=mid_ident.id)
    q1 = c1.label_query("english exam")
    check("level1 query denied", q1.get("denied") is True, str(q1))
    c2 = M.MidClient("127.0.0.1", port, l2, expected_mid_id=mid_ident.id)
    q2 = c2.label_query("english exam study")
    hits = q2.get("hits", [])
    check("level2 query hit", q2.get("ok") and hits
          and hits[0]["eid"] == pkt["eid"], str(q2)[:300])
    check("query hits carry labels only",
          hits and "title" not in hits[0] and "text" not in hits[0]
          and hits[0]["category"] == "study")
    q2s = c2.label_query("health doctor sleep")
    check("level2 cannot see level3 entry",
          all(h["eid"] != pkt_secret["eid"]
              for h in q2s.get("hits", [])), str(q2s)[:200])
    # payload claim cannot raise mapped level
    q2claim = c2.label_query("health doctor sleep", level=3,
                             owner=True)
    check("payload level claim cannot raise mapped level",
          all(h["eid"] != pkt_secret["eid"]
              for h in q2claim.get("hits", [])))
    c3 = M.MidClient("127.0.0.1", port, l3, expected_mid_id=mid_ident.id)
    q3 = c3.label_query("health doctor sleep")
    check("level3 sees level3 entry",
          any(h["eid"] == pkt_secret["eid"]
              for h in q3.get("hits", [])), str(q3)[:200])
    co = M.MidClient("127.0.0.1", port, owner, expected_mid_id=mid_ident.id)
    qo = co.label_query("health doctor sleep")
    check("owner sees level3 entry",
          any(h["eid"] == pkt_secret["eid"]
              for h in qo.get("hits", [])))

    # fetch live from node
    f1 = c1.fetch(pkt["eid"])
    check("level1 fetch denied", f1.get("denied") is True, str(f1))
    f2 = c2.fetch(pkt["eid"])
    check("level2 fetch original live from node",
          f2.get("ok") and f2.get("text") == text
          and f2.get("source") == "live-node"
          and f2.get("stale") is False, str(f2)[:300])
    f2s = c2.fetch(pkt_secret["eid"])
    check("level2 fetch level3 denied", f2s.get("denied") is True)
    f3 = c3.fetch(pkt_secret["eid"])
    check("level3 fetch level3 original",
          f3.get("ok") and f3.get("text") == secret_text)
    f_unknown = c2.fetch("0" * 16)
    check("fetch unknown eid error",
          f_unknown.get("ok") is False
          and not f_unknown.get("denied"))

    # changed content -> changed label, stale until relabel
    files[pkt["eid"]] = (title, text + " updated")
    f_stale = c2.fetch(pkt["eid"])
    check("fetch after node edit marked stale",
          f_stale.get("ok") and f_stale.get("stale") is True)
    pkt_new = M.make_label_packet(mid, node_ident.id, "frame-node",
                                  "owner-a", title, text + " updated",
                                  min_level=2)
    ack_changed = node.label_report(pkt_new)
    check("relabel changed", ack_changed.get("changed"),
          str(ack_changed))
    f_fresh = c2.fetch(pkt["eid"])
    check("fetch fresh after relabel", f_fresh.get("stale") is False)

    # unknown old type ignored, connection stays usable
    raw_sock = socket.create_connection(("127.0.0.1", port),
                                        timeout=5)
    raw_sock.sendall(M.pack_frame(l2, 4, {"q": "old query type"}))
    raw_sock.sendall(M.pack_frame(
        l2, M.MSG_LABEL_QUERY, {"q": "english exam"}))
    raw_sock.settimeout(5)
    mtype, sender, obj = M.recv_frame(raw_sock)
    check("unknown/old type ignored, next frame answered",
          mtype == M.MSG_LABEL_RESULT and obj.get("ok") is True)
    # forged frame: flip a signature byte, server drops connection
    forged = bytearray(M.pack_frame(
        l2, M.MSG_LABEL_QUERY, {"q": "english"}))
    forged[-1] ^= 1
    raw_sock.sendall(bytes(forged))
    try:
        raw_sock.sendall(M.pack_frame(
            l2, M.MSG_LABEL_QUERY, {"q": "english"}))
        M.recv_frame(raw_sock)
        forged_rejected = False
    except (ConnectionError, OSError):
        forged_rejected = True
    check("forged frame rejected (connection dropped)",
          forged_rejected)
    raw_sock.close()

    # node offline -> fetch error, catalog still queryable
    node.close()
    time.sleep(0.5)
    f_off = c2.fetch(pkt["eid"])
    check("fetch with node offline errors honestly",
          f_off.get("ok") is False
          and "offline" in f_off.get("error", ""), str(f_off))
    q_off = c2.label_query("english exam")
    check("catalog query still works node offline",
          q_off.get("ok") and q_off.get("hits"))

    # remove by owning node (reconnect first)
    node = M.MidClient("127.0.0.1", port, node_ident,
                       fetch_handler=lambda eid: {
                           "title": files[eid][0],
                           "text": files[eid][1]},
                       expected_mid_id=mid_ident.id)
    ack_rm = node.label_remove(pkt_secret["eid"])
    check("owner node removes label", ack_rm.get("removed") is True,
          str(ack_rm))
    q_after = c3.label_query("health doctor sleep")
    check("removed label no longer queryable",
          all(h["eid"] != pkt_secret["eid"]
              for h in q_after.get("hits", [])))

    for client in (node, node2, c1, c2, c3, co):
        client.close()
    failed = [n for n, ok in CHECKS if not ok]
    print("checks=%d failed=%d %s" % (len(CHECKS), len(failed),
                                      failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
