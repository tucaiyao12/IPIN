#!/usr/bin/env python3
"""Stale fetch-route regression (2026-12-26 all-nodes probe).

Multi-identity hosts register many node routes on ONE conn.
Closing it must drop every route, fetch to a vanished node
must fail fast with structured error_code=node_offline (not
silence until the caller timeout, "no reply type 21"), a
route pointing at an already-dead socket must do the same,
and a live node without fetch/cap handlers must refuse
explicitly instead of swallowing the request.
"""
import os
import socket
import sys
import threading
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


def main():
    def ident(name, b):
        return Identity.from_seed(bytes([b]) * 32)

    mid = M.MidLayer(":memory:")  # route logic, not persistence
    mid_id = ident("mid", 1)
    nodes = [ident("node%d" % i, 10 + i) for i in range(3)]
    nofetch = ident("nofetch", 20)
    deadroute = ident("deadroute", 21)
    capnode = ident("capnode", 22)
    l2 = ident("l2", 30)
    approved = {n.id: ("node", "mid") for n in
                nodes + [nofetch, deadroute, capnode]}
    server = M.MidServer(mid, mid_id, levels={l2.id: 2},
                         approved=approved)
    port = server.start_background()
    caller = M.MidClient("127.0.0.1", port, l2, expected_mid_id=mid_id.id)

    def packet(node, word):
        return M.make_label_packet(
            mid, node.id, "n-" + word, "owner-a",
            word + ".txt", "english exam " + word + " notes",
            min_level=2)

    # 3 identities report over ONE shared connection
    shared = M.MidClient("127.0.0.1", port, nodes[0], expected_mid_id=mid_id.id)
    pkts = []
    for i, node in enumerate(nodes):
        shared.identity = node
        pkt = packet(node, "shared%d" % i)
        ack = shared.label_report(pkt)
        assert ack.get("ok"), ack
        pkts.append(pkt)
    check("3 routes on shared conn",
          all(n.id in server.nodes for n in nodes),
          str(sorted(server.nodes)[:1]))
    shared.close()
    deadline = time.time() + 5
    while time.time() < deadline and any(
            n.id in server.nodes for n in nodes):
        time.sleep(0.05)
    check("close drops ALL shared-conn routes (not just last)",
          all(n.id not in server.nodes for n in nodes))
    for i, pkt in enumerate(pkts):
        t0 = time.time()
        out = caller.fetch(pkt["eid"], timeout=8)
        dt = time.time() - t0
        check("fetch vanished shared node%d fast structured" % i,
              out.get("ok") is False
              and out.get("error_code") == "node_offline"
              and dt < 2,
              "%.3fs %s" % (dt, out))

    # live node without fetch_handler: explicit refusal
    nf = M.MidClient("127.0.0.1", port, nofetch, expected_mid_id=mid_id.id)
    pkt = packet(nofetch, "nofetchword")
    assert nf.label_report(pkt).get("ok")
    t0 = time.time()
    out = caller.fetch(pkt["eid"], timeout=8)
    dt = time.time() - t0
    check("no fetch_handler -> fast fetch_not_supported",
          out.get("ok") is False
          and out.get("error_code") == "fetch_not_supported"
          and dt < 2, "%.3fs %s" % (dt, out))

    # route already pointing at a dead socket (no clean close
    # noticed): send failure -> structured offline + route cut
    dr = M.MidClient("127.0.0.1", port, deadroute, expected_mid_id=mid_id.id)
    pkt = packet(deadroute, "deadrouteword")
    assert dr.label_report(pkt).get("ok")
    dead = socket.socket()
    dead.close()
    with server._lock:
        server.nodes[deadroute.id] = (dead, threading.Lock())
    t0 = time.time()
    out = caller.fetch(pkt["eid"], timeout=8)
    dt = time.time() - t0
    check("dead-socket route fetch fast node_offline",
          out.get("ok") is False
          and out.get("error_code") == "node_offline"
          and dt < 2, "%.3fs %s" % (dt, out))
    check("dead route dropped after send failure",
          deadroute.id not in server.nodes)
    dr.close()

    # capability call over dead route: same guard
    cn = M.MidClient("127.0.0.1", port, capnode, expected_mid_id=mid_id.id)
    assert "ok" in cn.cap_declare({"status": 2})
    with server._lock:
        server.nodes[capnode.id] = (dead, threading.Lock())
    t0 = time.time()
    out = caller.cap_call("stale-cap-1", capnode.id, "status",
                          timeout=8)
    dt = time.time() - t0
    check("dead-route cap call fast structured offline",
          out.get("ok") is False
          and "offline" in out.get("result", "") and dt < 2,
          "%.3fs %s" % (dt, out))
    check("dead cap route dropped", capnode.id not in server.nodes)
    cn.close()
    nf.close()
    caller.close()

    failed = [n for n, ok in CHECKS if not ok]
    print("RESULT %d/%d" % (len(CHECKS) - len(failed),
                            len(CHECKS)))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
