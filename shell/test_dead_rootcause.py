#!/usr/bin/env python3
"""Dead-zone ROOT CAUSES regression (2026-12-26, PARTIAL).

The breaker/fast-fail treats symptoms; these checks pin the causes
that made live shards look dead:
 1 concurrent same-type calls on one client overwrote the single
   waiter (7/8 timed out on a healthy shard)
 2 slow fetch_handler blocked the node reader thread, delaying
   every reply on that connection (2.7s reproduced)
 3 Bloom rebuild scanned/tokenized every row under the catalog
   lock (5k entries: rebuild 351ms, query blocked 308ms)
 4 unbounded handler threads + no frame deadline (slowloris)
 5 slow fetch poisoned the shared shard lock/breaker, turning
   into a query dead zone; fetch deadline == query deadline
 6 accept-loop death on transient OSError (deaf-but-alive shard)
Isolated loopback only; production untouched.
"""
import os
import socket
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.join(HERE, "midlayer"))
sys.path.insert(0, os.path.join(HERE, "gateway"))
sys.path.insert(0, os.path.join(HERE, "highlayer"))
import ipin_midlayer as M
from ipin_gateway import Identity
from ipin_federation import FederationServer, FedClient

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name, detail, flush=True)


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-rootcause-")
    ctr = [0]

    def ident():
        ctr[0] += 1
        p = os.path.join(tmp, "s%d" % ctr[0])
        with open(p, "wb") as f:
            f.write(bytes([ctr[0]]) * 32)
        return Identity(p)

    mid_id, node, ai, high_id = ident(), ident(), ident(), ident()
    mid = M.MidLayer(os.path.join(tmp, "m.db"))
    srv = M.MidServer(mid, mid_id, levels={ai.id: 3, high_id.id: 3},
                      owners={ai.id, high_id.id},
                      approved={node.id: ("node", "mid")},
                      max_conns=16, first_frame_timeout=1.0)
    port = srv.start_background()
    ext = M.MidLayer(os.path.join(tmp, "e.db"))
    files, slow = {}, [0.0]

    def fetch_handler(eid):
        if slow[0]:
            time.sleep(slow[0])
        return {"title": files[eid][0], "text": files[eid][1]}

    client = M.MidClient("127.0.0.1", port, node,
                         fetch_handler=fetch_handler,
                         expected_mid_id=mid_id.id)
    title, text = "note.txt", "english exam study"
    eid = M.entry_id(node.id, title)
    files[eid] = (title, text)
    ack = client.label_report(M.make_label_packet(
        ext, node.id, "n", "o", title, text, min_level=2))
    check("setup report", ack.get("ok"), str(ack))
    ai_c = M.MidClient("127.0.0.1", port, ai,
                       expected_mid_id=mid_id.id)

    # 1 concurrent same-type calls, one connection
    res = {}

    def call(i):
        try:
            res[i] = ai_c.label_query("english", timeout=5)["count"]
        except Exception as e:
            res[i] = "%s:%s" % (type(e).__name__, e)

    ts = [threading.Thread(target=call, args=(i,)) for i in range(8)]
    t0 = time.perf_counter()
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    check("1 concurrent same-client calls all answer",
          list(res.values()) == [1] * 8,
          "%s %.0fms" % (res, (time.perf_counter() - t0) * 1000))

    # 2 slow fetch does not block node reader / its own queries
    slow[0] = 3.0
    fetched = {}
    ft = threading.Thread(target=lambda: fetched.update(
        ai_c.fetch(eid, timeout=10)))
    ft.start()
    time.sleep(0.3)
    t0 = time.perf_counter()
    q = client.label_query("english", timeout=5)
    ms = (time.perf_counter() - t0) * 1000
    check("2 node query fast during slow fetch",
          q["count"] == 1 and ms < 1000, "%.0fms" % ms)
    ft.join()
    slow[0] = 0.0
    check("2 slow fetch still completes", fetched.get("ok") is True)

    # 4 slowloris: partial frames die at frame deadline, handler
    # count bounded by max_conns, legit query unaffected
    base_threads = threading.active_count()
    socks = []
    for _ in range(40):
        s = socket.create_connection(("127.0.0.1", port))
        s.sendall(b"IPIN\x01")
        socks.append(s)
    time.sleep(0.3)
    peak = threading.active_count()
    t0 = time.perf_counter()
    q = ai_c.label_query("english", timeout=5)
    ms = (time.perf_counter() - t0) * 1000
    check("4 handlers bounded under slowloris",
          peak - base_threads <= 18,
          "base=%d peak=%d" % (base_threads, peak))
    check("4 legit query during slowloris",
          q["count"] == 1 and ms < 1000, "%.0fms" % ms)
    # partial frame deadline (FRAME_DEADLINE_S=10) is long; the
    # first-frame timeout bounds idle conns instead: open one idle
    # conn and watch the server close it within ~2s.
    idle = socket.create_connection(("127.0.0.1", port))
    idle.settimeout(3)
    try:
        closed = idle.recv(1) == b""
    except (socket.timeout, TimeoutError):
        closed = False
    check("4 idle unauthenticated conn closed by deadline", closed)
    idle.close()
    for s in socks:
        s.close()

    # 3 bloom rebuild: distinct snapshot, query not lock-blocked
    for i in range(3000):
        pkt = M.make_label_packet(
            ext, node.id, "n", "o", "t%d.txt" % i,
            "english exam word%d token%d" % (i, i))
        pkt["node_id"] = node.id
        mid.upsert_packet(pkt)
    done = {}

    def bloom():
        t = time.perf_counter()
        done["summary"] = mid.bloom_summary()
        done["bloom_ms"] = (time.perf_counter() - t) * 1000

    def query():
        time.sleep(0.02)
        t = time.perf_counter()
        mid.query("english")
        done["query_ms"] = (time.perf_counter() - t) * 1000

    a, b = threading.Thread(target=bloom), threading.Thread(
        target=query)
    a.start(); b.start(); a.join(); b.join()
    check("3 bloom rebuild fast (distinct snapshot)",
          done["bloom_ms"] < 1000
          and done["summary"]["entries"]["3"] == 3001,
          "bloom=%.0fms query=%.0fms entries=%s"
          % (done["bloom_ms"], done["query_ms"],
             done["summary"]["entries"]))
    check("3 query not blocked behind bloom rebuild",
          done["query_ms"] < 500, "query=%.0fms" % done["query_ms"])

    # 5 federation: slow fetch (3s node) neither trips the query
    # breaker nor blocks queries; fetch deadline > node wait
    fed = FederationServer(
        high_id, levels={ai.id: 2},
        preapproved_shards={mid_id.id: ("shard0", "127.0.0.1", port)},
        bloom=False, shard_timeout_s=2.0, shard_cooldown_s=5.0,
        shard_fetch_timeout_s=6.0)
    fport = fed.start_background()
    ai_f = FedClient("127.0.0.1", fport, ai, expected_high_id=high_id.id)
    q = ai_f.query("english", limit=5)
    check("5 federation baseline query",
          q.get("shards_queried") == 1 and q.get("count", 0) >= 1,
          str(q.get("shards_failed")))
    slow[0] = 3.0
    fetched2 = {}
    ft = threading.Thread(target=lambda: fetched2.update(
        ai_f.fetch(eid)))
    ft.start()
    time.sleep(0.3)
    t0 = time.perf_counter()
    q = ai_f.query("english", limit=5)
    ms = (time.perf_counter() - t0) * 1000
    check("5 query fast+ok during slow federation fetch",
          q.get("shards_queried") == 1 and ms < 1500,
          "%.0fms failed=%s" % (ms, q.get("shards_failed")))
    ft.join()
    slow[0] = 0.0
    check("5 slow federation fetch completes (own deadline)",
          fetched2.get("ok") is True, str(fetched2.get("error")))
    q = ai_f.query("english", limit=5)
    check("5 query breaker not poisoned by fetch",
          q.get("shards_queried") == 1
          and q.get("shards_failed") == [],
          str(q.get("shards_failed")))

    # 6 accept loop survives transient OSError
    class FlakySock:
        def __init__(self, real):
            self.real, self.calls = real, 0

        def accept(self):
            self.calls += 1
            if self.calls == 1:
                raise OSError("simulated EMFILE")
            return self.real.accept()

    srv2 = M.MidServer(M.MidLayer(os.path.join(tmp, "m2.db")),
                       ident(), levels={ai.id: 3})
    port2 = srv2.serve("127.0.0.1", 0)
    srv2.sock = FlakySock(srv2.sock)
    threading.Thread(target=srv2.serve_forever, daemon=True).start()
    time.sleep(0.2)
    c2 = M.MidClient("127.0.0.1", port2, ai,
                     expected_mid_id=srv2.identity.id)
    q = c2.label_query("english", timeout=5)
    check("6 accept loop survives transient OSError",
          q.get("ok") is True, str(q.get("error")))
    c2.close()

    for c in (client, ai_c, ai_f):
        c.close()
    fails = [n for n, ok in CHECKS if not ok]
    print("dead-rootcause: %d/%d ok, fails=%s"
          % (len(CHECKS) - len(fails), len(CHECKS), fails))
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
