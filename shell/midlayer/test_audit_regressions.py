#!/usr/bin/env python3
"""Audit adversarial regressions (2026-12-27, PARTIAL).

Midlayer items 7 (capability floor/never/args + owner proof),
13 (neighbors/stats/DF level isolation), 16 (join revoke
cleanup + in-flight fetch/cap recheck), min_level fail-closed,
join pending caps, catalog cap on upsert. Loopback/temp only.
"""
import os
import sys
import tempfile
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(os.path.dirname(
    os.path.abspath(__file__)), "..", "gateway"))
import ipin_midlayer as M
from ipin_gateway import Identity

ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name, extra if not cond else "")
    ok, fail = ok + bool(cond), fail + (not cond)


def raises(fn, exc):
    try:
        fn()
    except exc:
        return True
    except Exception:
        return False
    return False


tmp = tempfile.mkdtemp(prefix="ipin-mid-audit-")


def packet(mid, node_id, title, text, min_level=2):
    pkt = M.make_label_packet(mid, node_id, "n", "own", title,
                              text, min_level=min_level)
    pkt["node_id"] = node_id
    return pkt


def ident(byte):
    return Identity.from_seed(bytes([byte]) * 32)


# ---------- 13: neighbors/stats/DF isolation + min_level
mid = M.MidLayer(os.path.join(tmp, "mid.db"))
pkt2 = packet(mid, "node-a", "visible.txt",
                           "apple banana visibleword study",
                           min_level=2)
mid.upsert_packet(pkt2)
q_before = mid.query("apple", level=2)
score_before = q_before["hits"][0]["score"] if q_before["hits"] else None
stats_before = mid.stats(level=2)
for i in range(5):
    mid.upsert_packet(packet(mid, "node-a", "secret%d.txt" % i,
        "apple secretword%s hiddenword health" % "abcde"[i], min_level=3))
q_after = mid.query("apple", level=2)
check("level2 query score unchanged by level3 entries (DF/FTS)",
      q_after["hits"] and q_after["hits"][0]["score"] == score_before,
      "%r vs %r" % (score_before,
                     q_after["hits"][0]["score"]
                     if q_after["hits"] else None))
check("level2 query cannot find level3-only term",
      mid.query("secretwordb", level=2)["count"] == 0)
check("level3 query finds level3 term",
      mid.query("secretwordb", level=3)["count"] > 0)
nb2 = mid.neighbors("kw:apple", level=2)
check("level2 neighbors hide level3 tags",
      all("secret" not in n["tag"] and "hidden" not in n["tag"]
          for n in nb2["neighbors"]), str(nb2))
check("level2 neighbors of level3-only tag empty",
      mid.neighbors("kw:secretwordb", level=2)["count"] == 0)
check("level3 neighbors see level3 tags",
      mid.neighbors("kw:secretwordb", level=3)["count"] > 0)
stats_after = mid.stats(level=2)
check("level2 stats unchanged by level3 entries",
      stats_after["entries"] == stats_before["entries"]
      and stats_after["tags"] == stats_before["tags"]
      and stats_after["vector_terms"]
      == stats_before["vector_terms"]
      and "db_bytes" not in stats_after, str(stats_after))
check("level3 stats see all + db_bytes",
      mid.stats(level=3)["entries"] == stats_before["entries"] + 5
      and "db_bytes" in mid.stats(level=3))

# min_level missing -> 3; bad types refused
pkt_missing = packet(mid, "node-a", "missing.txt",
                                  "missingword token", min_level=2)
del pkt_missing["min_level"]
mid.upsert_packet(pkt_missing)
check("missing min_level invisible at level2",
      mid.query("missingword", level=2)["count"] == 0
      and mid.query("missingword", level=3)["count"] > 0)
for bad in (True, 2.0, "2", 0, 4):
    pkt_bad = packet(mid, "node-a", "bad.txt", "badword", min_level=2)
    pkt_bad["min_level"] = bad
    check("min_level %r refused" % (bad,),
          raises(lambda p=pkt_bad: mid.upsert_packet(p), ValueError))

# catalog cap on upsert (per-shard, configurable)
old_cap = M.MAX_CATALOG_ENTRIES
try:
    M.MAX_CATALOG_ENTRIES = mid.stats(level=3)["entries"]
    check("upsert new entry at catalog cap refused",
          raises(lambda: mid.upsert_packet(packet(mid, "node-a", "overflow.txt",
              "overflowword", min_level=2)), ValueError))
    check("upsert existing entry at cap still ok",
          mid.upsert_packet(pkt2) == "unchanged")
finally:
    M.MAX_CATALOG_ENTRIES = old_cap

# ---------- 7 + 16: frame server caps / revoke / pending
mid2 = M.MidLayer(os.path.join(tmp, "mid2.db"))
mid_ident, node_ident = ident(1), ident(2)
l2_ident, owner_ident = ident(5), ident(7)
stranger = ident(9)
server = M.MidServer(
    mid2, mid_ident, levels={l2_ident.id: 2},
    owners={owner_ident.id},
    approved={node_ident.id: ("node", "mid")},
    max_join_pending=2, max_join_pending_per_sender=1)
port = server.start_background()

light_state = {"v": "off"}
handler_calls = []


def cap_handler(cap, args, confirm, sender):
    handler_calls.append((cap, args))
    if cap == "light.sim":
        light_state["v"] = args
        return True, "simulated light=%s" % args
    return True, "status ok"


node = M.MidClient("127.0.0.1", port, node_ident,
                   cap_handler=cap_handler,
                   fetch_handler=lambda eid: {
                       "title": "t", "text": "body-secret"},
                   owner_ids={owner_ident.id},
                   expected_mid_id=mid_ident.id)
check("declare light.sim at level2 refused",
      "err" in node.cap_declare({"light.sim": 2}))
check("declare unknown cap refused",
      "err" in node.cap_declare({"evil.cap": 2}))
check("declare code.run at level2 refused",
      "err" in node.cap_declare({"code.run": 2}))
check("declare valid caps ok",
      "ok" in node.cap_declare(
          {"status": 2, "light.sim": 3, "code.list": 1}))

l2 = M.MidClient("127.0.0.1", port, l2_ident, expected_mid_id=mid_ident.id)
owner = M.MidClient("127.0.0.1", port, owner_ident, expected_mid_id=mid_ident.id)
out = l2.cap_call("call-l2-1", node_ident.id, "light.sim",
                  confirm=1, args="on")
check("level2 caller + confirm=1 cannot control light",
      not out["ok"] and light_state["v"] == "off", str(out))
out = owner.cap_call("call-own-1", node_ident.id, "light.sim",
                     confirm=1, args="on")
check("owner confirm without proof refused",
      not out["ok"] and light_state["v"] == "off", str(out))
bad_proof = stranger.cap_proof(1, "call-own-2", node_ident.id,
                               "light.sim", owner_ident.id, "on")
out = owner.cap_call("call-own-2", node_ident.id, "light.sim",
                     confirm=1, args="on", proof=bad_proof)
check("non-owner signer proof refused",
      not out["ok"] and light_state["v"] == "off", str(out))
out = owner.cap_call("call-own-3", node_ident.id, "light.sim",
                     confirm=1, args="on",
                     proof_identity=owner_ident)
check("owner proof + confirm controls light",
      out["ok"] and light_state["v"] == "on", str(out))
out = owner.cap_call("call-own-4", node_ident.id, "light.sim",
                     confirm=1, args="on; rm -rf",
                     proof_identity=owner_ident)
check("args outside whitelist refused",
      not out["ok"], str(out))
out = l2.cap_call("call-l2-2", node_ident.id, "status",
                  confirm=0, args="")
check("level2 status call ok", out["ok"], str(out))

# node-side: no owner_ids -> level3 handler never runs even if
# a relay forwards confirm=1 (direct _serve_cap unit)
node2_ident = ident(3)
with server._lock:
    server.approved[node2_ident.id] = ("node", "mid")
node2 = M.MidClient("127.0.0.1", port, node2_ident,
                    cap_handler=cap_handler,  # no owner_ids
                    expected_mid_id=mid_ident.id)
node2.cap_declare({"light.sim": 3})
before = len(handler_calls)
out = owner.cap_call("call-own-5", node2_ident.id, "light.sim",
                     confirm=1, args="off",
                     proof_identity=owner_ident)
check("node without owner_ids refuses level3 (fail closed)",
      not out["ok"] and len(handler_calls) == before, str(out))

# join pending caps + join_id theft
s1 = M.MidClient("127.0.0.1", port, ident(11))
s2 = M.MidClient("127.0.0.1", port, ident(12))
s3 = M.MidClient("127.0.0.1", port, ident(13))


def send_raw(client, mtype, text):
    with client._send_lock:
        M.send_all(client.sock, M.pack_raw_frame(
            client.identity, mtype, text))


def join(client, join_id):
    waiter = [threading.Event(), None]
    with client._lock:
        client._waiters.setdefault(M.MSG_RESULT,
                                   M.deque()).append(waiter)
    send_raw(client, M.MSG_JOIN_REQUEST,
                     "%s\nnode\nmid\nname" % join_id)
    waiter[0].wait(5)
    return (waiter[1] or {}).get("_raw", "")


check("join pending accepted", "pending" in join(s1, "join-aaa"))
check("per-sender pending cap", "full" in join(s1, "join-bbb"))
check("join_id theft by other subject refused",
      "already pending" in join(s2, "join-aaa"))
check("second sender pending ok", "pending" in join(s2, "join-ccc"))
check("total pending cap", "full" in join(s3, "join-ddd"))

# revoke: route/caps/approved cleared, level drops
pkt = M.make_label_packet(mid2, node_ident.id, "n", "own",
                          "doc.txt", "fetchword body", min_level=2)
node.label_report(pkt)
out = l2.fetch(pkt["eid"])
check("fetch before revoke ok", out.get("ok"), str(out)[:120])


def decision(client, join_id, subject, decision):
    waiter = [threading.Event(), None]
    with client._lock:
        client._waiters.setdefault(M.MSG_RESULT,
                                   M.deque()).append(waiter)
    send_raw(client, M.MSG_JOIN_DECISION,
                     "%s\n%s\nnode\nmid\n%s\n1\n%s"
                     % (join_id, subject, decision,
                        mid_ident.id))
    waiter[0].wait(5)
    return (waiter[1] or {}).get("_raw", "")


reply = decision(owner, "dec-revoke-1", node_ident.id, "revoke")
check("revoke accepted", reply.startswith("ok"), reply)
with server._lock:
    cleared = (node_ident.id not in server.approved
               and node_ident.id not in server.caps
               and node_ident.id not in server.nodes)
check("revoke clears approved/caps/route", cleared)
out = owner.cap_call("call-after-revoke", node_ident.id,
                     "light.sim", confirm=1, args="off",
                     proof_identity=owner_ident)
check("cap call after revoke refused", not out["ok"], str(out))
out = l2.fetch(pkt["eid"])
check("fetch after revoke: node offline, no body",
      not out.get("ok") and "body-secret" not in str(out),
      str(out)[:160])

# in-flight fetch revoke: slow node, revoke caller mid-flight
slow_ident = ident(21)
with server._lock:
    server.approved[slow_ident.id] = ("node", "mid")
release = threading.Event()


def slow_fetch(eid):
    release.wait(10)
    return {"title": "t", "text": "slow-body-secret"}


slow = M.MidClient("127.0.0.1", port, slow_ident,
                   fetch_handler=slow_fetch,
                   expected_mid_id=mid_ident.id)
pkt_slow = M.make_label_packet(mid2, slow_ident.id, "s", "own",
                               "slow.txt", "slowword body",
                               min_level=2)
slow.label_report(pkt_slow)
result_box = {}


def do_fetch():
    result_box["out"] = l2.fetch(pkt_slow["eid"], timeout=15)


t = threading.Thread(target=do_fetch, daemon=True)
t.start()
time.sleep(0.5)
decision(owner, "dec-revoke-2", l2_ident.id, "revoke")
release.set()
t.join(10)
out = result_box.get("out") or {}
check("in-flight fetch: revoked caller gets no body",
      not out.get("ok") and "slow-body-secret" not in str(out),
      str(out)[:160])

for c in (node, node2, l2, owner, s1, s2, s3, slow):
    try:
        c.close()
    except Exception:
        pass

print("RESULT %d/%d" % (ok, ok + fail))
sys.exit(1 if fail else 0)
