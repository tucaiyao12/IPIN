#!/usr/bin/env python3
"""R4 audit regressions (B midlayer/federation, 2026-12-27).

B1 fail-closed join_state, B2 dual-instance lock/merge,
B3 JOIN_DECISION target binding, B4 revoke takedown debt,
B5 FedClient pinning, B6 dictionary churn GC, B7 enc/store
boundaries, B8 quota multi-instance, B9 shared-conn revoke,
B10 join flood caps, B11 idle-timeout stickiness, B12 proof
registry fd/permissions/FIFO, B13 unchanged binding backfill
+ unpinned join marking + federation sid/decided bounds.
Isolation only: loopback, temp dirs, synthetic identities.
PARTIAL: deleting state+anchor as a consistent pair and
first-reporter eid squat remain indistinguishable residuals.
"""
import json
import os
import shutil
import socket
import stat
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
import ipin_federation as F
from ipin_gateway import Identity

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name,
          "" if cond else str(detail)[:300])
    return cond


def ident(b):
    return Identity.from_seed(bytes([b]) * 32)


tmp = tempfile.mkdtemp(prefix="ipin-r4b-")
mid_id, owner, victim, other = ident(1), ident(2), ident(3), ident(4)
l2 = ident(5)


def packet(node, title, text, level=2, name="n", own="own"):
    return {"eid": M.entry_id(node, title), "node_id": node,
            "node_name": name, "owner": own, "category": "other",
            "keywords": text.split(), "vector": None,
            "min_level": level,
            "content_hash": M.content_hash(title, text)}


# ---------- B1: single delete/corrupt .hwm fail-closed ----------
def make_revoked_state(dirname):
    os.makedirs(dirname, exist_ok=True)
    js = os.path.join(dirname, "join.state")
    cfg = dict(levels={victim.id: 2, other.id: 2},
               owners={owner.id},
               approved={victim.id: ("node", "mid"),
                         other.id: ("node", "mid")},
               join_state=js, auto_approve=True)
    srv = M.MidServer(M.MidLayer(":memory:"), mid_id, **cfg)
    srv.decide_join("pre-1", "approve", subject=victim.id)
    ok, err = srv.decide_join("rev-1", "revoke",
                              subject=victim.id)
    assert ok, err
    return js, cfg


for label, mutate in (
        ("delete .hwm", lambda js: os.unlink(js + ".hwm")),
        ("corrupt .hwm",
         lambda js: open(js + ".hwm", "wb").write(b"garbage\n")),
        ("delete state", lambda js: os.unlink(js)),
        ("corrupt state",
         lambda js: open(js, "wb").write(b"garbage\n"))):
    d = os.path.join(tmp, "b1-" + label.replace(" ", "-")
                     .replace(".", ""))
    js, cfg = make_revoked_state(d)
    mutate(js)
    srv = M.MidServer(M.MidLayer(":memory:"), mid_id, **cfg)
    check("B1 %s: revoked not revived, config dropped" % label,
          not srv._is_approved(victim.id)
          and not srv._is_approved(other.id)
          and srv.join_state_error is not None,
          (srv.approved, srv.join_state_error))
    port = srv.start_background()
    vc = M.MidClient("127.0.0.1", port, victim,
                     expected_mid_id=mid_id.id)
    reply = vc.join_request("b1-rejoin")
    check("B1 %s: auto-approve off after load failure" % label,
          reply.startswith("pending")
          and not srv._is_approved(victim.id), reply)
    vc.close()
    srv.sock.close()

# Signed-but-malformed revoked/takedown types must not crash.
for label, field, value in (("hwm revoked=123", "hwm", 123),
                            ("state revoked=str", "state", "x"),
                            ("state takedown=123", "state-td", 123)):
    d = os.path.join(tmp, "b1-" + label.replace(" ", "-")
                     .replace("=", "-"))
    js, cfg = make_revoked_state(d)
    if field == "hwm":
        payload = json.dumps(
            {"v": 1, "seq": 99, "sha256": "0" * 64,
             "revoked": value}, sort_keys=True).encode()
        raw = payload + b"\n" + mid_id.sign(payload).hex() \
            .encode() + b"\n"
        open(js + ".hwm", "wb").write(raw)
    else:
        key = "revoked" if field == "state" else "takedown"
        payload = json.dumps(
            {"v": 3, "seq": 99, "approved": {}, "decided": [],
             "revoked": [], "takedown": [], key: value},
            sort_keys=True).encode()
        raw = payload + b"\n" + mid_id.sign(payload).hex() \
            .encode() + b"\n"
        open(js, "wb").write(raw)
    try:
        srv = M.MidServer(M.MidLayer(":memory:"), mid_id, **cfg)
        check("B1 signed %s: no crash, fail-closed" % label,
              not srv._is_approved(victim.id)
              and srv.join_state_error is not None,
              srv.join_state_error)
    except Exception as e:
        check("B1 signed %s: no crash, fail-closed" % label,
              False, repr(e))

# ---------- B2: dual-instance join_state lock/merge ----------
d = os.path.join(tmp, "b2")
os.makedirs(d)
js = os.path.join(d, "join.state")
cfg = dict(levels={victim.id: 2, other.id: 2},
           owners={owner.id},
           approved={victim.id: ("node", "mid")},
           join_state=js)
srv_a = M.MidServer(M.MidLayer(":memory:"), mid_id, **cfg)
srv_b = M.MidServer(M.MidLayer(":memory:"), mid_id, **cfg)
ok, err = srv_a.decide_join("b2-rev", "revoke",
                            subject=victim.id)
check("B2 instance A revoke ok", ok, err)
# B is stale: its save must not overwrite A's tombstone.
ok, err = srv_b.decide_join("b2-app", "approve",
                            subject=other.id)
check("B2 stale instance B approve other ok", ok, err)
srv_c = M.MidServer(M.MidLayer(":memory:"), mid_id, **cfg)
check("B2 tombstone survives stale-instance save",
      victim.id in srv_c.revoked
      and not srv_c._is_approved(victim.id)
      and srv_c._is_approved(other.id),
      (srv_c.revoked, srv_c.approved))
check("B2 stale instance adopts tombstone after save",
      victim.id in srv_b.revoked
      and not srv_b._is_approved(victim.id), srv_b.revoked)
# Concurrent decisions from two instances both persist.
subjects = [ident(20 + i) for i in range(6)]
results = []
threads = [threading.Thread(
    target=lambda i=i: results.append(
        (srv_a if i % 2 == 0 else srv_b).decide_join(
            "b2-par-%d" % i, "approve",
            subject=subjects[i].id)))
    for i in range(6)]
for t in threads:
    t.start()
for t in threads:
    t.join()
srv_d = M.MidServer(M.MidLayer(":memory:"), mid_id, **cfg)
check("B2 concurrent dual-instance decisions all persist",
      all(ok for ok, _e in results)
      and all(srv_d._is_approved(s.id) for s in subjects)
      and victim.id in srv_d.revoked,
      (results, srv_d.approved.keys()))

# ---------- B3: JOIN_DECISION target-shard binding ----------
shard_b_id = ident(30)
srv1 = M.MidServer(M.MidLayer(":memory:"), mid_id,
                   owners={owner.id})
srv2 = M.MidServer(M.MidLayer(":memory:"), shard_b_id,
                   owners={owner.id})
p1, p2 = srv1.start_background(), srv2.start_background()
vc1 = M.MidClient("127.0.0.1", p1, victim,
                  expected_mid_id=mid_id.id)
vc2 = M.MidClient("127.0.0.1", p2, victim,
                  expected_mid_id=shard_b_id.id)
vc1.join_request("b3-join")
vc2.join_request("b3-join")
oc2 = M.MidClient("127.0.0.1", p2, owner,
                  expected_mid_id=shard_b_id.id)
reply = oc2.join_decision("b3-join", victim.id, "node", "mid",
                          "approve", target_id=mid_id.id)
check("B3 decision bound to shard A refused at shard B",
      reply.startswith("err")
      and not srv2._is_approved(victim.id), reply)
oc1 = M.MidClient("127.0.0.1", p1, owner,
                  expected_mid_id=mid_id.id)
reply = oc1.join_decision("b3-join", victim.id, "node", "mid",
                          "approve")
check("B3 decision bound to shard A accepted at A",
      reply.startswith("ok") and srv1._is_approved(victim.id),
      reply)
# Old 6-field form refused whole.
raw_sock = socket.create_connection(("127.0.0.1", p2), timeout=5)
raw_sock.sendall(M.pack_raw_frame(
    owner, M.MSG_JOIN_DECISION,
    "b3-old\n%s\nnode\nmid\napprove\n1" % victim.id))
_mt, _sender, obj = M.recv_frame(raw_sock, first_frame_timeout=5)
check("B3 old unbound 6-field decision refused",
      "malformed" in obj.get("_raw", "")
      and not srv2._is_approved(victim.id), obj)
raw_sock.close()
for c in (vc1, vc2, oc1, oc2):
    c.close()
srv1.sock.close()
srv2.sock.close()

# ---------- B4: revoke takedown debt persisted + retried ----------
d = os.path.join(tmp, "b4")
os.makedirs(d)
db = os.path.join(d, "mid.db")
js = os.path.join(d, "join.state")
mid = M.MidLayer(db)
mid.upsert_packet(packet(victim.id, "doc.txt",
                         "debtword alpha"))
cfg = dict(levels={victim.id: 2, l2.id: 2}, owners={owner.id},
           approved={victim.id: ("node", "mid"),
                     l2.id: ("node", "mid")},
           join_state=js)
srv = M.MidServer(mid, mid_id, **cfg)
real_remove = mid.remove_node_packets
mid.remove_node_packets = lambda nid: (_ for _ in ()).throw(
    RuntimeError("disk on fire"))
ok, err = srv.decide_join("b4-rev", "revoke",
                          subject=victim.id)
check("B4 revoke with failing takedown reported not-ok",
      not ok and "debt persisted" in err, err)
state_text = open(js, "rb").read().decode()
check("B4 takedown debt persisted in join_state",
      victim.id in state_text and "takedown" in state_text)
check("B4 labels excluded from query while debt outstanding",
      mid.query("debtword", level=2,
                exclude_node_ids=(victim.id,))["count"] == 0)
mid.remove_node_packets = real_remove
# Restart: startup retry removes labels and clears debt.
srv2 = M.MidServer(M.MidLayer(db), mid_id, **cfg)
check("B4 restart retries takedown, labels gone, debt clear",
      srv2.mid.query("debtword", level=2)["count"] == 0
      and victim.id not in srv2.takedown
      and victim.id in srv2.revoked,
      (srv2.takedown, srv2.revoked))

# ---------- B6: dictionary churn GC ----------
mid = M.MidLayer(":memory:")
for i in range(200):
    mid.upsert_packet(packet(
        victim.id, "churn.txt",
        "churnword%d uniqueterm%d" % (i, i),
        name="name%d" % i, own="owner%d" % i))
counts = {t: mid.db.execute(
    "SELECT COUNT(*) FROM %s" % t).fetchone()[0]
    for t in ("tags", "terms", "strings", "catalog")}
check("B6 relabel churn dictionary bounded",
      counts["catalog"] == 1 and counts["tags"] < 20
      and counts["terms"] < 20 and counts["strings"] < 20,
      counts)
check("B6 latest label searchable, old churn gone",
      mid.query("churnword199", level=2)["count"] == 1
      and mid.query("churnword0", level=2)["count"] == 0)

# ---------- B7: enc/store boundaries ----------
nodes, entries = M.parse_store_bytes(
    ("N\tname\t%s\taddr\tcaps\t123\tst2:a\\rb\\tc\n"
     "E\t%s\ttitle\\rX\tbody\\nline\n"
     % (victim.id, victim.id)).encode())
check("B7 \\r escape decodes, status tail preserved",
      nodes[0]["status"] == "st2:a\rb\tc"
      and entries[0]["title"] == "title\rX"
      and entries[0]["text"] == "body\nline",
      (nodes, entries))
nodes, _e = M.parse_store_bytes(
    ("N\tname\t%s\taddr\tcaps\t123\t%s\n"
     % (victim.id, "s" * 140)).encode())
check("B7 140-char status accepted (not 128-capped)",
      len(nodes[0]["status"]) == 140)
for label, line in (
        ("last_seen +123", "N\tn\t%s\ta\tc\t+123\n" % victim.id),
        ("last_seen space", "N\tn\t%s\ta\tc\t 123\n" % victim.id),
        ("last_seen underscore",
         "N\tn\t%s\ta\tc\t1_000\n" % victim.id),
        ("last_seen overflow",
         "N\tn\t%s\ta\tc\t9999999999999999999\n" % victim.id),
        ("last_seen huge digits",
         "N\tn\t%s\ta\tc\t%s\n" % (victim.id, "9" * 5000)),
        ("unknown escape", "N\tn\\x\t%s\ta\tc\t1\n" % victim.id),
        ("raw CR", "N\tn\rx\t%s\ta\tc\t1\n" % victim.id)):
    try:
        M.parse_store_bytes(line.encode())
        check("B7 %s refused" % label, False)
    except ValueError:
        check("B7 %s refused" % label, True)

# ---------- B8: quota multi-instance race ----------
d = os.path.join(tmp, "b8")
os.makedirs(d)
db = os.path.join(d, "mid.db")
M.MidLayer(db)  # create schema
old_quota = M.MAX_CATALOG_PER_NODE
M.MAX_CATALOG_PER_NODE = 5
errors = []


def quota_worker(n):
    m = M.MidLayer(db)
    for i in range(10):
        try:
            m.upsert_packet(packet(
                victim.id, "w%d-%d.txt" % (n, i),
                "quotaword%d" % i))
        except Exception as e:
            errors.append(str(e))


try:
    threads = [threading.Thread(target=quota_worker, args=(n,))
               for n in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    total = M.MidLayer(db).stats(level=3)["entries"]
    check("B8 dual-instance quota never exceeded",
          total == 5, (total, errors[:3]))
finally:
    M.MAX_CATALOG_PER_NODE = old_quota

# ---------- B9: revoke on shared connection ----------
srv = M.MidServer(
    M.MidLayer(":memory:"), mid_id, owners={owner.id},
    approved={victim.id: ("node", "mid"),
              other.id: ("node", "mid"),
              l2.id: ("node", "mid")},
    levels={victim.id: 2, other.id: 2, l2.id: 2})
port = srv.start_background()
sock = socket.create_connection(("127.0.0.1", port), timeout=5)
for node, word in ((victim, "sharedone"), (other, "sharedtwo")):
    pkt = packet(node.id, word + ".txt", word)
    sock.sendall(M.pack_frame(node, M.MSG_LABEL_REPORT, pkt))
    _mt, _s, obj = M.recv_frame(sock, first_frame_timeout=5)
    assert obj.get("ok"), obj
ok, err = srv.decide_join("b9-rev", "revoke",
                          subject=victim.id)
check("B9 revoke on shared conn ok", ok, err)
pkt = packet(other.id, "sharedthree.txt", "sharedthree")
sock.sendall(M.pack_frame(other, M.MSG_LABEL_REPORT, pkt))
try:
    _mt, _s, obj = M.recv_frame(sock, first_frame_timeout=5)
    shared_ok = bool(obj.get("ok"))
except Exception as e:
    shared_ok = False
    obj = repr(e)
check("B9 other node on shared conn unaffected",
      shared_ok, obj)
sock.close()
srv.sock.close()

# ---------- B10: midlayer single-conn join flood ----------
os.environ["IPIN_MID_JOIN_CONN_BURST"] = "3"
os.environ["IPIN_MID_JOIN_CONN_RATE"] = "1"
try:
    srv = M.MidServer(M.MidLayer(":memory:"), mid_id,
                      owners={owner.id})
    port = srv.start_background()
    c = M.MidClient("127.0.0.1", port, victim,
                    expected_mid_id=mid_id.id)
    replies = [c.join_request("flood-%d" % i) for i in range(6)]
    check("B10 single-conn join flood rate-limited",
          any("rate limited" in r for r in replies), replies)
    c.close()
    srv.sock.close()
finally:
    del os.environ["IPIN_MID_JOIN_CONN_BURST"]
    del os.environ["IPIN_MID_JOIN_CONN_RATE"]

# ---------- B11: unapproved idle timeout not sticky ----------
srv = M.MidServer(
    M.MidLayer(":memory:"), mid_id, owners={owner.id},
    approved={victim.id: ("node", "mid")},
    levels={victim.id: 2}, idle_timeout_s=0,
    unapproved_idle_timeout_s=0.4)
port = srv.start_background()
c = M.MidClient("127.0.0.1", port, victim,
                expected_mid_id=mid_id.id)
reply = c.join_request("b11-join")
check("B11 approved join ok before revoke",
      reply.startswith("ok"), reply)
srv.decide_join("b11-rev", "revoke", subject=victim.id)
# Revoke closes the route conn directly; use a fresh conn that
# first presents approved, then loses approval while idle.
srv.decide_join("b11-pre", "approve", subject=other.id)
# other has no pending; approve without pend is allowed only
# when not revoked -- it is not, so this approves.
c2 = M.MidClient("127.0.0.1", port, other,
                 expected_mid_id=mid_id.id)
reply = c2.join_request("b11-join2")
srv.decide_join("b11-rev2", "revoke", subject=other.id)
# Route conn was closed by revoke; the sticky check is that a
# new unapproved conn idles out instead of living forever.
c3 = M.MidClient("127.0.0.1", port, ident(40),
                 expected_mid_id=mid_id.id)
c3.join_request("b11-join3")
time.sleep(0.9)
check("B11 unapproved idle connection timed out",
      not c3.alive)
for cl in (c, c2, c3):
    cl.close()
srv.sock.close()

# ---------- B12: proof registry FIFO/permissions/fd ----------
d = os.path.join(tmp, "b12")
os.makedirs(d)
fifo = os.path.join(d, "proofs.fifo")
os.mkfifo(fifo)
done = []
t = threading.Thread(
    target=lambda: done.append(
        M._ProofRegistry(state_path=fifo).load_error),
    daemon=True)
t.start()
t.join(timeout=3)
check("B12 proof FIFO state fails closed without blocking",
      not t.is_alive() and done and done[0] is not None, done)
perm_path = os.path.join(d, "proofs")
open(perm_path, "w").close()
os.chmod(perm_path, 0o644)
reg = M._ProofRegistry(state_path=perm_path)
check("B12 proof state permissions tightened to 0600",
      stat.S_IMODE(os.stat(perm_path).st_mode) == 0o600,
      oct(os.stat(perm_path).st_mode))
lock_fifo = os.path.join(d, "lock.fifo")
os.mkfifo(lock_fifo)
fd_before = len(os.listdir("/proc/self/fd"))
for _ in range(5):
    try:
        M._acquire_file_lock(lock_fifo)
    except (OSError, ValueError):
        pass
fd_after = len(os.listdir("/proc/self/fd"))
check("B12 lock FIFO refused, no fd leak",
      fd_after <= fd_before + 1, (fd_before, fd_after))

# ---------- B13: unchanged binding backfill ----------
mid = M.MidLayer(":memory:")
pkt = packet(victim.id, "bind.txt", "bindword")
mid.upsert_packet(pkt)
mid.db.execute("DELETE FROM eid_bindings")
mid.db.commit()
check("B13 unchanged report backfills eid binding",
      mid.upsert_packet(pkt) == "unchanged"
      and mid._eid_binding(M._eid_to_int(pkt["eid"])) is not None)
mid.db.execute("DELETE FROM eid_bindings")
mid.db.commit()
counts = mid.upsert_packets([pkt])
check("B13 unchanged batch backfills eid binding",
      counts["unchanged"] == 1
      and mid._eid_binding(M._eid_to_int(pkt["eid"])) is not None)

# ---------- Federation B3/B4/B5/B10/B13 ----------
high_id, high2_id = ident(50), ident(51)
shard_id = ident(52)
d = os.path.join(tmp, "fed")
os.makedirs(d)
state = os.path.join(d, "fed.state")
fed = F.FederationServer(
    high_id, owners={owner.id}, join_owners={owner.id},
    state_path=state, bloom=False,
    max_join_pending=2, max_join_pending_per_sender=1,
    max_join_decided=3)
fport = fed.start_background()
reg = F.FedClient("127.0.0.1", fport, shard_id,
                  expected_high_id=high_id.id)
reply = reg.join_shard("fed-j1", "shard1", "127.0.0.1", 9)
check("B10 federation join pending", "pending" in reply, reply)
reply = reg.join_shard("fed-j2", "shard1", "127.0.0.1", 9)
check("B10 federation per-sender pending cap",
      "full" in reply, reply)
reg2 = F.FedClient("127.0.0.1", fport, ident(53),
                   expected_high_id=high_id.id)
reply = reg2.join_shard("fed-j1", "shardx", "127.0.0.1", 9)
check("B10 federation join_id theft refused",
      "already pending" in reply, reply)
reply = reg.join_shard("fed-j1", "shard1", "127.0.0.1", 10)
check("B10 federation bait-switch endpoint refused",
      "different parameters" in reply, reply)
own = F.FedClient("127.0.0.1", fport, owner,
                  expected_high_id=high_id.id)
reply = own.decision("fed-j1", shard_id.id, "approve",
                     target_id=high2_id.id)
check("B3 federation decision bound elsewhere refused",
      reply.startswith("err")
      and shard_id.id not in fed.shards, reply)
reply = own.decision("fed-j1", shard_id.id, "approve")
check("B3 federation decision bound here accepted",
      reply.startswith("ok") and shard_id.id in fed.shards,
      reply)
reply = own.decision("fed-rev", shard_id.id, "revoke")
check("B4 federation revoke ok", reply.startswith("ok"), reply)
# Restart with preapproved config: tombstone must win.
fed2 = F.FederationServer(
    high_id, owners={owner.id}, join_owners={owner.id},
    state_path=state, bloom=False,
    preapproved_shards={shard_id.id: ("shard1", "127.0.0.1", 9)})
check("B4 federation revoked shard not revived by config",
      shard_id.id not in fed2.shards
      and shard_id.id in fed2.revoked, fed2.shards.keys())
# Decided bound.
for i in range(5):
    own.decision("fed-dec-%d" % i, ident(60 + i).id, "reject")
check("B13 federation decided registry bounded",
      len(fed.decided) <= 3, len(fed.decided))
# Corrupt state fail-closed.
open(state, "w").write("{corrupt")
fed3 = F.FederationServer(
    high_id, owners={owner.id}, state_path=state, bloom=False,
    preapproved_shards={shard_id.id: ("shard1", "127.0.0.1", 9)})
check("B1 federation corrupt state drops config shards",
      not fed3.shards and fed3.state_error is not None,
      fed3.state_error)
try:
    F.FederationServer(
        high_id, bloom=False,
        preapproved_shards={"not-an-id": ("s", "127.0.0.1", 9)})
    check("B13 federation invalid preapproved sid refused",
          False)
except ValueError:
    check("B13 federation invalid preapproved sid refused", True)
for cl in (reg, reg2, own):
    cl.close()
fed.sock.close()

# B5: unpinned FedClient refuses; fake high cannot feed hits.
fed = F.FederationServer(high_id, owners={owner.id},
                         bloom=False)
fport = fed.start_background()
unpinned = F.FedClient("127.0.0.1", fport, l2)
for label, fn in (("query", lambda: unpinned.query("x")),
                  ("fetch", lambda: unpinned.fetch("a" * 16)),
                  ("cap", lambda: unpinned.cap_call(
                      "c1", victim.id, "status")),
                  ("decision", lambda: unpinned.decision(
                      "j1", shard_id.id, "approve"))):
    try:
        fn()
        check("B5 unpinned FedClient %s refused" % label, False)
    except ConnectionError:
        check("B5 unpinned FedClient %s refused" % label, True)
reply = unpinned.join_shard("fed-unpinned", "shard1",
                            "127.0.0.1", 9)
check("B5/B13 unpinned join reply marked unverified",
      reply.startswith("unverified"), reply)
unpinned.close()
fed.sock.close()

failed = [n for n, ok in CHECKS if not ok]
print("RESULT %d/%d" % (len(CHECKS) - len(failed), len(CHECKS)))
if failed:
    print("FAILED:", failed)
sys.exit(1 if failed else 0)
