#!/usr/bin/env python3
"""R3 audit regressions (B midlayer, 2026-12-27): N1-N7 + mid/low.

Isolation only: loopback, temp dirs, synthetic identities.
PARTIAL coverage: first-reporter eid squat before the victim ever
reports cannot be distinguished without the title (labels-only
protocol); binding + operator forget is the mitigation tested here.
"""
import inspect
import json
import multiprocessing as mp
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


def ident(b):
    return Identity.from_seed(bytes([b]) * 32)


tmp = tempfile.mkdtemp(prefix="ipin-r3-")
mid_ident, owner = ident(1), ident(2)
victim, attacker, l2, stranger = ident(3), ident(4), ident(5), ident(6)


class FakePeer:
    def __init__(self, signer):
        self.signer = signer
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.conn = None

    def accept(self):
        self.conn, _ = self.sock.accept()
        self.conn.settimeout(5)

    def send(self, mtype, obj=None, raw=None):
        if raw is not None:
            self.conn.sendall(M.pack_raw_frame(self.signer, mtype, raw))
        else:
            self.conn.sendall(M.pack_frame(self.signer, mtype, obj))

    def recv(self):
        return M.recv_frame(self.conn)

    def close(self):
        for s in (self.conn, self.sock):
            try:
                s.close()
            except Exception:
                pass


# ---------- N2: unpinned caller refuses fake shard hits ----------
peer = FakePeer(stranger)
caller = M.MidClient("127.0.0.1", peer.port, l2)
peer.accept()
try:
    caller.label_query("anything", timeout=2)
    check("N2 unpinned caller label_query refused fast", False)
except (ConnectionError, ValueError) as e:
    check("N2 unpinned caller label_query refused fast",
          "pin" in str(e), str(e))
try:
    caller.fetch("a" * 16, timeout=2)
    check("N2 unpinned caller fetch refused fast", False)
except (ConnectionError, ValueError):
    check("N2 unpinned caller fetch refused fast", True)
caller.close(); peer.close()

here = os.path.dirname(os.path.abspath(__file__))
fed_src = open(os.path.join(here, "..", "highlayer",
                            "ipin_federation.py")).read()
run_src = open(os.path.join(here, "..", "relay",
                            "runner_shard.py")).read()
check("N2 federation pins shard.sid",
      "expected_mid_id=shard.sid" in fed_src)
check("N2 runner pins mid_ident.id",
      "expected_mid_id=mid_ident.id" in run_src)

# ---------- N3: revoke revive via config / snapshot rollback ----------
js = os.path.join(tmp, "join.state")
cfg = dict(levels={victim.id: 2}, owners={owner.id},
           approved={victim.id: ("node", "mid")}, join_state=js)
srv = M.MidServer(M.MidLayer(":memory:"), mid_ident, **cfg)
check("N3 config identity approved initially",
      srv._is_approved(victim.id))
# snapshot BEFORE revoke (signed, valid) for rollback probe
srv.decide_join("pre-1", "approve", subject=victim.id)
snap = open(js, "rb").read()
ok, err = srv.decide_join("rev-1", "revoke", subject=victim.id)
check("N3 revoke ok", ok, err)
srv2 = M.MidServer(M.MidLayer(":memory:"), mid_ident, **cfg)
check("N3 config restart does not revive revoked",
      not srv2._is_approved(victim.id)
      and srv2._mapped_level(victim.id) == 1)
# rollback: restore only the old signed join_state snapshot
with open(js, "wb") as f:
    f.write(snap)
srv3 = M.MidServer(M.MidLayer(":memory:"), mid_ident, **cfg)
check("N3 old signed snapshot rollback refused, no revive",
      not srv3._is_approved(victim.id)
      and srv3.join_state_error is not None,
      str(srv3.join_state_error))
# legitimate re-approval: fresh pending + owner decision clears tombstone
srv4 = M.MidServer(M.MidLayer(":memory:"), mid_ident, **cfg)
# srv4 load also sees rolled-back state; use srv2 (tombstone in memory,
# state file currently rolled back -> re-save via decision)
port = srv2.start_background()
vc = M.MidClient("127.0.0.1", port, victim,
                 expected_mid_id=mid_ident.id)
oc = M.MidClient("127.0.0.1", port, owner,
                 expected_mid_id=mid_ident.id)
check("N3 revoked subject re-join pends (not auto/config ok)",
      "pending" in vc.join_request("rejoin-1"))
check("N3 owner re-approve clears tombstone",
      oc.join_decision("rejoin-1", victim.id, "node", "mid",
                       "approve").startswith("ok")
      and srv2._is_approved(victim.id))
vc.close(); oc.close()
srv5 = M.MidServer(M.MidLayer(":memory:"), mid_ident, **cfg)
check("N3 re-approval persists across restart",
      srv5._is_approved(victim.id), str(srv5.join_state_error))
# auto-approve must not revive a tombstoned subject
srv5.decide_join("rev-2", "revoke", subject=victim.id)
srv6 = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                   owners={owner.id}, join_state=js,
                   auto_approve=True)
port6 = srv6.start_background()
vc6 = M.MidClient("127.0.0.1", port6, victim,
                  expected_mid_id=mid_ident.id)
reply = vc6.join_request("auto-1")
check("N3 auto-approve does not revive tombstoned",
      reply.startswith("pending") and not srv6._is_approved(victim.id),
      reply)
vc6.close()

# join_state partial load / cross-role: whole file refused, nothing applied
js2 = os.path.join(tmp, "join2.state")
good, other = ident(21), ident(22)
if good.id > other.id:
    good, other = other, good
writer = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                     join_state=js2)
writer._save_join_state({good.id: ("node", "mid"),
                         other.id: ("node", "high")}, {}, set())
reader = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                     join_state=js2)
check("join_state cross-role refused whole, no partial load",
      good.id not in reader.approved
      and other.id not in reader.approved
      and reader.join_state_error is not None,
      str(reader.join_state_error))

# decided bound + replayed approve after prune cannot revive tombstone
srvd = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                   owners={owner.id}, max_join_decided=5)
srvd.decide_join("a-victim", "approve", subject=victim.id)
srvd.decide_join("r-victim", "revoke", subject=victim.id)
for i in range(8):
    srvd.decide_join("fill-%d" % i, "reject", subject=ident(40 + i).id)
check("decided registry bounded", len(srvd.decided) <= 5,
      str(len(srvd.decided)))
ok, err = srvd.decide_join("a-victim", "approve", subject=victim.id)
check("pruned replay approve of tombstoned refused (needs pending)",
      not ok and not srvd._is_approved(victim.id), err)

# ---------- N1 + N6 + N7 + bearer: live server ----------
mid = M.MidLayer(os.path.join(tmp, "mid.db"))
handler_calls = []


def cap_handler(cap, args, confirm, sender):
    handler_calls.append(cap)
    return True, "light=on" if cap == "light.sim" else "status ok"


# l2 is level-3 mapped but NOT owner/relay: bearer proof test
# must reach proof verification, not die at the level gate.
server = M.MidServer(
    mid, mid_ident, levels={l2.id: 3, victim.id: 2, attacker.id: 2},
    owners={owner.id},
    approved={victim.id: ("node", "mid"),
              attacker.id: ("node", "mid"),
              l2.id: ("node", "mid")})
port = server.start_background()
vc = M.MidClient("127.0.0.1", port, victim,
                 fetch_handler=lambda eid: {"title": "doc.txt",
                                            "text": "victim body"},
                 cap_handler=cap_handler, owner_ids={owner.id},
                 expected_mid_id=mid_ident.id)
ac = M.MidClient("127.0.0.1", port, attacker,
                 fetch_handler=lambda eid: {"title": "doc.txt",
                                            "text": "attacker body"},
                 expected_mid_id=mid_ident.id)
qc = M.MidClient("127.0.0.1", port, l2,
                 expected_mid_id=mid_ident.id)
pkt = M.make_label_packet(mid, victim.id, "vnode", "own",
                          "doc.txt", "bindword victim notes",
                          min_level=2)
check("N1 victim label ok", vc.label_report(pkt).get("ok"))
squat = dict(pkt, keywords=["bindword", "squatword"],
             content_hash="0" * 16)
ack = ac.label_report(squat)
check("N1 approved attacker cannot relabel victim eid",
      not ack.get("ok"), str(ack))
hit = qc.label_query("bindword")["hits"][0]
check("N1 query hit routes to binding node",
      hit["node_id"] == victim.id, str(hit)[:160])
out = qc.fetch(pkt["eid"])
check("N1 fetch returns binding node body",
      out.get("ok") and out.get("text") == "victim body", str(out)[:160])
check("N1 victim remove ok",
      vc.label_remove(pkt["eid"]).get("removed") is True)
ack = ac.label_report(squat)
check("N1 binding persists after remove (no squat)",
      not ack.get("ok"), str(ack))
check("N1 operator forget binding only when row absent",
      mid.forget_eid_binding(pkt["eid"]) is True)
check("N1 victim re-report after forget ok",
      vc.label_report(pkt).get("ok"))
check("N1 attacker still blocked after victim rebind",
      not ac.label_report(squat).get("ok"))
# library sync path also respects binding
try:
    mid.sync_packets([dict(pkt, node_id=attacker.id)])
    check("N1 sync_packets binding conflict refused", False)
except (PermissionError, ValueError):
    check("N1 sync_packets binding conflict refused", True)

# N6 per-node quota (env-tunable knob, monkeypatched small)
old_quota = M.MAX_CATALOG_PER_NODE
M.MAX_CATALOG_PER_NODE = 3
try:
    acks = []
    for i in range(3):
        p = M.make_label_packet(mid, attacker.id, "anode", "own",
                                "a%d.txt" % i, "quotaword %d" % i,
                                min_level=2)
        acks.append(ac.label_report(p).get("ok"))
    p4 = M.make_label_packet(mid, attacker.id, "anode", "own",
                             "a3.txt", "quotaword 3", min_level=2)
    ack4 = ac.label_report(p4)
    check("N6 per-node quota refuses 4th new eid",
          all(acks) and not ack4.get("ok")
          and "quota" in str(ack4.get("error", "")).lower(),
          str(ack4))
    p_again = M.make_label_packet(mid, attacker.id, "anode", "own",
                                  "a0.txt", "quotaword changed",
                                  min_level=2)
    check("N6 quota does not block updating own existing eid",
          ac.label_report(p_again).get("ok"))
finally:
    M.MAX_CATALOG_PER_NODE = old_quota

# proof bearer: l2 presenting owner-bound proof must not execute/consume
check("cap declare ok", "ok" in vc.cap_declare(
    {"status": 2, "light.sim": 3}))
proof = owner.cap_proof(1, "bearer-1", victim.id, "light.sim",
                        owner.id, "on")
before = len(handler_calls)
out = qc.cap_call("bearer-1", victim.id, "light.sim", confirm=1,
                  args="on", proof=proof)
check("proof bearer (non-relay caller) refused, handler idle",
      not out["ok"] and len(handler_calls) == before, str(out))
oc = M.MidClient("127.0.0.1", port, owner,
                 expected_mid_id=mid_ident.id)
out = oc.cap_call("bearer-1", victim.id, "light.sim", confirm=1,
                  args="on", proof=proof)
check("proof not consumed by bearer attempt, owner use ok",
      out["ok"], str(out))

# N7 revoke takedown failure must not report ok
orig_remove = mid.remove_node_packets
mid.remove_node_packets = lambda nid: (_ for _ in ()).throw(
    RuntimeError("disk on fire"))
ok, err = server.decide_join("rev-atk-1", "revoke",
                             subject=attacker.id)
check("N7 revoke takedown failure reported not-ok",
      not ok and "takedown" in err, err)
mid.remove_node_packets = orig_remove
ok, err = server.decide_join("rev-atk-2", "revoke",
                             subject=attacker.id)
check("N7 revoke retry completes takedown",
      ok and qc.label_query("quotaword")["count"] == 0, err)
for c in (vc, ac, qc, oc):
    c.close()

# ---------- N4 join refresh / bait-switch / name injection ----------
srvj = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                   owners={owner.id}, join_pending_ttl_s=0.6)
portj = srvj.start_background()
jc = M.MidClient("127.0.0.1", portj, stranger,
                 expected_mid_id=mid_ident.id)
check("N4 join pending", "pending" in jc.join_request(
    "j-refresh", "node", "mid", "alice"))
time.sleep(0.35)
jc.join_request("j-refresh", "node", "mid", "alice")
time.sleep(0.35)
check("N4 refresh does not extend pending TTL",
      srvj.pending_joins() == [], str(srvj.pending_joins()))
check("N4 bait-switch setup pending", "pending" in jc.join_request(
    "j-bait", "node", "mid", "bob"))
reply = jc.join_request("j-bait", "mid", "mid", "mallory")
pend = {p[0]: p for p in srvj.pending_joins()}
check("N4 bait-switch frm/name refused, pending unchanged",
      reply.startswith("err") and pend["j-bait"][2] == "node"
      and pend["j-bait"][4] == "bob", reply + str(pend))
reply = jc.join_request("j-esc", "node", "mid", "evil\x1b[2Jname")
check("N4 name terminal injection refused",
      reply.startswith("err")
      and "j-esc" not in {p[0] for p in srvj.pending_joins()}, reply)
jc.close()

# ---------- N5 proof registry ----------
proof_path = os.path.join(tmp, "proofs.state")
fake_proof = "proof1:%s:%d:%s" % (owner.id, int(time.time()) + 300,
                                  "ab" * 64)


def _consume_worker(path, proof, barrier, queue):
    reg = M._ProofRegistry(state_path=path)
    barrier.wait(timeout=10)
    queue.put(reg.consume(proof))


if __name__ == "__main__":
    ctx = mp.get_context("fork")
    barrier = ctx.Barrier(2)
    queue = ctx.Queue()
    procs = [ctx.Process(target=_consume_worker,
                         args=(proof_path, fake_proof, barrier, queue))
             for _ in range(2)]
    for p in procs:
        p.start()
    results = sorted(queue.get(timeout=15) for _ in procs)
    for p in procs:
        p.join(timeout=15)
    check("N5 proof multi-process double-spend refused",
          results == [False, True], str(results))

# symlink append: registry created before symlink exists
link_path = os.path.join(tmp, "link.proofs")
target = os.path.join(tmp, "link-target")
reg = M._ProofRegistry(state_path=link_path)
os.symlink(target, link_path)
check("N5 proof symlink append refused, target untouched",
      reg.consume(fake_proof) is False and not os.path.exists(target))
reg2 = M._ProofRegistry(state_path=link_path)
check("N5 proof symlink load fails closed",
      reg2.load_error is not None and reg2.consume(fake_proof) is False)

# unbounded file: many expired lines compacted on consume
big_path = os.path.join(tmp, "big.proofs")
with open(big_path, "w") as f:
    for i in range(5000):
        f.write("%064x %d\n" % (i, int(time.time()) - 10))
reg3 = M._ProofRegistry(state_path=big_path, max_entries=10)
check("N5 proof consume after expired flood ok",
      reg3.consume(fake_proof) is True)
lines = open(big_path).read().strip().splitlines()
check("N5 proof file compacted bounded", len(lines) <= 11,
      "%d lines" % len(lines))

# ---------- mid/low ----------
for fn in (M.MidLayer.query, M.MidLayer.fetch,
           M.MidLayer.authorize_fetch, M.MidLayer.neighbors,
           M.MidLayer.stats):
    check("library %s level default 3" % fn.__name__,
          inspect.signature(fn).parameters["level"].default == 3)
for kwargs, name in (({"join_pending_ttl_s": -5}, "negative join ttl"),
                     ({"max_join_pending": 0}, "zero join pending cap"),
                     ({"max_conns": 0}, "zero max_conns"),
                     ({"dispatch_workers": -1}, "negative workers")):
    try:
        M.MidServer(M.MidLayer(":memory:"), mid_ident, **kwargs)
        check("scale knob %s rejected" % name, False)
    except ValueError:
        check("scale knob %s rejected" % name, True)
os.environ["IPIN_TEST_CAP"] = "0"
check("env cap 0 -> default (not 1/unbounded trap)",
      M._env_cap("IPIN_TEST_CAP", 4096) == 4096)
os.environ["IPIN_TEST_SCALE"] = "-3"
check("env scale negative -> default",
      M._env_scale("IPIN_TEST_SCALE", 100) == 100)
os.environ["IPIN_TEST_SCALE"] = "0"
check("env scale 0 preserved (operator unlimited)",
      M._env_scale("IPIN_TEST_SCALE", 100) == 0)

# non-dict payload: structured error, connection usable
srvn = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                   levels={l2.id: 2})
portn = srvn.start_background()
raw = socket.create_connection(("127.0.0.1", portn), timeout=5)
raw.settimeout(5)
raw.sendall(M.pack_frame(l2, M.MSG_LABEL_QUERY, [1, 2, 3]))
mt, _s, obj = M.recv_frame(raw)
check("non-dict query payload structured error",
      mt == M.MSG_LABEL_RESULT and obj.get("ok") is False, str(obj))
raw.sendall(M.pack_frame(l2, M.MSG_LABEL_QUERY, {"q": "x",
                                                 "limit": [1]}))
mt, _s, obj = M.recv_frame(raw)
check("non-int limit structured error, conn usable",
      obj.get("ok") is False, str(obj))
raw.close()

# idle timeout: unapproved conn dropped, approved stays
srvi = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                   levels={l2.id: 2},
                   approved={l2.id: ("node", "mid")},
                   unapproved_idle_timeout_s=0.3)
porti = srvi.start_background()
raw = socket.create_connection(("127.0.0.1", porti), timeout=5)
raw.settimeout(5)
raw.sendall(M.pack_frame(stranger, M.MSG_JOIN_REQUEST,
                         {"_raw": "x"}))
# join request is raw text frame normally; use pack_raw_frame instead
raw.close()
raw = socket.create_connection(("127.0.0.1", porti), timeout=5)
raw.settimeout(5)
raw.sendall(M.pack_raw_frame(stranger, M.MSG_JOIN_REQUEST,
                             "idle-1\nnode\nmid\nidle"))
mt, _s, obj = M.recv_frame(raw)
time.sleep(0.7)
try:
    closed = raw.recv(1) == b""
except OSError:
    closed = True
check("unapproved idle connection timed out", closed)
raw.close()
ac2 = M.MidClient("127.0.0.1", porti, l2,
                  expected_mid_id=mid_ident.id)
time.sleep(0.7)
check("approved idle connection survives unapproved timeout",
      ac2.label_query("nothing").get("ok") is True)
ac2.close()

failed = [n for n, ok in CHECKS if not ok]
print("RESULT %d/%d" % (len(CHECKS) - len(failed), len(CHECKS)))
sys.exit(1 if failed else 0)
