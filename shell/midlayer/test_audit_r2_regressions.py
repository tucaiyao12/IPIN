#!/usr/bin/env python3
"""R2 audit adversarial regressions (2026-12-27, PARTIAL).

G2 fake/unpinned mid cannot fetch originals or call level-2
caps; G3 cap target must be this node (cross-node proof
refused); owner proof single-use (server + node + persisted
registry, tightened expiry); join pending TTL; revoke takes
labels down; level-1 semantics; private-by-default levels;
stale-unchanged; owner/node_name self-report bounds;
join_state signed integrity + revoke persistence; scale
knob coordination (keywords, result-frame chunk/trim);
serve/node CLI approval entrance. Loopback/temp only.
"""
import inspect
import json
import os
import socket
import subprocess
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
    print(("OK  " if cond else "FAIL"), name,
          extra if not cond else "")
    ok, fail = ok + bool(cond), fail + (not cond)


def ident(b):
    return Identity.from_seed(bytes([b]) * 32)


tmp = tempfile.mkdtemp(prefix="ipin-mid-r2-")
mid_ident, node_ident, owner_ident = ident(1), ident(2), ident(7)
l2_ident, l1_ident, stranger = ident(5), ident(4), ident(9)

# ---------- defaults: private isolation everywhere
check("make_label_packet default min_level=3",
      inspect.signature(M.make_label_packet)
      .parameters["min_level"].default == 3)
check("sync_store default_level=3",
      inspect.signature(M.MidLayer.sync_store)
      .parameters["default_level"].default == 3)
_extractor = M.MidLayer(":memory:")
_pkt_default = M.make_label_packet(
    _extractor, node_ident.id, "n", "own", "t.txt",
    "english exam study")
check("default packet is level 3", _pkt_default["min_level"] == 3)

# ---------- scale knob coordination: keywords
_old_kw = M.MAX_KEYWORDS
try:
    M.MAX_KEYWORDS = 100
    _cat, _kws, _tf = _extractor.extract_labels(
        "study", " ".join("word%02d" % i for i in range(60))
        + " english exam math homework study")
    check("MAX_KEYWORDS>packet cap: extraction capped, packet ok",
          len(_kws) <= M.MAX_PACKET_KEYWORDS, str(len(_kws)))
finally:
    M.MAX_KEYWORDS = _old_kw

# ---------- stale unchanged + owner/node_name bounds
mid0 = M.MidLayer(":memory:")
base_pkt = {"eid": M.entry_id(node_ident.id, "doc"),
            "node_id": node_ident.id, "node_name": "n1",
            "owner": "own", "category": "study",
            "keywords": ["appleword"], "vector": {"appleword": 1.0},
            "min_level": 2, "content_hash": "a" * 16}
check("upsert added", mid0.upsert_packet(base_pkt) == "added")
check("identical resend unchanged",
      mid0.upsert_packet(dict(base_pkt)) == "unchanged")
stale_pkt = dict(base_pkt, keywords=["bananaword"],
                 vector={"bananaword": 1.0})
check("same hash, new keywords = changed (not stale unchanged)",
      mid0.upsert_packet(stale_pkt) == "changed")
check("new keyword searchable, old gone",
      mid0.query("bananaword", level=2)["count"] > 0
      and mid0.query("appleword", level=2)["count"] == 0)
name_pkt = dict(stale_pkt, node_name="n2")
check("node_name-only change = changed",
      mid0.upsert_packet(name_pkt) == "changed")
for field in ("owner", "node_name"):
    bad = dict(name_pkt)
    bad[field] = "x" * 65
    try:
        M.validate_label_packet(bad, node_ident.id)
        check("%s overlong refused (no truncation)" % field, False)
    except ValueError:
        check("%s overlong refused (no truncation)" % field, True)
    bad[field] = "evil\nname"
    try:
        M.validate_label_packet(bad, node_ident.id)
        check("%s control chars refused" % field, False)
    except ValueError:
        check("%s control chars refused" % field, True)
hit = mid0.query("bananaword", level=2)["hits"][0]
check("owner/node_name marked unverified in hits",
      hit["owner_verified"] is False
      and hit["node_name_verified"] is False, str(hit)[:200])

# ---------- proof registry unit: single-use, persist, full
proof_path = os.path.join(tmp, "proofs.txt")
reg = M._ProofRegistry(state_path=proof_path)
fake_proof = "proof1:%s:%d:%s" % (owner_ident.id,
                                  int(time.time()) + 200, "a" * 128)
check("proof consume first ok", reg.consume(fake_proof))
check("proof replay refused", not reg.consume(fake_proof))
reg2 = M._ProofRegistry(state_path=proof_path)
check("proof replay after restart refused (persisted)",
      not reg2.consume(fake_proof))
reg_full = M._ProofRegistry(max_entries=1)
check("registry full refuses, never evicts",
      reg_full.consume(fake_proof)
      and not reg_full.consume(fake_proof + "b"))
check("proof expiry >330s refused",
      not M._verify_owner_proof(
          owner_ident.cap_proof(
              1, "c1", node_ident.id, "light.sim", owner_ident.id,
              "on", expiry=int(time.time()) + 1000),
          "c1", node_ident.id, "light.sim", "on",
          (owner_ident.id,), {owner_ident.id}))
check("expired proof refused",
      not M._verify_owner_proof(
          owner_ident.cap_proof(
              1, "c1", node_ident.id, "light.sim", owner_ident.id,
              "on", expiry=int(time.time()) - 5),
          "c1", node_ident.id, "light.sim", "on",
          (owner_ident.id,), {owner_ident.id}))

# ---------- fake peer: G2 pin + G3 target, direct frames
class FakePeer:
    """Raw listener the node dials; we sign frames as `signer`."""
    def __init__(self, signer):
        self.signer = signer
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET,
                             socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(1)
        self.port = self.sock.getsockname()[1]
        self.conn = None

    def accept(self):
        self.conn, _ = self.sock.accept()
        self.conn.settimeout(5)

    def send(self, mtype, obj=None, raw=None):
        if raw is not None:
            self.conn.sendall(M.pack_raw_frame(
                self.signer, mtype, raw))
        else:
            self.conn.sendall(M.pack_frame(
                self.signer, mtype, obj))

    def recv(self):
        return M.recv_frame(self.conn)

    def close(self):
        for s in (self.conn, self.sock):
            try:
                s.close()
            except Exception:
                pass


handler_calls = []
light = {"v": "off"}


def cap_handler(cap, args, confirm, sender):
    handler_calls.append((cap, args))
    if cap == "light.sim":
        light["v"] = args
        return True, "simulated light=%s" % args
    return True, "status ok"


# Node pinned to the REAL mid, dialing a FAKE mid (stranger):
peer = FakePeer(stranger)
node_fake = M.MidClient(
    "127.0.0.1", peer.port, node_ident,
    fetch_handler=lambda eid: {"title": "t",
                               "text": "body-secret"},
    cap_handler=cap_handler, owner_ids={owner_ident.id},
    expected_mid_id=mid_ident.id)
peer.accept()
peer.send(M.MSG_FETCH_REQUEST, {"eid": "a" * 16})
_mt, _sender, obj = peer.recv()
check("G2 fake mid fetch refused, no body",
      obj.get("error_code") == "unauthorized_mid"
      and "body-secret" not in json.dumps(obj), str(obj))
peer.send(M.MSG_CAP_CALL, raw="fake-1\n%s\nstatus\n0\n"
          % node_ident.id)
_mt, _sender, obj = peer.recv()
check("G2 fake mid level-2 cap refused, handler not run",
      "error" in obj.get("_raw", "")
      and not handler_calls, str(obj))
node_fake.close()
peer.close()

# Unpinned node (no opt-in): even a well-meaning server refused
peer = FakePeer(mid_ident)
node_unpinned = M.MidClient(
    "127.0.0.1", peer.port, node_ident,
    fetch_handler=lambda eid: {"title": "t",
                               "text": "body-secret"},
    cap_handler=cap_handler, owner_ids={owner_ident.id})
peer.accept()
peer.send(M.MSG_FETCH_REQUEST, {"eid": "a" * 16})
_mt, _sender, obj = peer.recv()
check("G2 unpinned node refuses fetch serving by default",
      obj.get("error_code") == "unauthorized_mid", str(obj))
node_unpinned.close()
peer.close()

# Pinned correctly: fetch + status work; G3 cross-node refused;
# proof single-use across node restart (persisted registry)
node_proof_state = os.path.join(tmp, "node.proofs")
for round_no in (1, 2):
    peer = FakePeer(mid_ident)
    node_p = M.MidClient(
        "127.0.0.1", peer.port, node_ident,
        fetch_handler=lambda eid: {"title": "t",
                                   "text": "body-secret"},
        cap_handler=cap_handler, owner_ids={owner_ident.id},
        expected_mid_id=mid_ident.id,
        proof_state_path=node_proof_state)
    peer.accept()
    if round_no == 1:
        peer.send(M.MSG_FETCH_REQUEST, {"eid": "a" * 16})
        _mt, _s, obj = peer.recv()
        check("pinned mid fetch ok", obj.get("text")
              == "body-secret", str(obj)[:120])
        # declare locally (server ack simulated by direct set
        # through cap_declare against peer is complex; set the
        # accepted-declaration state the ack would produce)
        with node_p._cap_state_lock:
            node_p._cap_declared = {"status": 2, "light.sim": 3,
                                    "code.list": 1}
        peer.send(M.MSG_CAP_CALL,
                  raw="pin-1\n%s\nstatus\n0\n" % node_ident.id)
        _mt, _s, obj = peer.recv()
        check("pinned mid status ok",
              "\nok\n" in obj.get("_raw", ""), str(obj))
        # G3: proof+call bound to ANOTHER node, relayed here
        other = ident(3)
        proof_other = owner_ident.cap_proof(
            1, "cross-1", other.id, "light.sim", mid_ident.id,
            "on")
        before = len(handler_calls)
        peer.send(M.MSG_CAP_CALL,
                  raw="cross-1\n%s\nlight.sim\n1\non\n%s"
                  % (other.id, proof_other))
        _mt, _s, obj = peer.recv()
        check("G3 cross-node target/proof refused, handler idle",
              "error" in obj.get("_raw", "")
              and len(handler_calls) == before
              and light["v"] == "off", str(obj))
    else:
        with node_p._cap_state_lock:
            node_p._cap_declared = {"status": 2, "light.sim": 3}
    proof = owner_ident.cap_proof(
        1, "own-1", node_ident.id, "light.sim", mid_ident.id,
        "on")
    before = len(handler_calls)
    peer.send(M.MSG_CAP_CALL,
              raw="own-1\n%s\nlight.sim\n1\non\n%s"
              % (node_ident.id, proof))
    _mt, _s, obj = peer.recv()
    if round_no == 1:
        check("owner proof via pinned mid executes once",
              "\nok\n" in obj.get("_raw", "")
              and light["v"] == "on", str(obj))
    else:
        check("proof replay after node restart refused",
              "error" in obj.get("_raw", "")
              and len(handler_calls) == before, str(obj))
    node_p.close()
    peer.close()

# ---------- real server: levels, revoke labels, proof replay
mid = M.MidLayer(os.path.join(tmp, "mid.db"))
server = M.MidServer(
    mid, mid_ident, levels={l2_ident.id: 2, l1_ident.id: 1},
    owners={owner_ident.id},
    approved={node_ident.id: ("node", "mid"),
              l1_ident.id: ("node", "mid")},
    join_pending_ttl_s=0.3, max_join_pending=2,
    max_join_pending_per_sender=2)
port = server.start_background()
node = M.MidClient("127.0.0.1", port, node_ident,
                   cap_handler=cap_handler,
                   fetch_handler=lambda eid: {
                       "title": "t", "text": "body-secret"},
                   owner_ids={owner_ident.id},
                   expected_mid_id=mid_ident.id)
check("declare caps ok", "ok" in node.cap_declare(
    {"status": 2, "light.sim": 3, "code.list": 1}))
l1 = M.MidClient("127.0.0.1", port, l1_ident, expected_mid_id=mid_ident.id)
l2 = M.MidClient("127.0.0.1", port, l2_ident, expected_mid_id=mid_ident.id)
owner = M.MidClient("127.0.0.1", port, owner_ident, expected_mid_id=mid_ident.id)
stranger_c = M.MidClient("127.0.0.1", port, stranger, expected_mid_id=mid_ident.id)

pkt = M.make_label_packet(mid, node_ident.id, "n", "own",
                          "doc.txt", "revokeword body",
                          min_level=2)
check("label report ok", node.label_report(pkt).get("ok"))
check("level2 query sees label before revoke",
      l2.label_query("revokeword").get("count", 0) > 0)

# level-1 semantics
ack = l1.label_report(M.make_label_packet(
    mid, l1_ident.id, "l1", "own", "x.txt", "l1word",
    min_level=2))
check("approved level1 cannot write labels",
      not ack.get("ok") and ack.get("denied"), str(ack))
check("approved level1 cannot declare caps",
      "err" in l1.cap_declare({"status": 2}))
check("refused declare not recorded locally",
      l1._cap_declared == {})
out = l1.cap_call("l1-code-1", node_ident.id, "code.list")
check("approved level1 may call floor-1 code.list",
      out["ok"], str(out))
out = l1.cap_call("l1-status-1", node_ident.id, "status")
check("approved level1 cannot call level-2 status",
      not out["ok"], str(out))
out = stranger_c.cap_call("st-code-1", node_ident.id, "code.list")
check("unapproved stranger cannot call floor-1 cap",
      not out["ok"], str(out))
q = l2.label_query("revokeword", level="3")
check("malformed level claim fails closed (denied)",
      q.get("denied") is True, str(q)[:160])

# proof single-use through the shard
out = owner.cap_call("srv-own-1", node_ident.id, "light.sim",
                     confirm=1, args="off",
                     proof_identity=owner_ident)
check("owner proof through shard ok", out["ok"], str(out))
proof = owner_ident.cap_proof(1, "srv-own-2", node_ident.id,
                              "light.sim", owner_ident.id, "on")
out = owner.cap_call("srv-own-2", node_ident.id, "light.sim",
                     confirm=1, args="on", proof=proof)
check("owner proof first use ok", out["ok"], str(out))
before = len(handler_calls)
out = owner.cap_call("srv-own-2", node_ident.id, "light.sim",
                     confirm=1, args="on", proof=proof)
check("proof replay through shard refused",
      not out["ok"] and len(handler_calls) == before, str(out))

# join pending TTL: fill, expire, legit joins again
s1 = M.MidClient("127.0.0.1", port, ident(11))
s2 = M.MidClient("127.0.0.1", port, ident(12))
s3 = M.MidClient("127.0.0.1", port, ident(13))
check("join pending 1", "pending" in s1.join_request("j-1"))
check("join pending 2", "pending" in s2.join_request("j-2"))
check("join pending full at cap",
      "full" in s3.join_request("j-3"))
time.sleep(0.45)
check("expired pending pruned, legit join accepted",
      "pending" in s3.join_request("j-3"))
check("expired join_id reusable by another subject",
      "pending" in s1.join_request("j-2"))

# revoke: labels down, fetch/cap dead
reply = owner.join_decision("dec-rev-1", node_ident.id, "node",
                            "mid", "revoke")
check("revoke accepted", reply.startswith("ok"), reply)
check("revoked node labels no longer queryable at level2",
      l2.label_query("revokeword").get("count", 0) == 0)
out = l2.fetch(pkt["eid"])
check("revoked node fetch no body",
      not out.get("ok") and "body-secret" not in str(out),
      str(out)[:160])

# pinned caller drops replies from wrong mid identity
wrong_pin = M.MidClient("127.0.0.1", port, l2_ident,
                        expected_mid_id=stranger.id)
try:
    wrong_pin.label_query("revokeword", timeout=2)
    check("pinned caller drops wrong-mid replies", False)
except TimeoutError:
    check("pinned caller drops wrong-mid replies", True)
wrong_pin.close()
for c in (node, l1, l2, owner, stranger_c, s1, s2, s3):
    c.close()

# ---------- join_state integrity + persistence
js_path = os.path.join(tmp, "join.state")
srv_a = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                    owners={owner_ident.id}, join_state=js_path)
port_a = srv_a.start_background()
joiner = ident(21)
jc = M.MidClient("127.0.0.1", port_a, joiner, expected_mid_id=mid_ident.id)
oc = M.MidClient("127.0.0.1", port_a, owner_ident, expected_mid_id=mid_ident.id)
check("join pending (state)", "pending" in jc.join_request("js-1"))
check("approve (state)", oc.join_decision(
    "js-1", joiner.id, "node", "mid", "approve").startswith("ok"))
jc.close(); oc.close()
srv_b = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                    owners={owner_ident.id}, join_state=js_path)
check("signed join_state reloads approval",
      joiner.id in srv_b.approved
      and srv_b.join_state_error is None,
      str(srv_b.join_state_error))
# revoke persists: restart must not resurrect
ok_dec, err = srv_b.decide_join("js-rev", "revoke",
                               subject=joiner.id)
check("local revoke ok", ok_dec, err)
srv_c = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                    owners={owner_ident.id}, join_state=js_path)
check("revoke survives restart (no resurrection)",
      joiner.id not in srv_c.approved)
# tamper: flip a payload byte (signature must catch it) and
# append a forged approval line
_raw = open(js_path, "rb").read()
with open(js_path, "wb") as f:
    f.write(_raw.replace(b'"node"', b'"high"', 1))
with open(js_path, "a", encoding="utf-8") as f:
    f.write("%s\tnode\tmid\t-\tapproved\n" % stranger.id)
srv_d = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                    owners={owner_ident.id}, join_state=js_path)
check("tampered join_state refused, no forged approval",
      stranger.id not in srv_d.approved
      and srv_d.join_state_error is not None,
      str(srv_d.join_state_error))
# legacy unsigned refused by default, migration opt-in loads
legacy = os.path.join(tmp, "legacy.state")
with open(legacy, "w", encoding="utf-8") as f:
    f.write("%s\tnode\tmid\t-\tapproved\n" % joiner.id)
srv_e = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                    join_state=legacy)
check("unsigned legacy join_state refused by default",
      joiner.id not in srv_e.approved
      and srv_e.join_state_error is not None)
srv_f = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                    join_state=legacy,
                    allow_unsigned_join_state=True)
check("unsigned migration opt-in loads",
      joiner.id in srv_f.approved)

# auto-approve explicit opt-in
srv_g = M.MidServer(M.MidLayer(":memory:"), mid_ident,
                    auto_approve=True)
port_g = srv_g.start_background()
gc = M.MidClient("127.0.0.1", port_g, ident(22),
                 expected_mid_id=mid_ident.id)
check("auto-approve join ok (explicit opt-in)",
      gc.join_request("ga-1").startswith("ok"))
gc.close()

# ---------- result-frame chunking: large fetch end to end
mid2 = M.MidLayer(":memory:")
srv_h = M.MidServer(mid2, mid_ident, levels={l2_ident.id: 2},
                    owners={owner_ident.id},
                    approved={node_ident.id: ("node", "mid")})
port_h = srv_h.start_background()
big_text = "é" * 600000  # 1.2MB UTF-8, over one frame
node_h = M.MidClient(
    "127.0.0.1", port_h, node_ident,
    fetch_handler=lambda eid: {"title": "big", "text": big_text},
    expected_mid_id=mid_ident.id)
pkt_big = M.make_label_packet(mid2, node_ident.id, "n", "own",
                              "big.txt", "bigword body",
                              min_level=2)
node_h.label_report(pkt_big)
l2_h = M.MidClient("127.0.0.1", port_h, l2_ident,
                   expected_mid_id=mid_ident.id)
out = l2_h.fetch(pkt_big["eid"], timeout=15)
check("large fetch chunked and reassembled intact",
      out.get("ok") and out.get("text") == big_text,
      str({k: out.get(k) for k in ("ok", "error")}))
node_h.close(); l2_h.close()

# query trim + label batch size-split under a small frame cap
mid3 = M.MidLayer(":memory:")
srv_i = M.MidServer(mid3, mid_ident, levels={l2_ident.id: 2},
                    approved={node_ident.id: ("node", "mid")})
port_i = srv_i.start_background()
node_i = M.MidClient("127.0.0.1", port_i, node_ident,
                     expected_mid_id=mid_ident.id)
pkts = [M.make_label_packet(
    mid3, node_ident.id, "n", "own", "f%03d.txt" % i,
    "commonword entry%d english exam" % i, min_level=2)
    for i in range(100)]
_old_frame = M.MAX_FRAME_BYTES
try:
    M.MAX_FRAME_BYTES = 8192
    ack = node_i.label_report_batch(pkts)
    check("label batch split by frame size, all reported",
          ack.get("ok") and ack.get("batch") == 100, str(ack))
    l2_i = M.MidClient("127.0.0.1", port_i, l2_ident,
                       expected_mid_id=mid_ident.id)
    q = l2_i.label_query("commonword", limit=100)
    check("query result trimmed explicitly, not dropped conn",
          q.get("ok") and q.get("truncated") is True
          and q.get("count", 0) >= len(q.get("hits", [])),
          str({k: q.get(k) for k in
               ("ok", "truncated", "count")}))
    l2_i.close()
finally:
    M.MAX_FRAME_BYTES = _old_frame
node_i.close()

# ---------- CLI serve/node approval entrance + defaults
cli_dir = os.path.join(tmp, "cli")
os.makedirs(os.path.join(cli_dir, "share"))
with open(os.path.join(cli_dir, "share", "note.txt"), "w") as f:
    f.write("english exam cliword notes")
here = os.path.dirname(os.path.abspath(__file__))
serve = subprocess.Popen(
    [sys.executable, os.path.join(here, "ipin_midlayer.py"),
     "--db", os.path.join(cli_dir, "mid.db"), "serve",
     "--host", "127.0.0.1", "--port", "0",
     "--seed", os.path.join(cli_dir, "mid-seed"),
     "--interactive-approve"],
    stdin=subprocess.PIPE, stdout=subprocess.PIPE,
    stderr=subprocess.STDOUT, text=True)
try:
    startup = json.loads(serve.stdout.readline())
    check("serve startup names approval entrance + mid id",
          "interactive" in startup.get("join_approval", "")
          and startup.get("mid"), str(startup)[:200])
    hostport = startup["listening"]
    node_proc = subprocess.Popen(
        [sys.executable, os.path.join(here, "ipin_midlayer.py"),
         "--db", os.path.join(cli_dir, "node.db"), "node",
         "--mid", hostport, "--mid-id", startup["mid"],
         "--share", os.path.join(cli_dir, "share"),
         "--seed", os.path.join(cli_dir, "node-seed"),
         "--join-wait", "15", "--duration", "1"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
        text=True)
    join_id = None
    deadline = time.time() + 15
    while time.time() < deadline and join_id is None:
        line = serve.stdout.readline()
        if line.startswith("pending join "):
            join_id = line.split()[2]
    check("serve terminal shows pending join", bool(join_id))
    serve.stdin.write("approve %s\n" % join_id)
    serve.stdin.flush()
    node_out, _ = node_proc.communicate(timeout=30)
    check("node approved via serve terminal, labels reported",
          node_proc.returncode == 0
          and '"ok": true' in node_out, node_out[:300])
    check("node default min_level=3 (private) in CLI output",
          '"min_level": 3' in node_out, node_out[:300])
finally:
    serve.terminate()
    try:
        serve.wait(timeout=5)
    except Exception:
        serve.kill()

print("RESULT %d/%d" % (ok, ok + fail))
sys.exit(1 if fail else 0)
