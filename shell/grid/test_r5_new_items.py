#!/usr/bin/env python3
"""R5 new-item regressions (2026-12-28): H5 eid displace/quota
tuple misuse, H9 failure-count spray, H12 native hidden window,
PAKE record replay, short-address registry wired to offsite
(+PAKE). Isolated temp/in-memory only; no deploy, no real seed.
Run: python3 shell/grid/test_r5_new_items.py"""
import copy
import os
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
for _p in (HERE, os.path.join(HERE, "..", "gateway"),
           os.path.join(HERE, "..", "midlayer"),
           os.path.join(HERE, "..", "tool")):
    sys.path.insert(0, os.path.normpath(_p))
import ipin_grid as G
import ipin_offsite as O
import ipin_pake as P
import ipin_registry as R
import ipin_midlayer as M
from ipin_gateway import Identity

NOW = int(time.time())
PW = "Correct Horse9!"
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name,
          "" if cond else str(extra)[:300])
    ok, fail = ok + bool(cond), fail + (not cond)


def raises(fn):
    try:
        fn()
        return False
    except Exception:
        return True


def ident(b):
    return Identity.from_seed(bytes([b]) * 32)


alice_seed, bob_seed = bytes(range(32)), bytes(range(32, 64))
alice, bob = Identity.from_seed(alice_seed), Identity.from_seed(bob_seed)

# ---------------------------------------------------------- H5
def packet(node, title, text, proof=False):
    pkt = {"eid": M.entry_id(node, title), "node_id": node,
           "node_name": "n", "owner": "own", "category": "other",
           "keywords": text.split(), "vector": None,
           "min_level": 2,
           "content_hash": M.content_hash(title, text)}
    if proof:
        pkt["eid_proof"] = {"v": 1, "title": title}
    return pkt


victim, squatter = ident(3).id, ident(4).id
mid = M.MidLayer(":memory:")
# Squatter first-reports victim's eid (unverified, no proof).
squat = packet(victim, "real.txt", "squatword")
squat["node_id"] = squatter
mid.upsert_packet(squat)
check("H5 squat provisional binding",
      mid._eid_binding(M._eid_to_int(squat["eid"]))
      == (squatter, "own", False))
# True owner with proof displaces (single path).
mid.upsert_packet(packet(victim, "real.txt", "realword", proof=True))
check("H5 verified owner displaces squat (single)",
      mid._eid_binding(M._eid_to_int(squat["eid"]))
      == (victim, "own", True)
      and mid._catalog_row(M._eid_to_int(squat["eid"]))["node_id"]
      == victim)
# Batch path displacement.
mid2 = M.MidLayer(":memory:")
mid2.upsert_packet(squat)
mid2.upsert_packets([packet(victim, "real.txt", "realword",
                            proof=True)])
check("H5 verified owner displaces squat (batch)",
      mid2._eid_binding(M._eid_to_int(squat["eid"]))
      == (victim, "own", True))
# Unverified foreign claim still refused.
check("H5 unverified foreign claim refused", raises(
    lambda: mid.upsert_packet(squat)))
# Quota actually enforced on single + batch ingest.
old_q = M.MAX_CATALOG_PER_NODE
M.MAX_CATALOG_PER_NODE = 2
try:
    mid3 = M.MidLayer(":memory:")
    mid3.upsert_packet(packet(victim, "a.txt", "aword"))
    mid3.upsert_packet(packet(victim, "b.txt", "bword"))
    check("H5 quota enforced (single)", raises(
        lambda: mid3.upsert_packet(packet(victim, "c.txt", "cword"))))
    check("H5 quota own update free",
          mid3.upsert_packet(packet(victim, "a.txt", "aword2"))
          == "changed")
    mid4 = M.MidLayer(":memory:")
    check("H5 quota enforced (batch)", raises(
        lambda: mid4.upsert_packets(
            [packet(victim, "%d.txt" % i, "w%d" % i)
             for i in range(3)])))
finally:
    M.MAX_CATALOG_PER_NODE = old_q
# B13 backfill (was broken by the same tuple misuse).
mid5 = M.MidLayer(":memory:")
pkt = packet(victim, "bind.txt", "bindword")
mid5.upsert_packet(pkt)
mid5.db.execute("DELETE FROM eid_bindings"); mid5.db.commit()
check("H5/B13 unchanged backfill (single)",
      mid5.upsert_packet(pkt) == "unchanged"
      and mid5._eid_binding(M._eid_to_int(pkt["eid"])) is not None)
mid5.db.execute("DELETE FROM eid_bindings"); mid5.db.commit()
check("H5/B13 unchanged backfill (batch)",
      mid5.upsert_packets([pkt])["unchanged"] == 1
      and mid5._eid_binding(M._eid_to_int(pkt["eid"])) is not None)

# ---------------------------------------------------------- H9
rl = G.RemoteLogin(max_failures=5, lockout=300)
victim_key = "a" * 64
for _ in range(4):
    rl._fail(victim_key, NOW)
check("H9 victim pre-lock count 4",
      rl.failures[victim_key][0] == 4
      and rl.failures[victim_key][1] == 0)
spray_refused = 0
for i in range(12000):
    try:
        rl._fail("unknown:%064x" % i, NOW)
    except G.GridError:
        spray_refused += 1
check("H9 spray does not reset victim count",
      rl.failures[victim_key][0] == 4, rl.failures.get(victim_key))
check("H9 table bounded, overflow fail-closed",
      len(rl.failures) <= 10000 and spray_refused > 0,
      (len(rl.failures), spray_refused))
rl._fail(victim_key, NOW)  # 5th guess locks, spray or not
check("H9 victim locks on 5th failure after spray",
      rl.failures[victim_key][1] > NOW)
# Stale rows (lock passed + idle >1d) are reclaimable.
rl2 = G.RemoteLogin(max_failures=5, lockout=300)
for i in range(10000):
    rl2.failures["unknown:%064x" % i] = [1, 0, NOW - 90000]
rl2._fail("b" * 64, NOW)
check("H9 stale rows reclaimed, new ident admitted",
      "b" * 64 in rl2.failures and len(rl2.failures) <= 10000)

# ---------------------------------------------------------- H12
import ipin_tool as T
src = open(T.__file__, encoding="utf-8").read()
worker = src[src.index("def tool_silent_worker"):]
worker = worker[:worker.index("\ndef main(")]
check("H12 silent worker native run hidden",
      "no_window_kw()" in worker)
check("H12 every captured subprocess.run hidden",
      src.count("subprocess.run(")
      == src.count("**no_window_kw())"),
      (src.count("subprocess.run("), src.count("no_window_kw())")))
check("H12 no_window_kw flags",
      T.no_window_kw() == ({"creationflags": 0x08000000}
                           if os.name == "nt" else {}))

# ------------------------------------------- registry + PAKE/offsite
reg = R.ShortAddressRegistry(b"R" * 32)


def allocate(who):
    ch = reg.challenge(who.id, NOW)
    sig = who.sign(R.allocate_msg(who.id, ch["nonce"])).hex()
    return reg.allocate(who.id, ch["nonce"], sig, NOW)


alice_binding = allocate(alice)
short = alice_binding["short_address"]
check("registry binding_for", reg.binding_for(short)["long_id"]
      == alice.id and reg.binding_for(G.new_short_address()) is None)

client = P.PakeClient()
server = P.PakeServer(b"O" * 32, b"S" * 32, registry=reg)
# Bob cannot enroll under Alice's registry-bound short.
msg, state = client.enroll_start(PW, short, bob.id, bob)
check("PAKE registry: foreign enroll refused", raises(
    lambda: server.enroll_evaluate(msg, NOW)))
# Alice enrolls (seq 100), changes password (seq 200).
msg, state = client.enroll_start(PW, short, alice.id, alice)
resp = server.enroll_evaluate(msg, NOW)
rec1 = client.enroll_finish(state, resp, alice_seed, record_seq=100)
check("PAKE enroll seq100", server.enroll_store(rec1, NOW)
      ["record_seq"] == 100)
check("PAKE exact re-store idempotent",
      server.enroll_store(copy.deepcopy(rec1), NOW)
      .get("unchanged") is True)
msg, state = client.enroll_start("New Horse9!", short, alice.id,
                                 alice)
resp = server.enroll_evaluate(msg, NOW)
rec2 = client.enroll_finish(state, resp, alice_seed, record_seq=200)
server.enroll_store(rec2, NOW)
check("PAKE replay old record refused", raises(
    lambda: server.enroll_store(copy.deepcopy(rec1), NOW)))
check("PAKE same-seq different record refused", raises(
    lambda: server.enroll_store(
        dict(rec2, created=NOW + 1,
             owner_sig=alice.sign(P.record_msg(
                 dict(rec2, created=NOW + 1))).hex()), NOW)))
check("PAKE seq-less record refused", raises(
    lambda: server.enroll_store(
        {k: v for k, v in rec2.items() if k != "record_seq"}, NOW)))
# High-water survives export/import (restart).
server2 = P.PakeServer(b"O" * 32, b"S" * 32, registry=reg)
server2.import_state(server.export_state())
check("PAKE replay refused after restart/import", raises(
    lambda: server2.enroll_store(copy.deepcopy(rec1), NOW)))
# Old password really dead, new one works.
m1, st = client.login_start(PW, short, "dev-old")
m2 = server.login_respond(m1, NOW)
check("PAKE old password dead after change+replay attempt",
      raises(lambda: client.login_finish(st, m2)))

# Offsite with registry: squat refused, owner ok, recover ok.
tmp = tempfile.mkdtemp(prefix="ipin-r5-")
env = G.wrap_seed("alice", PW, alice_seed, alice.id,
                  short_address=short)
store = G.BackupStore(os.path.join(tmp, "local"), alice_seed,
                      chunk_size=16)
store.put({"note.txt": b"r5-marker"}, now=NOW)
backend = O.MemoryOffsiteBackend(registry=reg)
check("offsite registry: upload without binding refused", raises(
    lambda: O.upload_backup(backend, short, env, store, alice_seed,
                            now=NOW)))
# Bob copies Alice's public binding but signs with his own key /
# uploads his own bundle under her short: refused at backend.
bob_env = G.wrap_seed("bob", PW, bob_seed, bob.id,
                      short_address=short)
bob_store = G.BackupStore(os.path.join(tmp, "bob-local"), bob_seed,
                          chunk_size=16)
bob_store.put({"note.txt": b"bob"}, now=NOW)
check("offsite registry: foreign seed+binding refused", raises(
    lambda: O.upload_backup(backend, short, bob_env, bob_store,
                            bob_seed, now=NOW,
                            binding=alice_binding)))
up = O.upload_backup(backend, short, env, store, alice_seed,
                     now=NOW, binding=alice_binding)
check("offsite registry: owner upload ok",
      up["state"] == "backed_up_offsite", up)
# Direct backend.put with meta binding stripped/forged vs record.
bundle, meta = backend.get(short)
forged = dict(meta, binding=dict(meta["binding"],
                                long_id=bob.id))
check("offsite registry: meta/record binding mismatch refused",
      raises(lambda: backend.put(short, bundle, forged)))
rec = O.recover_backup(backend, short, PW,
                       os.path.join(tmp, "recovered"), now=NOW,
                       expected_registry_id=reg.registry_id)
check("offsite registry: recover with pinned registry ok",
      rec["recovered"] and rec["seed"] == alice_seed)
check("offsite registry: wrong pinned registry refused", raises(
    lambda: O.recover_backup(
        backend, short, PW, os.path.join(tmp, "rec2"), now=NOW,
        expected_registry_id=allocate(bob)["registry_id"]
        if False else ident(9).id)))
# Revoked binding: further uploads refused (registry object mode).
reg.revoke(short, alice.sign(
    R.revoke_msg(G.normalize_short_address(short), alice.id)).hex(),
    NOW)
check("offsite registry: revoked binding upload refused", raises(
    lambda: O.upload_backup(backend, short, env, store, alice_seed,
                            now=NOW, binding=alice_binding)))

print("\n%d/%d ok" % (ok, ok + fail))
sys.exit(1 if fail else 0)
