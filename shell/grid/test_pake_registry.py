#!/usr/bin/env python3
"""IPIN by Tu Caiyao Ciallo~(∠・ω< ) PAKE + short-address
registry tests (2026-12-27, PARTIAL, unaudited construction).
Isolated in-memory/temp only; no production, no real identity."""
import json
import os
import sys
import tempfile
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.normpath(os.path.join(
    os.path.dirname(os.path.abspath(__file__)), "..", "gateway")))
import ipin_grid as G
import ipin_pake as P
import ipin_registry as R
import ipin_gateway as GW

NOW = int(time.time())
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print("ok  ", name)
    else:
        fail += 1
        print("FAIL", name, extra)


def raises(fn):
    try:
        fn()
        return False
    except Exception:
        return True


def _mr(n):
    d, r = n - 1, 0
    while d % 2 == 0:
        d //= 2
        r += 1
    for a in (2, 3, 5, 7, 11, 13):
        x = pow(a, d, n)
        if x in (1, n - 1):
            continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1:
                break
        else:
            return False
    return True


check("group14 p prime", _mr(P._P))
check("group14 q prime", _mr(P._Q))
check("generator order q", pow(P._GEN, P._Q, P._P) == 1
      and P._GEN != 1)

tmp = tempfile.mkdtemp(prefix="ipin-pake-test-")
alice_seed = bytes(range(32))
alice = GW.Identity.from_seed(alice_seed)
bob_seed = bytes(range(32, 64))
bob = GW.Identity.from_seed(bob_seed)
carol = GW.Identity.from_seed(bytes(range(64, 96)))
PW = "Correct Horse9!"

# ---------------------------------------------------------- registry
reg_path = os.path.join(tmp, "registry.json")
reg = R.ShortAddressRegistry(b"R" * 32, path=reg_path)
ch = reg.challenge(alice.id, NOW)
sig = alice.sign(R.allocate_msg(alice.id, ch["nonce"])).hex()
check("desired/vanity address refused", raises(lambda: reg.allocate(
    alice.id, ch["nonce"], sig, NOW, desired="AAAAA-AAAAA-A")))
# challenge was NOT consumed by the refused desired attempt? It is
# popped only after desired check; allocate properly now.
binding = reg.allocate(alice.id, ch["nonce"], sig, NOW)
short = binding["short_address"]
check("short format XXXXX-XXXXX-C", len(short) == 13
      and short[5] == "-" and short[11] == "-"
      and G.is_short_address(short), short)
check("binding verifies pinned", R.verify_binding(
    binding, reg.registry_id))
check("challenge replay refused", raises(lambda: reg.allocate(
    alice.id, ch["nonce"], sig, NOW)))
ch2 = reg.challenge(alice.id, NOW)
binding2 = reg.allocate(alice.id, ch2["nonce"], alice.sign(
    R.allocate_msg(alice.id, ch2["nonce"])).hex(), NOW)
check("same long ID returns same short (no hoarding)",
      binding2["short_address"] == short)
chb = reg.challenge(bob.id, NOW)
check("forged owner proof refused", raises(lambda: reg.allocate(
    bob.id, chb["nonce"], alice.sign(
        R.allocate_msg(bob.id, chb["nonce"])).hex(), NOW)))
chb = reg.challenge(bob.id, NOW)
bob_binding = reg.allocate(bob.id, chb["nonce"], bob.sign(
    R.allocate_msg(bob.id, chb["nonce"])).hex(), NOW)
check("second identity gets different short",
      bob_binding["short_address"] != short)
check("lookup finds binding", reg.lookup(short, "t1", NOW)
      ["long_id"] == alice.id)
check("lookup unknown -> None",
      reg.lookup(G.new_short_address(), "t1", NOW) is None)
bad_check = short[:12] + ("0" if short[12] != "0" else "1")
check("bad check char refused", raises(
    lambda: reg.lookup(bad_check, "t1", NOW)))
tampered = dict(binding, long_id=bob.id)
check("tampered long ID fails verify",
      not R.verify_binding(tampered, reg.registry_id))
tampered = dict(binding, short_address=bob_binding["short_address"])
check("tampered short fails verify",
      not R.verify_binding(tampered, reg.registry_id))
fake_reg = R.ShortAddressRegistry(b"F" * 32)
chf = fake_reg.challenge(alice.id, NOW)
fake_binding = fake_reg.allocate(alice.id, chf["nonce"], alice.sign(
    R.allocate_msg(alice.id, chf["nonce"])).hex(), NOW)
check("fake registry binding rejected when pinned",
      not R.verify_binding(fake_binding, reg.registry_id))
check("fake registry binding self-consistent unpinned (pin!)",
      R.verify_binding(fake_binding))
che = reg.challenge(carol.id, NOW)
check("expired challenge refused", raises(lambda: reg.allocate(
    carol.id, che["nonce"], carol.sign(
        R.allocate_msg(carol.id, che["nonce"])).hex(), NOW + 301)))
check("bad long ID challenge refused",
      raises(lambda: reg.challenge("ipin1" + "a" * 52, NOW)))

reg2 = R.ShortAddressRegistry(b"R" * 32, path=reg_path)
check("registry persists + reloads",
      reg2.lookup(short, "t2", NOW)["long_id"] == alice.id)
with open(reg_path, "w") as f:
    f.write("{corrupt")
check("corrupt registry file fail-closed", raises(
    lambda: R.ShortAddressRegistry(b"R" * 32, path=reg_path)))

# revoke + tombstone never reissued
reg3 = R.ShortAddressRegistry(b"R" * 32)
ch = reg3.challenge(bob.id, NOW)
bb = reg3.allocate(bob.id, ch["nonce"], bob.sign(
    R.allocate_msg(bob.id, ch["nonce"])).hex(), NOW)
check("revoke forged sig refused", raises(lambda: reg3.revoke(
    bb["short_address"], alice.sign(R.revoke_msg(
        G.normalize_short_address(bb["short_address"]),
        bob.id)).hex(), NOW)))
check("revoke by owner", reg3.revoke(bb["short_address"], bob.sign(
    R.revoke_msg(G.normalize_short_address(bb["short_address"]),
                 bob.id)).hex(), NOW))
check("revoked lookup None",
      reg3.lookup(bb["short_address"], "t3", NOW) is None)
orig_new = G.new_short_address
candidates = [bb["short_address"], G.new_short_address()]
R.G.new_short_address = lambda: candidates.pop(0)
try:
    ch = reg3.challenge(carol.id, NOW)
    cb = reg3.allocate(carol.id, ch["nonce"], carol.sign(
        R.allocate_msg(carol.id, ch["nonce"])).hex(), NOW)
finally:
    R.G.new_short_address = orig_new
check("tombstoned short never reissued",
      cb["short_address"] != bb["short_address"])
reg_rl = R.ShortAddressRegistry(b"R" * 32, lookup_max=3)
for _ in range(3):
    reg_rl.lookup(short, "spray", NOW)
check("lookup rate limited", raises(
    lambda: reg_rl.lookup(short, "spray", NOW)))

# ---------------------------------------------------------- PAKE enroll
remote = G.RemoteLogin(max_failures=5, lockout=300, delay=86400)
server = P.PakeServer(b"O" * 32, b"S" * 32, remote)
client = P.PakeClient()

msg, state = client.enroll_start(PW, short, alice.id, alice)
msg = json.loads(json.dumps(msg))
check("enroll forged owner sig refused", raises(
    lambda: server.enroll_evaluate(dict(msg, owner_sig="00" * 64),
                                   NOW)))
resp = server.enroll_evaluate(msg, NOW)
record = client.enroll_finish(state, resp, alice_seed,
                              expected_server_pub=server.server_pub)
check("enroll store", server.enroll_store(record, NOW)
      ["short_address"] == short)
check("record has no password/seed plaintext",
      PW not in json.dumps(server.export_records())
      and alice_seed.hex() not in json.dumps(
          server.export_records()))
# offline guess from record alone: envelope key from password-only
# scrypt (no OPRF seed) must not open the envelope
import hashlib
guess_key = P._hkdf(hashlib.scrypt(
    PW.encode(), salt=b"x" * 16, n=131072, r=8, p=1, dklen=32,
    maxmem=320 * 1024 * 1024), G.normalize_short_address(short)
    .encode(), b"ipin-pake-envelope")
check("record alone: password-only key cannot open envelope",
      raises(lambda: G.unseal(
          guess_key, P._ub64(record["envelope"]),
          b"ipin-pake-envelope",
          G.normalize_short_address(short).encode())))
check("enroll duplicate short other identity refused", raises(
    lambda: server.enroll_store(dict(
        record, long_id=bob.id,
        owner_sig=bob.sign(P.record_msg(
            dict(record, long_id=bob.id))).hex()), NOW)))


def do_login(password, device, now, short_addr=short):
    m1, st = client.login_start(password, short_addr, device)
    m2 = server.login_respond(json.loads(json.dumps(m1)), now)
    m3, sstate = client.login_finish(st, m2)
    session = server.login_confirm(m3, now)
    return session, sstate, m3


# correct login -> read-only -> approve -> full -> seed release
session, sstate, m3 = do_login(PW, "new-phone", NOW)
check("PAKE login session read-only", session["level"] == "read_only")
check("seed release refused while read-only", raises(
    lambda: server.release_seed_material(session["token"], NOW)))
check("approve by unknown device refused", raises(
    lambda: remote.approve(session["token"], "stranger", NOW)))
remote.register_trusted_device(session["fingerprint"], "old-phone")
check("self-approve refused", raises(
    lambda: remote.approve(session["token"], "new-phone", NOW)))
approved = remote.approve(session["token"], "old-phone", NOW)
check("existing-device approval -> full",
      approved["level"] == "full")
blob = server.release_seed_material(session["token"], NOW)
check("seed released after approval matches",
      client.open_release(sstate, blob) == alice_seed)
check("M3 replay refused", raises(
    lambda: server.login_confirm(m3, NOW)))

# 24h delay path
session2, sstate2, _ = do_login(PW, "tablet", NOW)
check("delay: still read-only before 24h",
      remote.refresh(session2["token"], NOW + 86399)["level"]
      == "read_only")
check("delay: full after 24h",
      remote.refresh(session2["token"], NOW + 86400)["level"]
      == "full")
check("seed released after delay",
      client.open_release(
          sstate2, server.release_seed_material(
              session2["token"], NOW + 86400)) == alice_seed)
server.revoke_session(session2["token"], NOW + 86400)
check("revoked session release refused", raises(
    lambda: server.release_seed_material(session2["token"],
                                         NOW + 86400)))

# wrong password: client-side failure, no session
m1, st = client.login_start("Wrong Horse9!", short, "attacker")
m2 = server.login_respond(m1, NOW)
check("wrong password refused", raises(
    lambda: client.login_finish(st, m2)))

# unknown short: same-shape fake record, login fails identically
unknown_short = G.new_short_address()
m1, st = client.login_start(PW, unknown_short, "prober")
m2u = server.login_respond(m1, NOW)
check("unknown account envelope same length",
      len(P._ub64(m2u["envelope"])) == len(P._ub64(record["envelope"])))
check("unknown account login fails", raises(
    lambda: client.login_finish(st, m2u)))

# tampering: envelope / server MAC / subgroup
m1, st = client.login_start(PW, short, "victim")
m2 = server.login_respond(m1, NOW)
bad = dict(m2)
raw = bytearray(P._ub64(bad["envelope"]))
raw[40] ^= 1
bad["envelope"] = P._b64(bytes(raw))
check("tampered envelope refused", raises(
    lambda: client.login_finish(st, bad)))
m1, st = client.login_start(PW, short, "victim2")
m2 = server.login_respond(m1, NOW)
check("tampered server MAC refused", raises(lambda:
      client.login_finish(st, dict(m2, server_mac="00" * 32))))
m1, st = client.login_start(PW, short, "victim3")
check("alpha=1 subgroup refused", raises(lambda:
      server.login_respond(dict(m1, alpha=P._b64(
          (1).to_bytes(256, "big"))), NOW)))
check("a_pub=p-1 subgroup refused", raises(lambda:
      server.login_respond(dict(m1, a_pub=P._b64(
          (P._P - 1).to_bytes(256, "big"))), NOW)))

# wrong OPRF seed server holding the record: login must fail
evil = P.PakeServer(b"X" * 32, b"S" * 32, G.RemoteLogin())
evil.records[G.normalize_short_address(short)] = record
m1, st = client.login_start(PW, short, "victim4")
m2e = evil.login_respond(m1, NOW)
check("record without OPRF seed cannot complete login", raises(
    lambda: client.login_finish(st, m2e)))

# ---------------------------------------------------------- rate limit
remote_rl = G.RemoteLogin(max_failures=3, lockout=300, delay=86400)
server_rl = P.PakeServer(b"O" * 32, b"S" * 32, remote_rl)
bob_short = bob_binding["short_address"]
msg, state = client.enroll_start(PW, bob_short, bob.id, bob)
resp = server_rl.enroll_evaluate(msg, NOW)
server_rl.enroll_store(
    client.enroll_finish(state, resp, bob_seed), NOW)
for i in range(3):
    m1, st = client.login_start("Guess%dPass!" % i, bob_short,
                                "guesser")
    m2 = server_rl.login_respond(m1, NOW)
    raises(lambda: client.login_finish(st, m2))
m1, st = client.login_start(PW, bob_short, "guesser")
check("rate limit locks after max failures (even correct pw)",
      raises(lambda: server_rl.login_respond(m1, NOW)))
m1, st = client.login_start(PW, bob_short, "bob-phone")
m2 = server_rl.login_respond(m1, NOW + 301)
m3, sstate_b = client.login_finish(st, m2)
check("login works after lockout expiry",
      server_rl.login_confirm(m3, NOW + 301)["level"]
      == "read_only")

# ------------------------------------------------- password change
msg, state = client.enroll_start("New Horse9!", short, alice.id,
                                 alice)
resp = server.enroll_evaluate(msg, NOW)
server.enroll_store(client.enroll_finish(state, resp, alice_seed),
                    NOW)
check("password change revokes old sessions", raises(
    lambda: remote.refresh(session["token"], NOW)))
m1, st = client.login_start(PW, short, "old-pw-device")
m2 = server.login_respond(m1, NOW)
check("old password refused after change", raises(
    lambda: client.login_finish(st, m2)))
session3, sstate3, _ = do_login("New Horse9!", "new-pw-device", NOW)
check("new password login read-only",
      session3["level"] == "read_only")

print("\n%d/%d ok" % (ok, ok + fail))
sys.exit(1 if fail else 0)
