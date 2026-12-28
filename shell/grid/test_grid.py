#!/usr/bin/env python3
"""IPIN by Tu Caiyao Ciallo~(∠・ω< ) Grid first-batch tests (PARTIAL).
Isolated temp dirs only; no real identity, no production."""
import os
import shutil
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_grid as G

FAST = {"n": 131072, "r": 8, "p": 1}  # minimum accepted KDF (OWASP; weaker refused, audit R2)
import time as _time
NOW = int(_time.time())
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


tmp = tempfile.mkdtemp(prefix="ipin-grid-test-")
try:
    seed = bytes(range(32))
    addr = "ipin1" + "a" * 52

    # names / password case
    check("name case-insensitive", G.normalize_name("TuTu") == "tutu")
    check("name fullwidth normalized",
          G.normalize_name("ＴＵＴＵ") == "tutu")
    check("name like address refused",
          raises(lambda: G.normalize_name(addr)))
    check("bad name refused", raises(lambda: G.normalize_name("a b!")))

    env = G.wrap_seed("TuTu", "Correct Horse", seed, addr, FAST)
    check("envelope name normalized", env["name"] == "tutu")
    check("kdf labelled scrypt", env["kdf"] == "scrypt")
    check("unwrap right password", G.unwrap_seed(env, "Correct Horse") == seed)
    check("password case-sensitive",
          raises(lambda: G.unwrap_seed(env, "correct horse")))
    check("wrong password refused",
          raises(lambda: G.unwrap_seed(env, "nope")))
    tampered = dict(env, name="other")
    check("envelope transplant refused (AAD)",
          raises(lambda: G.unwrap_seed(tampered, "Correct Horse")))
    env2 = G.change_password(env, "Correct Horse", "NewPass1", FAST)
    check("change password keeps identity",
          env2["fingerprint"] == env["fingerprint"]
          and G.unwrap_seed(env2, "NewPass1") == seed)
    check("old password dead after change",
          raises(lambda: G.unwrap_seed(env2, "Correct Horse")))

    # backup: versions, incremental, restore, tamper, rollback
    store = G.BackupStore(os.path.join(tmp, "bk"), seed, chunk_size=8)
    v1, n1 = store.put({"a.txt": b"hello world hello", "b.txt": b"12345678"},
                       now=NOW)
    v2, n2 = store.put({"a.txt": b"hello world HELLO", "b.txt": b"12345678"},
                       now=NOW + 10)
    check("versions increase", (v1, v2) == (1, 2))
    check("incremental: unchanged chunks reused", n2 < n1, (n1, n2))
    check("restore head", store.restore()["a.txt"] == b"hello world HELLO")
    check("restore old version",
          store.restore(version=1)["a.txt"] == b"hello world hello")
    check("ciphertext on disk, no plaintext",
          b"hello" not in open(os.path.join(
              tmp, "bk", "manifests", "00000002.enc"), "rb").read())
    head_hash = store._head()["hash"]
    check("rollback below known version refused",
          raises(lambda: store.restore(min_version=3)))
    check("head hash mismatch refused",
          raises(lambda: store.restore(known_head_hash="0" * 64)))
    check("known head accepted",
          store.restore(known_head_hash=head_hash)["b.txt"] == b"12345678")
    # tamper a chunk
    chunk = store._load_manifest(2)["files"]["b.txt"][0]["chunk"]
    cp = os.path.join(tmp, "bk", "chunks", chunk)
    raw = bytearray(open(cp, "rb").read()); raw[-1] ^= 1
    open(cp, "wb").write(bytes(raw))
    check("tampered chunk refused", raises(lambda: store.restore()))
    # wrong seed cannot read
    other = G.BackupStore(os.path.join(tmp, "bk"), bytes([9]) * 32,
                          chunk_size=8)
    check("wrong seed refused", raises(lambda: other.restore()))

    # sync three states
    store2 = G.BackupStore(os.path.join(tmp, "bk2"), seed, chunk_size=8)
    store2.put({"x": b"data"}, now=NOW)
    store2.mark_pending()
    check("status pending", store2.status()["state"] == "pending")
    check("sync to second backend",
          store2.sync_to(os.path.join(tmp, "bk2-copy")) == "backed_up")
    check("status backed_up", store2.status()["state"] == "backed_up")
    copy_store = G.BackupStore(os.path.join(tmp, "bk2-copy"), seed,
                               chunk_size=8)
    check("second backend restores", copy_store.restore()["x"] == b"data")

    # delayed deletion
    store2.request_delete(now=4000, delay=100)
    check("delete not due yet", store2.purge_if_due(now=4050) is False)
    check("data survives delay window", store2.restore()["x"] == b"data")
    check("cancel delete", store2.cancel_delete() is True)
    store2.request_delete(now=4000, delay=100)
    check("purge after delay", store2.purge_if_due(now=4200) is True)
    check("purged store empty", store2.versions() == [])

    # remote login state machine
    rl = G.RemoteLogin(max_failures=3, lockout=60, delay=86400,
                       session_ttl=90000)
    rl.register(env2, "NewPass1")
    check("name+address both refused",
          raises(lambda: rl.login("NewPass1", "dev1", now=100,
                                  name="tutu", address=addr)))
    check("neither refused",
          raises(lambda: rl.login("NewPass1", "dev1", now=100)))
    s = rl.login("NewPass1", "dev1", now=100, name="TUTU")
    check("login by name any case, read-only first",
          s["level"] == "read_only")
    check("self-approve refused",
          raises(lambda: rl.approve(s["token"], "dev1", now=200)))
    check("unknown approver refused",
          raises(lambda: rl.approve(s["token"], "old-phone", now=200)))
    rl.register_trusted_device(env2["fingerprint"], "old-phone")
    s = rl.approve(s["token"], "old-phone", now=200)
    check("existing device approval gives full", s["level"] == "full")
    s2 = rl.login("NewPass1", "dev2", now=100, address=addr)
    check("login by address", s2["level"] == "read_only")
    check("still read-only before 24h",
          rl.refresh(s2["token"], now=100 + 3600)["level"] == "read_only")
    check("full after 24h delay",
          rl.refresh(s2["token"], now=100 + 86400)["level"] == "full")
    rl.revoke(s2["token"])
    check("revoked session refused",
          raises(lambda: rl.refresh(s2["token"], now=100 + 86401)))
    for i in range(3):
        raises(lambda: rl.login("wrong", "dev3", now=500, name="tutu"))
    check("rate limit locks after failures",
          raises(lambda: rl.login("NewPass1", "dev3", now=510, name="tutu")))
    check("PAKE stub honestly not connected",
          raises(lambda: G.pake_login_transport()))

    # force wipe state machine (isolated dirs)
    local = os.path.join(tmp, "local"); backup = os.path.join(tmp, "backup")
    state = os.path.join(tmp, "state")
    os.makedirs(local); os.makedirs(backup)
    open(os.path.join(local, "seed"), "wb").write(seed)
    open(os.path.join(local, "store.enc"), "wb").write(b"ciphertext")
    open(os.path.join(backup, "keep.enc"), "wb").write(b"backup-ciphertext")
    events = []
    fw = G.ForceWipe(local, backup, state, delay=100,
                     notify=events.append)
    check("overlap dirs refused",
          raises(lambda: G.ForceWipe(local, local, state)))
    check("unconfirmed immediate wipe refused",
          raises(lambda: fw.owner_wipe(False)))
    fw.request_wipe(now=1000)
    check("wipe request notifies", "wipe_requested" in events)
    check("delayed wipe not due", fw.execute_if_due(now=1050) is False)
    check("local intact during delay",
          os.path.exists(os.path.join(local, "seed")))
    check("cancel wipe", fw.cancel_wipe() is True)
    check("cancelled wipe never runs", fw.execute_if_due(now=9999) is False)
    fw.request_wipe(now=1000)
    check("delayed wipe runs when due", fw.execute_if_due(now=1200) is True)
    check("local erased", not os.path.exists(os.path.join(local, "seed")))
    check("backup untouched",
          open(os.path.join(backup, "keep.enc"), "rb").read()
          == b"backup-ciphertext")
    open(os.path.join(local, "seed"), "wb").write(seed)
    check("owner wipe immediate", fw.owner_wipe(True)["wiped"] is True)
    check("owner wipe local only",
          not os.path.exists(os.path.join(local, "seed"))
          and os.path.exists(os.path.join(backup, "keep.enc")))

    # ---- adversarial regressions (audit 2026-12-27) ----
    check("chinese name supported", G.normalize_name("涂涂") == "涂涂")
    check("weak password refused",
          raises(lambda: G.wrap_seed("tutu", "12345678", seed, addr, FAST)))
    check("kdf params capped",
          raises(lambda: G.derive_key("x", b"0"*16, {"n": 2**30})))
    check("malformed envelope GridError",
          raises(lambda: G.unwrap_seed({"kind": "ipin-grid-seed-envelope"}, "x")))
    check("default ttl exceeds delay",
          G.RemoteLogin().session_ttl > G.RemoteLogin().delay)
    # signed head: rollback to old signed head refused
    st3 = G.BackupStore(os.path.join(tmp, "bk3"), seed, chunk_size=8)
    st3.put({"a": b"v1"}, now=NOW)
    old_head = open(os.path.join(tmp, "bk3", "head.json"), "rb").read()
    st3.put({"a": b"v2"}, now=NOW + 1)
    open(os.path.join(tmp, "bk3", "head.json"), "wb").write(old_head)
    check("head rollback refused", raises(lambda: st3.restore()))
    # unsigned head refused
    import json as _j
    h = _j.loads(old_head); h.pop("sig", None)
    open(os.path.join(tmp, "bk3", "head.json"), "wb").write(_j.dumps(h).encode())
    check("unsigned head refused", raises(lambda: st3.restore()))
    # sync corrupt destination chunk must not report backed_up falsely:
    st4 = G.BackupStore(os.path.join(tmp, "bk4"), seed, chunk_size=8)
    st4.put({"x": b"data1234"}, now=NOW)
    dst = os.path.join(tmp, "bk4-copy")
    check("sync ok", st4.sync_to(dst) == "backed_up")
    for fn in os.listdir(os.path.join(dst, "chunks")):
        open(os.path.join(dst, "chunks", fn), "wb").write(b"corrupt!")
    check("sync repairs/verifies corrupt copy",
          st4.sync_to(dst) == "backed_up"
          and G.BackupStore(dst, seed, chunk_size=8).restore()["x"] == b"data1234")
    check("traversal filename refused",
          raises(lambda: st4.put({"../evil": b"x"})))
    check("keep_versions validated",
          raises(lambda: G.BackupStore(os.path.join(tmp, "bk5"), seed, keep_versions=0)))
    # prune keeps chain verifiable via anchor
    st6 = G.BackupStore(os.path.join(tmp, "bk6"), seed, chunk_size=8,
                        keep_versions=2)
    for i in range(5):
        st6.put({"a": b"v%d" % i}, now=NOW + i)
    check("pruned chain restores", st6.restore()["a"] == b"v4")
    # address collision
    rl2 = G.RemoteLogin(); rl2.register(env2, "NewPass1")
    env_other = G.wrap_seed("other", "Stranger9x", bytes([7])*32, addr, FAST)
    check("address collision refused", raises(lambda: rl2.register(env_other, "Stranger9x")))
    # forcewipe state/backup overlap + broad local
    check("state/backup overlap refused",
          raises(lambda: G.ForceWipe(local, backup, backup)))
    check("broad local refused",
          raises(lambda: G.ForceWipe("/", backup, state)))
    # gateway/native truncated DPAPI: python gateway path
    sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                    "..", "gateway"))
    import ipin_gateway as GW
    trunc = b"IPINSEED-DPAPI1\x00" + b"X" * 16
    assert len(trunc) == 32
    check("gateway truncated DPAPI not plaintext",
          raises(lambda: GW._read_seed_bytes(trunc)))
    # short address format/check/aliases + envelope binding
    short = G.new_short_address()
    check("short address format",
          len(short) == 13 and short[5] == short[11] == "-"
          and G.is_short_address(short.lower().replace("-", "")))
    bad = short[:-1] + ("0" if short[-1] != "0" else "1")
    check("short check char catches typo",
          not G.is_short_address(bad))
    env_s = G.wrap_seed(short.lower(), "Correct Horse", seed, addr,
                        FAST, short_address=short)
    check("recover by short+password",
          G.recover_seed(env_s, short.lower(), "Correct Horse") == seed)
    check("recover wrong short refused",
          raises(lambda: G.recover_seed(env_s, G.new_short_address(),
                                        "Correct Horse")))
    rl3 = G.RemoteLogin(); rl3.register(env_s, "Correct Horse")
    check("login by short address",
          rl3.login("Correct Horse", "dev9", now=100,
                    address=short)["level"] == "read_only")
    check("password auth optional labelled",
          G.AUTH["password_required"] is False)
    # 10-day rolling retention
    st7 = G.BackupStore(os.path.join(tmp, "bk7"), seed, chunk_size=8)
    st7.put({"a": b"old"}, now=NOW)
    old_chunks = set(os.listdir(os.path.join(tmp, "bk7", "chunks")))
    st7.put({"a": b"new"}, now=NOW + 11 * 86400)
    check("backup older than 10 days expires",
          st7.versions() == [2]
          and st7.status(now=NOW + 11 * 86400)["retention_days"] == 10
          and st7.restore(now=NOW + 11 * 86400)["a"] == b"new")
    check("expired version chunks really deleted",
          not (old_chunks & set(os.listdir(
              os.path.join(tmp, "bk7", "chunks")))))
    check("sync with no backup is not false success",
          G.BackupStore(os.path.join(tmp, "bk8"), seed).sync_to(
              os.path.join(tmp, "bk8-copy")) == "failed")
    check("empty backup refused",
          raises(lambda: st7.put({})))
    # register collision must not mutate prior state
    rl4 = G.RemoteLogin(); rl4.register(env_s, "Correct Horse")
    env_clash = G.wrap_seed("clash", "Stranger8x", bytes([3]) * 32,
                            "ipin1" + "b" * 52, FAST,
                            short_address=short)
    check("short collision refused without mutation",
          raises(lambda: rl4.register(env_clash, "Stranger8x"))
          and "clash" not in rl4.by_name)

    # ---- audit 2026-12-27 tool+grid adversarial regressions ----
    check("weak KDF envelope refused (n=1024)",
          raises(lambda: G.derive_key("x", b"0" * 16,
                                      {"n": 1024, "r": 8, "p": 1})))
    check("short salt refused",
          raises(lambda: G.derive_key("x", b"0" * 8, FAST)))
    weak_env = dict(env, kdf_params={"n": 1024, "r": 8, "p": 1})
    check("weak-param envelope unwrap refused",
          raises(lambda: G.unwrap_seed(weak_env, "Correct Horse")))
    import base64 as _b64
    bad_b64 = dict(env, salt="!!!not-base64!!!")
    check("base64 validate (no silent skip)",
          raises(lambda: G.unwrap_seed(bad_b64, "Correct Horse")))
    short_salt = dict(env, salt=_b64.b64encode(b"12345678").decode())
    check("8-byte salt envelope refused",
          raises(lambda: G.unwrap_seed(short_salt, "Correct Horse")))
    check("password containing name refused",
          raises(lambda: G.wrap_seed("tutu", "TutuPass99", seed, addr, FAST)))
    check("sequential password refused",
          raises(lambda: G.check_password_strength("Abcdefgh1")))
    # RemoteLogin: device rotation does not reset rate limit;
    # unknown vs wrong password indistinguishable
    rl5 = G.RemoteLogin(max_failures=3, lockout=600)
    rl5.register(env2, "NewPass1")
    msgs = set()
    for i in range(3):
        try:
            rl5.login("wrong", "rot-%d" % i, now=1000, name="tutu")
        except Exception as e:
            msgs.add(str(e))
    check("device rotation still locks account",
          raises(lambda: rl5.login("NewPass1", "brand-new-device",
                                   now=1010, name="tutu")))
    try:
        rl5.login("whatever1", "d", now=2000, name="nosuchuser")
    except Exception as e:
        msgs.add(str(e))
    check("no account enumeration in error", msgs == {"invalid credentials"}, msgs)
    # session copy tamper does not escalate stored session
    rl6 = G.RemoteLogin(); rl6.register(env2, "NewPass1")
    sess = rl6.login("NewPass1", "devx", now=100, name="tutu")
    sess["level"] = "full"; sess["revoked"] = False
    check("returned session tamper ineffective",
          rl6.refresh(sess["token"], now=200)["level"] == "read_only")
    rl6.sessions[sess["token"]]["level"] = "admin"
    check("stored session tamper rejected",
          raises(lambda: rl6.refresh(sess["token"], now=200)))
    # backup: restore expired refused, status measured, sync deletes stale
    st8 = G.BackupStore(os.path.join(tmp, "bk9"), seed, chunk_size=8)
    st8.put({"a": b"v1data"}, now=NOW)
    check("restore after retention refused",
          raises(lambda: st8.restore(now=NOW + 11 * 86400)))
    check("status expired measured not backed_up",
          st8.status(now=NOW + 11 * 86400)["state"] == "expired")
    check("expire() really deletes head+chunks",
          st8.expire(now=NOW + 11 * 86400) == []
          and os.listdir(os.path.join(tmp, "bk9", "chunks")) == [])
    st9 = G.BackupStore(os.path.join(tmp, "bk10"), seed, chunk_size=8,
                        keep_versions=1)
    st9.put({"a": b"first-version"}, now=NOW)
    dst9 = os.path.join(tmp, "bk10-copy")
    check("sync v1", st9.sync_to(dst9) == "backed_up")
    st9.put({"a": b"second-version!"}, now=NOW + 1)
    check("sync deletes stale dest version/chunks",
          st9.sync_to(dst9) == "backed_up"
          and G.BackupStore(dst9, seed, chunk_size=8).versions() == [2]
          and set(os.listdir(os.path.join(dst9, "chunks"))) ==
          set(os.listdir(os.path.join(tmp, "bk10", "chunks"))))
    # corrupt reused chunk is rewritten, not reused
    st10 = G.BackupStore(os.path.join(tmp, "bk11"), seed, chunk_size=64)
    st10.put({"a": b"same-content"}, now=NOW)
    for fn in os.listdir(os.path.join(tmp, "bk11", "chunks")):
        open(os.path.join(tmp, "bk11", "chunks", fn), "wb").write(b"junk")
    st10.put({"a": b"same-content"}, now=NOW + 1)
    check("corrupt chunk not reused on next put",
          st10.restore(now=NOW + 2)["a"] == b"same-content")
    # status downgrades fake backed_up when chunk missing
    for fn in os.listdir(os.path.join(tmp, "bk11", "chunks")):
        os.remove(os.path.join(tmp, "bk11", "chunks", fn))
    check("status measured: missing chunk = failed",
          st10.status(now=NOW + 2)["state"] == "failed"
          and st10.status(now=NOW + 2)["measured"]["chunks_missing"] >= 1)
    # ForceWipe delay cannot be reset by repeated requests
    fw2 = G.ForceWipe(os.path.join(tmp, "fw2-local"),
                      os.path.join(tmp, "fw2-backup"),
                      os.path.join(tmp, "fw2-state"), delay=100)
    r1 = fw2.request_wipe(now=1000)
    r2 = fw2.request_wipe(now=1050)
    check("wipe delay not resettable", r2["wipe_after"] == r1["wipe_after"] == 1100)
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("grid tests: %d ok / %d fail (PARTIAL)" % (ok, fail))
sys.exit(1 if fail else 0)
