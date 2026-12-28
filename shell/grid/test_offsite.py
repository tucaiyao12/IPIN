#!/usr/bin/env python3
"""IPIN Grid offsite 10-day backup recovery tests (PARTIAL).

Isolated temp dirs only; no production, no real seed, no deploy.
Covers: upload -> wipe local -> short+password recover, version
selection, 10-day expiry real deletion (file backend), tamper /
rollback / fork / collision refusal, password lockout, backend
sees no plaintext/seed/password, memory-backend abstraction.
Run: python3 shell/grid/test_offsite.py"""
import copy
import hashlib
import os
import shutil
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ipin_grid as G
import ipin_offsite as O

NOW = int(time.time())
DAY = 86400
PW = "Correct Horse9"
ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name, extra if not cond else "")
    ok, fail = ok + bool(cond), fail + (not cond)


def raises(fn):
    try:
        fn()
        return False
    except Exception:
        return True


tmp = tempfile.mkdtemp(prefix="ipin-offsite-test-")
try:
    seed = bytes(range(32))
    short = G.new_short_address()
    # R5 A-H1: the envelope address must be the seed's real Ed25519
    # long identity (upload carries an ownership proof signed by it)
    LONG_ID = O._long_id_of(seed)
    env = G.wrap_seed(short.lower(), PW, seed, LONG_ID,
                      short_address=short)
    local = os.path.join(tmp, "local-backup")
    store = G.BackupStore(local, seed, chunk_size=16)
    store.put({"note.txt": b"hello-offsite-v1-marker",
               "data.bin": bytes(range(64))}, now=NOW)
    backend = O.FileOffsiteBackend(os.path.join(tmp, "hq-files"))
    up1 = O.upload_backup(backend, short, env, store, seed, now=NOW)
    check("upload v1 backed_up_offsite",
          up1["state"] == "backed_up_offsite" and up1["version"] == 1
          and up1["retention_days"] == 10, str(up1))
    # backend holds ciphertext only: no plaintext/seed/password
    blob = b""
    for dp, _dn, fns in os.walk(os.path.join(tmp, "hq-files")):
        for fn in fns:
            blob += open(os.path.join(dp, fn), "rb").read()
    check("backend sees no plaintext marker",
          b"hello-offsite-v1-marker" not in blob)
    check("backend sees no seed/password",
          seed not in blob and PW.encode() not in blob)

    store.put({"note.txt": b"hello-offsite-v2-marker!!",
               "data.bin": bytes(range(64))}, now=NOW + DAY)
    up2 = O.upload_backup(backend, short, env, store, seed,
                          now=NOW + DAY)
    check("upload v2", up2["version"] == 2
          and up2["versions"] == [1, 2], str(up2))

    # ---- wipe local simulation: envelope + local backup gone
    shutil.rmtree(local)
    check("local backup wiped", not os.path.exists(local))
    lv = O.list_versions(backend, short, PW, now=NOW + DAY)
    check("list versions password-gated",
          [v["version"] for v in lv["versions"]] == [1, 2], str(lv))
    rec = O.recover_backup(backend, short, PW,
                           os.path.join(tmp, "recovered"),
                           now=NOW + DAY)
    check("recover head after wipe: seed identical",
          rec["seed"] == seed)
    check("recover head data consistent v2",
          rec["files"]["note.txt"] == b"hello-offsite-v2-marker!!"
          and rec["files"]["data.bin"] == bytes(range(64)))
    rec1 = O.recover_backup(backend, short, PW,
                            os.path.join(tmp, "recovered-v1"),
                            version=1, now=NOW + DAY)
    check("version selection v1",
          rec1["files"]["note.txt"] == b"hello-offsite-v1-marker")
    check("recover dest non-empty refused",
          raises(lambda: O.recover_backup(
              backend, short, PW, os.path.join(tmp, "recovered"),
              now=NOW + DAY)))
    check("unknown version refused",
          raises(lambda: O.recover_backup(
              backend, short, PW, os.path.join(tmp, "r-x"),
              version=99, now=NOW + DAY)))
    check("unknown short refused",
          raises(lambda: O.recover_backup(
              backend, G.new_short_address(), PW,
              os.path.join(tmp, "r-y"), now=NOW + DAY)))
    bad = short[:-1] + ("0" if short[-1] != "0" else "1")
    check("short typo check char refused",
          raises(lambda: O.recover_backup(
              backend, bad, PW, os.path.join(tmp, "r-z"),
              now=NOW + DAY)))

    # ---- collision / downgrade / fork at honest backend
    seed2 = bytes(range(32, 64))
    env2 = G.wrap_seed(short.lower(), PW, seed2, "",
                       short_address=short)
    store2 = G.BackupStore(os.path.join(tmp, "other"), seed2)
    store2.put({"x": b"other"}, now=NOW)
    check("same short other identity upload refused",
          raises(lambda: O.upload_backup(backend, short, env2,
                                         store2, seed2, now=NOW)))
    bundle_v2, meta_v2 = backend.get(short)

    # ---- tamper matrix (memory backend copies)
    def fresh_mem():
        b = O.MemoryOffsiteBackend()
        b.put(short, copy.deepcopy(bundle_v2),
              copy.deepcopy(meta_v2))
        return b

    def tamper_case(name, mutate):
        b = fresh_mem()
        bundle, meta = b._store[G.normalize_short_address(short)][:2]
        mutate(bundle, meta)
        dest = os.path.join(tmp, "tamper-" + name)
        check("tamper refused: " + name,
              raises(lambda: O.recover_backup(
                  b, short, PW, dest, now=NOW + DAY))
              and not os.path.exists(dest))

    def flip(bundle, rel):
        data = bytearray(bundle[rel])
        data[len(data) // 2] ^= 1
        bundle[rel] = bytes(data)

    chunk_rel = [r for r in bundle_v2 if r.startswith("backup/chunks/")][0]
    tamper_case("chunk", lambda b, m: flip(b, chunk_rel))
    tamper_case("manifest",
                lambda b, m: flip(b, "backup/manifests/00000002.enc"))
    tamper_case("head", lambda b, m: flip(b, "backup/head.json"))
    tamper_case("envelope", lambda b, m: flip(b, "envelope.json"))
    tamper_case("record", lambda b, m: flip(b, "record.json"))
    tamper_case("meta-version",
                lambda b, m: m.__setitem__("version", 99))
    tamper_case("extra-manifest",
                lambda b, m: b.__setitem__(
                    "backup/manifests/00000003.enc",
                    b["backup/manifests/00000002.enc"]))
    tamper_case("missing-chunk", lambda b, m: b.pop(chunk_rel))

    # ---- rollback: snapshot v1, then v2; malicious backend
    # replays v1 bundle bypassing put() monotonicity
    mem = O.MemoryOffsiteBackend()
    s3 = G.BackupStore(os.path.join(tmp, "rb"), seed, chunk_size=16)
    s3.put({"f": b"version-one"}, now=NOW)
    O.upload_backup(mem, short, env, s3, seed, now=NOW)
    snap = copy.deepcopy(
        mem._store[G.normalize_short_address(short)])
    s3.put({"f": b"version-two"}, now=NOW + DAY)
    up_rb = O.upload_backup(mem, short, env, s3, seed, now=NOW + DAY)
    check("downgrade put refused by honest backend",
          raises(lambda: mem.put(short, snap[0], snap[1])))
    mem._store[G.normalize_short_address(short)] = snap  # malicious HQ
    check("rollback refused with known head anchor",
          raises(lambda: O.recover_backup(
              mem, short, PW, os.path.join(tmp, "rb-a"),
              now=NOW + DAY, known_head_hash=up_rb["head_hash"])))
    check("rollback refused with min_version anchor",
          raises(lambda: O.recover_backup(
              mem, short, PW, os.path.join(tmp, "rb-b"),
              now=NOW + DAY, min_version=2)))
    rec_rb = O.recover_backup(mem, short, PW,
                              os.path.join(tmp, "rb-c"), now=NOW + DAY)
    check("RESIDUAL paired rollback w/o anchor undetectable "
          "(documented, not claimed solved)",
          rec_rb["files"]["f"] == b"version-one")

    # ---- envelope epoch: password change must not roll back
    env_new = G.change_password(env, PW, "New Horse9x")
    mem2 = O.MemoryOffsiteBackend()
    O.upload_backup(mem2, short, env, s3, seed, env_epoch=1,
                    now=NOW + DAY)
    O.upload_backup(mem2, short, env_new, s3, seed, env_epoch=2,
                    now=NOW + DAY)
    check("old envelope epoch put refused",
          raises(lambda: O.upload_backup(mem2, short, env, s3, seed,
                                         env_epoch=1, now=NOW + DAY)))
    check("recover with new password after epoch bump",
          O.recover_backup(mem2, short, "New Horse9x",
                           os.path.join(tmp, "epoch-ok"),
                           now=NOW + DAY)["seed"] == seed)
    check("old password dead after epoch bump",
          raises(lambda: O.recover_backup(
              mem2, short, PW, os.path.join(tmp, "epoch-old"),
              now=NOW + DAY)))

    # ---- wrong-password lockout (persisted in file backend)
    for i in range(O.MAX_FAILURES):
        raises(lambda: O.recover_backup(
            backend, short, "Wrong Horse9",
            os.path.join(tmp, "lock-%d" % i), now=NOW + DAY))
    check("correct password locked after %d failures"
          % O.MAX_FAILURES,
          raises(lambda: O.recover_backup(
              backend, short, PW, os.path.join(tmp, "lock-ok"),
              now=NOW + DAY + 1)))
    check("lockout expires, correct password recovers",
          O.recover_backup(backend, short, PW,
                           os.path.join(tmp, "lock-after"),
                           now=NOW + DAY + O.LOCKOUT_SEC + 1)
          ["seed"] == seed)

    # ---- 10-day expiry: real deletion, per version then whole
    # v1 created NOW (expires NOW+10d), v2 NOW+1d (expires +11d)
    rep = backend.expire(now=NOW + 10 * DAY + 1)
    check("expire prunes v1 only",
          rep["pruned_versions"].get(short) == [1]
          and rep["deleted_shorts"] == [], str(rep))
    short_dir = os.path.join(tmp, "hq-files",
                             G.normalize_short_address(short))
    check("v1 manifest really deleted",
          not os.path.exists(os.path.join(
              short_dir, "bundle", "backup", "manifests",
              "00000001.enc")))
    v1_chunks = set(meta_v2["versions"][0]["chunks"])
    v2_chunks = set(meta_v2["versions"][1]["chunks"])
    gone_chunks = v1_chunks - v2_chunks
    check("v1-only chunks really deleted",
          gone_chunks and all(
              not os.path.exists(os.path.join(
                  short_dir, "bundle", "backup", "chunks", c))
              for c in gone_chunks))
    check("v2 still recoverable after v1 expiry",
          O.recover_backup(backend, short, PW,
                           os.path.join(tmp, "after-prune"),
                           now=NOW + 10 * DAY + 1)
          ["files"]["note.txt"] == b"hello-offsite-v2-marker!!")
    check("expired v1 selection refused",
          raises(lambda: O.recover_backup(
              backend, short, PW, os.path.join(tmp, "exp-v1"),
              version=1, now=NOW + 10 * DAY + 1)))
    rep2 = backend.expire(now=NOW + 11 * DAY + 1)
    check("head expiry deletes whole bundle incl envelope",
          rep2["deleted_shorts"] == [short]
          and not os.path.exists(short_dir), str(rep2))
    check("recover after expiry refused (really gone)",
          raises(lambda: O.recover_backup(
              backend, short, PW, os.path.join(tmp, "exp-all"),
              now=NOW + 11 * DAY + 1)))
    check("status after expiry present=false",
          backend.status(short, now=NOW + 11 * DAY + 1)["present"]
          is False)

    # ---- file backend symlink refusal
    link_root = os.path.join(tmp, "link-root")
    os.makedirs(link_root)
    victim = os.path.join(tmp, "victim")
    os.makedirs(victim)
    os.symlink(victim, os.path.join(
        link_root, G.normalize_short_address(short)))
    lb = O.FileOffsiteBackend(link_root)
    check("symlinked short dir refused, victim untouched",
          raises(lambda: lb.get(short))
          and os.listdir(victim) == [])

    # ---- memory backend full flow (interface abstraction)
    mem3 = O.MemoryOffsiteBackend()
    O.upload_backup(mem3, short, env, s3, seed, now=NOW + DAY)
    check("memory backend recover consistent",
          O.recover_backup(mem3, short, PW,
                           os.path.join(tmp, "mem-ok"),
                           now=NOW + DAY)["files"]["f"]
          == b"version-two")
finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("offsite tests: %d/%d" % (ok, ok + fail))
sys.exit(1 if fail else 0)
