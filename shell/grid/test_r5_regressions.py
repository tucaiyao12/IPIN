#!/usr/bin/env python3
"""R5 audit regressions (A grid, 2026-12-27).

A-H4 BackupStore locking: expire() must not delete chunks while
a put() is still writing them (RLock on every entry point).
A-H1 offsite put ownership proof (short-address squatting).
A-H2 recover sanitises old local config (perm=3 / old public pool).
A-H3 registry registration requires proof of ownership.
Isolation only: tmp dirs, synthetic identities.
Run: python3 shell/grid/test_r5_regressions.py
"""
import json
import os
import shutil
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(HERE, "..", "tool"))
os.environ["IPIN_COLLECT_URL"] = "off"
import ipin_grid as G
import ipin_offsite as O
import ipin_tool as T

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name,
          "" if cond else str(detail)[:300])
    return cond


tmp = tempfile.mkdtemp(prefix="ipin-r5a-")
try:
    # ---------------- A-H4: BackupStore lock -------------------
    seed = bytes([7]) * 32
    root = os.path.join(tmp, "a4")
    store = G.BackupStore(root, seed)
    day = 86400
    base = int(time.time())
    store.put({"keep.txt": b"K" * 5000}, now=base - 2)
    orig_wp = G._write_private
    gate = {"armed": True, "mid": threading.Event()}

    def slow_write(path, data):
        orig_wp(path, data)
        norm = str(path).replace("\\", "/")
        if gate["armed"] and "/chunks/" in norm:
            gate["armed"] = False
            gate["mid"].set()
            time.sleep(0.6)  # put is holding the lock here

    G._write_private = slow_write
    out = {}

    def do_put():
        try:
            out["put"] = store.put({"new.txt": b"N" * 9000},
                                   now=base)
        except Exception as e:  # noqa: BLE001
            out["put_err"] = repr(e)

    def do_expire():
        gate["mid"].wait(5)
        try:
            out["expire"] = store.expire(now=base + 10 * day)
        except Exception as e:  # noqa: BLE001
            out["expire_err"] = repr(e)

    t_put = threading.Thread(target=do_put)
    t_exp = threading.Thread(target=do_expire)
    t_put.start()
    t_exp.start()
    t_put.join(20)
    t_exp.join(20)
    G._write_private = orig_wp
    check("A-H4 concurrent put+expire both returned without error",
          "put" in out and "expire" in out, out)
    try:
        restored = store.restore()
        ok_restore = (restored.get("new.txt") == b"N" * 9000)
    except Exception as e:  # noqa: BLE001
        ok_restore = False
        restored = repr(e)
    check("A-H4 backup intact after concurrent expire (chunk not "
          "deleted mid-write)", ok_restore, restored)

    # ---------------- A-H2: recover sanitises old config --------
    rooth = os.path.join(tmp, "a2")
    os.makedirs(rooth)
    T.safe_init(T.app_dir(rooth), "a2-node")
    T.D.write_private(os.path.join(rooth, ".ipin-install"), b"install\n")
    code = T.D.owner_code(T._seed(rooth))
    setup = T.do_grid(rooth, "setup", "", "Correct Horse", code=code)
    short = setup["short_address"]
    envelope = json.load(open(T.grid_envelope_path(rooth)))
    T.do_wipe(rooth, code, "WIPE")
    # previous identity's leftovers: dangerous policy + public pool
    old_cfg = json.loads(json.dumps(T.DEFAULT_CFG))
    old_cfg.update(perm=3, public=True, hq="http://old-hq",
                   cap_levels={"status": 3})
    T.save_cfg(rooth, old_cfg)
    open(os.path.join(rooth, "public.db"), "wb").write(b"old-pool")
    open(os.path.join(rooth, "public.db.caps.key"), "wb").write(b"old-key")
    rec = T.do_grid(rooth, "recover", password="Correct Horse",
                    address=short, envelope=envelope)
    ncfg = T.load_cfg(rooth)
    check("A-H2 recovered identity resets config (perm=2, public off, "
          "old hq/cap_levels gone)",
          rec.get("recovered") is True and ncfg["perm"] == 2
          and ncfg["public"] is False and ncfg["hq"] == ""
          and ncfg["cap_levels"] == {}, ncfg)
    check("A-H2 old public pool files removed on recover",
          not os.path.exists(os.path.join(rooth, "public.db"))
          and not os.path.exists(
              os.path.join(rooth, "public.db.caps.key")))

    # ---------------- A-H3: register needs ownership proof ------
    FAST = {"n": 131072, "r": 8, "p": 1}
    seed_v = bytes([11]) * 32
    addr_v = "ipin1" + "e" * 52
    short_v = G.new_short_address()
    env_v = G.wrap_seed("tutu", "Correct Horse", seed_v, addr_v,
                        FAST, short_address=short_v)

    def raises_grid(fn):
        try:
            fn()
            return False
        except G.GridError:
            return True

    rl = G.RemoteLogin()
    check("A-H3 register without password proof refused",
          raises_grid(lambda: rl.register(env_v))
          and not rl.by_name)
    # forged envelope: victim's fingerprint/address, corrupted blob
    raw = G._ub64(env_v["blob"])
    fake = dict(env_v)
    fake["blob"] = G._b64(bytes([raw[0] ^ 1]) + raw[1:])
    check("A-H3 forged envelope (victim fingerprint) refused, "
          "no session touched",
          raises_grid(lambda: rl.register(fake))
          and raises_grid(lambda: rl.register(fake, "Correct Horse"))
          and not rl.by_name and not rl.by_address)
    # attacker's own envelope (own seed) claiming the victim's
    # fingerprint: unwrap yields a seed whose fingerprint differs
    env_a = G.wrap_seed("tutu", "Correct Horse", bytes([12]) * 32,
                        addr_v, FAST, short_address=short_v)
    env_a_claim = dict(env_a)
    env_a_claim["fingerprint"] = env_v["fingerprint"]
    check("A-H3 envelope carrying a foreign fingerprint refused",
          raises_grid(lambda: rl.register(env_a_claim,
                                          "Correct Horse")))
    # legitimate registration: password opens the envelope and the
    # fingerprint equals identity_fingerprint(seed)
    check("A-H3 legit register with password accepted",
          rl.register(env_v, "Correct Horse") == "tutu"
          and rl.by_name.get("tutu", {}).get("fingerprint")
          == env_v["fingerprint"])

    # ---------------- A-H1: offsite put ownership proof ---------
    seed_o = bytes(range(32, 64))
    short_o = G.new_short_address()
    long_o = O._long_id_of(seed_o)
    env_o = G.wrap_seed(short_o.lower(), "Correct Horse9", seed_o,
                        long_o, FAST, short_address=short_o)
    bk_o = G.BackupStore(os.path.join(tmp, "a1bk"), seed_o,
                         chunk_size=16)
    bk_o.put({"note.txt": b"offsite payload alpha"},
             now=int(time.time()))
    off = O.MemoryOffsiteBackend()
    up = O.upload_backup(off, short_o, env_o, bk_o, seed_o)
    check("A-H1 legit upload with owner proof accepted",
          up["state"] == "backed_up_offsite", up)
    bundle, meta = off.get(short_o)
    check("A-H1 bundle record carries long_id+owner_sig",
          json.loads(bundle["record.json"].decode()).get("long_id")
          == long_o
          and len(json.loads(bundle["record.json"].decode()).get(
              "owner_sig", "")) == 128)
    # another identity cannot take over the bound short address
    seed_a = bytes([13]) * 32
    long_a = O._long_id_of(seed_a)
    env_atk = G.wrap_seed(short_o.lower(), "Correct Horse9", seed_a,
                          long_a, FAST, short_address=short_o)
    bk_a = G.BackupStore(os.path.join(tmp, "a1bka"), seed_a,
                         chunk_size=16)
    bk_a.put({"evil.txt": b"evil"}, now=int(time.time()))
    check("A-H1 other identity cannot take over bound short address",
          raises_grid(lambda: O.upload_backup(
              off, short_o, env_atk, bk_a, seed_a)))
    # forged record: keep victim's owner_sig, change the signed
    # body (bump version + head) -> signature check must refuse
    rec = json.loads(bundle["record.json"].decode())
    forged = dict(rec)
    forged["version"] = rec["version"] + 5
    forged["head_hash"] = "a" * 64
    fb = dict(bundle)
    fb["record.json"] = json.dumps(
        forged, sort_keys=True, separators=(",", ":")).encode()
    fmeta = {k: forged[k] for k in forged
             if k not in ("sig", "owner_sig")}
    check("A-H1 forged record (owner_sig kept, body changed) refused",
          raises_grid(lambda: off.put(short_o, fb, fmeta)))
    # no owner signature at all -> refused
    nosig = {k: v for k, v in rec.items() if k != "owner_sig"}
    nb = dict(bundle)
    nb["record.json"] = json.dumps(
        nosig, sort_keys=True, separators=(",", ":")).encode()
    check("A-H1 put without owner signature refused",
          raises_grid(lambda: off.put(short_o, nb, dict(meta))))
    # meta != signed record -> refused
    mbad = dict(meta)
    mbad["head_hash"] = "b" * 64
    check("A-H1 meta diverging from signed record refused",
          raises_grid(lambda: off.put(short_o, bundle, mbad)))
    # the original bundle is still intact after all refused puts
    check("A-H1 legit bundle unchanged after refused puts",
          off.get(short_o)[1]["head_hash"] == meta["head_hash"])

finally:
    shutil.rmtree(tmp, ignore_errors=True)

print("r5 grid tests: %d ok / %d fail" % (
    sum(1 for _n, c in CHECKS if c),
    sum(1 for _n, c in CHECKS if not c)))
sys.exit(0 if all(c for _n, c in CHECKS) else 1)
