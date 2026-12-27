#!/usr/bin/env python3
"""Schema-v2 + store.enc tests (2026-12-26, PARTIAL).

Isolated temp dirs only. Builds the Linux HQ shell from source to
prove the Python store.enc reader interoperates with the C sealed
format (same XChaCha20-Poly1305 + seed key derivation), then
covers: midlayer sync/fetch from store.enc with owner seed,
explicit errors without/with wrong seed (ciphertext never parsed
as text, catalog untouched), v1->v2 DB migration, tool public
add from store.enc (seed decrypt + live HQ frame query + explicit
no-seed error), and over-limit inputs raising instead of silently
dropping/truncating.
"""
import json
import os
import shutil
import socket
import sqlite3
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
sys.path.insert(0, HERE)
sys.path.insert(0, os.path.join(ROOT, "shell", "tool"))
import ipin_midlayer as M  # noqa: E402
import ipin_tool as T  # noqa: E402

checks = []


def check(name, cond, detail=""):
    checks.append((name, bool(cond)))
    print("%s %s %s" % ("OK  " if cond else "FAIL", name, detail),
          flush=True)
    return bool(cond)


def raises(fn, kinds=(ValueError, SystemExit)):
    try:
        fn()
    except kinds as e:
        return str(e)
    return ""


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


def build_hq(tmp):
    bin_ = os.path.join(tmp, "ipin")
    core = ["ipin_core", "ipin_proto", "ipin_keys", "ipin_store",
            "ipin_index", "ipin_cap", "ipin_join", "fe", "ge", "sc",
            "sha512", "verify", "sign", "keypair", "add_scalar",
            "key_exchange"]
    srcs = [os.path.join(ROOT, "shell/linux/ipin.c")] + \
        [os.path.join(ROOT, "core/%s.c" % c) for c in core] + \
        [os.path.join(ROOT, "shell/common/ipin_classify.c"),
         os.path.join(ROOT, "shell/common/ipin_backup.c")]
    r = subprocess.run(["gcc", "-O2", "-w", "-pthread", "-o", bin_]
                       + srcs, capture_output=True, text=True)
    check("build linux HQ shell", r.returncode == 0, r.stderr[-200:])
    return bin_ if r.returncode == 0 else None


def main():
    tmp = tempfile.mkdtemp(prefix="ipin-midenc-")
    try:
        return run(tmp)
    finally:
        shutil.rmtree(tmp, ignore_errors=True)


def run(tmp):
    bin_ = build_hq(tmp)
    if not bin_:
        print("RESULT build failed")
        return 1
    home = os.path.join(tmp, "hq")
    env = dict(os.environ, IPIN_HOME=home)
    out = subprocess.run([bin_, "init", "enc-hq"], env=env,
                         capture_output=True, text=True).stdout
    hq_id = [l.split()[1] for l in out.splitlines()
             if l.startswith("id:")][0]
    seed = open(os.path.join(home, "seed"), "rb").read()
    check("owner id derived from seed matches C identity",
          M._owner_id_from_seed(seed) == hq_id)
    store_txt = os.path.join(home, "store.txt")
    with open(store_txt, "w", encoding="utf-8") as f:
        f.write("N\tenc-hq\t%s\t127.0.0.1\tstore,report\t123\n" % hq_id)
        f.write("E\t%s\tenc note\tsecret enc body study math exam\n"
                % hq_id)
        f.write("E\t%s\tsecond note\thealth sleep heart doctor\n"
                % hq_id)
    r = subprocess.run([bin_, "store-migrate"], env=env,
                       capture_output=True, text=True)
    enc = os.path.join(home, "store.enc")
    check("C store-migrate seals store.enc",
          r.returncode == 0 and os.path.isfile(enc)
          and not os.path.exists(store_txt), r.stdout.strip())
    check("store.enc has no plaintext body",
          b"secret enc body" not in open(enc, "rb").read())

    # Python reader interoperates with the C sealed format
    nodes, entries = M.read_store(enc, seed=seed)
    check("python decrypts C store.enc",
          len(nodes) == 1 and len(entries) == 2
          and entries[0]["title"] == "enc note")
    err = raises(lambda: M.read_store(enc))
    check("no seed: explicit error, ciphertext not parsed",
          "sealed store.enc" in err and "owner seed" in err, err[:80])
    err = raises(lambda: M.read_store(enc, seed=b"\x01" * 32))
    check("wrong seed: explicit decrypt failure",
          "decrypt failed" in err, err[:80])
    tampered = os.path.join(tmp, "tampered.enc")
    raw = bytearray(open(enc, "rb").read())
    raw[-20] ^= 1
    open(tampered, "wb").write(bytes(raw))
    err = raises(lambda: M.read_store(tampered, seed=seed))
    check("tampered store.enc: explicit failure",
          "decrypt failed" in err, err[:80])
    fake = os.path.join(tmp, "fake.txt")
    shutil.copy(enc, fake)
    err = raises(lambda: M.read_store(fake))
    check("ciphertext named .txt still not parsed as text",
          "sealed store.enc" in err, err[:80])

    # Midlayer sync/fetch from store.enc
    mid = M.MidLayer(os.path.join(tmp, "mid.db"))
    err = raises(lambda: mid.sync_store(enc))
    check("midlayer sync enc without seed: explicit error",
          "sealed store.enc" in err and mid.stats(level=2)["entries"] == 0,
          err[:80])
    delta = mid.sync_store(enc, seed=seed, default_level=2)
    check("midlayer sync enc with owner seed",
          delta["source_encrypted"] and delta["catalog_entries"] == 2,
          str(delta))
    hits = mid.query("study math", level=2)["hits"]
    check("query hits enc-synced labels", bool(hits))
    eid = M.entry_id(hq_id, "enc note")
    got = mid.fetch(eid, level=2, seed=seed)
    check("fetch original from store.enc with seed",
          got["text"].startswith("secret enc body")
          and got["source_encrypted"])
    err = raises(lambda: mid.fetch(eid, level=2))
    check("fetch enc without seed: explicit error",
          "sealed store.enc" in err, err[:80])

    # Tool: public add from store.enc (seed decrypt path)
    root = os.path.join(tmp, "tool")
    os.makedirs(os.path.join(root, "app"))
    with open(os.path.join(root, "app", "seed"), "wb") as f:
        f.write(seed)
    with open(os.path.join(root, "app", "state.json"), "w") as f:
        json.dump({"id": hq_id, "name": "enc-hq"}, f)
    code = T.D.owner_code(seed)
    check("find_private_store prefers store.enc over store.txt",
          T.find_private_store(home) == os.path.abspath(enc))
    out = T.do_public(root, "add", title="enc note", store=enc,
                      code=code)
    check("tool public add from store.enc via owner seed",
          out["copied"] == 1
          and "decrypted" in (out["private_store_kind"] or ""),
          str(out["private_store_kind"]))
    check("public copy has the entry",
          "enc note" in T.load_public(root)["titles"])
    out = T.do_public(root, "caps-on", store=enc, code=code)
    check("tool caps-on from store.enc via owner seed",
          out["copied"] >= 1, str(out["copied"]))

    # Tool: no seed + no HQ -> explicit error, nothing copied
    root2 = os.path.join(tmp, "tool2")
    os.makedirs(os.path.join(root2, "app"))
    with open(os.path.join(root2, "app", "seed"), "wb") as f:
        f.write(b"\x02" * 32)  # deployed, but not the store owner
    code2 = T.D.owner_code(b"\x02" * 32)
    err = raises(lambda: T.do_public(
        root2, "add", title="enc note", store=enc, code=code2))
    check("tool public add enc wrong seed: explicit, nothing copied",
          "decrypt failed" in err
          and T.load_public(root2)["entries"] == 0, err[:100])
    root3 = os.path.join(tmp, "tool3")
    os.makedirs(os.path.join(root3, "app"))
    err = raises(lambda: T._read_private_store(root3, enc,
                                               title="enc note"))
    check("tool enc no seed no HQ: explicit options error",
          "--hq" in err and "--seed-file" in err, err[:100])
    err = raises(lambda: T.find_private_store(
        root3, explicit=os.path.join(tmp, "nope", "store.enc")))
    check("explicit missing store: explicit error, no fallback",
          "refusing to fall" in err, err[:80])

    # Tool: public add from sealed store via live HQ frame query
    port = free_port()
    hq = subprocess.Popen([bin_, "hq", str(port), "--role", "mid"],
                          env=env, stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    try:
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), 0.3).close()
                break
            except OSError:
                time.sleep(0.1)
        root4 = os.path.join(tmp, "tool4")
        os.makedirs(os.path.join(root4, "app"))
        with open(os.path.join(root4, "app", "seed"), "wb") as f:
            f.write(seed)
        with open(os.path.join(root4, "app", "state.json"), "w") as f:
            json.dump({"id": hq_id, "name": "enc-hq"}, f)
        err = raises(lambda: T.do_public(
            root4, "add", title="second note", store=enc, code=code,
            hq="127.0.0.1:%d" % port))
        check("frame path without node-id: explicit attribution error",
              "--node-id" in err, err[:80])
        out = T.do_public(root4, "add", title="second note",
                          node_id=hq_id, store=enc, code=code,
                          hq="127.0.0.1:%d" % port)
        check("tool public add from store.enc via HQ frame query",
              out["copied"] == 1
              and "frame" in (out["private_store_kind"] or ""),
              str(out["private_store_kind"]))
    finally:
        hq.terminate()
        try:
            hq.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            hq.kill()

    # v1 -> v2 migration
    v1 = os.path.join(tmp, "v1.db")
    con = sqlite3.connect(v1)
    con.executescript("""
    CREATE TABLE meta(k TEXT PRIMARY KEY, v TEXT);
    CREATE TABLE catalog(eid TEXT PRIMARY KEY, node_id TEXT,
      node_name TEXT, owner TEXT, category TEXT, min_level INTEGER,
      content_hash TEXT, updated_at INTEGER, vec_norm2 REAL);
    CREATE TABLE entry_tags(eid TEXT, tag TEXT, kind TEXT,
      weight REAL, PRIMARY KEY(eid, tag));
    CREATE TABLE tag_edges(a TEXT, b TEXT, weight INTEGER,
      PRIMARY KEY(a, b));
    CREATE TABLE vectors(eid TEXT, term TEXT, tf REAL,
      PRIMARY KEY(eid, term));
    CREATE TABLE term_df(term TEXT PRIMARY KEY, df INTEGER);
    CREATE INDEX idx_tags_tag ON entry_tags(tag);
    CREATE INDEX idx_vec_term ON vectors(term);
    CREATE VIRTUAL TABLE catalog_fts USING fts5(
      eid UNINDEXED, label_text, tokenize='unicode61');
    """)
    eid1 = M.entry_id("node-x", "old note")
    con.execute("INSERT INTO catalog VALUES(?,?,?,?,?,?,?,?,?)",
                (eid1, "node-x", "oldnode", "owner", "study", 2,
                 M.content_hash("old note", "study math"), 1, 2.0))
    for tag, kind in (("cat:study", "category"),
                      ("kw:study", "keyword"), ("kw:math", "keyword"),
                      ("owner:owner", "owner"),
                      ("node:oldnode", "node"),
                      ("perm:2", "permission")):
        con.execute("INSERT INTO entry_tags VALUES(?,?,?,1.0)",
                    (eid1, tag, kind))
    con.execute("INSERT INTO tag_edges VALUES('cat:study','kw:math',1)")
    con.execute("INSERT INTO tag_edges VALUES('cat:study','kw:study',1)")
    con.execute("INSERT INTO tag_edges VALUES('kw:math','kw:study',1)")
    con.execute("INSERT INTO vectors VALUES(?,?,3.0)", (eid1, "study"))
    con.execute("INSERT INTO vectors VALUES(?,?,2.0)", (eid1, "math"))
    con.execute("INSERT INTO term_df VALUES('study',1)")
    con.execute("INSERT INTO term_df VALUES('math',1)")
    con.execute("INSERT INTO catalog_fts VALUES(?,?)",
                (eid1, "study owner oldnode study math"))
    con.execute("INSERT INTO meta VALUES('source_store','/old/store.txt')")
    con.commit()
    con.close()
    mid2 = M.MidLayer(v1)
    st = mid2.stats(level=2)
    check("v1 db migrated to schema v2",
          st["schema_version"] == 2 and st["entries"] == 1
          and st["tags"] == 6 and st["vector_terms"] == 2, str(st))
    hits = mid2.query("study math", level=2)["hits"]
    check("migrated db query semantics preserved",
          bool(hits) and hits[0]["eid"] == eid1
          and hits[0]["category"] == "study"
          and set(hits[0]["keywords"]) == {"study", "math"})
    # Neighbors are visible-entry co-occurrence (audit item 13):
    # kw:study co-occurs with the entry's other 5 tags.
    _nb = mid2.neighbors("kw:study")
    check("migrated db neighbors preserved",
          _nb["count"] == 5 and any(
              n["tag"] == "kw:math" for n in _nb["neighbors"]),
          str(_nb))
    delta = mid2.sync_packets([], level=3)
    check("migrated db delta sync removes cleanly",
          delta["removed"] == [eid1] and delta["catalog_entries"] == 0)

    # Overflow / over-limit: explicit errors, no silent drops
    pkt = {"eid": M.entry_id("n", "t"), "node_id": "n",
           "node_name": "", "owner": "", "category": "study",
           "keywords": ["study"], "min_level": 2,
           "content_hash": "0" * 16}
    err = raises(lambda: mid.sync_packets([pkt, dict(pkt)], level=3))
    check("duplicate eid in sync batch: explicit error",
          "duplicate eid" in err, err[:80])
    bad = dict(pkt, keywords=["k%d" % i for i in range(33)])
    err = raises(lambda: mid.sync_packets([bad], level=3))
    check("keywords over limit: explicit error",
          "keywords" in err, err[:80])
    bad = dict(pkt, vector={"t%d" % i: 1 for i in range(65)})
    err = raises(lambda: mid.sync_packets([bad], level=3))
    check("vector over limit: explicit error",
          "vector" in err, err[:80])
    err = raises(lambda: mid.query("study", limit=0))
    check("query limit 0: explicit error", "limit" in err, err[:80])
    err = raises(lambda: mid.query("study", limit=1001))
    check("query limit over max: explicit error",
          "limit" in err, err[:80])
    bad_store = os.path.join(tmp, "bad.txt")
    with open(bad_store, "w") as f:
        f.write("E\tonlytwo\n")
    err = raises(lambda: M.read_store(bad_store))
    check("malformed E record: explicit error",
          "malformed E" in err, err[:80])
    dup_store = os.path.join(tmp, "dup.txt")
    with open(dup_store, "w") as f:
        f.write("N\tn\tnode1\t127.0.0.1\tcaps\t1\n")
        f.write("E\tnode1\tsame\tfirst body\n")
        f.write("E\tnode1\tsame\tsecond body\n")
    err = raises(lambda: mid.sync_store(dup_store))
    check("duplicate store entry: explicit error, no silent keep-one",
          "duplicate entry" in err, err[:80])
    long_store = os.path.join(tmp, "long.txt")
    with open(long_store, "w") as f:
        f.write("E\tnode1\t%s\tbody\n" % ("x" * 5000))
    err = raises(lambda: M.read_store(long_store))
    check("title over limit: explicit error, not truncated",
          "title over limit" in err, err[:80])
    err = raises(lambda: T.do_public(root, "cap-add", target="n",
                                     capability="status", code=code,
                                     rate_limit=0))
    check("tool rate_limit 0: explicit error, not clamped",
          "rate_limit" in err, err[:80])

    failed = [n for n, ok in checks if not ok]
    print("RESULT %d/%d ok, failed=%s (PARTIAL)"
          % (len(checks) - len(failed), len(checks), failed))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
