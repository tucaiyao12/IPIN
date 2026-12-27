#!/usr/bin/env python3
"""Gateway index/enc/overflow tests (2026-12-26, PARTIAL).

Covers: read-only store view (no per-entry dict copies), persistent
TF-IDF index (restart hit, store-change/corrupt/version rebuild,
0600), store.enc decryption (vectors, seed handling, fail-loud
errors, sibling-plaintext guard, legacy-write refusal), and
4096-entry / 256-node overflow semantics (legacy + HQ-frame paths,
genuine dedup at the cap still ok).  Isolated temp dirs only.
"""
import hashlib
import operator
import json
import os
import sqlite3
import stat
import sys
import tempfile
import threading
import urllib.error
import urllib.request

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_gateway as G
import ipin_ranker as R

ok = fail = 0


def check(name, cond, extra=""):
    global ok, fail
    print(("OK  " if cond else "FAIL"), name, extra if not cond else "")
    ok, fail = ok + bool(cond), fail + (not cond)


def raises(fn, exc):
    try:
        fn()
    except exc as e:
        return e
    except Exception as e:  # wrong exception is a failure, say so
        return AssertionError("wrong exception %r" % (e,))
    return None


tmp = tempfile.mkdtemp(prefix="ipin-gw-index-enc-")
NOW = 9999999999


def write_store(path, nodes, entries):
    with open(path, "w", encoding="utf-8") as f:
        for name, nid in nodes:
            f.write("N\t%s\t%s\t127.0.0.1\tserver\t%d\n" % (name, nid, NOW))
        for nid, title, text in entries:
            f.write("E\t%s\t%s\t%s\n" % (nid, title, text))


# ---------------------------------------------------------- AEAD vectors
# Expected values from core/test_aead.c (libsodium/reference generated).
key = bytes(0x80 + i for i in range(32))
nonce = bytes.fromhex("07000000404142434445464748494a4b0000000000000001")
aad = bytes.fromhex("50515253c0c1c2c3c4c5c6c7")
msg = (b"Ladies and Gentlemen of the class of '99: If I could offer "
       b"you only one tip for the future, sunscreen would be it.")
want_ct = bytes.fromhex(
    "dabdf60f4fcbe80025af2e517fbe04de11d8a365c602c780dfe7dd3259e"
    "59886fbb47aa0f1c82fd318ddf7b2418bf403b7be1a407c1bb69649923"
    "34ece6e4567f755d806a59ace698faa92bfd0307606c5dbf4061276d42"
    "28afe308becb42ac977ab4a42fed3af3592dd57da20f11f493498")
want_tag = bytes.fromhex("c7a48017bce326f61e4977a7ac1cf396")
for label, enc, dec in (("pure", G._aead_pure_encrypt,
                         G._aead_pure_decrypt),
                        ("auto", G._aead_encrypt, G._aead_decrypt)):
    ct, tag = enc(key, nonce, aad, msg)
    check("aead %s vector" % label, ct == want_ct and tag == want_tag)
    check("aead %s decrypt+tamper" % label,
          dec(key, nonce, aad, ct, tag) == msg
          and dec(key, nonce, aad, bytes([ct[0] ^ 1]) + ct[1:],
                  tag) is None
          and dec(key, nonce, b"x" + aad[1:], ct, tag) is None)
ct, tag = G._aead_pure_encrypt(bytes(32), bytes(24), b"", b"")
check("aead empty tag vector",
      tag.hex() == "8f3b945a51906dc8600de9f8962d00e6")

# ------------------------------------------------------------- view/no-copy
store = os.path.join(tmp, "store.txt")
tokens = os.path.join(tmp, "tokens.json")
write_store(store, [("owner-pc", "node1"), ("phone", "node2")], [
    ("node1", "study math notes", "algebra calculus study math"),
    ("node2", "english reading", "vocabulary reading study"),
    ("node1", "cooking", "rice noodles dinner"),
])
gw = G.Gateway(store, tokens, ranker="tfidf")
nodes, entries, version, cache_key = gw.store.view()
check("view node_name resolved", entries[0]["node_name"] == "owner-pc"
      and entries[1]["node_name"] == "phone")
e = raises(lambda: operator.setitem(entries[0], "title", "x"), TypeError)
check("view entries read-only", isinstance(e, TypeError))
e = raises(lambda: operator.setitem(nodes[0], "name", "x"), TypeError)
check("view nodes read-only", isinstance(e, TypeError))
copies = gw.store.load()[1]
copies[0]["title"] = "mutated copy"
check("load() copies isolated from cache",
      gw.store.view()[1][0]["title"] == "study math notes")
r1 = gw.search(2, "study math", ranker="tfidf")
check("tfidf search order/total",
      r1["total"] == 2 and r1["hits"][0]["title"] == "study math notes"
      and r1["ranker"] == "tfidf", json.dumps(r1)[:200])
r_rule = gw.search(2, "study", ranker="rule")
check("rule search via view", r_rule["total"] == 2
      and r_rule["hits"][0]["score"] == 3.0)

# heartbeat-only rewrite (last_seen/status) keeps the content key
with open(store, encoding="utf-8") as f:
    body = f.read()
with open(store, "w", encoding="utf-8") as f:
    f.write(body.replace(str(NOW), str(NOW - 60)))
_, _, _, key_after_hb = gw.store.view()
check("heartbeat save keeps cache_key", key_after_hb == cache_key)
with open(store, "a", encoding="utf-8") as f:
    f.write("E\tnode2\tnew entry\tfresh study material\n")
_, _, _, key_after_entry = gw.store.view()
check("entry change changes cache_key", key_after_entry != cache_key)

# --------------------------------------------------- persistent TF-IDF index
idx = store + ".tfidf.db"
check("index file created 0600", os.path.isfile(idx)
      and stat.S_IMODE(os.stat(idx).st_mode) == 0o600)
before = gw.search(2, "study math", ranker="tfidf")
gw2 = G.Gateway(store, tokens, ranker="tfidf")  # simulated restart
after = gw2.search(2, "study math", ranker="tfidf")
stats = gw2.rankers["tfidf"].stats
check("restart index hit, no rebuild",
      stats["builds"] == 0 and stats["disk_hits"] >= 1, str(stats))
check("restart results identical",
      [(h["title"], h["score"]) for h in after["hits"]]
      == [(h["title"], h["score"]) for h in before["hits"]]
      and after["total"] == before["total"])
with open(store, "a", encoding="utf-8") as f:
    f.write("E\tnode1\tzebra topic\tzebra stripes study\n")
gw3 = G.Gateway(store, tokens, ranker="tfidf")
r = gw3.search(2, "zebra", ranker="tfidf")
check("store change invalidates index",
      gw3.rankers["tfidf"].stats["builds"] == 1 and r["total"] == 1
      and r["hits"][0]["title"] == "zebra topic",
      str(gw3.rankers["tfidf"].stats))
with open(idx, "wb") as f:
    f.write(b"not a sqlite file at all")
gw4 = G.Gateway(store, tokens, ranker="tfidf")
r = gw4.search(2, "zebra", ranker="tfidf")
check("corrupt index rebuilt, search ok",
      gw4.rankers["tfidf"].stats["builds"] == 1 and r["total"] == 1)
con = sqlite3.connect(idx)
con.execute("UPDATE meta SET value='999' WHERE key='version'")
con.commit(); con.close()
gw5 = G.Gateway(store, tokens, ranker="tfidf")
r = gw5.search(2, "zebra", ranker="tfidf")
check("index version mismatch rebuilt",
      gw5.rankers["tfidf"].stats["builds"] == 1 and r["total"] == 1)
con = sqlite3.connect(idx)
con.execute("UPDATE terms SET ids=X'0102' WHERE term='zebra'")
con.commit(); con.close()
gw6 = G.Gateway(store, tokens, ranker="tfidf")
r = gw6.search(2, "zebra", ranker="tfidf")
check("corrupt index blob rebuilt (no loop)",
      gw6.rankers["tfidf"].stats["builds"] == 1 and r["total"] == 1)

# ---------------------------------------------------------------- store.enc
seed = bytes(range(32))
owner_id = G.Identity.from_seed(seed).id
pt = ("N\towner-pc\t%s\t127.0.0.1\tserver\t%d\n"
      "E\t%s\tprivate diary\tsecret study notes\n"
      "E\t%s\tmath\tcalculus study\n"
      % (owner_id, NOW, owner_id, owner_id)).encode()
k = hashlib.sha512(b"IPIN-STORE-ENC-KEY" + seed
                   + owner_id.encode()).digest()[:32]
enc_nonce = bytes(range(24))
ct, tag = G._aead_encrypt(k, enc_nonce, G.STORE_ENC_MAGIC
                          + owner_id.encode(), pt)
enc_dir = os.path.join(tmp, "enc")
os.makedirs(enc_dir)
enc = os.path.join(enc_dir, "store.enc")
with open(enc, "wb") as f:
    f.write(G.STORE_ENC_MAGIC + enc_nonce + ct + tag)
os.chmod(enc, 0o600)
seed_file = os.path.join(enc_dir, "seed")
with open(seed_file, "wb") as f:
    f.write(seed)
os.chmod(seed_file, 0o600)
enc_tokens = os.path.join(enc_dir, "tokens.json")

gw_enc = G.Gateway(enc, enc_tokens, ranker="tfidf",
                   store_seed_path=seed_file)
r = gw_enc.search(2, "study", ranker="tfidf")
check("store.enc decrypt + search", r["total"] == 2
      and gw_enc.health(2, False)["store_encrypted"] is True)
check("enc store: no plaintext index by default",
      gw_enc.tfidf_index_path is None
      and not os.path.exists(enc + ".tfidf.db"))
e = raises(lambda: gw_enc.write(3, "write", "x", "y", node_id="gateway", token_node_id="gateway", token_owner_id=G.Identity.from_seed(bytes(range(32))).id), G.StoreError)
check("enc legacy write refused (needs --hq)",
      isinstance(e, G.StoreError) and "signed frames" in str(e), str(e))
gw_noseed = G.Gateway(enc, enc_tokens, ranker="tfidf")
e = raises(lambda: gw_noseed.search(2, "study"), G.StoreError)
check("enc without seed: actionable error, not empty",
      isinstance(e, G.StoreError) and "--store-seed" in str(e), str(e))
gw_wrong = G.Gateway(enc, enc_tokens, ranker="tfidf",
                     store_seed_hex=(bytes([9]) * 32).hex())
e = raises(lambda: gw_wrong.search(2, "study"), G.StoreError)
check("enc wrong seed refused", isinstance(e, G.StoreError)
      and "decrypt failed" in str(e), str(e))
os.environ["IPIN_STORE_SEED_HEX"] = seed.hex()
try:
    gw_env = G.Gateway(enc, enc_tokens, ranker="tfidf")
    check("enc seed from env hex",
          gw_env.search(2, "diary", ranker="rule")["total"] == 1)
finally:
    del os.environ["IPIN_STORE_SEED_HEX"]
with open(enc, "r+b") as f:
    f.seek(-20, os.SEEK_END)
    b = f.read(1)
    f.seek(-20, os.SEEK_END)
    f.write(bytes([b[0] ^ 1]))
e = raises(lambda: G.Store(enc, owner_seed=seed).counts(),
           G.StoreError)
check("enc tampered refused", isinstance(e, G.StoreError), str(e))
with open(enc, "wb") as f:  # restore
    f.write(G.STORE_ENC_MAGIC + enc_nonce + ct + tag)
e = raises(lambda: G.Store(os.path.join(enc_dir, "missing.enc"),
                           owner_seed=seed).counts(), G.StoreError)
check("missing .enc refused, not empty", isinstance(e, G.StoreError)
      and "not found" in str(e), str(e))
os.chmod(seed_file, 0o644)
e = raises(lambda: G.Store(enc, owner_seed_path=seed_file).counts(),
           G.StoreError)
check("seed file must be 0600", isinstance(e, G.StoreError)
      and "0600" in str(e), str(e))
os.chmod(seed_file, 0o600)
# sibling guard: plaintext beside authoritative .enc
sib_txt = os.path.join(enc_dir, "store.txt")
write_store(sib_txt, [("stale", "node9")],
            [("node9", "stale", "stale study")])
e = raises(lambda: G.Store(sib_txt).counts(), G.StoreError)
check("store.txt beside store.enc refused (stale plaintext)",
      isinstance(e, G.StoreError) and "authoritative" in str(e), str(e))
os.remove(sib_txt)

# ---------------------------------------------------------------- overflow
full_dir = os.path.join(tmp, "full")
os.makedirs(full_dir)
full_store = os.path.join(full_dir, "store.txt")
write_store(full_store, [("pc", "node1")],
            [("node1", "entry %d" % i, "body %d" % i)
             for i in range(G.MAX_ENTRIES)])
gw_full = G.Gateway(full_store, os.path.join(full_dir, "tokens.json"),
                    ranker="rule")
e = raises(lambda: gw_full.write(3, "write", "one too many", "x", node_id="node1", token_node_id="node1", token_owner_id=G.Identity.from_seed(bytes(range(32))).id),
           G.StoreFullError)
check("legacy write at 4096 cap: store_full",
      isinstance(e, G.StoreFullError) and e.code == "store_full"
      and "4096" in str(e), str(e))
r = gw_full.write(3, "write", "entry 7", "body 7", node_id="node1", token_node_id="node1", token_owner_id=G.Identity.from_seed(bytes(range(32))).id)
check("legacy dedup at cap still ok",
      r["ok"] and r["added"] is False and r["dedup"] is True)
check("cap write did not grow store",
      gw_full.store.counts() == (1, G.MAX_ENTRIES))


class FakeHQ:
    def __init__(self, reply_added, reply_total):
        self.calls = 0
        self.reply_added = reply_added
        self.reply_total = reply_total

    def write_entry(self, title, text):
        self.calls += 1
        return (self.reply_added, self.reply_total,
                "ok reported eid=x +%d dedup=%d total=%d"
                % (1 if self.reply_added else 0,
                   0 if self.reply_added else 1, self.reply_total))


def gw_with_fake_hq(store_path, fake, identity_id="gatewaynode"):
    g = G.Gateway(store_path, os.path.join(tmp, "tokens.json"),
                  ranker="rule")
    g.hq = fake
    g.identity = type("I", (), {"id": identity_id})()
    return g


# HQ masked overflow: +0 at total=4096 for a new entry (pre-check
# fires first when the snapshot is readable: fake must not be called)
fake = FakeHQ(False, G.MAX_ENTRIES)
g = gw_with_fake_hq(full_store, fake)
e = raises(lambda: g.write(3, "write", "brand new", "x"),
           G.StoreFullError)
check("hq write at cap refused before REPORT",
      isinstance(e, G.StoreFullError) and fake.calls == 0, str(e))
# genuine dedup at cap via HQ
fake = FakeHQ(False, G.MAX_ENTRIES)
g = gw_with_fake_hq(full_store, fake, identity_id="node1")
r = g.write(3, "write", "entry 7", "body 7")
check("hq dedup at cap ok", r["ok"] and r["dedup"] is True
      and fake.calls == 1)
# race: snapshot below cap, HQ replies masked +0 at cap -> error
small_store = os.path.join(tmp, "small.txt")
write_store(small_store, [("pc", "gatewaynode")],
            [("gatewaynode", "a", "1")])
fake = FakeHQ(False, G.MAX_ENTRIES)
g = gw_with_fake_hq(small_store, fake)
e = raises(lambda: g.write(3, "write", "raced new entry", "x"),
           G.StoreFullError)
check("hq masked +0 at cap is store_full, not ok",
      isinstance(e, G.StoreFullError) and fake.calls == 1, str(e))
# explicit err store_full reply parsing in NativeHQ
hq = G.NativeHQ.__new__(G.NativeHQ)
hq._call = lambda mtype, payload: "err store_full entries=4096"
e = raises(lambda: hq.write_entry("t", "x"), G.StoreFullError)
check("hq err store_full reply -> StoreFullError",
      isinstance(e, G.StoreFullError), str(e))
# 256-node cap: gateway not registered -> refused before REPORT
nodes_store = os.path.join(tmp, "nodes.txt")
write_store(nodes_store,
            [("n%d" % i, "node%d" % i) for i in range(G.MAX_NODES)],
            [("node0", "a", "1")])
fake = FakeHQ(True, 2)
g = gw_with_fake_hq(nodes_store, fake, identity_id="gatewaynode")
e = raises(lambda: g.write(3, "write", "new", "x"), G.StoreFullError)
check("256 nodes + unregistered gateway: store_full",
      isinstance(e, G.StoreFullError) and "256" in str(e)
      and fake.calls == 0, str(e))
fake = FakeHQ(True, 2)
g = gw_with_fake_hq(nodes_store, fake, identity_id="node3")
r = g.write(3, "write", "new", "x")
check("256 nodes + registered gateway: write proceeds",
      r["ok"] and r["added"] is True and fake.calls == 1)

# ------------------------------------------------------------ HTTP mapping
srv = G._Server(("127.0.0.1", 0), G.make_handler(gw_full))
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % srv.server_address[1]
token = gw_full.tokens.generate(3, "test", node_id="node1", owner_id=G.Identity.from_seed(bytes(range(32))).id)


def http(method, path, body=None, tok=None):
    req = urllib.request.Request(base + path, method=method, data=body)
    if tok:
        req.add_header("Authorization", "Bearer " + tok)
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")


code, r = http("POST", "/entries",
               json.dumps({"action": "write", "title": "overflow",
                           "text": "x"}).encode(), token)
check("HTTP overflow 409 store_full",
      code == 409 and r.get("code") == "store_full", "%s %s" % (code, r))
srv.shutdown()
srv = G._Server(("127.0.0.1", 0), G.make_handler(gw_noseed))
threading.Thread(target=srv.serve_forever, daemon=True).start()
base = "http://127.0.0.1:%d" % srv.server_address[1]
reader = G.Tokens(enc_tokens).generate(2, "reader")
code, r = http("GET", "/search?q=study", tok=reader)
check("HTTP enc-no-seed search 503 actionable (reader token)",
      code == 503 and "--store-seed" in r.get("error", ""),
      "%s %s" % (code, r))
srv.shutdown()

print("gateway index/enc/overflow: %d/%d OK" % (ok, ok + fail))
sys.exit(1 if fail else 0)
