#!/usr/bin/env python3
"""Pluggable strong-node rankers for IPIN gateway search (PARTIAL).

Interface: a ranker takes (query, entries) where entries are dicts with
title/text/node_name, and returns [(entry_index, score), ...] sorted by
score desc, or None when it cannot rank (caller falls back to rules).
Every ranker reports name + available() + why-not, so search responses
can state honestly which ranker actually ran.

Backends:
  rule   built-in substring scoring (title x2, text/node x1). Always
         available, zero deps. This is the fallback, not AI.
  tfidf  local TF-IDF cosine over word tokens + CJK char bigrams.
         Pure stdlib, no model file. Lexical, not a neural model.
  onnx   local small embedding model (BERT-style ONNX, e.g.
         bge-small-zh-v1.5 int8, ~24MB) via onnxruntime+tokenizers
         when installed; CLS pooling + L2 norm, cosine ranking.
         Needs a model dir with model.onnx + tokenizer.json
         (--embed-model / $IPIN_EMBED_MODEL). Real neural embeddings,
         still a small model, not an LLM.
  http   OpenAI-compatible /embeddings endpoint ($IPIN_EMBED_API_BASE,
         $IPIN_EMBED_API_KEY, $IPIN_EMBED_API_MODEL). No key configured
         = unavailable, never faked. Untested without a real key.

The C core keeps its reserved ipin_ai_ranker slot (class ranker today);
this module is the gateway/strong-node side of the same idea: swap the
ranker without touching the frozen frame protocol.

Speed pass 2026-12-26: rank() takes an optional store `version` (the
gateway's store-cache version, bumped only when store.txt changes).
rule caches lowercased fields per version; tfidf builds its document
vectors + inverted index once per version instead of re-tokenizing
every entry per query (~73ms/query at 2000 entries before).  Without
a version both compute per call, exactly as before.  Scores are
unchanged (same formulas; tfidf float summation order may differ in
the last ulp, results are rounded to 6dp as before).

Index pass 2026-12-26 (loadtest: 100k entries, first tfidf 9-16s,
RSS 586-749MiB): the gateway now hands rankers a read-only view (no
per-entry dict copies) plus a content `cache_key` (hash of the
entry/node-name lines only, so HQ heartbeat saves do not invalidate).
tfidf builds in two passes over the view -- pass 1 counts document
frequency only, pass 2 re-tokenizes per document -- so no list of
per-document token lists is ever retained, and postings are compact
array('I')/array('d') pairs instead of lists of (int, float) tuples.
With an index_path (gateway default: <store>.tfidf.db, mode 0600;
disabled for encrypted stores unless explicitly configured, because
the index holds plaintext terms) the built index persists in SQLite
keyed by (cache_key, TFIDF_INDEX_VERSION): after a restart a hit
fetches only the query terms' postings, never the whole index and
never re-tokenizes the corpus.  A corrupt/stale/version-mismatched
index file is rebuilt and atomically replaced; an unwritable index
path degrades to the in-memory index, never to a failed search.
rule's lowered-field cache is bounded to core-scale stores
(<=4096 entries) so a synthetic 100k store does not duplicate the
whole corpus lowercased in RAM.  Scores/order are unchanged.
"""
import array
import json
import math
import os
import re
import sqlite3
import sys
import threading
import time
import urllib.request
from collections import Counter

# Bump when tokenization or the tf/idf formula changes: persisted
# indexes with any other version are rebuilt, never trusted.
TFIDF_INDEX_VERSION = 2


def _env_int(name, default):
    """Operator scale knob from env; unset/invalid -> default.
    Cache caps: 0 = unbounded (explicit operator opt-in,
    defaults unchanged)."""
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


# Rule-ranker lowered-field cache bound (RAM scale knob; was
# core IPIN_MAX_ENTRIES, see module docstring).
_RULE_CACHE_MAX = _env_int("IPIN_RANKER_RULE_CACHE_MAX", 4096)
_TERM_CACHE_MAX = _env_int("IPIN_RANKER_TERM_CACHE_MAX", 256)
_EMBED_CACHE_MAX = _env_int("IPIN_RANKER_EMBED_CACHE_MAX", 8192)


class Ranker:
    name = "base"

    def available(self):
        return True, ""

    def rank(self, query, entries, version=None, cache_key=None):
        raise NotImplementedError


class RuleRanker(Ranker):
    name = "rule"

    def __init__(self):
        self._lock = threading.Lock()
        self._cache_version = None
        self._lowered = []

    def _fields(self, entries, version):
        if version is None or (_RULE_CACHE_MAX > 0
                                and len(entries) > _RULE_CACHE_MAX):
            # no cache: stream-lower per query instead of retaining a
            # second lowercased copy of a huge corpus
            return [(e["title"].lower(), e["text"].lower(),
                     e.get("node_name", "").lower()) for e in entries]
        if version == self._cache_version and \
                len(self._lowered) == len(entries):
            return self._lowered
        with self._lock:
            if version != self._cache_version or \
                    len(self._lowered) != len(entries):
                self._lowered = [(e["title"].lower(), e["text"].lower(),
                                   e.get("node_name", "").lower())
                                  for e in entries]
                self._cache_version = version
            return self._lowered

    def rank(self, query, entries, version=None, cache_key=None):
        q = (query or "").strip().lower()
        hits = []
        for i, (title, text, node_name) in enumerate(
                self._fields(entries, version)):
            if not q:
                score = 1
            else:
                score = 0
                if q in title:
                    score += 2
                if q in text:
                    score += 1
                if q in node_name:
                    score += 1
            if score:
                hits.append((i, float(score)))
        hits.sort(key=lambda h: -h[1])
        return hits


# CJK range is tokenization data for user content, not UI text.
_TOKEN_RE = re.compile(r"[a-z0-9]+|[一-鿿]")


def _tokens(text):
    """Word tokens for latin, single chars + bigrams for CJK runs."""
    toks = _TOKEN_RE.findall((text or "").lower())
    out = list(toks)
    for a, b in zip(toks, toks[1:]):
        if len(a) == 1 and len(b) == 1 and ord(a) > 127 and ord(b) > 127:
            out.append(a + b)
    return out


class TfidfRanker(Ranker):
    """TF-IDF cosine; in-memory index + optional SQLite persistence.

    Index identity is the gateway-supplied cache_key (content hash of
    entry lines) when present, else the store version.  With neither,
    the index is built per call exactly as before and never persisted
    (its corpus identity is unknown, so caching it would be a lie).
    """

    name = "tfidf"

    def __init__(self, index_path=None):
        if index_path is None:
            index_path = os.environ.get("IPIN_TFIDF_INDEX") or None
        if index_path in ("", "off", "none"):
            index_path = None
        self.index_path = index_path
        self._lock = threading.Lock()
        self._identity = None
        self._index = None  # (idf dict, postings term->(array I, array d), n)
        self._disk_identity = None  # cache_key proven present in sqlite
        self._disk_bad = None       # cache_key whose blobs rotted
        self._term_cache = {}       # term -> (idf, ids, weights) from disk
        self.stats = {"builds": 0, "disk_hits": 0, "disk_rebuilds": 0}

    # -- build: two passes, no retained per-document token lists
    def _build_index(self, entries):
        df = Counter()
        n = 0
        for e in entries:
            df.update(set(_tokens(e["title"] + " " + e["title"] + " "
                                  + e["text"] + " "
                                  + e.get("node_name", ""))))
            n += 1
        idf = {t: math.log((n + 1) / (c + 1)) + 1 for t, c in df.items()}
        del df
        postings = {}
        for i, e in enumerate(entries):
            tf = Counter(_tokens(e["title"] + " " + e["title"] + " "
                                 + e["text"] + " "
                                 + e.get("node_name", "")))
            if not tf:
                continue
            v = {t: (1 + math.log(c)) * idf[t] for t, c in tf.items()}
            norm = math.sqrt(sum(x * x for x in v.values())) or 1.0
            for t, x in v.items():
                slot = postings.get(t)
                if slot is None:
                    slot = postings[t] = (array.array("I"),
                                          array.array("d"))
                slot[0].append(i)
                slot[1].append(x / norm)
        self.stats["builds"] += 1
        return idf, postings, n

    # -- persistence (SQLite, 0600, atomic replace, fail-soft)
    def _disk_lookup(self, cache_key, n_entries):
        """True when the index file provably holds this corpus."""
        if not self.index_path or not cache_key:
            return False
        if cache_key == self._disk_bad:
            return False
        if self._disk_identity == cache_key:
            return True
        try:
            con = sqlite3.connect("file:%s?mode=ro" % self.index_path,
                                  uri=True, timeout=5)
            try:
                meta = dict(con.execute(
                    "SELECT key, value FROM meta").fetchall())
            finally:
                con.close()
        except Exception:
            return False  # missing/corrupt/not-sqlite: caller rebuilds
        ok = (meta.get("cache_key") == cache_key
              and meta.get("version") == str(TFIDF_INDEX_VERSION)
              and meta.get("n") == str(n_entries)
              and meta.get("endian") == sys.byteorder
              and meta.get("itemsize") == str(array.array("I").itemsize))
        if ok:
            self._disk_identity = cache_key
            self._term_cache = {}
        return ok

    def _disk_terms(self, terms):
        """{term: (idf, ids, weights)} for query terms only."""
        out = {}
        missing = []
        for t in terms:
            hit = self._term_cache.get(t)
            if hit is None:
                missing.append(t)
            else:
                out[t] = hit
        if missing:
            con = sqlite3.connect("file:%s?mode=ro" % self.index_path,
                                  uri=True, timeout=5)
            try:
                marks = ",".join("?" * len(missing))
                rows = con.execute(
                    "SELECT term, idf, ids, weights FROM terms "
                    "WHERE term IN (%s)" % marks, missing).fetchall()
            finally:
                con.close()
            for term, idf, ids_b, w_b in rows:
                ids = array.array("I"); ids.frombytes(ids_b)
                weights = array.array("d"); weights.frombytes(w_b)
                if len(ids) != len(weights):
                    raise ValueError("corrupt tfidf index blob")
                out[term] = (idf, ids, weights)
            if _TERM_CACHE_MAX > 0 and \
                    len(self._term_cache) > _TERM_CACHE_MAX:
                self._term_cache = {}
            self._term_cache.update(out)
        return out

    def _disk_store(self, cache_key, index):
        """Persist best-effort; any failure keeps the in-memory index."""
        if not self.index_path or not cache_key:
            return
        idf, postings, n = index
        tmp = "%s.tmp-%d-%s" % (self.index_path, os.getpid(),
                                os.urandom(4).hex())
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
            con = sqlite3.connect(tmp, timeout=30)
            try:
                con.execute("PRAGMA journal_mode=DELETE")
                con.execute("CREATE TABLE meta(key TEXT PRIMARY KEY,"
                            " value TEXT)")
                con.execute("CREATE TABLE terms(term TEXT PRIMARY KEY,"
                            " idf REAL, ids BLOB, weights BLOB)")
                con.executemany(
                    "INSERT INTO meta VALUES(?,?)",
                    [("cache_key", cache_key),
                     ("version", str(TFIDF_INDEX_VERSION)),
                     ("n", str(n)), ("endian", sys.byteorder),
                     ("itemsize", str(array.array("I").itemsize))])
                con.executemany(
                    "INSERT INTO terms VALUES(?,?,?,?)",
                    [(t, idf[t], ids.tobytes(), w.tobytes())
                     for t, (ids, w) in postings.items()])
                con.commit()
            finally:
                con.close()
            os.chmod(tmp, 0o600)
            os.replace(tmp, self.index_path)
            os.chmod(self.index_path, 0o600)
            self._disk_identity = cache_key
            self._disk_bad = None
            self._term_cache = {}
        except Exception:
            try:
                os.remove(tmp)
            except OSError:
                pass
            # unwritable dir / full disk: search still works in-memory

    def _get_index(self, entries, version, cache_key):
        """(idf, postings, n) in memory, or None = serve from disk."""
        identity = cache_key if cache_key else (
            ("v", version) if version is not None else None)
        if identity is None:
            return self._build_index(entries)
        if identity == self._identity and self._index is not None \
                and self._index[2] == len(entries):
            return self._index
        with self._lock:
            if identity == self._identity and self._index is not None \
                    and self._index[2] == len(entries):
                return self._index
            if cache_key and self._disk_lookup(cache_key, len(entries)):
                self.stats["disk_hits"] += 1
                self._identity = identity
                self._index = None  # disk serves; do not load it all
                return None
            if cache_key and self.index_path and \
                    os.path.exists(self.index_path):
                self.stats["disk_rebuilds"] += 1
            self._index = self._build_index(entries)
            self._identity = identity
            if cache_key:
                self._disk_store(cache_key, self._index)
            return self._index

    def rank(self, query, entries, version=None, cache_key=None):
        qtoks = _tokens(query)
        if not qtoks or not entries:
            return []
        n = len(entries)
        index = self._get_index(entries, version, cache_key)
        qtf = Counter(qtoks)
        default_idf = math.log(n + 1) + 1
        if index is not None:
            idf, postings, _n = index
            qv = {t: (1 + math.log(c)) * idf.get(t, default_idf)
                  for t, c in qtf.items()}
            term_postings = {t: postings.get(t) for t in qtf}
        else:
            # restart hit: fetch only the query terms from SQLite
            try:
                with self._lock:
                    disk = self._disk_terms(list(qtf))
            except Exception:
                # index rotted between lookup and fetch: rebuild once
                with self._lock:
                    self._disk_identity = None
                    self._disk_bad = cache_key
                    self._identity = None
                return self.rank(query, entries, version=version,
                                 cache_key=cache_key)
            qv = {t: (1 + math.log(c)) * disk.get(
                      t, (default_idf, None, None))[0]
                  for t, c in qtf.items()}
            term_postings = {t: (disk[t][1], disk[t][2])
                             if t in disk else None for t in qtf}
        norm = math.sqrt(sum(x * x for x in qv.values())) or 1.0
        scores = {}
        for t, w in qv.items():
            slot = term_postings.get(t)
            if not slot:
                continue
            qw = w / norm
            for i, dw in zip(slot[0], slot[1]):
                scores[i] = scores.get(i, 0.0) + qw * dw
        hits = [(i, round(s, 6)) for i, s in scores.items() if s > 0]
        # tie-break by index: matches the old scan-order stable sort
        hits.sort(key=lambda h: (-h[1], h[0]))
        return hits


class OnnxEmbedRanker(Ranker):
    """BERT-style ONNX embedding model, CLS pooling. Lazy-loaded once."""

    name = "onnx"

    def __init__(self, model_dir=None):
        self.model_dir = (model_dir or os.environ.get("IPIN_EMBED_MODEL")
                          or "")
        self._sess = None
        self._tok = None
        self._err = None
        self._cache = {}  # (title, text) -> unit vector; entries repeat
        self._avail_cache = None  # (monotonic_ts, (ok, why)), 5s TTL
        self.model_name = os.path.basename(self.model_dir.rstrip("/")) \
            if self.model_dir else ""

    def available(self):
        if self._err:
            return False, self._err
        now = time.monotonic()
        if self._avail_cache and now - self._avail_cache[0] < 5:
            return self._avail_cache[1]
        result = self._available_uncached()
        self._avail_cache = (now, result)
        return result

    def _available_uncached(self):
        if not self.model_dir:
            return False, "no --embed-model / $IPIN_EMBED_MODEL configured"
        for f in ("model.onnx", "tokenizer.json"):
            if not os.path.isfile(os.path.join(self.model_dir, f)):
                return False, "missing %s in %s" % (f, self.model_dir)
        try:
            import onnxruntime  # noqa: F401
            import tokenizers  # noqa: F401
        except ImportError as e:
            return False, "onnxruntime/tokenizers not installed: %s" % e
        return True, ""

    def _load(self):
        if self._sess is not None:
            return
        import onnxruntime as ort
        from tokenizers import Tokenizer
        self._tok = Tokenizer.from_file(
            os.path.join(self.model_dir, "tokenizer.json"))
        self._tok.enable_truncation(max_length=256)
        opts = ort.SessionOptions()
        opts.intra_op_num_threads = 2
        self._sess = ort.InferenceSession(
            os.path.join(self.model_dir, "model.onnx"), opts,
            providers=["CPUExecutionProvider"])
        self._inputs = {i.name for i in self._sess.get_inputs()}

    def embed(self, texts):
        self._load()
        import numpy as np
        encs = self._tok.encode_batch(texts)
        maxlen = max(len(e.ids) for e in encs)
        pad = self._tok.token_to_id("[PAD]") or 0
        ids = np.full((len(texts), maxlen), pad, dtype=np.int64)
        mask = np.zeros((len(texts), maxlen), dtype=np.int64)
        for i, e in enumerate(encs):
            ids[i, :len(e.ids)] = e.ids
            mask[i, :len(e.ids)] = 1
        feed = {"input_ids": ids, "attention_mask": mask}
        if "token_type_ids" in self._inputs:
            feed["token_type_ids"] = np.zeros_like(ids)
        out = self._sess.run(None, feed)[0]  # last_hidden_state
        vecs = out[:, 0, :]  # CLS pooling (bge-style)
        norms = np.linalg.norm(vecs, axis=1, keepdims=True)
        return vecs / np.maximum(norms, 1e-9)

    def rank(self, query, entries, version=None, cache_key=None):
        ok, why = self.available()
        if not ok:
            self._err = why
            return None
        try:
            import numpy as np
            keys = [(e["title"], e["text"]) for e in entries]
            misses = [k for k in dict.fromkeys(keys)
                      if k not in self._cache]
            fresh = self.embed([query] + [t + " " + x for t, x in misses])
            for k, v in zip(misses, fresh[1:]):
                self._cache[k] = v
            if _EMBED_CACHE_MAX > 0 and \
                    len(self._cache) > _EMBED_CACHE_MAX:
                # crude bound, rebuild lazily
                self._cache = {k: self._cache[k] for k in keys}
            doc_vecs = np.stack([self._cache[k] for k in keys]) \
                if keys else np.zeros((0, fresh.shape[1]))
            scores = doc_vecs @ fresh[0]
        except Exception as e:  # model/runtime failure -> rule fallback
            self._err = "onnx inference failed: %s" % e
            return None
        hits = [(i, round(float(s), 6)) for i, s in enumerate(scores)]
        hits.sort(key=lambda h: -h[1])
        return hits


class HttpEmbedRanker(Ranker):
    """OpenAI-compatible embeddings API. Needs a real key; none = off."""

    name = "http"

    def __init__(self):
        self.base = os.environ.get("IPIN_EMBED_API_BASE", "").rstrip("/")
        self.key = os.environ.get("IPIN_EMBED_API_KEY", "")
        self.model = os.environ.get("IPIN_EMBED_API_MODEL", "")
        self._err = None

    def available(self):
        if self._err:
            return False, self._err
        if not (self.base and self.key and self.model):
            return False, ("IPIN_EMBED_API_BASE/KEY/MODEL not configured "
                           "(no key = not used, never faked)")
        return True, ""

    def rank(self, query, entries, version=None, cache_key=None):
        ok, why = self.available()
        if not ok:
            return None
        texts = [query] + [e["title"] + " " + e["text"] for e in entries]
        body = json.dumps({"model": self.model, "input": texts}).encode()
        req = urllib.request.Request(
            self.base + "/embeddings", data=body, method="POST")
        req.add_header("Authorization", "Bearer " + self.key)
        req.add_header("Content-Type", "application/json")
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                data = json.loads(resp.read().decode())
            vecs = [d["embedding"] for d in
                    sorted(data["data"], key=lambda d: d["index"])]
        except Exception as e:
            self._err = "embeddings API failed: %s" % e
            return None

        def cos(a, b):
            dot = sum(x * y for x, y in zip(a, b))
            na = math.sqrt(sum(x * x for x in a)) or 1.0
            nb = math.sqrt(sum(y * y for y in b)) or 1.0
            return dot / (na * nb)

        hits = [(i, round(cos(vecs[0], v), 6))
                for i, v in enumerate(vecs[1:])]
        hits.sort(key=lambda h: -h[1])
        return hits


def make_rankers(embed_model=None, tfidf_index_path=None):
    """All known rankers by name; caller picks + falls back to rule."""
    return {
        "rule": RuleRanker(),
        "tfidf": TfidfRanker(tfidf_index_path),
        "onnx": OnnxEmbedRanker(embed_model),
        "http": HttpEmbedRanker(),
    }
