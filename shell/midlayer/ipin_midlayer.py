#!/usr/bin/env python3
"""IPIN mid-layer navigation index (sample, PARTIAL).

Three-layer model (see ../../one-page spec in the project root):
  bottom  nodes keep the original data on the device
  middle  THIS module: navigation + index only. Data does not pass
          through the middle layer; the middle layer only attaches
          labels (category / keywords / owner / node / permission)
  top     a strong AI reads catalog hits, then fetches originals
          from the node on demand

What is stored here (SQLite, stdlib only, strong-node side; heavy
work never runs on a phone), schema v2 dictionary-encoded
(2026-12-26; v1 DBs migrate in place on open, see MidLayer):
  catalog     one row per entry: eid (int64), dictionary refs for
              node/owner/category, min_level, content hash blob,
              packed tag/term id lists. NO title, NO body text.
  catalog_fts contentless FTS5 over label text only (category +
              keywords + owner + node name; CJK bigrams), rowid=eid
  vectors     sparse TF vector per entry over its keywords, keyed
              (term_id, eid) WITHOUT ROWID; IDF applied at query
              time from an incrementally maintained df dictionary,
              so one changed entry never forces a full reindex.
              sqlite-vec / ONNX embeddings can replace the vector
              backend later; neither is installed on this host
              (checked at runtime and reported, never faked).
  tags/edges  auto tag graph: category/keyword/owner/node/perm
              tags per entry (dictionary ids), co-occurrence edges.

Query flow: query the catalog first (FTS5 + vector cosine + tag
graph bonus, permission-filtered in SQL), get label hits only,
then fetch(eid) re-reads the original from the node source
(HQ store.txt, or sealed store.enc decrypted in memory with the
owner seed only -- ciphertext is never parsed as text, and with
no seed sync/fetch raise an explicit error naming the seed/frame
alternatives) at fetch time and verifies the content hash.
Over-limit input (store size/entries/line/title/text, packet
keywords/vector, query limit, duplicate eids) raises explicitly;
nothing is silently truncated or dropped. If the body changed after sync, fetch returns the
new body with stale=true; the catalog never held either body.

Incremental sync: entries are keyed by eid = sha256(node_id, title)
and compared by content hash. Only added/changed entries are
re-tagged and re-indexed; removed entries are purged; the delta
(added/changed/removed/unchanged) is the only report.

Permission levels (same three levels as the gateway):
  1 presence only   stats = node count, no catalog query/fetch;
                    may call floor-1 capabilities when approved,
                    may not write labels or declare capabilities
  2 read            query/fetch entries with min_level <= 2;
                    approved nodes report/remove their OWN labels
                    and declare capabilities at/above core floors
  3 modify / owner  also min_level 3 entries; sync/ingest labels
An entry's min_level is a permission label declared by its node;
the default everywhere (make_label_packet, node CLI, store sync)
is 3 = private isolation -- sharing at level 2 is an explicit
opt-in, never the default. Legacy HQ store.txt has no permission
field yet, so store sync takes a default (3) plus an optional
title->level map; the label packet path (ingest-labels) carries
min_level directly and never carries a body at all -- that is
the canonical node->middle flow.
Node-side label extraction is simulated by sync-from-store on this
strong node: the body is read transiently to extract labels and
is not persisted (the test suite byte-scans the DB for bodies).

Label protocol frames (2026-12-26, types 16-22 appended per
core/FREEZE.md, old types untouched): node sends LABEL_REPORT(16)
JSON label packets (title/body fields are rejected), mid stores
labels only and replies LABEL_ACK(17); top sends LABEL_QUERY(18),
gets LABEL_RESULT(19) label hits; FETCH_REQUEST(20) is permission-
checked by mid, forwarded to the live node connection, and the
node replies FETCH_RESULT(21) with the original fetched at that
moment; LABEL_REMOVE(22) lets the owning node drop its label.
Layered approval (owner decision 2026-12-26): a node joining the
mid layer needs approval, a mid joining the high layer needs
approval, and a node may join the high layer directly (no mid
index; replies mark index=none honestly). Mid and high run the
same program; --role mid|high is a deployment choice, the
difference is index duty, not capability. Approval decisions are
approver-signed frames (type 31) with confirm + replay guard;
unapproved senders are level 1 (presence only), so level-2
private data is unreadable to strangers. The shared pool stays
open at the gateway for owner-shared items only (data copies
read-only; a shared light.sim is control) and is not gated here.
Effective permission level is mapped server-side from the verified
frame sender id (--levels/--owners/--approved); a payload level
only caps it.
Frame signing reuses shell/gateway Identity (pure-Python Ed25519).
"""
import base64
import hashlib
import json
import math
import os
import re
import select
import socket
import stat
import struct
import sqlite3
import sys
import threading
import time
from collections import Counter, deque
from concurrent.futures import ThreadPoolExecutor

# Category keywords mirror shell/common/ipin_classify.c (50 keywords, title
# weighted x3). The Chinese strings are classification data matched
# against user content, not interface text; all output is English.
CLASS_KEYWORDS = [
    ("study", ["学习", "考试", "英语", "数学", "单词",
               "study", "exam", "english", "math", "homework"]),
    ("health", ["健康", "心脏", "医院", "睡眠", "体重",
                "health", "doctor", "sleep", "heart", "medicine"]),
    ("money", ["钱", "基金", "银行", "工资", "价格",
               "money", "bank", "fund", "price", "salary"]),
    ("device", ["设备", "手机", "电脑", "电池", "服务器",
                "device", "phone", "computer", "battery", "server"]),
    ("file", ["文件", "文档", "照片", "下载", "备份",
              "file", "document", "photo", "download", "backup"]),
]
STOPWORDS = set(
    "the and for with this that from are was were has have had not "
    "but all can will one two get use used using into over under "
    "about after before when where which while their there these "
    "those then than them they you your our out off per via etc "
    "also just more most other some such only own same too very".split())
_TOKEN_RE = re.compile(r"[a-z0-9]+|[一-鿿]")
_CONTROL_RE = re.compile(r"[\x00-\x1f\x7f]")
def _env_int(name, default):
    """Operator knob from env; unset/invalid -> default.

    Env is read at import for module constants: set before start.
    Prefer _env_scale/_env_cap below, which define what 0 and
    negative values mean instead of leaving traps (R3 audit:
    a negative TTL expired every pending join instantly, a 0
    security cap silently became 1 via max(1, ...))."""
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


def _env_scale(name, default):
    """Per-shard scale cap: 0 = no cap (explicit operator opt-in
    for very large deployments; no network-wide limit exists),
    negative = operator typo -> default, never silent unlimited."""
    v = _env_int(name, default)
    return default if v < 0 else v


def _env_cap(name, default):
    """Security/functional cap that must stay positive: 0 or
    negative = operator typo -> default (never 1, never off)."""
    v = _env_int(name, default)
    return default if v <= 0 else v


def _over(value, cap):
    """True iff value exceeds a scale cap (cap <= 0 = no cap)."""
    return cap > 0 and value > cap


# Label-extraction width (quality/scale, not security): wider
# labels index more terms per entry at more CPU/RAM per shard.
MAX_KEYWORDS = _env_cap("IPIN_MID_MAX_KEYWORDS", 12)
MAX_GRAPH_TAGS = _env_cap("IPIN_MID_MAX_GRAPH_TAGS", 9)
# Explicit limits: exceeding any of these is an error, never a
# silent truncation/drop (2026-12-26 overflow audit).
# Per-shard scale caps (env-tunable, 0 = no cap for this shard;
# defaults unchanged): these bound ONE mid shard's resources,
# never the protocol network -- total scale grows by adding
# shards / high-layer federation, each shard configured for
# its own machine. No scale number here is a network limit.
MAX_STORE_BYTES = _env_scale("IPIN_MID_MAX_STORE_BYTES", 256 << 20)
MAX_STORE_NODES = _env_scale("IPIN_MID_MAX_STORE_NODES", 1_000_000)
MAX_STORE_ENTRIES = _env_scale("IPIN_MID_MAX_STORE_ENTRIES", 1_000_000)
MAX_CATALOG_ENTRIES = _env_scale("IPIN_MID_MAX_CATALOG_ENTRIES",
                                 2_000_000)
# Per-node catalog quota on the label-report ingest path (R3 N6):
# one approved node must not fill the whole shard catalog (or the
# eid-binding table) and starve every other node. Per-shard safety
# parameter, env-tunable, 0 = no per-node cap (operator opt-in);
# operator store sync is not quota'd (local trust, full-set).
MAX_QUERY_LIMIT = _env_scale("IPIN_MID_MAX_QUERY_LIMIT", 1000)
MAX_LABEL_BATCH = _env_scale("IPIN_MID_MAX_LABEL_BATCH", 512)
MAX_CATALOG_PER_NODE = _env_scale(
    "IPIN_MID_MAX_CATALOG_PER_NODE", 100_000)
# Join-approval pending bound (per shard, security cap against
# approval-queue flooding; configurable, not a network limit):
MAX_JOIN_PENDING = _env_cap("IPIN_MID_MAX_JOIN_PENDING", 4096)
MAX_JOIN_PENDING_PER_SENDER = _env_cap(
    "IPIN_MID_MAX_JOIN_PENDING_PER_SENDER", 8)
# Consumed join-decision ids retained for replay refusal (R3:
# decided was unbounded in memory + state file). Oldest pruned
# past this bound; a pruned approve replay still cannot revive
# a revoked subject (tombstone requires a fresh pending join).
MAX_JOIN_DECIDED = _env_cap("IPIN_MID_MAX_JOIN_DECIDED", 8192)
# Pending joins expire (default 1h, per-shard configurable;
# 0 = operator explicitly disables expiry): a flood of cheap
# identities can no longer fill the approval queue forever --
# expired entries are pruned and the join_id may be re-requested.
JOIN_PENDING_TTL_S = _env_int("IPIN_MID_JOIN_PENDING_TTL_S", 3600)
if JOIN_PENDING_TTL_S < 0:  # typo: never expire-everything
    JOIN_PENDING_TTL_S = 3600
# Owner-proof single-use registry bound (per shard/node): when
# full of unexpired proofs, new level-3 calls are refused
# explicitly -- entries are NEVER evicted early to make room,
# because eviction is exactly the replay window being closed.
MAX_PROOF_REGISTRY = _env_cap("IPIN_MID_MAX_PROOF_REGISTRY", 8192)
# SECURITY CAPS (retained; per-shard env-tunable only where both
# ends of a shard can be configured alike, defaults unchanged):
# per-record/per-packet bounds stop one hostile or corrupt input
# from forcing unbounded allocation on every shard that parses
# it. MAX_PACKET_KEYWORDS must be raised together with
# MAX_KEYWORDS on node + shard, or extraction caps at the packet
# bound (coordinated below, never a self-produced packet that
# the same code then refuses).
MAX_STORE_LINE_BYTES = 1 << 20
MAX_TITLE_CHARS = 4096
MAX_TEXT_CHARS = 1 << 20
MAX_PACKET_KEYWORDS = _env_cap("IPIN_MID_MAX_PACKET_KEYWORDS", 32)
MAX_PACKET_VECTOR_TERMS = max(
    MAX_PACKET_KEYWORDS,
    _env_cap("IPIN_MID_MAX_PACKET_VECTOR_TERMS", 64))
MAX_LABEL_CHARS = 64
MAX_ID_CHARS = 256
SCHEMA_VERSION = 2
STORE_ENC_MAGIC = b"IPIN-STORE-ENC-1"
STORE_ENC_OVERHEAD = 16 + 24 + 16


class EncryptedStoreError(ValueError):
    """store.enc cannot be read as-is: owner seed / HQ frame needed."""


def tokens(text):
    """Latin word tokens; CJK single chars + bigrams (as gateway)."""
    toks = _TOKEN_RE.findall((text or "").lower())
    out = list(toks)
    for a, b in zip(toks, toks[1:]):
        if len(a) == 1 and len(b) == 1 and ord(a) > 127 and ord(b) > 127:
            out.append(a + b)
    return out


# ------------------------------------------------ Bloom shard summary
# High-layer shard selection (2026-12-26): a mid shard summarizes the
# label tokens it can possibly match in a Bloom filter; the high
# layer fans a query out only to shards whose summary may contain a
# query token. Bloom filters have false positives (extra shard
# queried, harmless) but no false negatives for tokens in the
# summary, so a fresh summary never prunes a shard that could hit.
# Staleness is bounded by the summary TTL: the high layer treats a
# missing/expired summary as unknown and includes that shard
# (fallback to full fan-out for it). No new frame types: the summary
# rides in LABEL_RESULT when LABEL_QUERY asks for it (payload
# extension inside frozen types 18/19; old shards ignore the flag
# and return no summary, which the high layer reads as fallback).
BLOOM_FP_TARGET = 0.01
# Scale cap: filter size grows with catalog tags; at huge
# catalogs 512 KiB saturates (false positives -> extra fan-out,
# never false negatives). Raising it costs RAM + wire bytes per
# shard summary, and BOTH ends must allow it: the receiver
# validates incoming summaries against its own cap, so set the
# same IPIN_MID_BLOOM_MAX_BITS on mid shards and the high layer.
# Must stay positive (a Bloom filter needs a finite size).
BLOOM_MAX_BITS = max(64, _env_cap("IPIN_MID_BLOOM_MAX_BITS", 1 << 22))
BLOOM_DEFAULT_TTL_S = 60.0
# Query candidate pool: already scales with the requested limit
# (cap = max(BASE, limit * MULT)); both terms env-tunable for
# very large catalogs where recall needs a deeper candidate set.
QUERY_CANDIDATE_BASE = _env_cap(
    "IPIN_MID_QUERY_CANDIDATE_BASE", 300)
QUERY_CANDIDATE_MULT = _env_cap(
    "IPIN_MID_QUERY_CANDIDATE_MULT", 20)
# In-memory cache bounds (RAM scale knobs, 0 = unbounded):
EDGE_PAIR_CACHE_MAX = _env_scale("IPIN_MID_EDGE_PAIR_CACHE_MAX", 8192)
# Internal paging/chunk sizes (throughput vs RAM, not limits on
# total scale: loops already walk the whole input).
DF_FETCH_CHUNK = _env_cap("IPIN_MID_DF_FETCH_CHUNK", 20000)
SQL_CHUNK = _env_cap("IPIN_MID_SQL_CHUNK", 500)


class BloomFilter:
    """Classic Bloom filter, double hashing over blake2b-128."""

    __slots__ = ("m_bits", "k", "bits", "n")

    def __init__(self, m_bits, k, bits=None):
        if not 8 <= m_bits <= BLOOM_MAX_BITS:
            raise ValueError("bloom m_bits %r out of range" % (m_bits,))
        if not 1 <= k <= 32:
            raise ValueError("bloom k %r out of range" % (k,))
        self.m_bits, self.k = int(m_bits), int(k)
        need = (self.m_bits + 7) // 8
        self.bits = bytearray(bits) if bits is not None \
            else bytearray(need)
        if len(self.bits) != need:
            raise ValueError("bloom bits length %d != %d for m=%d"
                             % (len(self.bits), need, self.m_bits))
        self.n = 0

    @classmethod
    def for_capacity(cls, n, fp=BLOOM_FP_TARGET):
        if not isinstance(fp, (int, float)) \
                or isinstance(fp, bool) \
                or not 0 < float(fp) < 1:
            raise ValueError("bloom fp must be in (0, 1)")
        n = max(int(n), 1)
        m = int(math.ceil(-n * math.log(fp) / (math.log(2) ** 2)))
        m = max(64, min(m, BLOOM_MAX_BITS))
        k = max(1, min(32, int(round(m / n * math.log(2)))))
        return cls(m, k)

    def _positions(self, item):
        d = hashlib.blake2b(item.encode("utf-8"),
                            digest_size=16).digest()
        h1 = int.from_bytes(d[:8], "little")
        h2 = int.from_bytes(d[8:], "little") | 1
        m = self.m_bits
        return [(h1 + i * h2) % m for i in range(self.k)]

    def add(self, item):
        for p in self._positions(item):
            self.bits[p >> 3] |= 1 << (p & 7)
        self.n += 1

    def __contains__(self, item):
        return all(self.bits[p >> 3] >> (p & 7) & 1
                   for p in self._positions(item))

    def to_b64(self):
        return base64.b64encode(bytes(self.bits)).decode("ascii")

    @classmethod
    def from_b64(cls, m_bits, k, text):
        if not isinstance(text, str) \
                or len(text) > (BLOOM_MAX_BITS // 8 + 2) * 4 // 3 + 8:
            raise ValueError("bloom b64 over size cap; refusing")
        raw = base64.b64decode(text.encode("ascii"), validate=True)
        return cls(m_bits, k, raw)


def _strip_diacritics(s):
    import unicodedata  # lazy: ~MBs RSS x128 co-located shards
    return "".join(c for c in unicodedata.normalize("NFKD", s)
                   if not unicodedata.combining(c))


def bloom_tokens(component):
    """Every token form a label component could be matched by.

    A shard query hit requires a query token (tokens() output) to
    equal an FTS token of the label text or a vector term. The
    summary must be a superset of both, so each component (category
    / owner / node name / keyword / vector term) contributes: its
    lowercase form, tokens() forms, unicode61-like split forms
    (diacritic-stripped), and CJK single chars + bigrams. Extra
    forms only cost false positives, never false negatives."""
    s = component or ""
    out = {s.lower(), _strip_diacritics(s.lower())}
    out.update(tokens(s))
    out.update(t for t in re.split(r"[^\w]+", _strip_diacritics(
        s.lower()), flags=re.UNICODE) if t)
    cjk = [c for c in s if ord(c) > 127]
    out.update(cjk)
    out.update(a + b for a, b in zip(cjk, cjk[1:]))
    return {t for t in out if t}


def bloom_query_tokens(query):
    """Query tokens exactly as MidLayer.query matches them: single
    CJK chars dropped (bigrams carry CJK), fallback to all tokens."""
    toks = [t for t in tokens(query)
            if not (len(t) == 1 and ord(t) > 127)]
    if not toks:
        toks = tokens(query)
    return list(dict.fromkeys(toks))


def classify(title, text):
    """Same scoring as core ipin_classify_text. Returns (name, scores)."""
    title_l, text_l = (title or "").lower(), (text or "").lower()
    scores = {"other": 0}
    for name, kws in CLASS_KEYWORDS:
        scores[name] = sum(title_l.count(k) * 3 + text_l.count(k)
                           for k in kws)
    best = max(scores, key=lambda k: scores[k])
    return (best if scores[best] > 0 else "other"), scores


def entry_id(node_id, title):
    return hashlib.sha256(
        (node_id + "\0" + title).encode("utf-8")).hexdigest()[:16]


def content_hash(title, text):
    return hashlib.sha256(
        (title + "\0" + text).encode("utf-8")).hexdigest()[:16]


def _eid_to_int(eid):
    """16-hex eid <-> signed int64 (lossless; schema v2 storage)."""
    if not isinstance(eid, str) or not re.fullmatch(r"[0-9a-f]{16}", eid):
        raise ValueError("eid must be 16 lowercase hex chars, got %r"
                         % (eid,))
    v = int(eid, 16)
    return v - (1 << 64) if v >= (1 << 63) else v


def _eid_to_hex(v):
    return "%016x" % (int(v) & ((1 << 64) - 1))


def _hash_to_blob(h):
    if isinstance(h, str) and re.fullmatch(r"[0-9a-f]{16}", h):
        return b"H" + bytes.fromhex(h)
    return b"T" + str(h).encode("utf-8")


def _hash_from_blob(b):
    if isinstance(b, (bytes, bytearray)) and b[:1] == b"H" \
            and len(b) == 9:
        return bytes(b[1:]).hex()
    if isinstance(b, (bytes, bytearray)) and b[:1] == b"T":
        return bytes(b[1:]).decode("utf-8", "replace")
    return b.decode("utf-8", "replace") if isinstance(
        b, (bytes, bytearray)) else str(b)


def _pack_ids(ids):
    """Unsigned LEB128 packed id list (catalog tag_ids / vec_ids)."""
    out = bytearray()
    for v in ids:
        v = int(v)
        while True:
            byte = v & 0x7F
            v >>= 7
            if v:
                out.append(byte | 0x80)
            else:
                out.append(byte)
                break
    return bytes(out)


def _unpack_ids(blob):
    out, v, shift = [], 0, 0
    for byte in bytes(blob or b""):
        v |= (byte & 0x7F) << shift
        if byte & 0x80:
            shift += 7
            if shift > 63:
                raise ValueError("corrupt packed id list in catalog")
        else:
            out.append(v)
            v, shift = 0, 0
    if shift:
        raise ValueError("corrupt packed id list in catalog")
    return out


def _unesc(s):
    """Store field unescape, same alphabet as core ipin_store.c
    esc(): \\t \\n \\r \\\\ only. A bad/trailing escape refuses
    whole (R4 B7: \\r used to decode to a bare backslash and
    unknown escapes silently ate the escaped character)."""
    if "\\" not in s:
        return s
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\":
            if i + 1 >= len(s):
                raise ValueError(
                    "store field ends in a lone backslash; "
                    "refusing partial import")
            nxt = s[i + 1]
            decoded = {"t": "\t", "n": "\n", "r": "\r",
                       "\\": "\\"}.get(nxt)
            if decoded is None:
                raise ValueError(
                    "store field has unknown escape \\%s; "
                    "refusing partial import" % nxt)
            out.append(decoded)
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


# ------------------------------------------- store.enc (HQ sealed store)
# Same format/key derivation as shell/linux/ipin.c store_seal():
#   "IPIN-STORE-ENC-1" | nonce(24) | XChaCha20-Poly1305 ct | tag(16)
#   key = SHA512("IPIN-STORE-ENC-KEY" || seed || owner_id)[0:32]
#   AAD = magic || owner_id
# This is the standard XChaCha20-Poly1305 AEAD (draft-arciszewski-
# xchacha), implemented from the spec to read the existing sealed
# format; no new cryptography is invented. Tag is verified before
# any plaintext is produced. Pure Python: fine for HQ-sized stores
# (core cap 8MiB), slower than the C core on multi-MB files.
def _rotl32(v, n):
    return ((v << n) | (v >> (32 - n))) & 0xFFFFFFFF


def _quarter_round(x, a, b, c, d):
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 16)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 12)
    x[a] = (x[a] + x[b]) & 0xFFFFFFFF
    x[d] = _rotl32(x[d] ^ x[a], 8)
    x[c] = (x[c] + x[d]) & 0xFFFFFFFF
    x[b] = _rotl32(x[b] ^ x[c], 7)


def _chacha_block(key, counter, nonce12):
    consts = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    state = list(consts + struct.unpack("<8I", key)
                 + (counter,) + struct.unpack("<3I", nonce12))
    work = list(state)
    for _ in range(10):
        _quarter_round(work, 0, 4, 8, 12)
        _quarter_round(work, 1, 5, 9, 13)
        _quarter_round(work, 2, 6, 10, 14)
        _quarter_round(work, 3, 7, 11, 15)
        _quarter_round(work, 0, 5, 10, 15)
        _quarter_round(work, 1, 6, 11, 12)
        _quarter_round(work, 2, 7, 8, 13)
        _quarter_round(work, 3, 4, 9, 14)
    return struct.pack("<16I", *[((w + s) & 0xFFFFFFFF)
                                  for w, s in zip(work, state)])


def _hchacha20(key, nonce16):
    consts = (0x61707865, 0x3320646E, 0x79622D32, 0x6B206574)
    state = list(consts + struct.unpack("<8I", key)
                 + struct.unpack("<4I", nonce16))
    for _ in range(10):
        _quarter_round(state, 0, 4, 8, 12)
        _quarter_round(state, 1, 5, 9, 13)
        _quarter_round(state, 2, 6, 10, 14)
        _quarter_round(state, 3, 7, 11, 15)
        _quarter_round(state, 0, 5, 10, 15)
        _quarter_round(state, 1, 6, 11, 12)
        _quarter_round(state, 2, 7, 8, 13)
        _quarter_round(state, 3, 4, 9, 14)
    return struct.pack("<4I", state[0], state[1], state[2], state[3]) \
        + struct.pack("<4I", state[12], state[13], state[14], state[15])


def _chacha20_xor(key, nonce12, counter, data):
    out = bytearray()
    for off in range(0, len(data), 64):
        block = _chacha_block(key, counter, nonce12)
        counter += 1
        chunk = data[off:off + 64]
        out += (int.from_bytes(chunk, "little")
                ^ int.from_bytes(block[:len(chunk)], "little")
                ).to_bytes(len(chunk), "little")
    return bytes(out)


def _poly1305_mac(msg, key32):
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    p = (1 << 130) - 5
    acc = 0
    for off in range(0, len(msg), 16):
        chunk = msg[off:off + 16]
        acc = ((acc + int.from_bytes(chunk, "little")
                + (1 << (8 * len(chunk)))) * r) % p
    return ((acc + s) % (1 << 128)).to_bytes(16, "little")


def _aead_xchacha20poly1305(key, nonce24, aad, data, tag=None):
    """tag=None -> encrypt, returns (ct, tag); else decrypt+verify,
    returns plaintext or None on tag mismatch (nothing released)."""
    subkey = _hchacha20(key, nonce24[:16])
    nonce12 = b"\0\0\0\0" + nonce24[16:]
    poly_key = _chacha_block(subkey, 0, nonce12)[:32]

    def mac(ct):
        pad = lambda b: b"\0" * ((16 - len(b) % 16) % 16)  # noqa: E731
        return _poly1305_mac(
            aad + pad(aad) + ct + pad(ct)
            + struct.pack("<QQ", len(aad), len(ct)), poly_key)

    if tag is None:
        ct = _chacha20_xor(subkey, nonce12, 1, data)
        return ct, mac(ct)
    import hmac as _hmac
    if not _hmac.compare_digest(mac(data), tag):
        return None
    return _chacha20_xor(subkey, nonce12, 1, data)


def _store_enc_key(seed, owner_id):
    return hashlib.sha512(
        b"IPIN-STORE-ENC-KEY" + seed
        + owner_id.encode("utf-8")).digest()[:32]


def decrypt_store_enc(data, seed, owner_id):
    """Open an HQ store.enc blob. Raises EncryptedStoreError on any
    format/key/tamper problem; never returns partial plaintext."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise EncryptedStoreError(
            "store.enc: owner seed must be 32 bytes")
    if not owner_id:
        raise EncryptedStoreError(
            "store.enc: owner id required (AAD binds the owner id)")
    if len(data) < STORE_ENC_OVERHEAD \
            or data[:16] != STORE_ENC_MAGIC:
        raise EncryptedStoreError(
            "store.enc: bad magic or truncated file (not an HQ "
            "sealed store); refusing to parse ciphertext as text")
    nonce, ct, tag = data[16:40], data[40:-16], data[-16:]
    pt = _aead_xchacha20poly1305(
        _store_enc_key(bytes(seed), owner_id), nonce,
        STORE_ENC_MAGIC + owner_id.encode("utf-8"), ct, tag)
    if pt is None:
        raise EncryptedStoreError(
            "store.enc: decrypt failed (wrong owner seed/id or "
            "tampered file); file untouched, nothing parsed")
    return pt


def seal_store_enc(plaintext, seed, owner_id, nonce=None):
    """Seal in the HQ store.enc format (tests / owner tooling)."""
    if len(seed) != 32 or not owner_id:
        raise EncryptedStoreError("seal: need 32B seed + owner id")
    nonce = nonce if nonce is not None else os.urandom(24)
    ct, tag = _aead_xchacha20poly1305(
        _store_enc_key(bytes(seed), owner_id), nonce,
        STORE_ENC_MAGIC + owner_id.encode("utf-8"), plaintext)
    return STORE_ENC_MAGIC + nonce + ct + tag


def _owner_id_from_seed(seed):
    """Wire id for a seed, reusing gateway Identity's Ed25519 path."""
    _identity_class()  # ensures gateway module is importable
    import ipin_gateway as _gw
    h = hashlib.sha512(bytes(seed)).digest()
    a = 2 ** 254 + sum(2 ** i * ((h[i // 8] >> (i % 8)) & 1)
                       for i in range(3, 254))
    pub = _gw._ed_encode(_gw._ed_mul_base(a))
    return _gw.Identity._id_encode(pub)


def parse_store_bytes(data):
    """Parse HQ store plaintext bytes (format from core/ipin_store.c).

    Malformed N/E records and over-limit input raise ValueError
    explicitly; unknown record types are ignored for forward
    compatibility (same as the C core)."""
    if _over(len(data), MAX_STORE_BYTES):
        raise ValueError(
            "store too large: %d bytes > limit %d; refusing "
            "(nothing imported)" % (len(data), MAX_STORE_BYTES))
    try:
        text = data.decode("utf-8")
    except UnicodeDecodeError as e:
        raise ValueError(
            "store is not valid UTF-8 (%s); if this is store.enc "
            "ciphertext, pass the owner seed instead of parsing it "
            "as text" % e)
    nodes, entries = [], []
    seen_nodes = set()
    # Split on \n only (R4 B7): splitlines() also splits on a
    # raw \r / \v / unicode line separators, silently turning
    # one record into two. A single trailing \r (CRLF file) is
    # tolerated; any other raw \r or NUL refuses whole, as in
    # core ipin_store_deserialize (CR must arrive escaped).
    for lineno, line in enumerate(text.split("\n"), 1):
        if line.endswith("\r"):
            line = line[:-1]
        if "\r" in line or "\x00" in line:
            raise ValueError(
                "store line %d: raw CR/NUL in record; refusing "
                "partial import" % lineno)
        if not line:
            continue
        if len(line.encode("utf-8")) > MAX_STORE_LINE_BYTES:
            raise ValueError(
                "store line %d over limit %d bytes; refusing"
                % (lineno, MAX_STORE_LINE_BYTES))
        parts = line.split("\t")
        if parts[0] == "N":
            if len(parts) < 6:
                raise ValueError(
                    "store line %d: malformed N record (%d fields, "
                    "need >=6); refusing partial import"
                    % (lineno, len(parts)))
            nid = _unesc(parts[2])
            if nid in seen_nodes:
                raise ValueError(
                    "store line %d: duplicate node id %r; refusing"
                    % (lineno, nid))
            seen_nodes.add(nid)
            # Strict last_seen (R4 B7): int() also accepted
            # "+123", " 123 ", "1_000" and non-ASCII digits,
            # and an unbounded digit string raised the int
            # conversion limit / overflowed downstream int64
            # consumers. Core writes plain ASCII decimal in
            # int64 range; anything else refuses whole.
            if not re.fullmatch(r"[0-9]{1,19}", parts[5]):
                raise ValueError(
                    "store line %d: malformed N last_seen %r; "
                    "refusing partial import" % (lineno, parts[5]))
            last_seen = int(parts[5])
            if last_seen > (1 << 63) - 1:
                raise ValueError(
                    "store line %d: N last_seen %d over int64; "
                    "refusing partial import"
                    % (lineno, last_seen))
            nodes.append({"name": _unesc(parts[1]), "id": nid,
                          "addr": _unesc(parts[3]),
                          "caps": _unesc(parts[4]),
                          "last_seen": last_seen,
                          # Status is the tail field: keep the
                          # whole tail instead of truncating at
                          # the first literal tab (R4 B7).
                          "status": _unesc("\t".join(parts[6:]))
                          if len(parts) >= 7 else ""})
            if _over(len(nodes), MAX_STORE_NODES):
                raise ValueError(
                    "store over node limit %d; refusing"
                    % MAX_STORE_NODES)
        elif parts[0] == "E":
            if len(parts) < 4:
                raise ValueError(
                    "store line %d: malformed E record (%d fields, "
                    "need >=4); refusing partial import"
                    % (lineno, len(parts)))
            title = _unesc(parts[2])
            body = _unesc("\t".join(parts[3:]))
            if len(title) > MAX_TITLE_CHARS:
                raise ValueError(
                    "store line %d: title over limit %d chars; "
                    "refusing (not truncating)"
                    % (lineno, MAX_TITLE_CHARS))
            if len(body) > MAX_TEXT_CHARS:
                raise ValueError(
                    "store line %d: text over limit %d chars; "
                    "refusing (not truncating)"
                    % (lineno, MAX_TEXT_CHARS))
            entries.append({"node_id": _unesc(parts[1]),
                            "title": title, "text": body})
            if _over(len(entries), MAX_STORE_ENTRIES):
                raise ValueError(
                    "store over entry limit %d; refusing"
                    % MAX_STORE_ENTRIES)
        # unknown record types: ignored (forward compatibility)
    return nodes, entries


def is_store_enc(path, head=None):
    if head is None:
        try:
            with open(path, "rb") as f:
                head = f.read(16)
        except OSError:
            head = b""
    return head[:16] == STORE_ENC_MAGIC \
        or str(path).endswith(".enc")


def read_store(path, seed=None, seed_path=None, owner_id=None):
    """Read an HQ store: store.txt plaintext or sealed store.enc.

    store.enc is NEVER parsed as text. It is decrypted only with
    the owner seed (seed bytes or seed_path file; owner_id derived
    from the seed when not given, reusing gateway Identity). With
    no seed this raises EncryptedStoreError telling the caller to
    supply the owner seed or read through a live HQ frame query /
    label frames instead."""
    size = os.path.getsize(path)
    if MAX_STORE_BYTES > 0 and size > MAX_STORE_BYTES + STORE_ENC_OVERHEAD:
        raise ValueError(
            "store file too large: %d bytes > limit %d; refusing"
            % (size, MAX_STORE_BYTES + STORE_ENC_OVERHEAD))
    with open(path, "rb") as f:
        data = f.read()
    if data[:8] == b"IPINENC1":
        raise EncryptedStoreError(
            "%s is the deploy-tool sealed format (IPINENC1), not "
            "an HQ store; refusing to parse it as store.txt" % path)
    if data[:16] == STORE_ENC_MAGIC or str(path).endswith(".enc"):
        if seed is None and seed_path:
            with open(seed_path, "rb") as f:
                seed = f.read()
            if not owner_id:
                owner_id = _identity_class()(seed_path).id
        if seed is None:
            raise EncryptedStoreError(
                "%s is a sealed store.enc; ciphertext is not "
                "parsed as text. Supply the owner seed "
                "(--seed-file <owner seed>) to decrypt, or sync "
                "labels via LABEL_REPORT frames / query the live "
                "HQ over IPIN frames instead" % path)
        if not owner_id:
            owner_id = _owner_id_from_seed(seed)
        data = decrypt_store_enc(data, seed, owner_id)
    return parse_store_bytes(data)


_VECTOR_BACKEND = None


def vector_backend():
    """Report honestly which vector backend this host can run.
    Cached: the import probes ran on every query (~3ms)."""
    global _VECTOR_BACKEND
    if _VECTOR_BACKEND is not None:
        return _VECTOR_BACKEND
    _VECTOR_BACKEND = _vector_backend_probe()
    return _VECTOR_BACKEND


def _vector_backend_probe():
    try:
        import sqlite_vec  # noqa: F401
        return "sqlite-vec"
    except Exception:
        pass
    try:
        import onnxruntime  # noqa: F401
        if os.environ.get("IPIN_EMBED_MODEL"):
            return "onnx-available-not-used-in-sample"
    except Exception:
        pass
    return "tfidf-sparse"


class MidLayer:
    """Label catalog, schema v2 (2026-12-26 size/sync fix).

    v1 stored every label as text on every row: entry_tags and
    vectors each carried eid text + tag/term text in the table,
    its PK autoindex and a secondary index (100k entries ->
    304MB, sync 150s). v2 dictionary-encodes node/owner/category
    strings, terms and tags to integer ids, stores eid as int64
    and content_hash as 9-byte blob, uses WITHOUT ROWID composite
    PKs that double as the query index (entry_tags(tag_id,eid),
    vectors(term_id,eid); no secondary indexes), packs each
    entry's tag/term id lists into the catalog row for removal,
    and keeps the FTS index contentless keyed by rowid=eid.
    Query semantics (FTS BM25 + TF-IDF cosine + tag-graph bonus,
    permission filter, label-only hits) are unchanged. A v1 DB is
    migrated in place in one transaction on open (counts verified
    before old tables drop; failure rolls back to the v1 DB).
    """

    _V2_TABLES = """
    CREATE TABLE IF NOT EXISTS meta(
      k TEXT PRIMARY KEY, v TEXT) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS strings(
      id INTEGER PRIMARY KEY, s TEXT NOT NULL UNIQUE);
    CREATE TABLE IF NOT EXISTS terms(
      id INTEGER PRIMARY KEY, term TEXT NOT NULL UNIQUE,
      df INTEGER NOT NULL DEFAULT 0);
    CREATE TABLE IF NOT EXISTS tags(
      id INTEGER PRIMARY KEY, tag TEXT NOT NULL UNIQUE);
    CREATE TABLE IF NOT EXISTS catalog(
      eid INTEGER PRIMARY KEY,
      node_ref INTEGER NOT NULL, name_ref INTEGER NOT NULL,
      owner_ref INTEGER NOT NULL, cat_ref INTEGER NOT NULL,
      min_level INTEGER NOT NULL, content_hash BLOB NOT NULL,
      updated_at INTEGER NOT NULL,
      vec_norm2 REAL NOT NULL DEFAULT 0,
      tag_ids BLOB NOT NULL DEFAULT X'',
      vec_ids BLOB NOT NULL DEFAULT X'',
      seq INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS entry_tags(
      tag_id INTEGER NOT NULL, eid INTEGER NOT NULL,
      PRIMARY KEY(tag_id, eid)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS vectors(
      term_id INTEGER NOT NULL, eid INTEGER NOT NULL,
      tf REAL NOT NULL, PRIMARY KEY(term_id, eid)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS tag_edges(
      a INTEGER NOT NULL, b INTEGER NOT NULL,
      weight INTEGER NOT NULL, seq INTEGER NOT NULL DEFAULT 0,
      PRIMARY KEY(a, b)) WITHOUT ROWID;
    CREATE TABLE IF NOT EXISTS eid_bindings(
      eid INTEGER PRIMARY KEY,
      node_ref INTEGER NOT NULL, owner_ref INTEGER NOT NULL,
      first_seen INTEGER NOT NULL DEFAULT 0,
      verified INTEGER NOT NULL DEFAULT 0) WITHOUT ROWID;
    """

    def __init__(self, db_path):
        self.db_path = db_path
        # The index holds labels/owners/permission levels for
        # private entries: 0600 from creation, never follow a
        # symlink planted at the db path.
        if db_path != ":memory:":
            if os.path.islink(db_path):
                raise ValueError(
                    "refusing to open midlayer db through a "
                    "symlink: %s" % db_path)
            parent = os.path.dirname(os.path.abspath(db_path))
            os.makedirs(parent, exist_ok=True)
            if os.path.exists(db_path) and not stat.S_ISREG(
                    os.stat(db_path).st_mode):
                # FIFO/device/dir at the db path would block
                # or corrupt on open (R4 B12 class).
                raise ValueError(
                    "midlayer db path is not a regular file: %s"
                    % db_path)
            if not os.path.exists(db_path):
                fd = os.open(db_path,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                             0o600)
                os.close(fd)
        self.db = sqlite3.connect(db_path, check_same_thread=False)
        self._lock = threading.RLock()
        self.db.row_factory = sqlite3.Row
        self._df_cache = None          # term -> df (incl. pending)
        self._df_delta = Counter()     # term_id -> pending delta
        self._edge_delta = Counter()   # (a_id,b_id) -> pending delta
        self._str_ids = None
        self._str_by_id = None
        self._term_ids = None
        self._term_by_id = None
        self._tag_ids = None
        self._tag_by_id = None
        self._count_cache = None
        self._seq_cache = None
        self._edge_pair_cache = {}
        self._edge_seq_cache = None
        self._data_version = None
        self._vis_norm_cache = None  # (key, {eid: norm2})
        self.fts5 = False
        self._fts_contentless = False
        self._init_schema()
        self._chmod_db()

    def _chmod_db(self):
        if self.db_path == ":memory:":
            return
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(self.db_path + suffix, 0o600)
            except OSError:
                pass

    # ------------------------------------------------------------ schema
    def _init_schema(self):
        c = self.db
        # Memory-slim: 64MB cache+MEMORY temp/shard was sized for
        # one shard, not 128 co-located. IPIN_MID_CACHE_KB overrides.
        try: cache_kb = max(256, int(os.environ.get("IPIN_MID_CACHE_KB", "4096")))
        except ValueError: cache_kb = 4096
        for pragma in ("PRAGMA journal_mode=WAL",
                       # Multi-instance writers (R4 B8): a
                       # second MidLayer/process on the same DB
                       # waits for the write lock instead of
                       # failing (or racing) immediately.
                       "PRAGMA busy_timeout=5000",
                       "PRAGMA synchronous=NORMAL",
                       "PRAGMA cache_size=-%d" % cache_kb,
                       "PRAGMA mmap_size=0",
                       # temp stays MEMORY: FILE temp dies when
                       # /tmp fills (reproduced disk I/O error)
                       "PRAGMA temp_store=MEMORY"):
            try:
                c.execute(pragma)
            except sqlite3.Error:
                pass
        tables = {r[0] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        if "catalog" in tables:
            cols = [r[1] for r in c.execute("PRAGMA table_info(catalog)")]
            if "node_id" in cols:
                self._migrate_v1()
                tables = {r[0] for r in c.execute(
                    "SELECT name FROM sqlite_master WHERE type='table'")}
            elif "node_ref" not in cols:
                raise ValueError(
                    "midlayer db %s has unknown catalog schema %r; "
                    "refusing to guess" % (self.db_path, cols))
            else:
                ver = None
                if "meta" in tables:
                    row = c.execute(
                        "SELECT v FROM meta WHERE k='schema_version'"
                    ).fetchone()
                    ver = int(row[0]) if row else None
                if ver is not None and ver > SCHEMA_VERSION:
                    raise ValueError(
                        "midlayer db schema v%d is newer than this "
                        "code (v%d); refusing to open"
                        % (ver, SCHEMA_VERSION))
        c.executescript(self._V2_TABLES)
        # Eid-proof migration: bindings predating eid_proof are
        # unverified (0) -- never retro-claimed verified.
        _bcols = [r[1] for r in c.execute(
            "PRAGMA table_info(eid_bindings)")]
        if "verified" not in _bcols:
            c.execute("ALTER TABLE eid_bindings ADD COLUMN "
                      "verified INTEGER NOT NULL DEFAULT 0")
        # Eid-side indexes: level-isolated co-occurrence/norm
        # joins walk entry_tags/vectors by eid (PKs are
        # tag/term-first); without these a level-2 query scans.
        c.execute("CREATE INDEX IF NOT EXISTS entry_tags_eid "
                  "ON entry_tags(eid, tag_id)")
        c.execute("CREATE INDEX IF NOT EXISTS vectors_eid "
                  "ON vectors(eid, term_id)")
        c.execute("CREATE INDEX IF NOT EXISTS catalog_node_ref "
                  "ON catalog(node_ref)")
        # Dictionary GC (R4 B6) reference checks must not scan
        # the catalog per orphaned owner/name/category string.
        c.execute("CREATE INDEX IF NOT EXISTS catalog_name_ref "
                  "ON catalog(name_ref)")
        c.execute("CREATE INDEX IF NOT EXISTS catalog_owner_ref "
                  "ON catalog(owner_ref)")
        c.execute("CREATE INDEX IF NOT EXISTS catalog_cat_ref "
                  "ON catalog(cat_ref)")
        c.execute("CREATE INDEX IF NOT EXISTS eid_bindings_node "
                  "ON eid_bindings(node_ref)")
        c.execute("CREATE INDEX IF NOT EXISTS eid_bindings_owner "
                  "ON eid_bindings(owner_ref)")
        # Eid binding backfill (R3 N1): catalog rows that predate
        # bindings bind to their recorded node. A row squatted
        # before this upgrade therefore stays bound to the
        # squatter until the operator removes it and calls
        # forget_eid_binding -- residual, cannot be distinguished
        # from a legitimate first report after the fact.
        c.execute(
            "INSERT OR IGNORE INTO eid_bindings"
            "(eid,node_ref,owner_ref,first_seen) "
            "SELECT eid,node_ref,owner_ref,updated_at FROM catalog")
        c.execute(
            "INSERT OR IGNORE INTO meta VALUES('schema_version',?)",
            (str(SCHEMA_VERSION),))
        self._init_fts()
        c.commit()
        self._count_cache = c.execute(
            "SELECT COUNT(*) FROM catalog").fetchone()[0]
        self._seq_cache = c.execute(
            "SELECT COALESCE(MAX(seq),0) FROM catalog").fetchone()[0]
        self._edge_seq_cache = c.execute(
            "SELECT COALESCE(MAX(seq),0) FROM tag_edges").fetchone()[0]
        self._data_version = self._pragma_data_version()

    def _init_fts(self):
        c = self.db
        row = c.execute(
            "SELECT sql FROM sqlite_master WHERE type='table' "
            "AND name='catalog_fts'").fetchone()
        if row:
            self.fts5 = True
            self._fts_contentless = "content=''" in (row[0] or "") \
                or 'content=""' in (row[0] or "")
            return
        try:
            c.execute(
                "CREATE VIRTUAL TABLE catalog_fts USING fts5("
                "label_text, content='', contentless_delete=1)")
            self.fts5 = True
            self._fts_contentless = True
            return
        except sqlite3.Error:
            pass
        try:
            c.execute(
                "CREATE VIRTUAL TABLE catalog_fts USING fts5("
                "eid UNINDEXED, label_text, tokenize='unicode61')")
            self.fts5 = True
            self._fts_contentless = False
        except sqlite3.Error:
            self.fts5 = False

    def _migrate_v1(self):
        """v1 text schema -> v2 dictionary schema, one transaction.
        Counts are verified before the old tables are dropped; any
        failure rolls back and the v1 DB is left untouched."""
        c = self.db
        old_tables = {r[0] for r in c.execute(
            "SELECT name FROM sqlite_master WHERE type='table'")}
        cat_cols = [r[1] for r in c.execute("PRAGMA table_info(catalog)")]
        has_norm = "vec_norm2" in cat_cols
        counts = {}
        for t in ("catalog", "entry_tags", "vectors"):
            counts[t] = c.execute(
                "SELECT COUNT(*) FROM %s" % t).fetchone()[0] \
                if t in old_tables else 0
        c.execute("BEGIN IMMEDIATE")
        try:
            for t in ("catalog", "entry_tags", "vectors", "term_df",
                      "tag_edges", "catalog_fts"):
                if t in old_tables:
                    c.execute("ALTER TABLE %s RENAME TO %s_old_v1"
                              % (t, t))
            c.executescript(self._V2_TABLES)
            # dictionaries
            strings = set()
            for r in c.execute(
                    "SELECT DISTINCT node_id,node_name,owner,category "
                    "FROM catalog_old_v1"):
                strings.update(x or "" for x in r)
            strings.add("")
            str_ids = {s: i + 1 for i, s in enumerate(sorted(strings))}
            c.executemany("INSERT INTO strings(id,s) VALUES(?,?)",
                          [(i, s) for s, i in str_ids.items()])
            term_df = {}
            if "term_df" in old_tables:
                term_df = {r[0]: r[1] for r in c.execute(
                    "SELECT term,df FROM term_df_old_v1")}
            if "vectors" in old_tables:
                for (t,) in c.execute(
                        "SELECT DISTINCT term FROM vectors_old_v1"):
                    term_df.setdefault(t, 0)
            term_ids = {t: i + 1 for i, t in enumerate(sorted(term_df))}
            c.executemany(
                "INSERT INTO terms(id,term,df) VALUES(?,?,?)",
                [(i, t, term_df[t]) for t, i in term_ids.items()])
            tag_set = set()
            if "entry_tags" in old_tables:
                tag_set = {r[0] for r in c.execute(
                    "SELECT DISTINCT tag FROM entry_tags_old_v1")}
            if "tag_edges" in old_tables:
                for a, b in c.execute(
                        "SELECT a,b FROM tag_edges_old_v1"):
                    tag_set.add(a)
                    tag_set.add(b)
            tag_ids = {t: i + 1 for i, t in enumerate(sorted(tag_set))}
            c.executemany("INSERT INTO tags(id,tag) VALUES(?,?)",
                          [(i, t) for t, i in tag_ids.items()])
            # Stream old entry_tags/vectors once (old PK order):
            # build new rows + packed per-entry id lists in Python.
            # (SQL joins + per-entry UPDATEs for the packed lists
            # made a 20k migration take ~28s.)
            eid_int_of = {}
            tag_rows, vec_rows = [], []
            tag_packed, vec_packed = {}, {}
            if "entry_tags" in old_tables:
                cur_eid, ids = None, []
                for eid_text, tag in c.execute(
                        "SELECT eid,tag FROM entry_tags_old_v1 "
                        "ORDER BY eid,tag"):
                    if eid_text != cur_eid:
                        if cur_eid is not None:
                            tag_packed[cur_eid] = _pack_ids(ids)
                        cur_eid, ids = eid_text, []
                    tid = tag_ids[tag]
                    ids.append(tid)
                    tag_rows.append((tid, eid_text))
                if cur_eid is not None:
                    tag_packed[cur_eid] = _pack_ids(ids)
            if "vectors" in old_tables:
                cur_eid, ids = None, []
                for eid_text, term, tf in c.execute(
                        "SELECT eid,term,tf FROM vectors_old_v1 "
                        "ORDER BY eid,term"):
                    if eid_text != cur_eid:
                        if cur_eid is not None:
                            vec_packed[cur_eid] = _pack_ids(ids)
                        cur_eid, ids = eid_text, []
                    tid = term_ids[term]
                    ids.append(tid)
                    vec_rows.append((tid, eid_text, tf))
                if cur_eid is not None:
                    vec_packed[cur_eid] = _pack_ids(ids)
            rows = []
            norm_sql = "vec_norm2" if has_norm else "0"
            seq = 0
            for r in c.execute(
                    "SELECT eid,node_id,node_name,owner,category,"
                    "min_level,content_hash,updated_at,%s "
                    "FROM catalog_old_v1 ORDER BY rowid" % norm_sql):
                seq += 1
                eid_int = _eid_to_int(r[0])  # raises on bad eid
                eid_int_of[r[0]] = eid_int
                rows.append((
                    eid_int, str_ids[r[1] or ""], str_ids[r[2] or ""],
                    str_ids[r[3] or ""], str_ids[r[4] or ""],
                    int(r[5]), _hash_to_blob(r[6]), int(r[7] or 0),
                    float(r[8] or 0),
                    tag_packed.get(r[0], b""),
                    vec_packed.get(r[0], b""), seq))
            rows.sort(key=lambda r: r[0])  # PK order: fast btree fill
            c.executemany(
                "INSERT INTO catalog VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                rows)
            # orphan tag/vector rows (eid not in catalog) are a
            # corrupt v1 db: count check below would catch a drop,
            # so fail explicitly here instead
            for rows_, name in ((tag_rows, "entry_tags"),
                                (vec_rows, "vectors")):
                orphans = [e for _t, e, *_ in
                           ((r[0], r[1]) for r in rows_)
                           if e not in eid_int_of]
                if orphans:
                    raise ValueError(
                        "migration: %d orphan %s rows (eid not in "
                        "catalog, e.g. %s); rolling back"
                        % (len(orphans), name, orphans[0]))
            tag_ins = sorted((tid, eid_int_of[e]) for tid, e in tag_rows)
            vec_ins = sorted((tid, eid_int_of[e], tf)
                             for tid, e, tf in vec_rows)
            c.executemany(
                "INSERT OR IGNORE INTO entry_tags VALUES(?,?)", tag_ins)
            c.executemany(
                "INSERT OR IGNORE INTO vectors VALUES(?,?,?)", vec_ins)
            if "tag_edges" in old_tables:
                merged, edge_seq = {}, {}
                for a, b, w in c.execute(
                        "SELECT a,b,weight FROM tag_edges_old_v1 "
                        "ORDER BY rowid"):
                    x, y = sorted((tag_ids[a], tag_ids[b]))
                    if x != y:
                        if (x, y) not in merged:
                            edge_seq[(x, y)] = len(edge_seq) + 1
                        merged[(x, y)] = merged.get((x, y), 0) + int(w)
                c.executemany(
                    "INSERT INTO tag_edges VALUES(?,?,?,?)",
                    [(a, b, w, edge_seq[(a, b)])
                     for (a, b), w in merged.items() if w > 0])
            # FTS: contentless, rowid=eid; carry old label text over
            self._init_fts()
            if self.fts5 and "catalog_fts" in old_tables:
                fts_rows = sorted((eid_int_of[e], label)
                            for e, label in c.execute(
                                "SELECT eid,label_text "
                                "FROM catalog_fts_old_v1")
                            if e in eid_int_of)
                if self._fts_contentless:
                    c.executemany(
                        "INSERT INTO catalog_fts(rowid,label_text) "
                        "VALUES(?,?)", fts_rows)
                else:
                    c.executemany(
                        "INSERT INTO catalog_fts(eid,label_text) "
                        "VALUES(?,?)",
                        [(_eid_to_hex(e), label) for e, label in fts_rows])
            elif self.fts5:
                self._rebuild_fts(c, str_ids, tag_ids)
            # backfill norms that v1 never computed
            zero = c.execute(
                "SELECT COUNT(*) FROM catalog WHERE vec_norm2<=0"
            ).fetchone()[0]
            if zero and counts["vectors"]:
                self._backfill_norms(c, term_df)
            for t, want in counts.items():
                got = c.execute(
                    "SELECT COUNT(*) FROM %s" % t).fetchone()[0]
                if got != want:
                    raise ValueError(
                        "migration count mismatch %s: old=%d new=%d; "
                        "rolling back" % (t, want, got))
            for t in ("catalog", "entry_tags", "vectors", "term_df",
                      "tag_edges", "catalog_fts"):
                if t in old_tables:
                    c.execute("DROP TABLE %s_old_v1" % t)
            c.execute(
                "INSERT OR REPLACE INTO meta VALUES('schema_version',?)",
                (str(SCHEMA_VERSION),))
            c.commit()
        except Exception:
            c.rollback()
            raise
        try:
            c.execute("PRAGMA wal_checkpoint(TRUNCATE)")
            c.execute("VACUUM")
        except sqlite3.Error:
            pass

    def _rebuild_fts(self, c, str_ids, tag_ids):
        by_id = {i: s for s, i in str_ids.items()}
        tag_by_id = {i: t for t, i in tag_ids.items()}
        rows = []
        for r in c.execute(
                "SELECT eid,name_ref,owner_ref,cat_ref,tag_ids "
                "FROM catalog"):
            kws = [tag_by_id[i][3:] for i in _unpack_ids(r[4])
                   if tag_by_id.get(i, "").startswith("kw:")]
            label = self._label_text(by_id[r[3]], kws, by_id[r[2]],
                                     by_id[r[1]])
            rows.append((r[0], label) if self._fts_contentless
                        else (_eid_to_hex(r[0]), label))
        if self._fts_contentless:
            c.executemany(
                "INSERT INTO catalog_fts(rowid,label_text) VALUES(?,?)",
                rows)
        else:
            c.executemany(
                "INSERT INTO catalog_fts(eid,label_text) VALUES(?,?)",
                rows)

    def _backfill_norms(self, c, term_df):
        n = max(c.execute("SELECT COUNT(*) FROM catalog").fetchone()[0], 1)
        df_by_id = {r[0]: r[1] for r in c.execute(
            "SELECT id,df FROM terms")}
        updates, cur_eid, norm2 = [], None, 0.0
        cur = c.execute(
            "SELECT eid,term_id,tf FROM vectors ORDER BY eid")
        while True:
            batch = cur.fetchmany(DF_FETCH_CHUNK)
            if not batch:
                break
            for eid, tid, tf in batch:
                if eid != cur_eid:
                    if cur_eid is not None and norm2 > 0:
                        updates.append((norm2, cur_eid))
                    cur_eid, norm2 = eid, 0.0
                if tf > 0:
                    idf = math.log((n + 1) / (df_by_id.get(tid, 0) + 1)) + 1
                    norm2 += ((1 + math.log(tf)) * idf) ** 2
        if cur_eid is not None and norm2 > 0:
            updates.append((norm2, cur_eid))
        c.executemany(
            "UPDATE catalog SET vec_norm2=? WHERE eid=? AND vec_norm2<=0",
            updates)

    # ------------------------------------------------------- dictionaries
    def _pragma_data_version(self):
        try:
            return self.db.execute("PRAGMA data_version").fetchone()[0]
        except sqlite3.Error:
            return None

    def _refresh_external(self):
        """Another connection committed: drop stale caches."""
        version = self._pragma_data_version()
        if version is not None and self._data_version is not None \
                and version != self._data_version \
                and not self._df_delta and not self._edge_delta:
            self._str_ids = self._str_by_id = None
            self._term_ids = self._term_by_id = None
            self._tag_ids = self._tag_by_id = None
            self._df_cache = None
            self._count_cache = None
        self._data_version = version

    def _load_dict(self, table, col):
        rows = self.db.execute(
            "SELECT id,%s FROM %s" % (col, table)).fetchall()
        return ({r[1]: r[0] for r in rows}, {r[0]: r[1] for r in rows})

    def _ensure(self, table, col, values, cache_attr, by_id_attr):
        cache = getattr(self, cache_attr)
        if cache is None:
            cache, by_id = self._load_dict(table, col)
            setattr(self, cache_attr, cache)
            setattr(self, by_id_attr, by_id)
        missing = sorted(v for v in dict.fromkeys(values)
                         if v not in cache)
        if missing:
            self.db.executemany(
                "INSERT OR IGNORE INTO %s(%s) VALUES(?)" % (table, col),
                [(v,) for v in missing])
            marks = ",".join("?" * len(missing))
            by_id = getattr(self, by_id_attr)
            for r in self.db.execute(
                    "SELECT id,%s FROM %s WHERE %s IN (%s)"
                    % (col, table, col, marks), missing):
                cache[r[1]] = r[0]
                by_id[r[0]] = r[1]
        return cache

    def _ensure_strings(self, values):
        return self._ensure("strings", "s", values,
                            "_str_ids", "_str_by_id")

    def _ensure_terms(self, values):
        return self._ensure("terms", "term", values,
                            "_term_ids", "_term_by_id")

    def _ensure_tags(self, values):
        return self._ensure("tags", "tag", values,
                            "_tag_ids", "_tag_by_id")

    def _string(self, ref):
        if self._str_by_id is None:
            self._ensure_strings(())
        return self._str_by_id.get(ref, "")

    def _tag(self, tag_id):
        if self._tag_by_id is None:
            self._ensure_tags(())
        return self._tag_by_id.get(tag_id, "")

    def _clear_caches(self):
        self._str_ids = self._str_by_id = None
        self._term_ids = self._term_by_id = None
        self._tag_ids = self._tag_by_id = None
        self._df_cache = None
        self._df_delta.clear()
        self._edge_delta.clear()
        self._count_cache = None
        self._seq_cache = None

    def _rollback(self):
        try:
            self.db.rollback()
        finally:
            self._clear_caches()

    def _write_txn(self):
        """Context manager: BEGIN IMMEDIATE write transaction
        (R4 B8). Quota/binding checks and the insert they guard
        must be atomic against a second MidLayer instance or
        process on the same DB -- with a deferred transaction
        both instances passed the quota check before either
        wrote. Caller holds self._lock. Nested entry (already
        in a transaction) is a no-op; the outermost exit
        commits, an exception rolls back and clears caches."""
        mid = self

        class _Txn:
            def __enter__(self):
                self.own = not mid.db.in_transaction
                if self.own:
                    mid.db.execute("BEGIN IMMEDIATE")
                return mid

            def __exit__(self, exc_type, exc, tb):
                if not self.own:
                    return False
                if exc_type is not None:
                    mid._rollback()
                elif mid.db.in_transaction:
                    mid.db.commit()
                return False

        return _Txn()

    def _gc_dictionary(self, tag_ids=(), term_ids=(),
                       string_ids=()):
        """Reclaim dictionary rows orphaned by a label
        update/remove (R4 B6 quota churn): repeatedly
        relabeling one eid with fresh keywords/owner/name
        used to grow tags/terms/strings (and the in-memory
        caches) without bound while the eid quota never
        moved. Candidates are the old row's dictionary ids;
        a candidate still referenced by any catalog row,
        entry_tags/vectors row or eid binding is kept.
        Caller holds _lock and a write transaction; deletions
        commit/roll back with the label change."""
        for tid in dict.fromkeys(tag_ids):
            if self.db.execute(
                    "SELECT 1 FROM entry_tags WHERE tag_id=? "
                    "LIMIT 1", (tid,)).fetchone() is None:
                row = self.db.execute(
                    "SELECT tag FROM tags WHERE id=?",
                    (tid,)).fetchone()
                self.db.execute(
                    "DELETE FROM tags WHERE id=?", (tid,))
                self.db.execute(
                    "DELETE FROM tag_edges WHERE a=? OR b=?",
                    (tid, tid))
                if row is not None:
                    if self._tag_ids is not None:
                        self._tag_ids.pop(row[0], None)
                    if self._tag_by_id is not None:
                        self._tag_by_id.pop(tid, None)
        for tid in dict.fromkeys(term_ids):
            if self.db.execute(
                    "SELECT 1 FROM vectors WHERE term_id=? "
                    "LIMIT 1", (tid,)).fetchone() is None:
                row = self.db.execute(
                    "SELECT term FROM terms WHERE id=?",
                    (tid,)).fetchone()
                self.db.execute(
                    "DELETE FROM terms WHERE id=?", (tid,))
                if row is not None:
                    if self._term_ids is not None:
                        self._term_ids.pop(row[0], None)
                    if self._term_by_id is not None:
                        self._term_by_id.pop(tid, None)
                    if self._df_cache is not None:
                        self._df_cache.pop(row[0], None)
                self._df_delta.pop(tid, None)
        for sid in dict.fromkeys(string_ids):
            if sid is None:
                continue
            # "" is the shared empty-string row; keep it.
            row = self.db.execute(
                "SELECT s FROM strings WHERE id=?",
                (sid,)).fetchone()
            if row is None or row[0] == "":
                continue
            if self.db.execute(
                    "SELECT 1 FROM catalog WHERE node_ref=? "
                    "OR name_ref=? OR owner_ref=? OR cat_ref=? "
                    "LIMIT 1", (sid, sid, sid, sid)).fetchone() \
                    is not None:
                continue
            if self.db.execute(
                    "SELECT 1 FROM eid_bindings WHERE "
                    "node_ref=? OR owner_ref=? LIMIT 1",
                    (sid, sid)).fetchone() is not None:
                continue
            self.db.execute(
                "DELETE FROM strings WHERE id=?", (sid,))
            if self._str_ids is not None:
                self._str_ids.pop(row[0], None)
            if self._str_by_id is not None:
                self._str_by_id.pop(sid, None)

    # ---------------------------------------------------------- labels
    def extract_labels(self, title, text):
        """Node-side auto-tagging: category + top keywords.

        Keyword score = tf (title x3) * idf, using the catalog's
        current document frequencies. Single CJK chars are dropped
        when bigrams exist (they are too broad as labels).
        """
        category, _ = classify(title, text)
        tf = Counter()
        for t in tokens(title):
            tf[t] += 3
        for t in tokens(text):
            tf[t] += 1
        n = self._count()
        if self._df_cache is None:
            self._df("")
        df_cache = self._df_cache
        covered = set()
        for t in tf:
            if len(t) == 2:
                covered.update(t)
        scored = []
        for term, count in tf.items():
            if term in STOPWORDS:
                continue
            if not term.isalpha():
                continue  # codes/ids/numbers are never labels
            if len(term) == 1 and ord(term) < 128:
                continue
            if len(term) == 1 and term in covered:
                continue
            df = df_cache.get(term, 0)
            idf = math.log((n + 1) / (df + 1)) + 1
            scored.append((term, (1 + math.log(count)) * idf, count))
        scored.sort(key=lambda x: -x[1])
        # Coordinated scale knobs: extraction never emits more
        # keywords than a label packet may carry, so raising
        # IPIN_MID_MAX_KEYWORDS alone cannot make this code
        # produce packets it then refuses (raise
        # IPIN_MID_MAX_PACKET_KEYWORDS on node+shard to widen).
        keywords = [t for t, _, _ in scored[
            :min(MAX_KEYWORDS, MAX_PACKET_KEYWORDS)]]
        return category, keywords, tf

    def _count(self):
        # Cached: COUNT(*) per indexed/extracted entry was O(N^2)
        # over a sync batch (the 100k sync hot path).
        if self._count_cache is None:
            self._count_cache = self.db.execute(
                "SELECT COUNT(*) FROM catalog").fetchone()[0]
        return self._count_cache

    def _df(self, term):
        if self._df_cache is None:
            self._df_cache = {r[0]: r[1] for r in self.db.execute(
                "SELECT term,df FROM terms")}
        return self._df_cache.get(term, 0)

    def _bump_df(self, term_id, term, delta):
        if self._df_cache is None:
            self._df(term)
        self._df_cache[term] = self._df_cache.get(term, 0) + delta
        self._df_delta[term_id] += delta

    def _flush_pending(self):
        """Apply batched df / tag-edge deltas (one executemany each
        instead of one upsert per term/pair per entry)."""
        if self._df_delta:
            bad = [t for t, d in self._df_delta.items()
                   if self._df_cache is not None
                   and self._term_by_id is not None
                   and self._df_cache.get(self._term_by_id.get(t, ""), 0) < 0]
            if bad:
                raise ValueError(
                    "term df would go negative for term ids %r; "
                    "catalog corrupt, refusing" % (bad[:5],))
            self.db.executemany(
                "UPDATE terms SET df=df+? WHERE id=?",
                [(d, t) for t, d in self._df_delta.items() if d])
            self._df_delta.clear()
        if self._edge_delta:
            items = [(a, b, d) for (a, b), d in self._edge_delta.items()
                     if d]
            if self._edge_seq_cache is None:
                self._edge_seq_cache = self.db.execute(
                    "SELECT COALESCE(MAX(seq),0) FROM tag_edges"
                ).fetchone()[0]
            existing = set()
            for i in range(0, len(items), SQL_CHUNK):
                part = items[i:i + SQL_CHUNK]
                marks = ",".join("(?,?)" for _ in part)
                args = [v for a, b, _ in part for v in (a, b)]
                existing.update(
                    (r[0], r[1]) for r in self.db.execute(
                        "SELECT a,b FROM tag_edges WHERE (a,b) IN (%s)"
                        % marks, args))
            new_rows, upd_rows = [], []
            for a, b, d in items:
                if (a, b) in existing:
                    upd_rows.append((d, a, b))
                elif d > 0:
                    self._edge_seq_cache += 1
                    new_rows.append((a, b, d, self._edge_seq_cache))
                # d<0 for a nonexistent edge: nothing to subtract
            self.db.executemany(
                "INSERT INTO tag_edges VALUES(?,?,?,?)", new_rows)
            self.db.executemany(
                "UPDATE tag_edges SET weight=weight+? "
                "WHERE a=? AND b=?", upd_rows)
            self.db.executemany(
                "DELETE FROM tag_edges WHERE a=? AND b=? AND weight<=0",
                [(a, b) for a, b, d in items if d < 0])
            self._edge_delta.clear()

    def _label_text(self, category, keywords, owner, node_name):
        parts = [category, owner, node_name] + list(keywords)
        return " ".join(p for p in parts if p)

    def _tags_for(self, category, keywords, owner, node_name, min_level):
        tags = ["cat:" + category]
        tags += ["kw:" + k for k in keywords]
        if owner:
            tags.append("owner:" + owner)
        if node_name:
            tags.append("node:" + node_name)
        tags.append("perm:%d" % min_level)
        return tags

    def _adjust_edges(self, tag_strings, delta):
        # graph edges only among category + keyword tags; owner/node/
        # permission tags are filters, not graph nodes (edge count).
        # Deltas are batched in memory and flushed once per sync.
        names = sorted(t for t in tag_strings
                       if t.startswith(("cat:", "kw:")))[:MAX_GRAPH_TAGS]
        if len(names) < 2:
            return
        ids = self._ensure_tags(names)
        key = tuple(sorted(ids[t] for t in names))
        pairs = self._edge_pair_cache.get(key)
        if pairs is None:
            if _over(len(self._edge_pair_cache), EDGE_PAIR_CACHE_MAX):
                self._edge_pair_cache.clear()
            pairs = tuple((key[i], key[j])
                          for i in range(len(key))
                          for j in range(i + 1, len(key)))
            self._edge_pair_cache[key] = pairs
        if delta == 1:
            self._edge_delta.update(pairs)
        elif delta == -1:
            self._edge_delta.subtract(pairs)
        else:
            for pair in pairs:
                self._edge_delta[pair] += delta

    def _catalog_row(self, eid_int):
        r = self.db.execute(
            "SELECT * FROM catalog WHERE eid=?", (eid_int,)).fetchone()
        if r is None:
            return None
        return {
            "eid": _eid_to_hex(r["eid"]), "eid_int": r["eid"],
            "node_id": self._string(r["node_ref"]),
            "node_name": self._string(r["name_ref"]),
            "owner": self._string(r["owner_ref"]),
            "category": self._string(r["cat_ref"]),
            # tampered/out-of-range min_level fails closed to 3
            "min_level": (r["min_level"] if type(r["min_level"]) is int
                          and r["min_level"] in (1, 2, 3) else 3),
            "content_hash": _hash_from_blob(r["content_hash"]),
            "updated_at": r["updated_at"], "vec_norm2": r["vec_norm2"],
            "tag_id_list": _unpack_ids(r["tag_ids"]),
            "vec_id_list": _unpack_ids(r["vec_ids"]),
        }

    # ------------------------------------------------ eid binding
    def _eid_binding(self, eid_int):
        """(node_id, owner, verified) binding or None.

        Eid ownership proof (Grid residual A): a packet may
        carry eid_proof {v:1, title}; the shard verifies
        eid == entry_id(node_id, title) and marks the binding
        verified. The title is transient proof only -- never
        stored, indexed or logged. A squatter cannot forge it
        for a victim eid (preimage), so a verified claim
        DISPLACES a foreign unverified (provisional) binding
        and its catalog row. Old frames without proof bind
        provisionally: query/fetch hits carry
        eid_verified=false (marked, never presented verified),
        they cannot displace anything, and a later verified
        claim by the real owner takes the eid over.
        $IPIN_MID_REQUIRE_EID_PROOF=1 rejects unproven first
        claims outright (post-upgrade strict mode)."""
        r = self.db.execute(
            "SELECT sn.s AS node_id, so.s AS owner, "
            "b.verified AS verified "
            "FROM eid_bindings b "
            "JOIN strings sn ON sn.id=b.node_ref "
            "JOIN strings so ON so.id=b.owner_ref "
            "WHERE b.eid=?", (eid_int,)).fetchone()
        return (r["node_id"], r["owner"],
                bool(r["verified"])) if r else None

    def eid_verified(self, eid):
        """True only when this eid has an eid_proof-verified
        binding (R5 B-H3). A provisional first-reporter binding
        -- or no binding at all -- reads as unverified, so a hit
        or a fetched body can never be presented as the real
        owner's content without proof."""
        try:
            b = self._eid_binding(_eid_to_int(eid))
        except Exception:
            return False
        return bool(b and b[2])

    def _check_eid_binding(self, pkt):
        """Claim check. Returns (binding, action) with action
        own|none|displace; raises on foreign verified binding,
        unproven claim against a foreign binding, or strict
        mode unproven first claim."""
        binding = self._eid_binding(_eid_to_int(pkt["eid"]))
        if binding is None:
            if not pkt.get("eid_verified") and os.environ.get(
                    "IPIN_MID_REQUIRE_EID_PROOF", ""
            ).strip().lower() in ("1", "true", "yes"):
                raise PermissionError(
                    "eid_proof required "
                    "(IPIN_MID_REQUIRE_EID_PROOF); unproven "
                    "first claim refused")
            return None, "none"
        if binding[0] == pkt["node_id"]:
            return binding, "own"
        if pkt.get("eid_verified") and not binding[2]:
            return binding, "displace"
        raise PermissionError(
            "eid bound to another node (%s); label refused"
            % ("verified" if binding[2]
               else "unverified first reporter"))

    def _bind_eid(self, pkt, action="none"):
        """Record/upgrade/displace binding; caller holds _lock
        and a transaction, strings preregistered. Verified
        only ever upgrades (own re-report without proof keeps
        a verified binding verified)."""
        str_ids = self._ensure_strings(())
        eid_int = _eid_to_int(pkt["eid"])
        verified = 1 if pkt.get("eid_verified") else 0
        if action == "displace":
            self.db.execute(
                "INSERT OR REPLACE INTO eid_bindings"
                "(eid,node_ref,owner_ref,first_seen,verified) "
                "VALUES(?,?,?,?,?)",
                (eid_int, str_ids[pkt["node_id"]],
                 str_ids[pkt.get("owner", "")],
                 int(time.time()), verified))
            return
        self.db.execute(
            "INSERT OR IGNORE INTO eid_bindings"
            "(eid,node_ref,owner_ref,first_seen,verified) "
            "VALUES(?,?,?,?,?)",
            (eid_int, str_ids[pkt["node_id"]],
             str_ids[pkt.get("owner", "")], int(time.time()),
             verified))
        if verified:
            self.db.execute(
                "UPDATE eid_bindings SET verified=1 WHERE eid=? "
                "AND node_ref=?",
                (eid_int, str_ids[pkt["node_id"]]))

    def forget_eid_binding(self, eid):
        with self._lock, self._write_txn():
            return self._forget_eid_binding_inner(eid)

    def _forget_eid_binding_inner(self, eid):
        """Operator-only local recovery: drop an eid binding so
        the verified owner can re-report after a squat. Refused
        while a catalog row exists (remove/revoke it first, so
        this can never silently re-route a live label)."""
        with self._lock:
            self._refresh_external()
            eid_int = _eid_to_int(eid)
            if self._catalog_row(eid_int) is not None:
                raise PermissionError(
                    "catalog row exists; remove/revoke the label "
                    "before forgetting its eid binding")
            cur = self.db.execute(
                "DELETE FROM eid_bindings WHERE eid=?", (eid_int,))
            self.db.commit()
            return cur.rowcount > 0

    def _node_catalog_count(self, node_id):
        return self.db.execute(
            "SELECT COUNT(*) FROM catalog c JOIN strings s "
            "ON s.id=c.node_ref WHERE s.s=?",
            (node_id,)).fetchone()[0]

    def _node_binding_count(self, node_id):
        return self.db.execute(
            "SELECT COUNT(*) FROM eid_bindings b JOIN strings s "
            "ON s.id=b.node_ref WHERE s.s=?",
            (node_id,)).fetchone()[0]

    def _check_node_quota(self, node_id, new_eids):
        """R3 N6 per-node quota on ingest: new eids refused when
        the node's catalog rows OR bindings reach the quota
        (bindings count stops report/remove cycling from filling
        the binding table). Updating own existing eids is free."""
        if not new_eids or MAX_CATALOG_PER_NODE <= 0:
            return
        used = max(self._node_catalog_count(node_id),
                   self._node_binding_count(node_id))
        if used + new_eids > MAX_CATALOG_PER_NODE:
            raise ValueError(
                "per-node catalog quota %d reached for this node "
                "(%d used, %d new); refusing new labels (raise "
                "IPIN_MID_MAX_CATALOG_PER_NODE or add a shard)"
                % (MAX_CATALOG_PER_NODE, used, new_eids))

    @staticmethod
    def _packet_signature(pkt):
        """Full label signature for unchanged detection. Every
        field that reaches the catalog is included -- keywords,
        vector and node_name too: comparing only hash/level/
        owner/category reported "unchanged" while silently
        keeping stale keywords searchable (R2 audit)."""
        keywords = list(dict.fromkeys(pkt.get("keywords", [])))
        vec = pkt.get("vector") or {k: 1.0 for k in keywords}
        vec = tuple(sorted(
            (str(t), float(tf)) for t, tf in vec.items() if tf > 0))
        return (pkt["content_hash"],
                int(pkt.get("min_level", 3)), pkt.get("owner", ""),
                pkt["category"], pkt.get("node_id", ""),
                pkt.get("node_name", ""), tuple(keywords), vec)

    def _row_signature(self, row):
        keywords = [self._tag(t)[3:] for t in row["tag_id_list"]
                    if self._tag(t).startswith("kw:")]
        vec = ()
        if row["vec_id_list"]:
            if self._term_by_id is None:
                self._ensure_terms(())
            marks = ",".join("?" * len(row["vec_id_list"]))
            vec = tuple(sorted(
                (self._term_by_id.get(r[0], ""), float(r[1]))
                for r in self.db.execute(
                    "SELECT term_id,tf FROM vectors WHERE eid=? "
                    "AND term_id IN (%s)" % marks,
                    [row["eid_int"]] + list(row["vec_id_list"]))))
        return (row["content_hash"], row["min_level"], row["owner"],
                row["category"], row["node_id"], row["node_name"],
                tuple(keywords), vec)

    def _bulk_row_signatures(self, eid_hex_list):
        """{eid: full signature} for many rows, chunked queries
        (unchanged candidates on a large resync must not become
        one vector query per entry)."""
        out = {}
        ints = [_eid_to_int(e) for e in eid_hex_list]
        rows = {}
        for i in range(0, len(ints), SQL_CHUNK):
            part = ints[i:i + SQL_CHUNK]
            marks = ",".join("?" * len(part))
            for r in self.db.execute(
                    "SELECT c.eid,c.content_hash,c.min_level,"
                    "c.tag_ids,sn.s AS node_id,sname.s AS node_name,"
                    "so.s AS owner,sc.s AS category FROM catalog c "
                    "JOIN strings sn ON sn.id=c.node_ref "
                    "JOIN strings sname ON sname.id=c.name_ref "
                    "JOIN strings so ON so.id=c.owner_ref "
                    "JOIN strings sc ON sc.id=c.cat_ref "
                    "WHERE c.eid IN (%s)" % marks, part):
                rows[r["eid"]] = {
                    "eid": _eid_to_hex(r["eid"]),
                    "node_id": r["node_id"],
                    "node_name": r["node_name"],
                    "owner": r["owner"],
                    "category": r["category"],
                    "min_level": (r["min_level"]
                                  if r["min_level"] in (1, 2, 3)
                                  else 3),
                    "content_hash": _hash_from_blob(
                        r["content_hash"]),
                    "tag_id_list": _unpack_ids(r["tag_ids"])} 
        vecs = {eid_int: [] for eid_int in rows}
        if rows:
            if self._term_by_id is None:
                self._ensure_terms(())
            keys = list(rows)
            for i in range(0, len(keys), SQL_CHUNK):
                part = keys[i:i + SQL_CHUNK]
                marks = ",".join("?" * len(part))
                for eid_int, tid, tf in self.db.execute(
                        "SELECT eid,term_id,tf FROM vectors "
                        "WHERE eid IN (%s)" % marks, part):
                    vecs[eid_int].append(
                        (self._term_by_id.get(tid, ""), float(tf)))
        if self._tag_by_id is None:
            self._ensure_tags(())
        tag_by_id = self._tag_by_id
        for eid_int, row in rows.items():
            keywords = [tag[3:] for tag in
                        (tag_by_id.get(t, "")
                         for t in row["tag_id_list"])
                        if tag.startswith("kw:")]
            out[row["eid"]] = (
                row["content_hash"], row["min_level"], row["owner"],
                row["category"], row["node_id"], row["node_name"],
                tuple(keywords), tuple(sorted(vecs[eid_int])))
        return out

    def _row_keywords_vector(self, eid_int):
        row = self._catalog_row(eid_int)
        if row is None:
            return [], {}
        sig = self._row_signature(row)
        return list(sig[6]), dict(sig[7])

    def remove_node_packets(self, node_id):
        with self._lock, self._write_txn():
            return self._remove_node_packets_inner(node_id)

    def count_node_packets(self, node_id):
        """Catalog labels currently held for node_id (revoke
        takedown-debt check, R4 B4)."""
        with self._lock:
            self._refresh_external()
            return self._node_catalog_count(node_id)

    def _remove_node_packets_inner(self, node_id):
        """Drop every catalog label owned by node_id (join
        revoke/reject takedown: a revoked node's labels must
        stop being queryable at level 2, not just unroutable).
        Returns the number removed."""
        with self._lock:
            self._refresh_external()
            eids = [_eid_to_hex(r[0]) for r in self.db.execute(
                "SELECT c.eid FROM catalog c JOIN strings s "
                "ON s.id=c.node_ref WHERE s.s=?", (node_id,))]
            if not eids:
                return 0
            try:
                removed = sum(1 for eid in eids
                              if self._remove_entry(eid))
                self._flush_pending()
                self.db.commit()
            except Exception:
                self._rollback()
                raise
            return removed

    def _remove_entry(self, eid):
        eid_int = _eid_to_int(eid)
        row = self._catalog_row(eid_int)
        if row is None:
            return False
        refs = self.db.execute(
            "SELECT node_ref,name_ref,owner_ref,cat_ref "
            "FROM catalog WHERE eid=?", (eid_int,)).fetchone()
        tag_strings = [self._tag(t) for t in row["tag_id_list"]]
        self._adjust_edges(tag_strings, -1)
        if row["tag_id_list"]:
            self.db.executemany(
                "DELETE FROM entry_tags WHERE tag_id=? AND eid=?",
                [(t, eid_int) for t in row["tag_id_list"]])
        if row["vec_id_list"]:
            if self._term_by_id is None:
                self._ensure_terms(())
            for tid in row["vec_id_list"]:
                self._bump_df(tid, self._term_by_id.get(tid, ""), -1)
            self.db.executemany(
                "DELETE FROM vectors WHERE term_id=? AND eid=?",
                [(t, eid_int) for t in row["vec_id_list"]])
        if self.fts5:
            if self._fts_contentless:
                self.db.execute(
                    "DELETE FROM catalog_fts WHERE rowid=?", (eid_int,))
            else:
                self.db.execute(
                    "DELETE FROM catalog_fts WHERE eid=?", (eid,))
        self.db.execute("DELETE FROM catalog WHERE eid=?", (eid_int,))
        if self._count_cache is not None:
            self._count_cache -= 1
        # R4 B6: reclaim this row's orphaned dictionary rows
        # so relabel churn cannot grow them without bound.
        self._gc_dictionary(
            tag_ids=row["tag_id_list"],
            term_ids=row["vec_id_list"],
            string_ids=tuple(refs) if refs else ())
        return True

    def _validate_packet(self, pkt):
        if not isinstance(pkt, dict):
            raise ValueError("label packet must be a dict")
        _eid_to_int(pkt.get("eid"))  # raises with explicit message
        for field, cap in (("node_id", MAX_ID_CHARS),
                           ("node_name", MAX_LABEL_CHARS),
                           ("owner", MAX_LABEL_CHARS),
                           ("category", MAX_LABEL_CHARS),
                           ("content_hash", 128)):
            v = pkt.get(field, "")
            if not isinstance(v, str) or len(v) > cap or _CONTROL_RE.search(v):
                raise ValueError(
                    "packet %s must be a string <=%d chars without "
                    "control characters (got %r); refusing, not "
                    "truncating" % (field, cap, v))
        if not pkt.get("node_id"):
            raise ValueError("packet node_id required")
        if not pkt.get("category"):
            raise ValueError("packet category required")
        keywords = pkt.get("keywords", [])
        if not isinstance(keywords, list) \
                or len(keywords) > MAX_PACKET_KEYWORDS \
                or not all(isinstance(k, str)
                           and 0 < len(k) <= MAX_LABEL_CHARS
                           for k in keywords):
            raise ValueError(
                "packet keywords must be <=%d strings of <=%d chars; "
                "refusing, not truncating"
                % (MAX_PACKET_KEYWORDS, MAX_LABEL_CHARS))
        # Missing min_level fails closed to 3 (owner-only),
        # never open to level-2 readers.
        min_level = pkt.get("min_level", 3)
        if type(min_level) is not int or min_level not in (1, 2, 3):
            raise ValueError(
                "packet min_level must be 1, 2 or 3, got %r"
                % (min_level,))
        vector = pkt.get("vector")
        if vector is not None:
            if not isinstance(vector, dict) \
                    or len(vector) > MAX_PACKET_VECTOR_TERMS:
                raise ValueError(
                    "packet vector must map <=%d terms; refusing, "
                    "not truncating" % MAX_PACKET_VECTOR_TERMS)
            for term, tf in vector.items():
                if not isinstance(term, str) \
                        or not 0 < len(term) <= MAX_LABEL_CHARS \
                        or isinstance(tf, bool) \
                        or not isinstance(tf, (int, float)) \
                        or not math.isfinite(tf) or tf < 0 \
                        or tf > 100000:
                    raise ValueError(
                        "packet vector term/tf out of range: %r=%r; "
                        "refusing" % (term, tf))
        # Eid ownership proof (only-add field): eid_proof
        # {v:1, title} proves eid == entry_id(node_id, title).
        # Title is transient: verified here, stripped, never
        # stored/indexed/logged. A present-but-wrong proof is
        # a forgery attempt -- refuse whole, never downgrade
        # silently to unverified. Absent proof = old frame:
        # provisional unverified claim (see _eid_binding).
        proof = pkt.get("eid_proof")
        eid_verified = False
        if proof is not None:
            if not isinstance(proof, dict) \
                    or set(proof) != {"v", "title"} \
                    or proof.get("v") != 1 \
                    or type(proof.get("v")) is not int \
                    or not isinstance(proof.get("title"), str) \
                    or len(proof["title"]) > MAX_TITLE_CHARS \
                    or _CONTROL_RE.search(proof["title"]):
                raise ValueError(
                    "packet eid_proof must be {v:1, title<=%d "
                    "chars, no control}; refusing"
                    % MAX_TITLE_CHARS)
            if entry_id(pkt["node_id"], proof["title"]) \
                    != pkt["eid"]:
                raise PermissionError(
                    "eid_proof does not derive this eid for "
                    "this node; label refused")
            eid_verified = True
        # dedupe keywords preserving order (explicit, not silent
        # PK-replace); packet dict is copied by callers' convention
        pkt = dict(pkt)
        pkt.pop("eid_proof", None)
        pkt.pop("title", None)  # never a stored label field
        pkt["eid_verified"] = eid_verified
        pkt["keywords"] = list(dict.fromkeys(keywords))
        pkt["min_level"] = min_level
        return pkt

    def _preregister(self, packets):
        strings, terms, tags = set(), set(), set()
        for pkt in packets:
            strings.update((pkt["node_id"], pkt.get("node_name", ""),
                            pkt.get("owner", ""), pkt["category"]))
            tags.update(self._tags_for(
                pkt["category"], pkt["keywords"],
                pkt.get("owner", ""), pkt.get("node_name", ""),
                int(pkt.get("min_level", 3))))
            vec = pkt.get("vector") or {}
            terms.update(vec if vec else pkt["keywords"])
        self._ensure_strings(strings)
        self._ensure_terms(terms)
        self._ensure_tags(tags)

    def _index_batch(self, packets):
        """Index validated, preregistered packets. Rows are built
        in Python (df/norm/edge deltas keep exact sequential
        semantics) and written with chunked executemany instead of
        4 SQL calls per entry."""
        if not packets:
            return
        str_ids = self._ensure_strings(())
        tag_id_map = self._ensure_tags(())
        term_id_map = self._ensure_terms(())
        if self._seq_cache is None:
            self._seq_cache = self.db.execute(
                "SELECT COALESCE(MAX(seq),0) FROM catalog"
            ).fetchone()[0]
        catalog_rows, tag_rows, vec_rows, fts_rows = [], [], [], []
        now = int(time.time())
        for pkt in packets:
            eid, eid_int = pkt["eid"], _eid_to_int(pkt["eid"])
            vec = pkt.get("vector") or {k: 1.0 for k in pkt["keywords"]}
            vec = {t: float(tf) for t, tf in vec.items() if tf > 0}
            n = max(self._count(), 1)
            norm2 = 0.0
            if self._df_cache is None:
                self._df("")
            df_cache = self._df_cache
            for term, tf in vec.items():
                idf = math.log((n + 1) / (df_cache.get(term, 0) + 1)) + 1
                norm2 += ((1 + math.log(tf)) * idf) ** 2
            tag_strings = self._tags_for(
                pkt["category"], pkt["keywords"], pkt.get("owner", ""),
                pkt.get("node_name", ""), int(pkt.get("min_level", 3)))
            tag_id_list = [tag_id_map[t] for t in tag_strings]
            vec_id_list = [term_id_map[t] for t in vec]
            self._seq_cache += 1
            catalog_rows.append((
                eid_int, str_ids[pkt["node_id"]],
                str_ids[pkt.get("node_name", "")],
                str_ids[pkt.get("owner", "")],
                str_ids[pkt["category"]],
                int(pkt.get("min_level", 3)),
                _hash_to_blob(pkt["content_hash"]), now, norm2,
                _pack_ids(tag_id_list), _pack_ids(vec_id_list),
                self._seq_cache))
            if self._count_cache is not None:
                self._count_cache += 1
            tag_rows.extend((t, eid_int) for t in tag_id_list)
            vec_rows.extend((term_id_map[t], eid_int, tf)
                            for t, tf in vec.items())
            for term in vec:
                self._bump_df(term_id_map[term], term, +1)
            self._adjust_edges(tag_strings, +1)
            if self.fts5:
                label = self._label_text(
                    pkt["category"], pkt["keywords"],
                    pkt.get("owner", ""), pkt.get("node_name", ""))
                fts_rows.append((eid_int, label)
                                if self._fts_contentless
                                else (eid, label))
        chunk = 20000
        for i in range(0, len(catalog_rows), chunk):
            self.db.executemany(
                "INSERT INTO catalog VALUES(?,?,?,?,?,?,?,?,?,?,?,?)",
                catalog_rows[i:i + chunk])
        for i in range(0, len(tag_rows), chunk):
            self.db.executemany(
                "INSERT OR IGNORE INTO entry_tags VALUES(?,?)",
                tag_rows[i:i + chunk])
        for i in range(0, len(vec_rows), chunk):
            self.db.executemany(
                "INSERT OR REPLACE INTO vectors VALUES(?,?,?)",
                vec_rows[i:i + chunk])
        if fts_rows:
            sql = ("INSERT INTO catalog_fts(rowid,label_text) "
                   "VALUES(?,?)" if self._fts_contentless else
                   "INSERT INTO catalog_fts(eid,label_text) VALUES(?,?)")
            for i in range(0, len(fts_rows), chunk):
                self.db.executemany(sql, fts_rows[i:i + chunk])

    def _index_entry(self, pkt):
        self._preregister([pkt])
        self._index_batch([pkt])

    # ------------------------------------------------------------ sync
    def sync_packets(self, packets, level=3, source=""):
        with self._lock, self._write_txn():
            return self._sync_packets_inner(packets, level, source)

    def _sync_packets_inner(self, packets, level=3, source=""):
        """Incremental delta sync of label packets. Only changes
        are re-indexed; the returned delta lists only changes.
        Duplicate eids / over-limit packets raise explicitly;
        nothing is silently dropped or truncated."""
        if level < 3:
            raise PermissionError(
                "level %d may not sync labels (needs 3)" % level)
        packets = [self._validate_packet(p) for p in packets]
        if _over(len(packets), MAX_CATALOG_ENTRIES):
            raise ValueError(
                "sync batch %d entries over catalog limit %d; "
                "refusing" % (len(packets), MAX_CATALOG_ENTRIES))
        incoming = {}
        for pkt in packets:
            if pkt["eid"] in incoming:
                raise ValueError(
                    "duplicate eid %s in sync batch; refusing "
                    "(previously last-wins silently)" % pkt["eid"])
            incoming[pkt["eid"]] = pkt
        with self._lock:
            self._refresh_external()
            existing = {}
            for r in self.db.execute(
                    "SELECT c.eid,c.content_hash,c.min_level,"
                    "so.s AS owner,sc.s AS category FROM catalog c "
                    "JOIN strings so ON so.id=c.owner_ref "
                    "JOIN strings sc ON sc.id=c.cat_ref"):
                existing[_eid_to_hex(r["eid"])] = (
                    _hash_from_blob(r["content_hash"]), r["min_level"],
                    r["owner"], r["category"])
            # Eid bindings checked for the whole set before
            # any mutation: sync must not re-route a bound eid,
            # except a verified claim displacing a foreign
            # unverified squat (binding + row).
            actions = {}
            for pkt in packets:
                _b, actions[pkt["eid"]] = \
                    self._check_eid_binding(pkt)
            displaced = [e for e, a in actions.items()
                         if a == "displace"]
            added, changed, removed = [], [], []
            unchanged = 0
            try:
                # Full-signature check for basic-signature matches:
                # same hash but different keywords/vector/name is
                # a change, never a stale "unchanged".
                candidates = [
                    eid for eid, pkt in incoming.items()
                    if eid in existing
                    and actions[eid] != "displace"
                    and existing[eid] == (
                        pkt["content_hash"],
                        int(pkt.get("min_level", 3)),
                        pkt.get("owner", ""), pkt["category"])]
                full = self._bulk_row_signatures(candidates)
                to_index = []
                for eid, pkt in incoming.items():
                    if actions[eid] == "displace":
                        if eid in existing:
                            self._remove_entry(eid)
                        to_index.append(pkt)
                        added.append(eid)
                    elif eid not in existing:
                        to_index.append(pkt)
                        added.append(eid)
                    elif full.get(eid) != self._packet_signature(pkt):
                        self._remove_entry(eid)
                        to_index.append(pkt)
                        changed.append(eid)
                    else:
                        unchanged += 1
                self._preregister(to_index)
                self._index_batch(to_index)
                self._preregister(packets)
                for pkt in packets:
                    self._bind_eid(pkt, actions[pkt["eid"]])
                for eid in existing:
                    if eid not in incoming:
                        self._remove_entry(eid)
                        removed.append(eid)
                if source:
                    self.db.execute(
                        "INSERT OR REPLACE INTO meta "
                        "VALUES('source_store',?)", (source,))
                self._flush_pending()
                self.db.commit()
            except Exception:
                self._rollback()
                raise
            return {"added": sorted(added), "changed": sorted(changed),
                    "removed": sorted(removed),
                    "displaced": sorted(displaced),
                    "unchanged": unchanged,
                    "catalog_entries": self._count()}

    def sync_store(self, store_path, level=3, owner_map=None,
                   perm_map=None, default_level=3, seed=None,
                   seed_path=None, owner_id=None):
        """Sync labels from an HQ store.txt or sealed store.enc.

        store.enc is decrypted in memory with the owner seed only
        (seed/seed_path); without it EncryptedStoreError is raised
        and ciphertext is never parsed as text. Bodies are read
        only to extract labels on this strong node; nothing but
        labels and hashes is persisted."""
        if level < 3:
            raise PermissionError(
                "level %d may not sync labels (needs 3)" % level)
        if default_level not in (1, 2, 3):
            raise ValueError("default_level must be 1, 2 or 3")
        nodes, entries = read_store(
            store_path, seed=seed, seed_path=seed_path,
            owner_id=owner_id)
        names = {n["id"]: n["name"] for n in nodes}
        with self._lock:
            self._refresh_external()
            existing = {}
            for r in self.db.execute(
                    "SELECT c.eid,c.content_hash,c.min_level,"
                    "so.s AS owner,sc.s AS category FROM catalog c "
                    "JOIN strings so ON so.id=c.owner_ref "
                    "JOIN strings sc ON sc.id=c.cat_ref"):
                existing[_eid_to_hex(r["eid"])] = r
            packets, seen_eids = [], set()
            _old_sigs = None  # lazy bulk signatures (unchanged)
            for e in entries:
                eid = entry_id(e["node_id"], e["title"])
                if eid in seen_eids:
                    raise ValueError(
                        "duplicate entry (node=%s title=%r) in store; "
                        "refusing sync instead of silently keeping "
                        "one" % (e["node_id"], e["title"]))
                seen_eids.add(eid)
                chash = content_hash(e["title"], e["text"])
                min_level = default_level
                for needle, lvl in (perm_map or {}).items():
                    if needle in e["title"]:
                        if int(lvl) not in (1, 2, 3):
                            raise ValueError(
                                "perm_map level must be 1, 2 or 3")
                        min_level = int(lvl)
                owner = (owner_map or {}).get(
                    e["node_id"], names.get(e["node_id"], ""))
                old = existing.get(eid)
                if (old is not None
                        and _hash_from_blob(old["content_hash"]) == chash
                        and old["min_level"] == min_level
                        and old["owner"] == owner):
                    # Carry the stored keywords/vector so the
                    # full-signature unchanged check in
                    # sync_packets sees the real label, not an
                    # empty one that would force a stale reindex.
                    # Bulk-prefetched once: per-entry lookups
                    # made a 2000-entry resync ~20x slower.
                    if _old_sigs is None:
                        _old_sigs = self._bulk_row_signatures(
                            list(existing))
                    _sig = _old_sigs.get(eid)
                    old_kw = list(_sig[6]) if _sig else []
                    old_vec = dict(_sig[7]) if _sig else {}
                    packets.append({
                        "eid": eid, "node_id": e["node_id"],
                        "node_name": names.get(e["node_id"], ""),
                        "owner": owner, "category": old["category"],
                        "keywords": old_kw, "vector": old_vec,
                        "min_level": min_level,
                        "content_hash": chash})
                    continue
                category, keywords, tf = self.extract_labels(
                    e["title"], e["text"])
                packets.append({
                    "eid": eid, "node_id": e["node_id"],
                    "node_name": names.get(e["node_id"], ""),
                    "owner": owner, "category": category,
                    "keywords": keywords,
                    "vector": {k: float(tf.get(k, 1)) for k in keywords},
                    "min_level": min_level, "content_hash": chash})
            delta = self.sync_packets(
                packets, level=level,
                source=os.path.abspath(store_path))
            delta["nodes"] = len(nodes)
            delta["source_entries"] = len(entries)
            delta["source_encrypted"] = is_store_enc(store_path)
            return delta

    # ------------------------------------------- frame label ingest
    def upsert_packet(self, pkt):
        with self._lock, self._write_txn():
            return self._upsert_packet_inner(pkt)

    def _upsert_packet_inner(self, pkt):
        """Single label packet upsert (LABEL_REPORT frame path).

        Unlike sync_packets (full-set delta), this never removes
        other entries. An eid already owned by a different node is
        rejected: a node cannot relabel another node's entry."""
        pkt = self._validate_packet(pkt)
        with self._lock:
            self._refresh_external()
            binding, action = self._check_eid_binding(pkt)
            row = self._catalog_row(_eid_to_int(pkt["eid"]))
            if row is not None and row["node_id"] != pkt["node_id"] \
                    and action != "displace":
                raise PermissionError(
                    "eid owned by another node; label refused")
            if action != "own":
                # New-to-this-node eid (first claim or verified
                # displacement of a squat) counts against quota;
                # updating an own eid is free. (R5 H5: the old
                # row-is-None condition let displacement and
                # binding-only re-claims bypass quota.)
                self._check_node_quota(pkt["node_id"], 1)
            if row is not None and self._row_signature(row) == \
                    self._packet_signature(pkt):
                # R4 B13: unchanged still backfills a missing
                # eid binding (legacy/tampered row), otherwise
                # removing the label frees the eid for another
                # node to claim. A valid eid_proof on an
                # unchanged own row likewise upgrades a
                # provisional binding to verified.
                if binding is None or (
                        pkt.get("eid_verified") and not binding[2]):
                    self._preregister([pkt])
                    self._bind_eid(pkt, action)
                return "unchanged"
            if row is None and _over(self._count() + 1,
                                     MAX_CATALOG_ENTRIES):
                raise ValueError(
                    "catalog at per-shard limit %d; refusing new "
                    "label (raise IPIN_MID_MAX_CATALOG_ENTRIES or "
                    "add a shard)" % MAX_CATALOG_ENTRIES)
            try:
                if row is not None:
                    self._remove_entry(pkt["eid"])
                self._index_entry(pkt)
                self._bind_eid(pkt, action)
                self._flush_pending()
                self.db.commit()
            except Exception:
                self._rollback()
                raise
            return "changed" if row is not None else "added"

    def upsert_packets(self, packets):
        with self._lock, self._write_txn():
            return self._upsert_packets_inner(packets)

    def _upsert_packets_inner(self, packets):
        """Batch ingest: validate all, one index batch, ONE commit.
        Atomic: any invalid/foreign packet refuses whole batch.
        Per-entry sign+commit capped co-located reporting ~271/s."""
        packets = [self._validate_packet(p) for p in packets]
        if _over(len(packets), MAX_LABEL_BATCH):
            raise ValueError("label batch %d over limit %d; refusing"
                             % (len(packets), MAX_LABEL_BATCH))
        seen = set()
        for pkt in packets:
            if pkt["eid"] in seen:
                raise ValueError("duplicate eid %s in label batch; refusing" % pkt["eid"])
            seen.add(pkt["eid"])
        counts = {"added": 0, "changed": 0, "unchanged": 0}
        with self._lock:
            self._refresh_external()
            full = self._bulk_row_signatures(
                [pkt["eid"] for pkt in packets])
            to_index = []
            unchanged_unbound = []
            actions = {}
            new_by_node = {}
            for pkt in packets:
                binding, action = self._check_eid_binding(pkt)
                actions[pkt["eid"]] = action
                row = self._catalog_row(_eid_to_int(pkt["eid"]))
                if row is not None and row["node_id"] != pkt["node_id"] \
                        and action != "displace":
                    raise PermissionError("eid owned by another node; batch refused")
                if row is not None and action != "displace" \
                        and full.get(pkt["eid"]) == \
                        self._packet_signature(pkt):
                    counts["unchanged"] += 1
                    if binding is None or (
                            pkt.get("eid_verified")
                            and not binding[2]):
                        # R4 B13 backfill / proof upgrade
                        unchanged_unbound.append(pkt)
                    continue
                counts["changed" if row is not None else "added"] += 1
                if action != "own":
                    new_by_node[pkt["node_id"]] = \
                        new_by_node.get(pkt["node_id"], 0) + 1
                to_index.append(pkt)
            for node_id, n_new in new_by_node.items():
                self._check_node_quota(node_id, n_new)
            if _over(self._count() + counts["added"],
                     MAX_CATALOG_ENTRIES):
                raise ValueError(
                    "catalog at per-shard limit %d; refusing batch "
                    "(raise IPIN_MID_MAX_CATALOG_ENTRIES or add a "
                    "shard)" % MAX_CATALOG_ENTRIES)
            try:
                for pkt in to_index:
                    if self._catalog_row(_eid_to_int(pkt["eid"])) is not None:
                        self._remove_entry(pkt["eid"])
                self._preregister(to_index); self._index_batch(to_index)
                self._preregister(unchanged_unbound)
                for pkt in to_index + unchanged_unbound:
                    self._bind_eid(pkt, actions[pkt["eid"]])
                self._flush_pending(); self.db.commit()
            except Exception:
                self._rollback(); raise
            counts["catalog_entries"] = self._count()
            return counts

    def remove_packet(self, eid, node_id):
        with self._lock, self._write_txn():
            return self._remove_packet_inner(eid, node_id)

    def _remove_packet_inner(self, eid, node_id):
        """LABEL_REMOVE: only the owning node may drop its label."""
        with self._lock:
            self._refresh_external()
            row = self._catalog_row(_eid_to_int(eid))
            if row is None:
                return False
            binding = self._eid_binding(_eid_to_int(eid))
            if row["node_id"] != node_id or \
                    (binding is not None and binding[0] != node_id):
                raise PermissionError(
                    "eid owned by another node; remove refused")
            try:
                self._remove_entry(eid)
                self._flush_pending()
                self.db.commit()
            except Exception:
                self._rollback()
                raise
            return True

    def authorize_fetch(self, eid, level=3, owner=False):
        """Catalog-side permission check for a live-node fetch.
        Returns the catalog row as dict; body is NOT here."""
        owner = owner is True
        if type(level) is not int or level not in (1, 2, 3):
            raise ValueError("level must be 1, 2 or 3")
        if level < 2 and not owner:
            raise PermissionError(
                "level 1 (presence) may not fetch originals")
        row = self._catalog_row(_eid_to_int(eid))
        if row is None:
            raise KeyError("unknown eid (not in catalog)")
        binding = self._eid_binding(_eid_to_int(eid))
        if binding is not None and binding[0] != row["node_id"]:
            # Fetch routing only ever to the binding node (N1);
            # a mismatched row (tampered/legacy) is unroutable.
            raise PermissionError(
                "eid binding mismatch; fetch refused")
        if not owner and level < row["min_level"]:
            raise PermissionError(
                "entry requires level %d, caller has %d"
                % (row["min_level"], level))
        return row

    # ----------------------------------------------------------- query
    def _fts_query(self, query):
        terms = []
        for t in tokens(query):
            if len(t) == 1 and ord(t) > 127:
                continue  # bigrams carry CJK matching
            if t not in terms:
                terms.append(t)
        if not terms:
            terms = tokens(query)
        return " OR ".join('"%s"' % t.replace('"', "") for t in terms)

    def query(self, query, level=3, owner=False, limit=10,
              exclude_node_ids=()):
        """Catalog-first hybrid query. Returns label hits only.

        Level isolation: a level-2 caller's scores are computed
        from level<=2 data only -- visible DF/N, presence FTS
        (no global BM25), visible vector norms, visible tag
        co-occurrence -- so level-3 labels cannot be inferred
        from ranking statistics."""
        owner = owner is True
        if type(level) is not int or level not in (1, 2, 3):
            raise ValueError("level must be 1, 2 or 3, got %r" % (level,))
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or limit < 1 or _over(limit, MAX_QUERY_LIMIT):
            raise ValueError(
                "limit must be 1..%d, got %r; refusing (not "
                "clamping silently)" % (MAX_QUERY_LIMIT, limit))
        if level < 2 and not owner:
            raise PermissionError(
                "level 1 (presence) may not query the catalog")
        max_level = 3 if (owner or level >= 3) else 2
        t0 = time.perf_counter()
        with self._lock:
            self._refresh_external()
            self._flush_pending()
            return self._query_inner(query, level, owner, limit,
                                     max_level, t0,
                                     exclude_node_ids)

    def _query_inner(self, query, level, owner, limit, max_level,
                     t0, exclude_node_ids=()):
        # Candidate caps: a common word matches most of the catalog;
        # each source returns its best `cap` candidates (FTS by BM25
        # rank, vector by cosine computed in SQL), graph bonus
        # applies within that candidate set (as before, graph-only
        # entries were never included). count = candidates scored,
        # which equals total matches whenever matches <= cap.
        cap = max(QUERY_CANDIDATE_BASE,
                  int(limit or 10) * QUERY_CANDIDATE_MULT)
        fts_scores = {}   # eid_int -> score
        if self.fts5 and query.strip():
            try:
                if self._fts_contentless:
                    rows = self.db.execute(
                        "SELECT f.rowid AS eid_int, "
                        "bm25(catalog_fts) AS rank "
                        "FROM catalog_fts f "
                        "JOIN catalog c ON c.eid=f.rowid "
                        "WHERE catalog_fts MATCH ? AND c.min_level BETWEEN 1 AND ? "
                        "ORDER BY %s LIMIT ?"
                        % ("c.seq" if max_level < 3 else "rank, c.seq"),
                        (self._fts_query(query), max_level, cap)
                    ).fetchall()
                    raw = {r["eid_int"]: (1.0 if max_level < 3
                                          else -r["rank"])
                           for r in rows}
                else:
                    rows = self.db.execute(
                        "SELECT f.eid AS eid, bm25(catalog_fts) AS rank "
                        "FROM catalog_fts f "
                        "JOIN catalog c ON c.eid=f.eid "
                        "WHERE catalog_fts MATCH ? AND c.min_level BETWEEN 1 AND ? "
                        "ORDER BY %s LIMIT ?"
                        % ("c.seq" if max_level < 3 else "rank, c.seq"),
                        (self._fts_query(query), max_level, cap)
                    ).fetchall()
                    raw = {_eid_to_int(r["eid"]):
                           (1.0 if max_level < 3 else -r["rank"])
                           for r in rows
                           if re.fullmatch(r"[0-9a-f]{16}", r["eid"] or "")}
                if max_level < 3 and raw:
                    # Visible-only FTS score: fraction of query
                    # terms present in the entry's own vector
                    # (global BM25 would leak level-3 stats).
                    _qt = [t for t in dict.fromkeys(tokens(query))
                           if not (len(t) == 1 and ord(t) > 127)] \
                        or list(dict.fromkeys(tokens(query)))
                    _tag_ids = self._ensure_tags(())
                    _known = {t: _tag_ids["kw:" + t] for t in _qt
                              if "kw:" + t in _tag_ids}
                    fts_scores = {k: 0.0 for k in raw}
                    if _known:
                        _n = max(self.db.execute(
                            "SELECT COUNT(*) FROM catalog "
                            "WHERE min_level BETWEEN 1 AND ?",
                            (max_level,)).fetchone()[0], 1)
                        _tm = ",".join("?" * len(_known))
                        _df = {}
                        for r in self.db.execute(
                                "SELECT et.tag_id AS tid, "
                                "COUNT(DISTINCT et.eid) AS df "
                                "FROM entry_tags et JOIN catalog c "
                                "ON c.eid=et.eid WHERE et.tag_id "
                                "IN (%s) AND c.min_level BETWEEN "
                                "1 AND ? GROUP BY et.tag_id" % _tm,
                                list(_known.values())
                                + [max_level]):
                            _df[r["tid"]] = r["df"]
                        _idf = {t: math.log(
                            (_n + 1) / (_df.get(tid, 0) + 1)) + 1
                            for t, tid in _known.items()}
                        _by_id = {tid: t
                                  for t, tid in _known.items()}
                        _em = ",".join("?" * len(raw))
                        _denom = sum(_idf.values()) or 1.0
                        for r in self.db.execute(
                                "SELECT eid, tag_id FROM "
                                "entry_tags WHERE eid IN (%s) AND "
                                "tag_id IN (%s)" % (_em, _tm),
                                list(raw)
                                + list(_known.values())):
                            fts_scores[r["eid"]] += (
                                _idf[_by_id[r["tag_id"]]]
                                / _denom)
                else:
                    top = max(raw.values()) if raw else 1.0
                    fts_scores = {k: v / top
                                  for k, v in raw.items()}
            except sqlite3.Error:
                fts_scores = {}
        # vector cosine over keyword TF-IDF
        qtoks = [t for t in tokens(query)
                 if not (len(t) == 1 and ord(t) > 127)] or tokens(query)
        qtf = Counter(qtoks)
        # DF/N from the caller-visible slice only (level<3):
        # global DF would leak level-3 term frequencies through
        # scores. Owner/level-3 keep the global statistics.
        if max_level < 3:
            n = max(self.db.execute(
                "SELECT COUNT(*) FROM catalog "
                "WHERE min_level BETWEEN 1 AND ?",
                (max_level,)).fetchone()[0], 1)
            _tids = self._ensure_terms(())
            _df_vis = {}
            _known_q = [t for t in qtf if t in _tids]
            if _known_q:
                _marks = ",".join("?" * len(_known_q))
                _by_id = {_tids[t]: t for t in _known_q}
                for r in self.db.execute(
                        "SELECT v.term_id AS tid, "
                        "COUNT(DISTINCT v.eid) AS df FROM vectors v "
                        "JOIN catalog c ON c.eid=v.eid "
                        "WHERE v.term_id IN (%s) "
                        "AND c.min_level BETWEEN 1 AND ? "
                        "GROUP BY v.term_id" % _marks,
                        [_tids[t] for t in _known_q] + [max_level]):
                    _df_vis[_by_id[r["tid"]]] = r["df"]
        else:
            n = max(self._count(), 1)
            _df_vis = None
        idf_cache = {}

        def idf_of(term):
            v = idf_cache.get(term)
            if v is None:
                df = (_df_vis.get(term, 0) if _df_vis is not None
                      else self._df(term))
                v = math.log((n + 1) / (df + 1)) + 1
                idf_cache[term] = v
            return v

        qvec = {term: (1 + math.log(c)) * idf_of(term)
                for term, c in qtf.items()}
        qnorm = math.sqrt(sum(v * v for v in qvec.values())) or 1.0
        vec_scores = {}
        term_ids = self._ensure_terms(()) if qvec else {}
        known = {t: term_ids[t] for t in qvec if t in term_ids}
        if known and max_level < 3:
            vec_scores = self._vec_scores_python(
                qvec, qnorm, idf_of, max_level, cap, known,
                visible_norm=True, n_visible=n)
        elif known:
            # cosine in SQL over dictionary ids: the vectors PK
            # (term_id,eid) is the posting index, no secondary index
            terms = list(known)
            case = " ".join("WHEN ? THEN ?" for _ in terms)
            marks = ",".join("?" * len(terms))
            args = []
            for term in terms:
                args += [known[term], qvec[term] / qnorm * idf_of(term)]
            try:
                for r in self.db.execute(
                        "SELECT v.eid AS eid, SUM((CASE v.term_id %s END)"
                        " * (1+ln(v.tf))) / sqrt(c.vec_norm2) AS score "
                        "FROM vectors v JOIN catalog c ON c.eid=v.eid "
                        "WHERE v.term_id IN (%s) AND c.min_level BETWEEN 1 AND ? "
                        "AND c.vec_norm2>0 "
                        "GROUP BY v.eid ORDER BY score DESC, c.seq LIMIT ?"
                        % (case, marks),
                        args + [known[t] for t in terms]
                        + [max_level, cap]):
                    if r["score"]:
                        vec_scores[r["eid"]] = r["score"]
            except sqlite3.Error:
                vec_scores = self._vec_scores_python(
                    qvec, qnorm, idf_of, max_level, cap, known)
        # tag-graph bonus within the candidate set
        graph_scores = {}
        cand_eids = set(fts_scores) | set(vec_scores)
        tag_ids = self._ensure_tags(()) if qvec else {}
        qtag_ids = [tag_ids["kw:" + t] for t in qvec
                    if "kw:" + t in tag_ids]
        if qtag_ids and cand_eids:
            marks = ",".join("?" * len(qtag_ids))
            # Neighbour tie-break replicates v1 rowid scan order
            # via edge seq (first-insertion order), stable sort
            # by weight desc.
            neigh = {}
            if max_level < 3:
                # Co-occurrence inside visible entries only;
                # global tag_edges would leak level-3 labels.
                # Tie-break by earliest visible co-occurrence
                # seq (mirrors the old edge-seq order).
                for r in self.db.execute(
                        "SELECT et2.tag_id AS other, COUNT(*) AS w, "
                        "MIN(c.seq) AS first_seq "
                        "FROM entry_tags et1 "
                        "JOIN catalog c ON c.eid=et1.eid "
                        "AND c.min_level BETWEEN 1 AND ? "
                        "JOIN entry_tags et2 ON et2.eid=et1.eid "
                        "WHERE et1.tag_id IN (%s) "
                        "AND et2.tag_id NOT IN (%s) "
                        "GROUP BY et2.tag_id" % (marks, marks),
                        [max_level] + qtag_ids + qtag_ids):
                    if self._tag(r["other"]).startswith("kw:"):
                        neigh[r["other"]] = (r["w"], r["first_seq"])
                top_neigh = sorted(
                    neigh, key=lambda k: (-neigh[k][0],
                                          neigh[k][1]))[:8]
            else:
                for r in self.db.execute(
                        "SELECT a,b,weight FROM tag_edges "
                        "WHERE a IN (%s) OR b IN (%s) ORDER BY seq"
                        % (marks, marks), qtag_ids + qtag_ids):
                    a, b, weight = r["a"], r["b"], r["weight"]
                    other = b if a in qtag_ids else a
                    if self._tag(other).startswith("kw:"):
                        neigh[other] = max(neigh.get(other, 0), weight)
                top_neigh = sorted(neigh,
                                   key=lambda k: -neigh[k])[:8]
            if top_neigh:
                tmarks = ",".join("?" * len(top_neigh))
                emarks = ",".join("?" * len(cand_eids))
                for r in self.db.execute(
                        "SELECT t.eid AS eid, COUNT(*) AS c "
                        "FROM entry_tags t "
                        "WHERE t.tag_id IN (%s) AND t.eid IN (%s) "
                        "GROUP BY t.eid" % (tmarks, emarks),
                        top_neigh + list(cand_eids)):
                    graph_scores[r["eid"]] = min(0.10, 0.03 * r["c"])
        scored = []
        for eid_int in cand_eids:
            score = (0.5 * fts_scores.get(eid_int, 0.0)
                     + 0.5 * vec_scores.get(eid_int, 0.0)
                     + graph_scores.get(eid_int, 0.0))
            if score > 0:
                scored.append((eid_int, score))
        seq_of = {}
        if scored:
            marks = ",".join("?" * len(scored))
            seq_of = {r["eid"]: r["seq"] for r in self.db.execute(
                "SELECT eid,seq FROM catalog WHERE eid IN (%s)" % marks,
                [e for e, _ in scored])}
            # Eid-binding mismatch rows (tampered/legacy) are not
            # hits at all: query must not route to a non-binding
            # node (R3 N1).
            bound = {r["eid"]: r["node_ref"] for r in self.db.execute(
                "SELECT eid,node_ref FROM eid_bindings "
                "WHERE eid IN (%s)" % marks,
                [e for e, _ in scored])}
            if bound or exclude_node_ids:
                node_ref = {r["eid"]: r["node_ref"]
                            for r in self.db.execute(
                                "SELECT eid,node_ref FROM catalog "
                                "WHERE eid IN (%s)" % marks,
                                [e for e, _ in scored])}
                # R4 B4: labels of revoked subjects whose
                # takedown debt is still outstanding are not
                # hits and do not count, even while removal
                # keeps failing.
                excluded_refs = set()
                if exclude_node_ids:
                    str_ids = self._ensure_strings(())
                    excluded_refs = {
                        str_ids[s] for s in exclude_node_ids
                        if s in str_ids}
                scored = [(e, sc) for e, sc in scored
                          if (e not in bound
                              or bound[e] == node_ref.get(e))
                          and node_ref.get(e)
                          not in excluded_refs]
        # seq = insertion order: deterministic tie-break matching
        # v1 rowid order for equal scores
        scored.sort(key=lambda x: (-x[1], seq_of.get(x[0], 0)))
        total = len(scored)
        # R5 B-H3: every hit carries eid_verified from its eid
        # binding. A first-reporter (squatter) claim is bound
        # provisionally: its hits are eid_verified=false, never
        # presented as the real owner's entry. Only an
        # eid_proof-verified binding is true.
        top = scored[:limit]
        eid_verified = {}
        if top:
            marks = ",".join("?" * len(top))
            eid_verified = {
                r["eid"]: bool(r["verified"])
                for r in self.db.execute(
                    "SELECT eid,verified FROM eid_bindings "
                    "WHERE eid IN (%s)" % marks,
                    [e for e, _ in top])}
        hits = []
        for eid_int, score in top:
            row = self._catalog_row(eid_int)
            if row is None or row["min_level"] > max_level:
                continue
            kws = [self._tag(t)[3:] for t in row["tag_id_list"]
                   if self._tag(t).startswith("kw:")]
            hits.append({
                "eid": row["eid"], "node_id": row["node_id"],
                # owner/node_name are node-self-reported display
                # strings, never verified identities: only
                # node_id comes from the verified frame sender.
                # owner_verified is true only for the trivial
                # self-claim owner == node_id.
                "node_name": row["node_name"],
                "node_name_verified": False,
                "owner": row["owner"],
                "owner_verified": bool(row["owner"])
                and row["owner"] == row["node_id"],
                "eid_verified": bool(eid_verified.get(eid_int, False)),
                "category": row["category"],
                "min_level": row["min_level"], "keywords": kws,
                "score": round(score, 6),
                "fts": round(fts_scores.get(eid_int, 0.0), 6),
                "vector": round(vec_scores.get(eid_int, 0.0), 6),
                "graph": round(graph_scores.get(eid_int, 0.0), 6),
            })
        return {"query": query, "level": level, "owner": bool(owner),
                "hits": hits, "count": total,
                "vector_backend": vector_backend(),
                "fts5": self.fts5,
                "latency_ms": round((time.perf_counter() - t0) * 1000, 3)}

    def _vec_scores_python(self, qvec, qnorm, idf_of, max_level, cap,
                           known, visible_norm=False, n_visible=1):
        """Exact Python cosine. visible_norm recomputes document
        norms from caller-visible DF only, so level-3 documents
        cannot move a level-2 score (the stored vec_norm2 is
        global and is never used for max_level<3)."""
        by_id = {i: t for t, i in known.items()}
        marks = ",".join("?" * len(known))
        cand, dnorm2 = {}, {}
        for r in self.db.execute(
                "SELECT v.eid AS eid, v.term_id AS tid, v.tf AS tf,"
                " c.vec_norm2 AS norm2 "
                "FROM vectors v JOIN catalog c ON c.eid=v.eid "
                "WHERE v.term_id IN (%s) AND c.min_level BETWEEN 1 AND ?"
                % marks,
                list(known.values()) + [max_level]):
            cand.setdefault(r["eid"], {})[by_id[r["tid"]]] = r["tf"]
            if r["norm2"] and not visible_norm:
                dnorm2[r["eid"]] = r["norm2"]
        dots = {eid_int: sum((qvec[t] / qnorm)
                             * (1 + math.log(tf)) * idf_of(t)
                             for t, tf in terms.items())
                for eid_int, terms in cand.items()}
        if visible_norm and dots:
            # Preselect by visible dot before norm work; the
            # stored global norm plays no part in selection.
            pool = sorted(dots, key=lambda e: -dots[e])[:cap * 2]
            n = max(n_visible, 1)
            try:
                # Visible-DF norms cached per catalog version
                # (count+max seq+data_version): recomputing the
                # df join per query was ~200x the old SQL cosine
                # at 2k entries. Any visible-catalog change
                # moves the key and forces recomputation.
                _key = (max_level, n,
                        self.db.execute(
                            "SELECT COUNT(*), COALESCE(MAX(seq),0) "
                            "FROM catalog WHERE min_level "
                            "BETWEEN 1 AND ?",
                            (max_level,)).fetchone(),
                        self._pragma_data_version())
                _key = (_key[0], _key[1], tuple(_key[2]), _key[3])
                if self._vis_norm_cache is None \
                        or self._vis_norm_cache[0] != _key:
                    _norms = {}
                    for r in self.db.execute(
                            "WITH df AS ("
                            "SELECT v.term_id AS tid, "
                            "COUNT(DISTINCT v.eid) AS df "
                            "FROM vectors v JOIN catalog c "
                            "ON c.eid=v.eid WHERE c.min_level "
                            "BETWEEN 1 AND ? GROUP BY v.term_id) "
                            "SELECT v.eid AS eid, SUM("
                            "((1+ln(v.tf)) * (ln((?+1.0)/"
                            "(df.df+1)) + 1)) * "
                            "((1+ln(v.tf)) * (ln((?+1.0)/"
                            "(df.df+1)) + 1))) AS norm2 "
                            "FROM vectors v JOIN catalog c "
                            "ON c.eid=v.eid AND c.min_level "
                            "BETWEEN 1 AND ? JOIN df "
                            "ON df.tid=v.term_id "
                            "GROUP BY v.eid",
                            (max_level, n, n, max_level)):
                        _norms[r["eid"]] = r["norm2"]
                    self._vis_norm_cache = (_key, _norms)
                _norms = self._vis_norm_cache[1]
                for eid_int in pool:
                    if eid_int in _norms:
                        dnorm2[eid_int] = _norms[eid_int]
            except sqlite3.Error:
                vecs = {e: {} for e in pool}
                term_ids = set()
                for i in range(0, len(pool), 500):
                    chunk = pool[i:i + 500]
                    cmarks = ",".join("?" * len(chunk))
                    for r in self.db.execute(
                            "SELECT eid, term_id, tf FROM vectors "
                            "WHERE eid IN (%s)" % cmarks, chunk):
                        vecs[r["eid"]][r["term_id"]] = r["tf"]
                        term_ids.add(r["term_id"])
                df_vis = {}
                tids = sorted(term_ids)
                for i in range(0, len(tids), 500):
                    chunk = tids[i:i + 500]
                    cmarks = ",".join("?" * len(chunk))
                    for r in self.db.execute(
                            "SELECT v.term_id AS tid, "
                            "COUNT(DISTINCT v.eid) AS df FROM "
                            "vectors v JOIN catalog c "
                            "ON c.eid=v.eid WHERE v.term_id "
                            "IN (%s) AND c.min_level BETWEEN "
                            "1 AND ? GROUP BY v.term_id" % cmarks,
                            chunk + [max_level]):
                        df_vis[r["tid"]] = r["df"]
                for eid_int in pool:
                    dnorm2[eid_int] = sum(
                        ((1 + math.log(tf))
                         * (math.log((n + 1)
                                     / (df_vis.get(tid, 0) + 1))
                            + 1)) ** 2
                        for tid, tf in vecs[eid_int].items())
            dots = {e: dots[e] for e in pool}
        scores = {}
        for eid_int, dot in dots.items():
            scores[eid_int] = dot / (math.sqrt(dnorm2.get(eid_int, 0.0))
                                     or 1.0)
        if len(scores) > cap:
            scores = dict(sorted(scores.items(),
                                 key=lambda kv: -kv[1])[:cap])
        return scores

    # ----------------------------------------------------------- fetch
    def fetch(self, eid, level=3, owner=False, store_path=None,
              seed=None, seed_path=None, owner_id=None):
        """Fetch the original from the node source, on demand.

        The catalog only authorizes and locates; the body is read
        from the source at this moment, never from the catalog.
        A sealed store.enc source needs the owner seed (see
        read_store); without it EncryptedStoreError is raised."""
        owner = owner is True
        if type(level) is not int or level not in (1, 2, 3):
            raise ValueError("level must be 1, 2 or 3")
        if level < 2 and not owner:
            raise PermissionError(
                "level 1 (presence) may not fetch originals")
        row = self._catalog_row(_eid_to_int(eid))
        if row is None:
            raise KeyError("unknown eid (not in catalog)")
        binding = self._eid_binding(_eid_to_int(eid))
        if binding is not None and binding[0] != row["node_id"]:
            raise PermissionError(
                "eid binding mismatch; fetch refused")
        if not owner and level < row["min_level"]:
            raise PermissionError(
                "entry requires level %d, caller has %d"
                % (row["min_level"], level))
        if not store_path:
            meta = self.db.execute(
                "SELECT v FROM meta WHERE k='source_store'").fetchone()
            store_path = meta["v"] if meta else None
        if not store_path:
            raise KeyError("no node source known; pass --store")
        t0 = time.perf_counter()
        nodes, entries = read_store(
            store_path, seed=seed, seed_path=seed_path,
            owner_id=owner_id)
        # In-flight recheck: the catalog row may have been
        # raised/removed/moved while the source was read; a
        # revoked authorization must not return the body.
        with self._lock:
            self._refresh_external()
            row2 = self._catalog_row(_eid_to_int(eid))
        if row2 is None or row2["node_id"] != row["node_id"] \
                or (not owner and level < row2["min_level"]):
            raise PermissionError(
                "fetch authorization changed in flight; refused")
        row = row2
        names = {n["id"]: n["name"] for n in nodes}
        for e in entries:
            if entry_id(e["node_id"], e["title"]) == eid:
                now_hash = content_hash(e["title"], e["text"])
                return {"eid": eid, "node_id": e["node_id"],
                        "node_name": names.get(e["node_id"], ""),
                        "title": e["title"], "text": e["text"],
                        "category": row["category"],
                        "stale": now_hash != row["content_hash"],
                        "eid_verified": self.eid_verified(eid),
                        "source": "node-original",
                        "source_encrypted": is_store_enc(store_path),
                        "latency_ms": round(
                            (time.perf_counter() - t0) * 1000, 3)}
        raise KeyError("original not found at node (catalog is stale)")

    # ----------------------------------------------------- graph/stats
    def neighbors(self, tag, level=3, owner=False, limit=20):
        """Tag co-occurrence within caller-visible entries only.
        A tag that exists solely on level-3 entries returns the
        same empty result as an unknown tag at level 2."""
        owner = owner is True
        if type(level) is not int or level not in (1, 2, 3):
            raise ValueError("level must be 1, 2 or 3")
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or limit < 1 or _over(limit, MAX_QUERY_LIMIT):
            raise ValueError("limit must be 1..%d" % MAX_QUERY_LIMIT)
        if level < 2 and not owner:
            raise PermissionError(
                "level 1 (presence) may not read the tag graph")
        max_level = 3 if (owner or level >= 3) else 2
        with self._lock:
            self._refresh_external()
            self._flush_pending()
            tag_ids = self._ensure_tags(())
            if tag not in tag_ids:
                return {"tag": tag, "neighbors": [], "count": 0}
            tid = tag_ids[tag]
            rows = self.db.execute(
                "SELECT et2.tag_id AS other, COUNT(*) AS weight "
                "FROM entry_tags et1 "
                "JOIN catalog c ON c.eid=et1.eid "
                "AND c.min_level BETWEEN 1 AND ? "
                "JOIN entry_tags et2 ON et2.eid=et1.eid "
                "WHERE et1.tag_id=? AND et2.tag_id<>? "
                "GROUP BY et2.tag_id "
                "ORDER BY weight DESC, et2.tag_id LIMIT ?",
                (max_level, tid, tid, limit)).fetchall()
            out = [{"tag": self._tag(r["other"]),
                    "weight": r["weight"]} for r in rows]
            return {"tag": tag, "neighbors": out, "count": len(out)}

    def stats(self, level=3, owner=False):
        """Counts over the caller-visible slice only (level 2
        never sees level-3 entries/tags/terms/categories in
        aggregate; db_bytes is owner/level-3 only)."""
        owner = owner is True
        if type(level) is not int or level not in (1, 2, 3):
            raise ValueError("level must be 1, 2 or 3")
        with self._lock:
            self._refresh_external()
            if level < 2 and not owner:
                # Presence slice only: nodes with a level<=1
                # entry. Counting every node leaked the total
                # including level-3-only nodes.
                nodes = self.db.execute(
                    "SELECT COUNT(DISTINCT node_ref) FROM catalog "
                    "WHERE min_level BETWEEN 1 AND 1"
                ).fetchone()[0]
                return {"status": "ok", "level": level, "nodes": nodes}
            self._flush_pending()
            max_level = 3 if (owner or level >= 3) else 2
            where = "min_level BETWEEN 1 AND ?"
            nodes = self.db.execute(
                "SELECT COUNT(DISTINCT node_ref) FROM catalog "
                "WHERE " + where, (max_level,)).fetchone()[0]
            entries = self.db.execute(
                "SELECT COUNT(*) FROM catalog WHERE " + where,
                (max_level,)).fetchone()[0]
            cats = {r["category"]: r["c"] for r in self.db.execute(
                "SELECT s.s AS category, COUNT(*) c FROM catalog c "
                "JOIN strings s ON s.id=c.cat_ref "
                "WHERE c.min_level BETWEEN 1 AND ? GROUP BY s.s",
                (max_level,))}
            tags = self.db.execute(
                "SELECT COUNT(DISTINCT et.tag_id) FROM entry_tags et "
                "JOIN catalog c ON c.eid=et.eid "
                "WHERE c.min_level BETWEEN 1 AND ?",
                (max_level,)).fetchone()[0]
            tag_edges = self.db.execute(
                "SELECT COUNT(*) FROM ("
                "SELECT DISTINCT et1.tag_id AS a, et2.tag_id AS b "
                "FROM entry_tags et1 "
                "JOIN catalog c ON c.eid=et1.eid "
                "AND c.min_level BETWEEN 1 AND ? "
                "JOIN entry_tags et2 ON et2.eid=et1.eid "
                "AND et2.tag_id>et1.tag_id)",
                (max_level,)).fetchone()[0]
            vector_terms = self.db.execute(
                "SELECT COUNT(DISTINCT v.term_id) FROM vectors v "
                "JOIN catalog c ON c.eid=v.eid "
                "WHERE c.min_level BETWEEN 1 AND ?",
                (max_level,)).fetchone()[0]
            out = {"status": "ok", "level": level, "owner": owner,
                   "nodes": nodes, "entries": entries,
                   "categories": cats, "tags": tags,
                   "tag_edges": tag_edges,
                   "vector_terms": vector_terms,
                   "vector_backend": vector_backend(),
                   "fts5": self.fts5,
                   "schema_version": SCHEMA_VERSION}
            if max_level >= 3:
                db_bytes = 0
                for suffix in ("", "-wal"):
                    pth = self.db_path + suffix
                    if os.path.exists(pth):
                        db_bytes += os.path.getsize(pth)
                out["db_bytes"] = db_bytes
            return out

    def bloom_summary(self, ttl_s=BLOOM_DEFAULT_TTL_S,
                      fp=BLOOM_FP_TARGET):
        """Bloom summary of every label token this shard can match.

        Two filters: level "2" covers entries with min_level<=2,
        level "3" covers all entries, so the high layer never has
        to fan a level-2 query out on the strength of a level-3
        tag (and a level-2 caller learns nothing from routing).
        Cached on (entry count, max seq, db data_version); the
        generated_at stamp is refreshed on every call because the
        caller re-confirmed the summary just now."""
        if not math.isfinite(float(ttl_s)) or float(ttl_s) < 0:
            raise ValueError("bloom ttl_s must be >= 0")
        # Snapshot DISTINCT components under the lock, tokenize and
        # build outside it. The old code scanned every entry_tag /
        # vector row and tokenized under the global catalog lock:
        # at ~50k entries a rebuild held the lock past the high
        # layer's shard timeout, so a live shard looked dead and
        # the breaker turned it into a dead zone (root cause,
        # 2026-12-26). Distinct (component, min_level) is all the
        # summary needs; entry counts come from one aggregate.
        with self._lock:
            self._refresh_external()
            self._flush_pending()
            key = (self._count(),
                   self.db.execute(
                       "SELECT COALESCE(MAX(seq),0) FROM catalog"
                   ).fetchone()[0],
                   self._pragma_data_version(), fp)
            cache = getattr(self, "_bloom_cache", None)
            if cache is not None and cache[0] == key:
                out = dict(cache[1])
                out["generated_at"] = time.time()
                out["ttl_s"] = float(ttl_s)
                return out
            entries = {2: 0, 3: 0}
            for r in self.db.execute(
                    "SELECT min_level AS ml, COUNT(*) AS c"
                    " FROM catalog GROUP BY min_level"):
                entries[3] += r["c"]
                if type(r["ml"]) is int and 1 <= r["ml"] <= 2:
                    entries[2] += r["c"]
            snap = []
            for r in self.db.execute(
                    "SELECT DISTINCT c.min_level AS ml,"
                    " cat.s AS category, own.s AS owner,"
                    " nam.s AS node_name FROM catalog c"
                    " JOIN strings cat ON cat.id=c.cat_ref"
                    " JOIN strings own ON own.id=c.owner_ref"
                    " JOIN strings nam ON nam.id=c.name_ref"):
                snap.append((r["ml"], (r["category"], r["owner"],
                                       r["node_name"])))
            for r in self.db.execute(
                    "SELECT DISTINCT t.tag AS tag,"
                    " c.min_level AS ml FROM entry_tags et"
                    " JOIN tags t ON t.id=et.tag_id"
                    " JOIN catalog c ON c.eid=et.eid"
                    " WHERE t.tag LIKE 'kw:%'"):
                snap.append((r["ml"], (r["tag"][3:],)))
            for r in self.db.execute(
                    "SELECT DISTINCT tm.term AS term,"
                    " c.min_level AS ml FROM vectors v"
                    " JOIN terms tm ON tm.id=v.term_id"
                    " JOIN catalog c ON c.eid=v.eid"):
                snap.append((r["ml"], (r["term"],)))
        sets = {2: set(), 3: set()}

        def feed(component, min_level):
            toks = bloom_tokens(component)
            sets[3].update(toks)
            if type(min_level) is int and 1 <= min_level <= 2:
                sets[2].update(toks)

        for ml, comps in snap:
            for comp in comps:
                feed(comp, ml)
        n = max(len(sets[2]), len(sets[3]), 1)
        proto = BloomFilter.for_capacity(n, fp)
        filters = {}
        for lv in (2, 3):
            bf = BloomFilter(proto.m_bits, proto.k)
            for tok in sets[lv]:
                bf.add(tok)
            filters[lv] = bf
        cache = (key, {
            "v": 1, "kind": "bloom",
            "m_bits": proto.m_bits, "k": proto.k,
            "fp_target": fp,
            "entries": {"2": entries[2], "3": entries[3]},
            "tags": {"2": len(sets[2]), "3": len(sets[3])},
            "levels": {str(lv): filters[lv].to_b64()
                       for lv in (2, 3)}})
        with self._lock:
            # Only publish if still current; a concurrent write
            # during the build must not be masked by this summary.
            cur = getattr(self, "_bloom_cache", None)
            if cur is None or cur[0] <= key:
                self._bloom_cache = cache
        out = dict(cache[1])
        out["generated_at"] = time.time()
        out["ttl_s"] = float(ttl_s)
        return out


# ------------------------------------------------- label protocol frames
# Types appended 2026-12-26 per core/FREEZE.md (never reuse old values):
MSG_LABEL_REPORT = 16
MSG_LABEL_ACK = 17
MSG_LABEL_QUERY = 18
MSG_LABEL_RESULT = 19
MSG_FETCH_REQUEST = 20
MSG_FETCH_RESULT = 21
MSG_LABEL_REMOVE = 22
MSG_CAP_DECLARE = 26
MSG_CAP_CALL = 27
MSG_CAP_RESULT = 28
MSG_JOIN_REQUEST = 30  # join_id\nfrom\nto\nname
MSG_JOIN_DECISION = 31 # join_id\nsubject\nfrom\nto\ndecision\nconfirm\ntarget_shard_id
MSG_RESULT = 5
ROLES = {"node": 1, "mid": 2, "high": 3}
FRAME_HEAD = 4 + 1 + 1 + 57 + 4
MAX_FRAME_BYTES = 1 << 20  # SECURITY CAP: see recv_frame
_CATEGORIES = {"other", "study", "health", "money", "device", "file"}


def _identity_class():
    """Reuse gateway pure-Python Ed25519 Identity (same wire id)."""
    try:
        from ipin_gateway import Identity
        return Identity
    except ImportError:
        here = os.path.dirname(os.path.abspath(__file__))
        for rel in ("../gateway", "gateway", "."):
            path = os.path.normpath(os.path.join(here, rel))
            if os.path.isfile(os.path.join(path, "ipin_gateway.py")) \
                    and path not in sys.path:
                sys.path.insert(0, path)
        from ipin_gateway import Identity
        return Identity


def _anchor_factory():
    """Shared external-anchor abstraction from the gateway
    module (one implementation for join + public pairs)."""
    _identity_class()  # ensures gateway dir on sys.path
    import ipin_gateway as _gw
    return _gw.make_external_anchor


_CAP_POLICY = None


def _cap_policy():
    """Shared core capability policy from the gateway module:
    (CAP_FLOORS, NEVER_POOL, cap_args_ok). One table for
    gateway + midlayer, so a capability cannot be declared at
    level 2 here while the core floor says 3. Import failure
    raises: capability handling fails closed, never falls back
    to a local self-reported table."""
    global _CAP_POLICY
    if _CAP_POLICY is None:
        _identity_class()  # ensures gateway dir on sys.path
        import ipin_gateway as _gw
        _CAP_POLICY = (_gw.CAP_FLOORS, _gw.PublicDB.NEVER_POOL,
                       _gw.cap_args_ok)
    return _CAP_POLICY


def _cap_effective_level(cap, declared):
    """Effective level or None: unknown/never/below-floor
    declarations are invalid; declared may only raise."""
    floors, never, _args_ok = _cap_policy()
    if cap not in floors or cap in never \
            or cap.startswith(("data.", "perm")):
        return None
    if type(declared) is not int or declared not in (1, 2, 3):
        return None
    if declared < floors[cap]:
        return None
    return max(declared, floors[cap])


def _verify_owner_proof(proof, call_id, target, cap, args,
                        caller_candidates, owner_ids):
    """Verify a gateway-format proof1 owner proof (mode 1).

    proof1:<signer>:<expiry>:<sig128>, signer must be a known
    owner id, expiry in (now, now+330] (issuer default is
    now+300; 30s clock-skew allowance, tightened from 600),
    signature over IPIN-CAP-PROOF-1 bound to
    call/target/cap/caller/args. Caller candidates cover direct
    owner calls (caller=sender) and federation relay of an
    owner-signed proof (caller=signer). confirm=1 alone is
    never proof. Verification does NOT consume: callers must
    single-use-consume via _ProofRegistry before executing."""
    if not isinstance(proof, str) or not owner_ids:
        return False
    parts = proof.split(":")
    if len(parts) != 4 or parts[0] != "proof1":
        return False
    signer, expiry_s, sig_hex = parts[1], parts[2], parts[3]
    if signer not in owner_ids:
        return False
    if not re.fullmatch(r"\d{1,12}", expiry_s) \
            or not re.fullmatch(r"[0-9a-f]{128}", sig_hex):
        return False
    expiry = int(expiry_s)
    now = int(time.time())
    if not now < expiry <= now + 330:
        return False
    Identity = _identity_class()
    pub = Identity.pub_from_id(signer)
    if pub is None:
        return False
    try:
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    for caller in dict.fromkeys(
            c for c in caller_candidates if c):
        msg = ("IPIN-CAP-PROOF-1\n1\n%s\n%s\n%s\n%s\n%d\n%s"
               % (call_id, target, cap, caller, expiry,
                  args or "")).encode("utf-8")
        if Identity.verify(pub, msg, sig):
            return True
    return False


def _proof_expiry(proof):
    try:
        return int(str(proof).split(":")[2])
    except (IndexError, ValueError):
        return 0


def _acquire_file_lock(lock_path):
    """Exclusive inter-process lock on a stable sidecar file.
    Returns the locked fd, or None when no locking primitive
    exists (callers fail closed). Raises OSError/ValueError on
    symlink / non-regular lock path (a FIFO lock path must not
    block or silently lock nothing, R4 B12); the fd is closed
    on every failure path (no leak when flock itself fails).
    The lock file is forced 0600."""
    if os.path.islink(lock_path):
        raise ValueError("lock file is a symlink: %s" % lock_path)
    parent = os.path.dirname(os.path.abspath(lock_path))
    os.makedirs(parent, exist_ok=True)
    flags = (os.O_RDWR | os.O_CREAT
             | getattr(os, "O_NOFOLLOW", 0)
             | getattr(os, "O_NONBLOCK", 0))
    fd = os.open(lock_path, flags, 0o600)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise ValueError(
                "lock path is not a regular file: %s" % lock_path)
        try:
            os.fchmod(fd, 0o600)
        except (OSError, AttributeError):
            pass
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
        except ImportError:
            try:
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
            except ImportError:
                os.close(fd)
                return None
    except BaseException:
        try:
            os.close(fd)
        except OSError:
            pass
        raise
    return fd


def _release_file_lock(fd):
    if fd is None:
        return
    try:
        import fcntl
        fcntl.flock(fd, fcntl.LOCK_UN)
    except ImportError:
        try:
            import msvcrt
            os.lseek(fd, 0, os.SEEK_SET)
            msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
        except ImportError:
            pass
    except OSError:
        pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


class _ProofRegistry:
    """Single-use owner-proof consumption (R2 replay, R3 N5).

    A verified proof may execute exactly once: its hash is
    recorded until expiry+60s. Unexpired entries are never
    evicted to make room; a full registry refuses new level-3
    calls explicitly. With state_path, consumption is recorded
    + fsynced BEFORE execution, under an inter-process file
    lock with a fresh re-read, so two processes sharing one
    state file cannot double-spend the same proof (R3: each
    process previously trusted its in-memory copy). The state
    file is never followed through a symlink (checked at load
    and again at append with O_NOFOLLOW where available), and
    expired lines are compacted away so the file stays bounded
    by max_entries. Tampered/unreadable state fails closed."""

    # A state file larger than this is treated as tampered:
    # compaction keeps a legitimate file near max_entries lines.
    _MAX_STATE_BYTES = 64 << 20

    def __init__(self, state_path=None, max_entries=None):
        self.state_path = state_path or None
        if max_entries is not None and int(max_entries) < 1:
            raise ValueError("proof registry max_entries must be >= 1")
        self.max_entries = (int(max_entries)
                            if max_entries is not None
                            else MAX_PROOF_REGISTRY)
        self._seen = {}  # proof hash -> retain-until epoch
        self._lock = threading.Lock()
        self.load_error = None
        if self.state_path:
            self._load()

    def _read_state(self):
        """{hash: until} unexpired entries from disk.
        Raises ValueError/OSError on symlink/malformed/oversize."""
        if os.path.islink(self.state_path):
            raise ValueError("proof state is a symlink")
        if not os.path.exists(self.state_path):
            return {}, 0
        # O_NONBLOCK + regular-file check (R4 B12): a FIFO at
        # the state path used to block open() forever.
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
        fd = os.open(self.state_path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    "proof state is not a regular file; refusing")
            if st.st_mode & 0o077:
                # Pre-existing permissive state file: tighten
                # instead of leaving proof hashes world-readable.
                try:
                    os.fchmod(fd, 0o600)
                except (OSError, AttributeError):
                    pass
            if st.st_size > self._MAX_STATE_BYTES:
                raise ValueError("proof state oversize; refusing")
            raw = b""
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                raw += chunk
        finally:
            os.close(fd)
        now = time.time()
        seen, lines = {}, 0
        for line in raw.decode("utf-8").splitlines():
            if not line.strip():
                continue
            lines += 1
            parts = line.split()
            if len(parts) != 2 \
                    or not re.fullmatch(r"[0-9a-f]{64}", parts[0]) \
                    or not re.fullmatch(r"[0-9]{1,12}", parts[1]):
                raise ValueError("proof state malformed")
            until = int(parts[1])
            if until > now + 3600:
                # consume() never records beyond expiry+60
                # (<= now+390); far-future = tampered.
                raise ValueError("proof state malformed (until)")
            if until > now:
                seen[parts[0]] = until
        return seen, lines

    def _load(self):
        try:
            self._seen, _lines = self._read_state()
        except (OSError, ValueError) as e:
            self.load_error = str(e)
            self._seen = {}

    def _file_lock(self):
        """Exclusive inter-process lock fd for the state file
        (stable sidecar inode; see _acquire_file_lock)."""
        return _acquire_file_lock(self.state_path + ".lock")

    @staticmethod
    def _unlock(fd):
        _release_file_lock(fd)

    def _compact_locked(self, seen):
        """Rewrite state with only unexpired entries (atomic)."""
        data = "".join("%s %d\n" % (k, v)
                       for k, v in sorted(seen.items())).encode()
        _atomic_write(self.state_path, data)

    def consume(self, proof):
        """True iff this proof is consumed now (first use).
        False on replay, full registry, or persistence failure
        -- all fail closed, execution must not proceed."""
        if self.load_error:
            return False
        key = hashlib.sha256(str(proof).encode()).hexdigest()
        until = _proof_expiry(proof) + 60
        now = time.time()
        with self._lock:
            self._seen = {k: v for k, v in self._seen.items()
                          if v > now}
            if not self.state_path:
                if key in self._seen \
                        or len(self._seen) >= self.max_entries:
                    return False
                self._seen[key] = until
                return True
            lock_fd = None
            try:
                lock_fd = self._file_lock()
                if lock_fd is None:
                    return False  # cannot prove single-use
                # Fresh re-read under the lock: another process
                # may have consumed this proof since our load.
                disk, lines = self._read_state()
                self._seen.update(disk)
                self._seen = {k: v for k, v in self._seen.items()
                              if v > now}
                if key in self._seen:
                    return False
                if len(self._seen) >= self.max_entries:
                    return False
                self._seen[key] = until
                # Compact when expired lines bloat the file;
                # otherwise append one line. Both fsynced
                # before execution is allowed.
                if lines > 2 * self.max_entries + 16:
                    self._compact_locked(self._seen)
                else:
                    if os.path.islink(self.state_path):
                        raise ValueError("proof state is a symlink")
                    flags = (os.O_WRONLY | os.O_CREAT | os.O_APPEND
                             | getattr(os, "O_NOFOLLOW", 0)
                             | getattr(os, "O_NONBLOCK", 0))
                    fd = os.open(self.state_path, flags, 0o600)
                    try:
                        if not stat.S_ISREG(os.fstat(fd).st_mode):
                            raise ValueError(
                                "proof state is not a regular "
                                "file; refusing")
                        try:
                            os.fchmod(fd, 0o600)
                        except (OSError, AttributeError):
                            pass
                        os.write(fd, ("%s %d\n" % (key, until))
                                 .encode())
                        os.fsync(fd)
                    finally:
                        os.close(fd)
                    _fsync_dir(self.state_path)
                return True
            except (OSError, ValueError):
                # Persistence uncertain: forget the in-memory
                # record too, so a retry is judged from disk.
                self._seen.pop(key, None)
                return False
            finally:
                self._unlock(lock_fd)


def _fsync_dir(path):
    """fsync the parent directory so a rename/creation itself
    is durable (revoke must not resurrect after a crash)."""
    parent = os.path.dirname(os.path.abspath(path))
    try:
        fd = os.open(parent, os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)
    except OSError:
        pass


def _atomic_write(path, data_bytes):
    """Write-temp + fsync + replace + dir-fsync, 0600, unique
    temp name (fixed .tmp names collide/follow links)."""
    parent = os.path.dirname(os.path.abspath(path))
    os.makedirs(parent, exist_ok=True)
    tmp = os.path.join(
        parent, ".%s.tmp-%d-%s" % (
            os.path.basename(path), os.getpid(),
            hashlib.sha256(os.urandom(16)).hexdigest()[:12]))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        view = memoryview(data_bytes)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(tmp, path)
    except OSError:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(path)


def _parse_cap_rest(rest):
    """CAP_CALL tail -> (args, proof, fed_level, fed_owner).

    args is one line (cap_args_ok forbids newline); following
    lines may carry proof1:... and/or fed1/<level>/<owner> in
    any order. Anything else leaves args as the whole tail and
    the parameter whitelist refuses it."""
    lines = (rest or "").split("\n")
    args = lines[0] if lines else ""
    proof, fed_level, fed_owner = None, None, None
    i = 1
    while i < len(lines):
        line = lines[i]
        if line.startswith("proof1:") and proof is None:
            proof = line
            i += 1
        elif line == "fed1" and fed_level is None \
                and i + 2 < len(lines) \
                and lines[i + 1] in ("1", "2", "3") \
                and lines[i + 2] in ("0", "1"):
            fed_level = int(lines[i + 1])
            fed_owner = lines[i + 2] == "1"
            i += 3
        elif line == "" and i == len(lines) - 1:
            i += 1
        else:
            return rest, None, None, None
    return args, proof, fed_level, fed_owner

def pack_frame(identity, mtype, payload_obj):
    body = json.dumps(payload_obj, ensure_ascii=False).encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        # Explicit local refusal: sending it would make the
        # receiver drop the connection (oversized frame) and
        # the caller would hang until timeout -- a fake failure
        # with no structured error. Callers chunk/trim first.
        raise ValueError(
            "frame payload %d bytes over %d cap; chunk or trim "
            "explicitly" % (len(body), MAX_FRAME_BYTES))
    head = (b"IPIN" + bytes([1, mtype]) + identity.id.encode()
            + len(body).to_bytes(4, "big") + body)
    return head + identity.sign(head)


def pack_raw_frame(identity, mtype, text):
    body = text.encode("utf-8")
    if len(body) > MAX_FRAME_BYTES:
        raise ValueError(
            "frame payload %d bytes over %d cap; chunk or trim "
            "explicitly" % (len(body), MAX_FRAME_BYTES))
    head = (b"IPIN" + bytes([1, mtype]) + identity.id.encode()
            + len(body).to_bytes(4, "big") + body)
    return head + identity.sign(head)


def _frame_fits(payload_obj):
    return len(json.dumps(payload_obj, ensure_ascii=False)
               .encode("utf-8")) <= MAX_FRAME_BYTES


def _chunk_text_frames(base, text):
    """Split a FETCH_RESULT-style payload's text into part
    payloads each fitting one frame (payload extension inside
    frozen type 21: part/parts fields; a single-part result
    keeps the exact old shape). Chunking is by encoded size,
    so JSON escaping/UTF-8 expansion cannot overflow a part."""
    whole = dict(base, text=text)
    if _frame_fits(whole):
        return [whole]
    # Binary-search the largest char chunk that fits with the
    # part/parts fields present (parts count guessed high).
    probe = dict(base, text="", part=0, parts=9999)
    overhead = len(json.dumps(probe, ensure_ascii=False)
                   .encode("utf-8"))
    budget = max(1024, MAX_FRAME_BYTES - overhead - 64)
    chunks, rest = [], text
    while rest:
        lo, hi = 1, len(rest)
        # encoded length is monotonic in prefix length
        while lo < hi:
            mid = (lo + hi + 1) // 2
            if len(json.dumps(rest[:mid], ensure_ascii=False)
                   .encode("utf-8")) <= budget:
                lo = mid
            else:
                hi = mid - 1
        chunks.append(rest[:lo])
        rest = rest[lo:]
    return [dict(base, text=chunk, part=i, parts=len(chunks))
            for i, chunk in enumerate(chunks)]


def _merge_fetch_part(store, key, obj):
    """Reassemble a chunked FETCH_RESULT. store: key ->
    [dict part->text, meta, first_seen]. Returns merged obj,
    or None while parts are missing/invalid. Bounds: <=128
    parts, total text <= MAX_TEXT_CHARS, 30s expiry, <=64
    concurrent reassemblies -- a hostile peer cannot pin
    unbounded memory with declared parts."""
    if not isinstance(obj, dict):
        return None
    # R5 mid: a non-str / unhashable eid (JSON list or object) made
    # the (sender, eid) key raise TypeError inside the reader /
    # handler thread and killed it (connection dead, caller hangs).
    # Normalise to str before it ever becomes a dict key.
    _eid = obj.get("eid", "")
    if not isinstance(_eid, str):
        obj = dict(obj, eid="")
        _eid = ""
    if isinstance(key, tuple) and len(key) == 2:
        key = (key[0], _eid)
    parts, part = obj.get("parts"), obj.get("part")
    if parts is None:
        return obj
    if type(parts) is not int or type(part) is not int \
            or not 1 <= parts <= 128 or not 0 <= part < parts \
            or not isinstance(obj.get("text", ""), str):
        store.pop(key, None)
        return {"eid": obj.get("eid", ""),
                "error": "fetch result chunking invalid",
                "error_code": "fetch_chunk_invalid"}
    now = time.time()
    for k in [k for k, v in store.items() if now - v[2] > 30]:
        store.pop(k, None)
    entry = store.get(key)
    if entry is None:
        if len(store) >= 64:
            return {"eid": obj.get("eid", ""),
                    "error": "too many chunked fetch results",
                    "error_code": "fetch_chunk_busy"}
        entry = store[key] = [{}, None, now]
    entry[0][part] = obj.get("text", "")
    if entry[1] is None:
        entry[1] = {k: v for k, v in obj.items()
                    if k not in ("text", "part", "parts")}
    if sum(len(t) for t in entry[0].values()) > MAX_TEXT_CHARS:
        store.pop(key, None)
        return {"eid": obj.get("eid", ""),
                "error": "fetch result over text cap",
                "error_code": "result_too_large"}
    if len(entry[0]) < parts:
        return None
    store.pop(key, None)
    merged = dict(entry[1])
    merged["text"] = "".join(entry[0][i] for i in range(parts))
    return merged


def _wait_sock(sock, wait, write=False):
    """poll() where available: select() dies with 'filedescriptor
    out of range' past fd 1024, which a 16-shard runner holding
    4096 node connections hits immediately (2026-12-26)."""
    if hasattr(select, "poll"):
        p = select.poll()
        p.register(sock, select.POLLOUT if write else select.POLLIN)
        return bool(p.poll(max(0, int(wait * 1000))))
    if write:
        return bool(select.select([], [sock], [], wait)[1])
    return bool(select.select([sock], [], [], wait)[0])


def _recv_exact(sock, n, deadline=None):
    buf = b""
    while len(buf) < n:
        if deadline is not None:
            wait = deadline - time.monotonic()
            if wait <= 0:
                raise TimeoutError("frame deadline exceeded")
            if not _wait_sock(sock, wait):
                raise TimeoutError("frame deadline exceeded")
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("peer closed connection")
        buf += chunk
        if deadline is None and buf:
            # Once a frame starts it must finish promptly; an idle
            # established connection may wait, a drip-fed partial
            # frame may not pin a handler thread forever.
            deadline = time.monotonic() + FRAME_DEADLINE_S
    return buf


FRAME_DEADLINE_S = 10.0


def send_all(sock, data, timeout=10.0):
    """sendall with a deadline. A peer that stops reading must not
    pin the sender (and the per-connection / per-shard lock it
    holds) forever -- that was a root cause of shards looking
    dead while alive. Uses MSG_DONTWAIT where available so the
    socket's blocking mode (shared with a reader thread) is
    untouched; falls back to sendall elsewhere."""
    if sock.fileno() < 0:
        raise ConnectionError("peer closed connection")
    flags = getattr(socket, "MSG_DONTWAIT", 0)
    if not flags:
        sock.sendall(data)
        return
    view = memoryview(data)
    deadline = time.monotonic() + timeout
    while view:
        wait = deadline - time.monotonic()
        if wait <= 0:
            raise TimeoutError("send deadline exceeded")
        if not _wait_sock(sock, wait, write=True):
            raise TimeoutError("send deadline exceeded")
        try:
            sent = sock.send(view, flags)
        except (BlockingIOError, InterruptedError):
            continue
        if sent <= 0:
            raise ConnectionError("peer closed connection")
        view = view[sent:]


def recv_frame(sock, first_frame_timeout=None):
    """Returns (type, sender_id, payload_obj). Signature verified
    from sender_id's embedded public key; forged frames raise.
    first_frame_timeout bounds waiting for the first byte (server
    side: an unauthenticated idle connection cannot pin a handler
    forever); once bytes arrive the whole frame has
    FRAME_DEADLINE_S to complete."""
    Identity = _identity_class()
    deadline = (time.monotonic() + first_frame_timeout
                if first_frame_timeout else None)
    head = _recv_exact(sock, FRAME_HEAD, deadline=deadline)
    if head[:4] != b"IPIN" or head[4] != 1:
        raise ConnectionError("bad frame header")
    sender = head[6:63].decode("ascii", "replace")
    plen = int.from_bytes(head[63:67], "big")
    # SECURITY CAP (retained): 1 MiB frame payload. Bounds the
    # allocation a single unauthenticated peer can force before
    # signature verification; both peers must agree, so this is
    # protocol, not a scale knob. Bulk data moves in batches /
    # many frames, never one giant frame.
    if plen > MAX_FRAME_BYTES:
        raise ConnectionError("oversized frame")
    rest = _recv_exact(sock, plen + 64,
                       deadline=time.monotonic() + FRAME_DEADLINE_S)
    pub = Identity.pub_from_id(sender)
    if pub is None or not Identity.verify(pub, head + rest[:plen],
                                          rest[plen:]):
        raise ConnectionError("frame signature invalid")
    text = rest[:plen].decode("utf-8", "replace")
    try:
        obj = json.loads(text) if plen else {}
    except ValueError:
        obj = {"_raw": text}
    if not isinstance(obj, dict):
        # JSON list/number/string payload: handlers and the
        # client reader all expect a dict; a non-dict used to
        # crash handlers (no reply, caller hangs) or kill the
        # reader thread silently (R3 mid/low). Normalize to a
        # malformed-marker dict; raw-text frames keep _raw.
        obj = {"_raw": text, "_malformed_json": True}
    return head[5], sender, obj


def validate_label_packet(obj, sender_id):
    """LABEL_REPORT payload -> catalog packet. Labels only: a
    packet carrying title/text/body is rejected outright, and
    node_id always comes from the verified frame sender."""
    if not isinstance(obj, dict):
        raise ValueError("label packet must be a JSON object")
    for bad in ("title", "text", "body", "content"):
        if bad in obj:
            raise ValueError(
                "label packet must not carry %s (labels only)" % bad)
    eid = str(obj.get("eid", ""))
    if not re.fullmatch(r"[0-9a-f]{16}", eid):
        raise ValueError("eid must be 16 lowercase hex chars")
    chash = str(obj.get("content_hash", ""))
    if not re.fullmatch(r"[0-9a-f]{16}", chash):
        raise ValueError("content_hash must be 16 lowercase hex chars")
    category = str(obj.get("category", "other"))
    if category not in _CATEGORIES:
        raise ValueError("unknown category %r" % category)
    keywords = obj.get("keywords", [])
    if not isinstance(keywords, list) \
            or len(keywords) > MAX_PACKET_KEYWORDS or \
            not all(isinstance(k, str)
                    and 0 < len(k) <= MAX_LABEL_CHARS
                    for k in keywords):
        raise ValueError("keywords must be a list of <=%d short "
                         "strings" % MAX_PACKET_KEYWORDS)
    min_level = obj.get("min_level", 3)  # missing = fail closed
    if type(min_level) is not int or min_level not in (1, 2, 3):
        raise ValueError("min_level must be 1, 2 or 3")
    vector = obj.get("vector")
    if vector is not None:
        if not isinstance(vector, dict) \
                or len(vector) > MAX_PACKET_VECTOR_TERMS or \
                not all(isinstance(k, str)
                        and 0 < len(k) <= MAX_LABEL_CHARS and
                        isinstance(v, (int, float)) and
                        not isinstance(v, bool) and
                        math.isfinite(v) and 0 <= v <= 1000
                        for k, v in vector.items()):
            raise ValueError("vector must map term -> number")
    # owner/node_name are self-reported display strings: bound
    # and sanitize by refusal, never silent truncation (a
    # truncated impersonation still impersonates), and never
    # presented as verified identity downstream.
    for field in ("node_name", "owner"):
        v = obj.get(field, "")
        if not isinstance(v, str) or len(v) > MAX_LABEL_CHARS \
                or _CONTROL_RE.search(v):
            raise ValueError(
                "%s must be a string <=%d chars without control "
                "characters; refusing, not truncating"
                % (field, MAX_LABEL_CHARS))
    pkt = {"eid": eid, "node_id": sender_id,
           "node_name": obj.get("node_name", ""),
           "owner": obj.get("owner", ""),
           "category": category, "keywords": keywords,
           "vector": vector, "min_level": int(min_level),
           "content_hash": chash}
    # eid_proof is the one title-carrying field allowed on the
    # frame path: _validate_packet verifies it derives this
    # eid for the verified sender and strips it before storage.
    # Dropping it here (the old behaviour) made every frame
    # report provisional, so a squatter could never be
    # displaced by the real owner over LABEL_REPORT.
    if "eid_proof" in obj:
        pkt["eid_proof"] = obj["eid_proof"]
    return pkt


class MidServer:
    """Threaded TCP mid-layer: catalog + live node connections.

    levels: {sender_id: 1|2|3} operator-configured mapping (counts
    as approval); owners: owner sender_ids. Everyone else starts
    unapproved at level 1 until a signed JOIN_DECISION approves
    their layer join. role is deployment configuration: the same
    program serves as mid (index duty) or high (direct joins,
    index=none). A payload level claim only caps, never raises."""

    def __init__(self, mid, identity, levels=None, owners=None,
                 role="mid", approved=None, join_owners=None,
                 join_state=None, max_conns=None,
                 first_frame_timeout=30.0,
                 dispatch_workers=0, dispatch_queue=0,
                 listen_backlog=0, max_join_pending=None,
                 max_join_pending_per_sender=None,
                 join_pending_ttl_s=None, auto_approve=False,
                 on_pending=None, proof_state_path=None,
                 allow_unsigned_join_state=False,
                 max_join_decided=None, idle_timeout_s=None,
                 unapproved_idle_timeout_s=None,
                 external_anchor=None,
                 external_anchor_stream=None):
        # Scale knobs: max_conns None -> $IPIN_MID_MAX_CONNS
        # (default 256); dispatch/backlog 0 -> auto-scale with
        # max_conns (below), env/CLI override. max_conns must
        # exceed live nodes + callers or connections are refused
        # (that bound itself is the anti-DoS handler cap).
        # Invalid knob values raise explicitly instead of the
        # old silent traps (0 conns -> 1, negative TTL -> every
        # pending join instantly expired) (R3 mid/low).
        if max_conns is None:
            max_conns = _env_cap("IPIN_MID_MAX_CONNS", 256)
        if int(max_conns) < 1:
            raise ValueError("max_conns must be >= 1")
        self.max_conns = int(max_conns)
        if role not in ("mid", "high"):
            raise ValueError("role must be 'mid' or 'high'")
        if first_frame_timeout is not None and (
                not math.isfinite(float(first_frame_timeout))
                or float(first_frame_timeout) <= 0):
            raise ValueError("first_frame_timeout must be > 0")
        for _name, _val in (("dispatch_workers", dispatch_workers),
                            ("dispatch_queue", dispatch_queue),
                            ("listen_backlog", listen_backlog)):
            if int(_val) < 0:
                raise ValueError("%s must be >= 0 (0 = auto)" % _name)
        self.mid = mid
        self.identity = identity
        self.levels = dict(levels or {})
        for _sid, _lvl in self.levels.items():
            if type(_lvl) is not int or _lvl not in (1, 2, 3):
                raise ValueError(
                    "levels[%r] must be 1, 2 or 3" % (_sid,))
        self.owners = set(owners or [])
        self.role = role
        # approved: {sender_id: (from_role, to_role)}
        self.approved = {k: tuple(v) for k, v in (approved or {}).items()}
        for sid in self.levels:
            self.approved.setdefault(sid, ("node", self.role))
        self.join_owners = set(join_owners or []) | self.owners
        # pending: join_id -> (subject, from, to, name, expires)
        self.pending = {}
        self.join_pending_ttl_s = (
            JOIN_PENDING_TTL_S if join_pending_ttl_s is None
            else float(join_pending_ttl_s))
        if not math.isfinite(self.join_pending_ttl_s) \
                or self.join_pending_ttl_s < 0:
            raise ValueError(
                "join_pending_ttl_s must be >= 0 (0 = no expiry)")
        # Explicit operator opt-in for a trusted home/LAN shard:
        # join requests approve immediately (still recorded and
        # revocable). Default off -- approval is the gate.
        self.auto_approve = bool(auto_approve)
        self.on_pending = on_pending  # CLI interactive approval
        self.allow_unsigned_join_state = bool(
            allow_unsigned_join_state)
        self.join_state_error = None
        # Mid-side owner-proof single-use registry (the node
        # keeps its own; replay through this shard dies here).
        self._proofs = _ProofRegistry(
            state_path=proof_state_path
            or os.environ.get("IPIN_MID_PROOF_STATE") or None)
        self._fetch_parts = {}  # (sender,eid) -> [parts,meta,ts]
        # Per-shard approval-queue bounds (configurable security
        # caps, not network scale limits):
        def _pos_cap(value, default, name):
            v = default if value is None else int(value)
            if v < 1:
                raise ValueError("%s must be >= 1" % name)
            return v
        self.max_join_pending = _pos_cap(
            max_join_pending, MAX_JOIN_PENDING, "max_join_pending")
        self.max_join_pending_per_sender = _pos_cap(
            max_join_pending_per_sender,
            MAX_JOIN_PENDING_PER_SENDER,
            "max_join_pending_per_sender")
        self.max_join_decided = _pos_cap(
            max_join_decided, MAX_JOIN_DECIDED, "max_join_decided")
        # Connection idle bounds (R3 mid/low): approved node
        # connections legitimately idle (fetch routing), so
        # their timeout defaults off (env/param to enable);
        # connections that never presented an approved sender
        # are dropped after the unapproved idle bound so they
        # cannot pin handler slots forever. 0 = disabled.
        def _idle(value, env_name, default, name):
            if value is None:
                value = _env_int(env_name, default)
                return max(0.0, float(value))
            if not math.isfinite(float(value)) or float(value) < 0:
                raise ValueError("%s must be >= 0 (0 = off)" % name)
            return float(value)
        self.idle_timeout_s = _idle(
            idle_timeout_s, "IPIN_MID_CONN_IDLE_TIMEOUT_S", 0,
            "idle_timeout_s")
        self.unapproved_idle_timeout_s = _idle(
            unapproved_idle_timeout_s,
            "IPIN_MID_UNAPPROVED_IDLE_TIMEOUT_S", 300,
            "unapproved_idle_timeout_s")
        self.max_senders_per_conn = _env_cap(
            "IPIN_MID_MAX_SENDERS_PER_CONN", 65536)
        # decided: ordered dict join_id -> None (replay guard,
        # bounded, oldest pruned); revoked: tombstones that
        # override config/auto-approve across restarts (R3 N3).
        self.decided = {}
        self.revoked = set()
        # takedown: revoked subjects whose catalog labels are
        # not yet confirmed removed (R4 B4 persisted debt).
        self.takedown = set()
        self._join_seq = 0
        self.join_state = join_state
        # Sticky for this process: a join_state load failure
        # means tombstones may be unknown, so config approvals
        # are dropped and auto-approve stays off even if a
        # later decision save succeeds (R4 B1).
        self._join_state_broken = False
        self._join_state_stamp = None
        # External paired-rollback anchor: constructor spec
        # wins; None = $IPIN_MID_EXTERNAL_ANCHOR; False = off.
        # Configured without join_state is a misconfiguration
        # (nothing to anchor) -- refuse, never silently ignore.
        if external_anchor is None:
            external_anchor = os.environ.get(
                "IPIN_MID_EXTERNAL_ANCHOR") or None
        self._ext_anchor = _anchor_factory()(external_anchor)
        self._ext_stream = (
            external_anchor_stream
            or os.environ.get("IPIN_MID_EXTERNAL_ANCHOR_STREAM")
            or ("join-" + self.identity.id))
        if self._ext_anchor and not self.join_state:
            raise ValueError(
                "external anchor configured without join_state; "
                "refusing (set join_state or disable anchor)")
        self.external_anchor_status = (
            "configured" if self._ext_anchor else "unconfigured")
        self._load_join_state()
        self._retry_takedown_debt()
        self.nodes = {}          # sender_id -> _Conn (live nodes)
        self._pending = {}       # eid -> [Event, result]
        self.caps = {}           # node_id -> {cap: level}
        self._cap_pending = {}   # call_id -> [Event, result, node]
        self._lock = threading.Lock()
        self.sock = None
        # Bounded handlers: unbounded thread-per-connection let
        # idle/partial connections exhaust threads+FDs until the
        # accept loop died (EMFILE) and the shard went deaf while
        # the process stayed alive (root cause, 2026-12-26).
        self._conn_sem = threading.BoundedSemaphore(self.max_conns)
        self.first_frame_timeout = first_frame_timeout
        # Per-connection dispatch pool: handling frames inline made
        # one slow FETCH (5s node wait) block every later frame on
        # the same connection, including queries and FETCH_RESULT
        # itself. Join frames stay inline (ordering/state).
        try: threading.stack_size(256 * 1024)
        except (ValueError, RuntimeError): pass
        # Dispatch workers scale with connection scale (catalog
        # serializes on mid._lock, so this bounds concurrent
        # frame handling / fetch waits, not catalog writes):
        # 256 conns -> 8 workers + 32 queue (old fixed values),
        # 1024 -> 32+128, 4096+ -> 128+512. Env/CLI override.
        workers = int(dispatch_workers) or max(
            0, _env_int("IPIN_MID_DISPATCH_WORKERS", 0)) or max(
                8, min(128, self.max_conns // 32))
        queue = int(dispatch_queue) or max(
            0, _env_int("IPIN_MID_DISPATCH_QUEUE", 0)) or 4 * workers
        self.dispatch_workers = max(1, workers)
        self._dispatch = ThreadPoolExecutor(
            max_workers=self.dispatch_workers)
        self._dispatch_sem = threading.BoundedSemaphore(
            max(1, queue))
        self.listen_backlog = max(1, int(listen_backlog)
                                  or max(0, _env_int(
                                      "IPIN_MID_LISTEN_BACKLOG", 0))
                                  or max(128, min(
                                      4096, self.max_conns)))

    # join_state v3 (R3 N3, R4 B1/B2/B4): canonical JSON
    # signed by this shard's own identity, carrying a monotonic
    # seq, the approved map, bounded decided ids, revoked
    # tombstones and revoke-takedown debt. A signed sidecar
    # anchor (<join_state>.hwm: seq + state hash + tombstones
    # + debt, written BEFORE the state file) makes restoring
    # an old signed snapshot detectable. Load/save/refresh run
    # under an inter-instance file lock; a save onto a newer
    # disk state merges the caller's delta instead of
    # overwriting the other instance's tombstones. ANY load
    # failure (single-file delete/corrupt of state or anchor,
    # rollback, malformed signed fields) fails closed: config
    # approvals are dropped, validated anchor tombstones/debt
    # still apply, auto-approve stays off for the process, and
    # re-approval needs a fresh owner decision. Paired
    # rollback/delete of state+anchor is indistinguishable
    # from a fresh shard LOCALLY; with an external anchor
    # configured ($IPIN_MID_EXTERNAL_ANCHOR, HQ/another
    # device/monotonic service) it fails closed and external
    # tombstones still apply. Unconfigured = that residual
    # remains and status says unconfigured. Unsigned legacy
    # files are refused unless
    # allow_unsigned_join_state (one-time migration, rewritten
    # v3+anchor on load); v2 signed files upgrade the same
    # way. Validation is all-or-nothing, cross-role approvals
    # refused whole.
    # -- external anchor (paired rollback of state+.hwm) -------
    def _ext_anchor_record(self, seq, raw, revoked, takedown):
        digest = hashlib.sha256(raw).hexdigest()
        payload = json.dumps(
            ["IPIN-EXT-ANCHOR-1", self._ext_stream, int(seq),
             digest, sorted(revoked), sorted(takedown)],
            separators=(",", ":")).encode()
        return {"v": 1, "stream": self._ext_stream,
                "seq": int(seq), "digest": digest,
                "revoked": sorted(revoked),
                "takedown": sorted(takedown),
                "sig": self.identity.sign(payload).hex()}

    def _check_external_join_anchor(self, local_seq, raw):
        """Raise ValueError (fail closed) when the external
        anchor proves a paired rollback/delete, is missing
        beside signed state, is corrupt, or is unreachable.
        No-op when unconfigured (local pair only, residual
        documented). Local ahead of external = pending heal
        on next save, never silently claimed anchored."""
        if not self._ext_anchor:
            return
        try:
            rec = self._ext_anchor.read(self._ext_stream)
        except Exception as e:
            self.external_anchor_status = "blocked"
            raise ValueError(
                "external anchor unreachable (%s); join_state "
                "fail-closed" % e)
        if rec is None:
            if local_seq > 0 and os.environ.get(
                    "IPIN_MID_EXTERNAL_ANCHOR_ADOPT", ""
            ).strip().lower() not in ("1", "true", "yes"):
                self.external_anchor_status = "blocked"
                raise ValueError(
                    "external anchor record missing beside "
                    "join_state seq %d (paired rollback/delete, "
                    "anchor reset, or unadopted migration; set "
                    "IPIN_MID_EXTERNAL_ANCHOR_ADOPT=1 once to "
                    "adopt)" % local_seq)
            self.external_anchor_status = (
                "adopting" if local_seq > 0 else "configured")
            return
        Identity = _identity_class()
        payload = json.dumps(
            ["IPIN-EXT-ANCHOR-1", self._ext_stream, rec["seq"],
             rec["digest"], rec.get("revoked", []),
             rec.get("takedown", [])],
            separators=(",", ":")).encode()
        pub = Identity.pub_from_id(self.identity.id)
        try:
            sig = bytes.fromhex(rec["sig"])
        except (ValueError, TypeError):
            sig = b""
        if pub is None or not Identity.verify(pub, payload, sig):
            self.external_anchor_status = "blocked"
            raise ValueError(
                "external anchor record signature invalid; "
                "join_state fail-closed")
        if rec["seq"] > local_seq or (
                rec["seq"] == local_seq and raw is not None
                and rec["digest"]
                != hashlib.sha256(raw).hexdigest()):
            self.external_anchor_status = "blocked"
            err = ValueError(
                "join_state paired rollback refused (local seq "
                "%d, external anchor seq %d)" % (local_seq,
                                                 rec["seq"]))
            err.hwm_revoked = self._valid_revoked(
                rec.get("revoked", []))
            err.hwm_takedown = self._valid_revoked(
                rec.get("takedown", []), "takedown")
            err.hwm_seq = rec["seq"]
            raise err
        self.external_anchor_status = (
            "pending" if rec["seq"] < local_seq else "ok")

    def _advance_external_join_anchor(self, seq, raw, revoked,
                                      takedown):
        if not self._ext_anchor:
            return
        rec = self._ext_anchor_record(seq, raw, revoked, takedown)
        self._ext_anchor.advance(rec)  # raises: no fake success
        self.external_anchor_status = "ok"

    def _join_state_bytes(self, approved, decided, revoked=(),
                          seq=1, takedown=()):
        payload = json.dumps(
            {"v": 3, "seq": int(seq),
             "approved": {k: list(v)
                          for k, v in sorted(approved.items())},
             "decided": list(decided),
             "revoked": sorted(revoked),
             "takedown": sorted(takedown)},
            sort_keys=True, separators=(",", ":")).encode()
        return payload + b"\n" + self.identity.sign(payload).hex() \
            .encode() + b"\n"

    def _hwm_bytes(self, seq, raw, revoked, takedown=()):
        payload = json.dumps(
            {"v": 1, "seq": int(seq),
             "sha256": hashlib.sha256(raw).hexdigest(),
             "revoked": sorted(revoked),
             "takedown": sorted(takedown)},
            sort_keys=True, separators=(",", ":")).encode()
        return payload + b"\n" + self.identity.sign(payload).hex() \
            .encode() + b"\n"

    def _read_signed(self, path, what):
        if os.path.islink(path):
            raise ValueError("%s is a symlink; refusing" % what)
        # O_NONBLOCK + regular-file check: a FIFO at the state
        # path must not block startup forever (R4 B12 class).
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
        fd = os.open(path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    "%s is not a regular file; refusing" % what)
            if st.st_size > (16 << 20):
                raise ValueError("%s oversize; refusing" % what)
            chunks = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        if len(raw) > (16 << 20):
            raise ValueError("%s oversize; refusing" % what)
        lines = raw.rstrip(b"\n").split(b"\n")
        if len(lines) != 2:
            raise ValueError("%s malformed; refusing" % what)
        payload, sig_hex = lines
        Identity = _identity_class()
        pub = Identity.pub_from_id(self.identity.id)
        try:
            sig = bytes.fromhex(sig_hex.decode())
        except ValueError:
            raise ValueError("%s signature malformed; refusing"
                             % what)
        if pub is None or not Identity.verify(pub, payload, sig):
            raise ValueError(
                "%s signature invalid; refusing to load" % what)
        return json.loads(payload.decode()), raw

    @staticmethod
    def _valid_revoked(value, what="revoked"):
        Identity = _identity_class()
        if not isinstance(value, list) or not all(
                isinstance(s, str)
                and Identity.pub_from_id(s) is not None
                for s in value):
            raise ValueError("join_state %s entry invalid; "
                             "refusing whole file" % what)
        return set(value)

    def _join_lock(self):
        """File lock fd for join_state, or raise. Locking
        unavailable is a hard failure: without it two
        instances can overwrite each other's tombstones
        (R4 B2), so decisions/load fail closed."""
        fd = _acquire_file_lock(self.join_state + ".lock")
        if fd is None:
            raise OSError(
                "join_state file locking unavailable; refusing")
        return fd

    def _stamp_join_state(self):
        try:
            st = os.stat(self.join_state + ".hwm")
            self._join_state_stamp = (st.st_ino, st.st_mtime_ns,
                                      st.st_size)
        except OSError:
            self._join_state_stamp = None

    def _parse_join_disk(self):
        """Validate state+anchor on disk. Caller holds the
        join file lock. Returns None when neither file exists
        (fresh shard), else a dict with approved/decided/
        revoked/takedown/seq/raw plus legacy flags. Raises
        ValueError/OSError on any inconsistency; nothing is
        applied here. Anchor tombstones/debt are validated
        into locals first, so a signed-but-malformed anchor
        (e.g. revoked=123) can never crash the caller (R4 B1).
        """
        hwm_path = self.join_state + ".hwm"
        state_exists = os.path.exists(self.join_state)
        hwm_exists = os.path.exists(hwm_path)
        if not state_exists and not hwm_exists:
            return None
        hwm = None
        hwm_revoked, hwm_takedown = set(), set()
        if hwm_exists:
            hwm, _raw = self._read_signed(hwm_path,
                                          "join_state anchor")
            if not isinstance(hwm, dict) or hwm.get("v") != 1 \
                    or type(hwm.get("seq")) is not int \
                    or hwm["seq"] < 1 \
                    or not re.fullmatch(
                        r"[0-9a-f]{64}",
                        str(hwm.get("sha256", ""))):
                raise ValueError(
                    "join_state anchor malformed; refusing")
            hwm_revoked = self._valid_revoked(
                hwm.get("revoked"))
            hwm_takedown = self._valid_revoked(
                hwm.get("takedown", []), "takedown")
        if not state_exists:
            err = ValueError(
                "join_state missing but anchor exists; "
                "refusing (possible rollback/delete)")
            err.hwm_revoked = hwm_revoked
            err.hwm_takedown = hwm_takedown
            err.hwm_seq = hwm["seq"] if hwm else 0
            raise err
        if os.path.islink(self.join_state):
            raise ValueError("join_state is a symlink; refusing")
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
        fd = os.open(self.join_state, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    "join_state is not a regular file; refusing")
            if st.st_size > (16 << 20):
                raise ValueError("join_state oversize; refusing")
            chunks = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        if len(raw) > (16 << 20):
            raise ValueError("join_state oversize; refusing")
        lines = raw.rstrip(b"\n").split(b"\n")
        legacy = False
        if len(lines) == 2:
            data, _ = self._read_signed(self.join_state,
                                        "join_state")
        elif self.allow_unsigned_join_state:
            approved, decided = {}, []
            for line in raw.decode().splitlines():
                parts = line.split("\t")
                if len(parts) >= 5 and parts[4] == "approved":
                    approved[parts[0]] = [parts[1], parts[2]]
                if len(parts) >= 4 and parts[3] != "-":
                    decided.append(parts[3])
            data = {"v": 2, "approved": approved,
                    "decided": decided}
            legacy = True
        else:
            err = ValueError(
                "join_state is unsigned legacy format; "
                "refusing (re-approve, or one-time "
                "--allow-unsigned-join-state migration)")
            err.hwm_revoked = hwm_revoked
            err.hwm_takedown = hwm_takedown
            err.hwm_seq = hwm["seq"] if hwm else 0
            raise err
        try:
            if not isinstance(data, dict) \
                    or data.get("v") not in (2, 3) \
                    or not isinstance(data.get("approved"), dict) \
                    or not isinstance(data.get("decided"), list):
                raise ValueError("join_state malformed; refusing")
            seq = data.get("seq", 0) if data["v"] == 3 else 0
            if type(seq) is not int or seq < 0 \
                    or (data["v"] == 3 and seq < 1):
                raise ValueError("join_state seq invalid; refusing")
            revoked = self._valid_revoked(data.get("revoked", [])) \
                if data["v"] == 3 else set()
            takedown = self._valid_revoked(
                data.get("takedown", []), "takedown") \
                if data["v"] == 3 else set()
            Identity = _identity_class()
            new_approved = {}
            for sid, pair in data["approved"].items():
                if Identity.pub_from_id(sid) is None \
                        or not isinstance(pair, list) \
                        or tuple(pair) not in (
                            ("node", "mid"), ("node", "high"),
                            ("mid", "high"), ("mid", "mid"),
                            ("high", "high")) \
                        or pair[1] != self.role:
                    raise ValueError(
                        "join_state approved entry invalid or "
                        "cross-role; refusing whole file")
                new_approved[sid] = tuple(pair)
            new_decided = {}
            for jid in data["decided"]:
                if not isinstance(jid, str) or not re.fullmatch(
                        r"[A-Za-z0-9._-]{1,64}", jid):
                    raise ValueError(
                        "join_state decided entry invalid; "
                        "refusing whole file")
                new_decided[jid] = None
            while len(new_decided) > self.max_join_decided:
                new_decided.pop(next(iter(new_decided)))
            if hwm is not None:
                if seq < hwm["seq"]:
                    raise ValueError(
                        "join_state rollback refused (seq %d < "
                        "anchor %d)" % (seq, hwm["seq"]))
                if seq == hwm["seq"] and hashlib.sha256(
                        raw).hexdigest() != hwm["sha256"]:
                    raise ValueError(
                        "join_state rollback/tamper refused "
                        "(anchor hash mismatch)")
            elif seq > 0:
                raise ValueError(
                    "join_state v3 without .hwm anchor; refusing "
                    "(copy both files, or re-approve)")
        except ValueError as e:
            # Carry validated anchor tombstones/debt so the
            # fail-closed path can still apply them.
            e.hwm_revoked = hwm_revoked
            e.hwm_takedown = hwm_takedown
            e.hwm_seq = hwm["seq"] if hwm else 0
            raise
        return {"approved": new_approved, "decided": new_decided,
                "revoked": revoked, "takedown": takedown,
                "seq": seq, "raw": raw, "legacy": legacy,
                "hwm_seq": hwm["seq"] if hwm else None}

    def _load_join_state(self):
        if not self.join_state:
            return
        lock_fd = None
        try:
            lock_fd = self._join_lock()
            disk = self._parse_join_disk()
            if disk is None:
                # Fresh pair beside an external record = paired
                # delete; unreachable anchor also fail-closed.
                self._check_external_join_anchor(0, None)
                return  # fresh shard: config approvals stand
            self.approved.update(disk["approved"])
            self.decided = disk["decided"]
            self.revoked = {s for s in disk["revoked"]
                            if s != self.identity.id
                            and s not in self.owners}
            self.takedown = {s for s in disk["takedown"]
                             if s != self.identity.id
                             and s not in self.owners}
            for sid in self.revoked:
                self.approved.pop(sid, None)
            self._join_seq = disk["seq"]
            self._check_external_join_anchor(disk["seq"],
                                             disk["raw"])
            if disk["seq"] == 0:
                # v2/unsigned migration: rewrite v3 + anchor
                # now so the rollback window closes at load.
                # _save_join_state re-acquires the file lock,
                # so release ours first.
                _release_file_lock(lock_fd)
                lock_fd = None
                self._save_join_state(disk["approved"],
                                      disk["decided"],
                                      self.revoked,
                                      self.takedown)
            elif disk["hwm_seq"] is None \
                    or disk["seq"] > disk["hwm_seq"]:
                _atomic_write(
                    self.join_state + ".hwm",
                    self._hwm_bytes(disk["seq"], disk["raw"],
                                    self.revoked,
                                    self.takedown))
            self._stamp_join_state()
        except Exception as e:
            # Fail closed (R4 B1): a missing/corrupt/rolled-back
            # anchor or state must not revive config approvals
            # for a subject whose tombstone is in the lost
            # file. Drop every config/file approval (owners
            # and self still bypass via _is_approved), keep
            # any validated anchor tombstones/debt, and keep
            # auto-approve off for this process. Re-approval
            # needs a fresh owner decision.
            self.join_state_error = str(e)
            self._join_state_broken = True
            self.approved.clear()
            for sid in getattr(e, "hwm_revoked", set()):
                if sid != self.identity.id \
                        and sid not in self.owners:
                    self.revoked.add(sid)
            for sid in getattr(e, "hwm_takedown", set()):
                if sid != self.identity.id \
                        and sid not in self.owners:
                    self.takedown.add(sid)
            self._join_seq = max(self._join_seq,
                                 getattr(e, "hwm_seq", 0) or 0)
            print("mid join_state refused: %s" % e, file=sys.stderr)
        finally:
            _release_file_lock(lock_fd)

    def _refresh_join_state(self):
        """Adopt a newer on-disk join_state written by another
        instance/process sharing this shard state (R4 B2).
        Cheap stamp check first; called before join requests
        and decisions and on every received frame (R5 B-H2: a
        revoke by instance A must stop queries/fetches served by
        instance B without a restart; the check is one stat and
        does no IO unless the anchor changed). Disk is newer
        truth for revoked/takedown/decided; approvals union
        minus tombstones (removal only ever happens via
        revoke/reject, which tombstones)."""
        if not self.join_state or self._join_state_broken:
            return
        try:
            st = os.stat(self.join_state + ".hwm")
            stamp = (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            return
        if stamp == self._join_state_stamp:
            return
        lock_fd = None
        try:
            lock_fd = self._join_lock()
            disk = self._parse_join_disk()
            if disk is None or disk["seq"] <= self._join_seq:
                self._stamp_join_state()
                return
            self._check_external_join_anchor(disk["seq"],
                                             disk["raw"])
            revoked = {s for s in disk["revoked"]
                       if s != self.identity.id
                       and s not in self.owners}
            approved = dict(self.approved)
            approved.update(disk["approved"])
            for sid in revoked:
                approved.pop(sid, None)
            decided = dict(disk["decided"])
            for jid in self.decided:
                decided.setdefault(jid, None)
            while len(decided) > self.max_join_decided:
                decided.pop(next(iter(decided)))
            self.approved = approved
            self.decided = decided
            self.revoked = revoked
            self.takedown = {s for s in disk["takedown"]
                             if s != self.identity.id
                             and s not in self.owners}
            self._join_seq = disk["seq"]
            self._stamp_join_state()
        except Exception as e:
            # Another instance's state became unreadable:
            # fail closed like a load failure.
            self.join_state_error = str(e)
            self._join_state_broken = True
            self.approved.clear()
            for sid in getattr(e, "hwm_revoked", set()):
                if sid != self.identity.id \
                        and sid not in self.owners:
                    self.revoked.add(sid)
            print("mid join_state refresh refused: %s" % e,
                  file=sys.stderr)
        finally:
            _release_file_lock(lock_fd)

    def _save_join_state(self, approved=None, decided=None,
                         revoked=None, takedown=None):
        """Persist a snapshot atomically+durably, anchor first,
        under the inter-instance file lock (R4 B2). When the
        disk state is newer than this instance's base (another
        instance decided meanwhile), the caller's delta against
        its in-memory base is merged onto the disk state so
        tombstones/decisions/debt from the other instance are
        never overwritten. Returns the final
        (approved, decided, revoked, takedown) actually saved;
        callers adopt it. Raises on failure so a decision is
        never reported that a restart would undo. Seq is
        burned once the anchor is written, even if the state
        write then fails."""
        approved = self.approved if approved is None else approved
        decided = self.decided if decided is None else decided
        revoked = self.revoked if revoked is None else revoked
        takedown = self.takedown if takedown is None else takedown
        decided = dict.fromkeys(decided)
        if not self.join_state:
            return dict(approved), decided, set(revoked), \
                set(takedown)
        lock_fd = self._join_lock()
        try:
            disk = None
            try:
                disk = self._parse_join_disk()
            except Exception:
                disk = None  # broken disk: snapshot overwrites
            if disk is not None and disk["seq"] > self._join_seq:
                # Merge caller delta onto newer disk state.
                added_revoked = set(revoked) - self.revoked
                cleared_revoked = self.revoked - set(revoked)
                final_revoked = (set(disk["revoked"])
                                 | added_revoked) \
                    - cleared_revoked
                final_approved = dict(disk["approved"])
                for sid in set(self.approved) - set(approved):
                    final_approved.pop(sid, None)
                for sid, pair in approved.items():
                    if self.approved.get(sid) != pair:
                        final_approved[sid] = pair
                for sid in final_revoked:
                    final_approved.pop(sid, None)
                final_decided = dict(disk["decided"])
                for jid in decided:
                    final_decided.setdefault(jid, None)
                added_debt = set(takedown) - self.takedown
                cleared_debt = self.takedown - set(takedown)
                final_takedown = (set(disk["takedown"])
                                  | added_debt) - cleared_debt
                seq_base = disk["seq"]
            else:
                final_approved = dict(approved)
                final_decided = decided
                final_revoked = set(revoked)
                final_takedown = set(takedown)
                seq_base = self._join_seq
            while len(final_decided) > self.max_join_decided:
                final_decided.pop(next(iter(final_decided)))
            seq = seq_base + 1
            raw = self._join_state_bytes(
                final_approved, final_decided, final_revoked,
                seq, final_takedown)
            _atomic_write(self.join_state + ".hwm",
                          self._hwm_bytes(seq, raw, final_revoked,
                                          final_takedown))
            self._join_seq = seq
            # External anchor before the state file becomes
            # effective: advance failure raises, the decision
            # is refused (never reported successful unanchored;
            # seq is burned, hwm tombstones fail closed).
            self._advance_external_join_anchor(
                seq, raw, final_revoked, final_takedown)
            _atomic_write(self.join_state, raw)
            self._stamp_join_state()
            return final_approved, final_decided, \
                final_revoked, final_takedown
        finally:
            _release_file_lock(lock_fd)

    def _retry_takedown_debt(self):
        """Retry persisted revoke label takedown (R4 B4).
        Also adopts legacy debt: a revoked subject still
        holding catalog labels (crash between the old code's
        state save and takedown, or a failed takedown whose
        debt was never persisted) becomes debt here. Returns
        the subjects still owing takedown. Safe before
        nodes/_lock exist (startup) and under _lock later;
        label removal itself is serialized by MidLayer."""
        # Legacy adoption only makes sense with a catalog;
        # count is indexed by node_ref.
        for sid in list(self.revoked):
            if sid not in self.takedown:
                try:
                    if self.mid.count_node_packets(sid) > 0:
                        self.takedown.add(sid)
                except Exception:
                    self.takedown.add(sid)
        if not self.takedown:
            return set()
        still = set()
        for sid in sorted(self.takedown):
            try:
                self.mid.remove_node_packets(sid)
                if self.mid.count_node_packets(sid) > 0:
                    still.add(sid)
            except Exception as e:
                still.add(sid)
                print("mid revoke takedown retry failed for "
                      "%s: %r" % (sid, e), file=sys.stderr)
        if still != self.takedown:
            self.takedown = still
            if self.join_state and not self._join_state_broken:
                try:
                    saved = self._save_join_state()
                    (self.approved, self.decided, self.revoked,
                     self.takedown) = saved
                except Exception as e:
                    print("mid takedown debt persist failed: %r"
                          % (e,), file=sys.stderr)
        return still


    def _prune_pending(self, now=None):
        """Drop expired pending joins. Caller holds self._lock
        (or is in __init__). TTL 0 = expiry disabled by
        explicit operator choice."""
        if not self.join_pending_ttl_s:
            return 0
        now = time.time() if now is None else now
        dead = [j for j, v in self.pending.items()
                if len(v) > 4 and v[4] <= now]
        for j in dead:
            self.pending.pop(j, None)
        return len(dead)

    def _is_approved(self, sender):
        if sender == self.identity.id or sender in self.owners:
            return True
        # Revoked tombstone overrides config approval (R3 N3):
        # restarting with the subject still in --levels/
        # --approved must not resurrect a revoked approval.
        # Only a fresh owner approve decision clears it.
        if sender in self.revoked:
            return False
        return sender in self.approved

    def _mapped_level(self, sender):
        """Server-mapped level from verified sender only.
        Revocation is immediate: an unapproved sender is level
        1 even if a stale levels mapping names them (the map
        only counts while approved; owners/self excepted)."""
        if sender == self.identity.id or sender in self.owners:
            return self.levels.get(sender, 3)
        if sender in self.revoked:
            return 1
        if sender in self.approved:
            return self.levels.get(sender, 2)
        return 1

    def _effective(self, sender, obj):
        mapped = self._mapped_level(sender)
        if isinstance(obj, dict) and "level" in obj:
            claim = obj["level"]
            # A malformed claim caps to 1 (fail closed); it
            # used to be ignored, silently keeping full mapped
            # level for a sender that claimed nonsense.
            level = min(mapped, claim) \
                if type(claim) is int and claim in (1, 2, 3) else 1
        else:
            level = mapped
        owner = sender in self.owners and bool(
            obj.get("owner", True)) if isinstance(obj, dict) \
            else sender in self.owners
        # R5 mid: an explicit level cap also caps OWNER visibility.
        # A federation relay forwards an owner query capped to the
        # end caller's level; before this the owner flag survived
        # the cap and the level-3 rows stayed visible (cap ignored).
        if owner and level < 3 and isinstance(obj, dict) \
                and "level" in obj:
            owner = False
        return level, owner

    def _revoke_subject(self, subject):
        """Drop every live trace of a revoked/rejected subject:
        approval, capability declarations, catalog labels
        (level-2 query must stop finding them, not just fetch
        fail), route (connection closed), its pending joins,
        and in-flight fetch/cap requests it is the target or
        caller of (woken with a revoked result, body never
        delivered). Caller holds self._lock; returns
        connections to close outside it. A capability already
        executing on the node cannot be un-executed from here;
        closing its route + the node's own disconnect check
        stop not-yet-started work, and the result is suppressed."""
        self.approved.pop(subject, None)
        self.caps.pop(subject, None)
        takedown_error = ""
        try:
            self.mid.remove_node_packets(subject)
            if self.mid.count_node_packets(subject) > 0:
                raise RuntimeError(
                    "catalog labels remain after takedown")
        except Exception as e:
            # R3 N7: approval/route still drop (security), but
            # the caller must not report ok while labels remain
            # queryable; retrying revoke re-runs takedown.
            takedown_error = ("label takedown failed: %r" % (e,))
            print("mid revoke label takedown failed for %s: %r"
                  % (subject, e), file=sys.stderr)
        for key in [k for k in self._fetch_parts
                    if k[0] == subject]:
            self._fetch_parts.pop(key, None)
        route = self.nodes.pop(subject, None)
        for jid in [j for j, v in self.pending.items()
                    if v[0] == subject]:
            self.pending.pop(jid, None)
        for eid, pend in list(self._pending.items()):
            if len(pend) > 2 and (pend[2] == subject
                                  or (len(pend) > 4
                                      and pend[4] == subject)):
                pend[1] = {"error": "revoked in flight",
                           "error_code": "revoked"}
                pend[0].set()
        for cid, pend in list(self._cap_pending.items()):
            if len(pend) > 2 and (pend[2] == subject
                                  or (len(pend) > 4
                                      and pend[4] == subject)):
                pend[1] = "%s\nerror\nrevoked in flight" % cid
                pend[0].set()
        # R4 B9: a multi-node host shares one connection for
        # many sender identities; closing it for one revoked
        # subject would kill every other node's route. Only
        # close when no other live route uses this connection
        # (the revoked subject's frames are denied by approval
        # state either way).
        close = []
        if route and not any(c is route[0]
                             for c, _lk in self.nodes.values()):
            close = [route[0]]
        return close, takedown_error

    def serve(self, host, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(self.listen_backlog)
        self.port = self.sock.getsockname()[1]
        return self.port

    def serve_forever(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                # Transient accept failure (EMFILE/ECONNABORTED)
                # must not kill the listener: a deaf-but-alive
                # shard is exactly the dead zone being fixed.
                time.sleep(0.05)
                continue
            if not self._conn_sem.acquire(blocking=False):
                try:
                    conn.close()
                except OSError:
                    pass
                continue
            threading.Thread(target=self._handle_guarded,
                             args=(conn,), daemon=True).start()

    def _handle_guarded(self, conn):
        try:
            self._handle(conn)
        finally:
            self._conn_sem.release()

    def start_background(self, host="127.0.0.1", port=0):
        self.serve(host, port)
        threading.Thread(target=self.serve_forever,
                         daemon=True).start()
        return self.port

    def _send(self, conn, lock, mtype, obj):
        with lock:
            send_all(conn, pack_frame(self.identity, mtype, obj))

    def _merge_fetch_part(self, sender, obj):
        with self._lock:
            return _merge_fetch_part(
                self._fetch_parts,
                (sender, obj.get("eid", "")), obj)

    def _handle(self, conn):
        lock = threading.Lock()
        # Every identity seen on this connection, not just the
        # last: multi-node hosts swap identities on one conn and
        # each label_report registers a route sender->conn.
        # Cleaning up only the last sender left the other routes
        # pointing at the closed conn, so fetch to those nodes
        # sent into a dead socket, raised, sent no reply, and
        # the caller waited the full timeout ("no reply type
        # 21") instead of fast structured node-offline
        # (256-shard all-nodes probe, 2026-12-26).
        senders_seen = set()
        approved_senders = set()
        first = True
        # Per-connection join-frame token bucket (R4 B10): one
        # connection must not flood pending joins / auto-approve
        # state saves. Generous burst for multi-node hosts
        # joining many identities on one conn; env-tunable.
        join_burst = _env_cap("IPIN_MID_JOIN_CONN_BURST", 256)
        join_rate = _env_cap("IPIN_MID_JOIN_CONN_RATE", 64)
        join_tokens = float(join_burst)
        join_last = time.monotonic()
        try:
            while True:
                if first:
                    wait = self.first_frame_timeout
                elif any(self._is_approved(s)
                         for s in approved_senders):
                    # R4 B11: approval is re-evaluated, not
                    # sticky -- once every approved sender on
                    # this conn is revoked, the unapproved idle
                    # bound applies again.
                    wait = self.idle_timeout_s or None
                else:
                    wait = self.unapproved_idle_timeout_s or None
                mtype, sender, obj = recv_frame(
                    conn, first_frame_timeout=wait)
                first = False
                # R5 B-H2: another instance sharing this shard's
                # join_state may have revoked/rejected a subject
                # since our last frame. Cheap .hwm stamp check
                # (stat only; IO only when the file changed), so
                # every approval/level decision below runs on the
                # newest on-disk map instead of this process's
                # stale one (dual-instance revoke used to be
                # invisible here until restart).
                self._refresh_join_state()
                if self._is_approved(sender):
                    approved_senders.add(sender)
                else:
                    approved_senders.discard(sender)
                senders_seen.add(sender)
                if len(senders_seen) > self.max_senders_per_conn:
                    # One connection minting unbounded identities
                    # must not grow server state without bound.
                    raise ConnectionError(
                        "too many sender identities on one "
                        "connection")
                if mtype in (MSG_JOIN_REQUEST, MSG_JOIN_DECISION):
                    now = time.monotonic()
                    join_tokens = min(
                        float(join_burst),
                        join_tokens
                        + (now - join_last) * join_rate)
                    join_last = now
                    if join_tokens < 1.0:
                        self._send_text(
                            conn, lock,
                            "err join rate limited on this "
                            "connection; retry later")
                        continue
                    join_tokens -= 1.0
                    if mtype == MSG_JOIN_REQUEST:
                        self._on_join_request(conn, lock, sender,
                                              obj)
                    else:
                        self._on_join_decision(conn, lock, sender,
                                               obj)
                elif mtype in (MSG_LABEL_REPORT, MSG_LABEL_REMOVE,
                               MSG_LABEL_QUERY, MSG_FETCH_REQUEST,
                               MSG_CAP_DECLARE, MSG_CAP_CALL):
                    handler = {
                        MSG_LABEL_REPORT: self._on_label_report,
                        MSG_LABEL_REMOVE: self._on_label_remove,
                        MSG_LABEL_QUERY: self._on_label_query,
                        MSG_FETCH_REQUEST: self._on_fetch_request,
                        MSG_CAP_DECLARE: self._on_cap_declare,
                        MSG_CAP_CALL: self._on_cap_call,
                    }[mtype]
                    if self._dispatch_sem.acquire(blocking=False):
                        self._dispatch.submit(
                            self._dispatch_guarded, handler,
                            conn, lock, sender, obj)
                    else:
                        handler(conn, lock, sender, obj)
                elif mtype == MSG_FETCH_RESULT:
                    # node answering a forwarded fetch (possibly
                    # chunked: part/parts payload extension)
                    eid = obj.get("eid") if isinstance(obj, dict) \
                        else None
                    if not isinstance(eid, str):
                        eid = None  # R5 mid: unhashable eid must not crash lookup
                    with self._lock:
                        pending = self._pending.get(eid)
                    # only the owning node may answer its fetch;
                    # any other signed identity injecting a result
                    # for a pending eid is ignored
                    if pending and len(pending) > 2 and \
                            pending[2] == sender:
                        merged = self._merge_fetch_part(sender, obj)
                        if merged is not None:
                            pending[1] = merged
                            pending[0].set()
                elif mtype == MSG_CAP_RESULT:
                    raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
                    cid = raw.split("\n", 1)[0]
                    with self._lock:
                        pend = self._cap_pending.get(cid)
                    if pend and pend[2] == sender:
                        pend[1] = raw
                        pend[0].set()
                else:
                    # unknown/old type: verified, then ignored
                    # (FREEZE forward compatibility), conn stays up
                    continue
        except (ConnectionError, OSError, TimeoutError):
            pass
        except Exception as e:  # one bad frame/handler bug must
            # close only this connection, never the shard
            print("mid handler error: %r" % (e,), file=sys.stderr)
        finally:
            with self._lock:
                # Drop every route this conn registered (only
                # where the route still points at this conn: a
                # node that re-registered on a newer conn keeps
                # its live route).
                for sender in senders_seen:
                    if self.nodes.get(sender, (None,))[0] is conn:
                        del self.nodes[sender]
                        # Declared caps die with the route: a
                        # disconnected node's capabilities must
                        # not stay callable/declared.
                        self.caps.pop(sender, None)
                    for key in [k for k in self._fetch_parts
                                if k[0] == sender]:
                        self._fetch_parts.pop(key, None)
                # Wake fetches/calls that were sent over THIS
                # conn now instead of pinning their handler
                # threads for the full wait. Pending entries
                # carry the conn they were sent on, so an old
                # conn closing never kills a fetch already
                # re-routed over a newer conn.
                for pending in self._pending.values():
                    if len(pending) > 3 and pending[3] is conn:
                        pending[1] = {"error": "node disconnected",
                                      "error_code":
                                          "node_disconnected"}
                        pending[0].set()
                for pend in self._cap_pending.values():
                    if len(pend) > 3 and pend[3] is conn:
                        pend[1] = "x\nerror\nnode disconnected"
                        pend[0].set()
            try:
                conn.close()
            except OSError:
                pass

    def _dispatch_guarded(self, handler, conn, lock, sender, obj):
        try:
            handler(conn, lock, sender, obj)
        except (ConnectionError, OSError, TimeoutError):
            pass
        except Exception as e:
            print("mid dispatch error: %r" % (e,), file=sys.stderr)
        finally:
            self._dispatch_sem.release()

    def _send_text(self, conn, lock, text):
        with lock:
            send_all(conn, pack_raw_frame(self.identity,
                                          MSG_RESULT, text))

    def _on_join_request(self, conn, lock, sender, obj):
        raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
        parts = raw.split("\n")
        if len(parts) not in (3, 4):
            self._send_text(conn, lock, "err join malformed")
            return
        join_id, frm, to = parts[0], parts[1], parts[2]
        name = parts[3] if len(parts) > 3 else ""
        # Name is printed on the operator terminal: control
        # characters (ESC sequences) are terminal injection
        # (R3 N4), refused outright, never sanitized silently.
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", join_id) \
                or len(name) > 128 or _CONTROL_RE.search(name):
            self._send_text(conn, lock, "err join malformed")
            return
        valid = (frm, to) in (("node", "mid"), ("node", "high"),
                              ("mid", "high"), ("mid", "mid"),
                              ("high", "high"))
        if not valid or to != self.role:
            self._send_text(conn, lock,
                            "err join wrong layer role=%s" % self.role)
            return
        self._refresh_join_state()
        if self._is_approved(sender):
            self._send_text(conn, lock, "ok join approved %s->%s index=%s"
                            % (frm, to, "mid" if frm == "mid" else
                               ("none" if to == "high" else "mid")))
            return
        if self.auto_approve and sender not in self.revoked \
                and not self._join_state_broken:
            # Auto-approve never revives a revoked tombstone
            # (or an unknown one after a join_state load
            # failure, R4 B1): that subject pends for a manual
            # owner decision.
            ok, _close, err = self._apply_join_decision(
                join_id, sender, frm, to, "approve", True, True)
            self._send_text(
                conn, lock,
                ("ok join approved %s->%s index=%s (auto-approve)"
                 % (frm, to, "mid" if frm == "mid" else
                    ("none" if to == "high" else "mid")))
                if ok else "err join auto-approve failed: %s" % err)
            return
        created = False
        with self._lock:
            self._prune_pending()
            existing = self.pending.get(join_id)
            if existing is not None:
                if existing[0] != sender:
                    # A join_id already pending for another
                    # subject cannot be stolen/overwritten.
                    self._send_text(conn, lock,
                                    "err join id already pending")
                    return
                if existing[1:4] != (frm, to, name):
                    # Bait-switch (R3 N4): the operator approves
                    # the frm/to/name first shown; re-requesting
                    # the same join_id with different parameters
                    # must not silently change what is approved.
                    self._send_text(
                        conn, lock,
                        "err join id pending with different "
                        "parameters")
                    return
                # Identical re-request (node CLI polls while
                # waiting): reply pending WITHOUT extending the
                # expiry -- refreshing used to keep a flooded
                # queue alive forever (R3 N4). After expiry the
                # next poll re-creates the pending entry.
            else:
                mine = sum(1 for v in self.pending.values()
                           if v[0] == sender)
                if len(self.pending) >= self.max_join_pending \
                        or mine >= \
                        self.max_join_pending_per_sender:
                    self._send_text(
                        conn, lock,
                        "err join pending full; retry later")
                    return
                expires = (time.time() + self.join_pending_ttl_s
                           if self.join_pending_ttl_s
                           else float("inf"))
                self.pending[join_id] = (sender, frm, to, name,
                                         expires)
                created = True
        if created and self.on_pending:
            try:
                self.on_pending(join_id, sender, frm, to, name)
            except Exception:
                pass
        self._send_text(conn, lock,
                        "pending join approval %s %s->%s" % (join_id, frm, to))

    def _apply_join_decision(self, join_id, subject, frm, to,
                             decision, confirm_ok, authorized):
        """Validate + persist + apply one join decision.
        Persistence happens BEFORE the in-memory change is
        reported: if the signed state cannot be saved, the
        decision is refused outright instead of taking effect
        until a restart resurrects the old state.
        Returns (ok, close_conns, error)."""
        close_conns = []
        with self._lock:
            self._refresh_join_state()
            self._prune_pending()
            pend = self.pending.get(join_id)
            Identity = _identity_class()
            ok = (authorized
                  and re.fullmatch(r"[A-Za-z0-9._-]{1,64}",
                                   join_id or "")
                  and join_id not in self.decided
                  and Identity.pub_from_id(subject) is not None
                  and (frm, to) in (("node", "mid"),
                                    ("node", "high"),
                                    ("mid", "high"), ("mid", "mid"),
                                    ("high", "high"))
                  and to == self.role
                  and decision in ("approve", "reject", "revoke")
                  and (decision == "reject" or confirm_ok)
                  and (pend is None
                       or pend[:3] == (subject, frm, to))
                  # Approving a revoked tombstone requires a
                  # fresh pending join from the subject, so a
                  # replayed old approve frame (its join_id long
                  # pruned from the bounded decided registry)
                  # cannot revive it.
                  and not (decision == "approve"
                           and subject in self.revoked
                           and pend is None)
                  # Operator-configured identities cannot be
                  # revoked through the join channel:
                  and not (decision in ("reject", "revoke")
                           and (subject == self.identity.id
                                or subject in self.owners)))
            if not ok:
                return False, [], "denied"
            new_takedown = set(self.takedown)
            if decision == "approve" and subject in new_takedown:
                # Old labels must be gone before re-approval,
                # or a later debt retry would delete labels
                # the re-approved node reports afterwards.
                try:
                    self.mid.remove_node_packets(subject)
                    if self.mid.count_node_packets(subject) > 0:
                        raise RuntimeError(
                            "catalog labels remain after "
                            "takedown")
                except Exception as e:
                    return False, [], (
                        "revoke takedown debt unresolved for "
                        "subject: %r; approve refused" % (e,))
                new_takedown.discard(subject)
            new_approved = dict(self.approved)
            if decision == "approve":
                new_approved[subject] = (frm, to)
            else:
                new_approved.pop(subject, None)
                # R4 B4: debt is persisted WITH the tombstone,
                # before takedown runs, so a crash/failure
                # between save and label removal is retried
                # on restart/query instead of forgotten.
                new_takedown.add(subject)
            new_decided = dict(self.decided)
            new_decided[join_id] = None
            while len(new_decided) > self.max_join_decided:
                new_decided.pop(next(iter(new_decided)))
            new_revoked = set(self.revoked)
            if decision == "approve":
                new_revoked.discard(subject)
            else:
                new_revoked.add(subject)
            try:
                saved = self._save_join_state(
                    new_approved, new_decided, new_revoked,
                    new_takedown)
            except (OSError, ValueError) as e:
                return False, [], "join state persist failed: %s" % e
            (self.approved, self.decided, self.revoked,
             self.takedown) = saved
            self.pending.pop(join_id, None)
            takedown_error = ""
            if decision != "approve":
                close_conns, takedown_error = \
                    self._revoke_subject(subject)
                if not takedown_error \
                        and subject in self.takedown:
                    # Takedown confirmed: clear the debt
                    # durably. If this persist fails the debt
                    # stays (retry is harmless: no labels).
                    cleared = set(self.takedown)
                    cleared.discard(subject)
                    try:
                        saved = self._save_join_state(
                            takedown=cleared)
                        (self.approved, self.decided,
                         self.revoked, self.takedown) = saved
                    except (OSError, ValueError) as e:
                        takedown_error = (
                            "takedown done but debt-clear "
                            "persist failed: %s" % e)
        for c in close_conns:
            try:
                c.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                c.close()
            except OSError:
                pass
        if takedown_error:
            return False, close_conns, (
                "revoke incomplete: %s; approval dropped, "
                "takedown debt persisted, retry revoke or "
                "restart to finish takedown" % takedown_error)
        return True, close_conns, ""

    def decide_join(self, join_id, decision, subject=None,
                    frm=None, to=None):
        """Local operator decision (serve terminal approval):
        same validation/persistence as a signed decision frame,
        authorized by local process control instead of a frame
        signature. Returns (ok, error)."""
        with self._lock:
            self._prune_pending()
            pend = self.pending.get(join_id)
        if pend is not None:
            subject, frm, to = pend[:3]
        elif subject is None:
            return False, "no such pending join (expired?)"
        else:
            frm = frm or self.approved.get(
                subject, ("node", self.role))[0]
            to = to or self.role
        ok, _close, err = self._apply_join_decision(
            join_id, subject, frm, to, decision, True, True)
        return ok, err

    def pending_joins(self):
        with self._lock:
            self._prune_pending()
            return [(j, v[0], v[1], v[2], v[3])
                    for j, v in sorted(self.pending.items())]

    def _on_join_decision(self, conn, lock, sender, obj):
        raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
        parts = raw.split("\n")
        # R4 B3: the signed payload must name THIS shard as
        # target. A decision signed for shard A replayed to
        # shard B (same approver, same role) is denied; the
        # old 6-field form without a target is refused whole.
        if len(parts) != 7 or parts[6] != self.identity.id:
            self._send_text(conn, lock, "err join decision malformed")
            return
        join_id, subject, frm, to, decision, confirm = parts[:6]
        authorized = (sender == self.identity.id
                      or sender in self.join_owners)
        ok, _close, err = self._apply_join_decision(
            join_id, subject, frm, to, decision,
            confirm == "1", authorized)
        self._send_text(conn, lock,
                        ("ok join %s %s %s->%s" % (decision, subject, frm, to))
                        if ok else "err join decision %s" % err)

    def _register_node(self, sender, conn, lock):
        with self._lock:
            old = self.nodes.get(sender)
            self.nodes[sender] = (conn, lock)
            # R4 B9: never close a connection other senders
            # still route through (multi-node shared conn).
            shared = old is not None and any(
                c is old[0] for c, _lk in self.nodes.values())
        if old is not None and old[0] is not conn and not shared:
            # Re-register replaces the route; close the stale
            # connection instead of leaking its FD+thread.
            try:
                old[0].shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            try:
                old[0].close()
            except OSError:
                pass

    def _drop_route(self, node_id, conn):
        """Remove node_id's route iff it still points at conn
        (a dead socket discovered on send). Returns True when
        a stale route was dropped."""
        with self._lock:
            if self.nodes.get(node_id, (None,))[0] is conn:
                del self.nodes[node_id]
                return True
            return False

    @staticmethod
    def _rid_of(obj):
        """Client request id echoed back in the reply (R5 B-H1).
        Optional, additive: an old client sends none -> no rid
        in the reply -> the old FIFO client still works."""
        if isinstance(obj, dict):
            rid = obj.get("rid")
            if isinstance(rid, str) and 0 < len(rid) <= 64:
                return rid
        return None

    @staticmethod
    def _with_rid(out, rid):
        if rid is None:
            return out
        out = dict(out)
        out["rid"] = rid
        return out

    def _write_denied(self, conn, lock, sender, what, rid=None):
        """Level semantics: writing labels / declaring caps
        needs an approved sender mapped at level >=2. An
        approved level-1 (presence) identity used to write
        labels and declare capabilities while being refused
        floor-1 cap calls -- presence is read-nothing,
        write-nothing."""
        if not self._is_approved(sender):
            self._send(conn, lock, MSG_LABEL_ACK,
                       self._with_rid(
                           {"ok": False, "denied": True,
                            "error": "pending join approval"}, rid))
            return True
        if self._mapped_level(sender) < 2:
            self._send(conn, lock, MSG_LABEL_ACK,
                       self._with_rid(
                           {"ok": False, "denied": True,
                            "error": "level 1 (presence) may not %s"
                                     % what}, rid))
            return True
        return False

    def _on_label_report(self, conn, lock, sender, obj):
        rid = self._rid_of(obj)
        if self._write_denied(conn, lock, sender, "write labels",
                              rid=rid):
            return
        try:
            if isinstance(obj, dict) and isinstance(obj.get("packets"), list):
                # Batch report, same frozen LABEL_REPORT frame.
                pkts = [validate_label_packet(p, sender) for p in obj["packets"]]
                with self.mid._lock: counts = self.mid.upsert_packets(pkts)
                self._register_node(sender, conn, lock)
                self._send(conn, lock, MSG_LABEL_ACK,
                           self._with_rid(dict(
                               {"ok": True, "batch": len(pkts)},
                               **counts), rid))
                return
            pkt = validate_label_packet(obj, sender)
            with self.mid._lock:
                outcome = self.mid.upsert_packet(pkt)
        except (ValueError, PermissionError) as e:
            self._send(conn, lock, MSG_LABEL_ACK,
                       self._with_rid(
                           {"ok": False, "error": str(e)}, rid))
            return
        self._register_node(sender, conn, lock)
        self._send(conn, lock, MSG_LABEL_ACK,
                   self._with_rid(
                       {"ok": True, "eid": pkt["eid"], outcome: True,
                        "catalog_entries": self.mid._count()}, rid))

    def _on_label_remove(self, conn, lock, sender, obj):
        rid = self._rid_of(obj)
        if self._write_denied(conn, lock, sender, "remove labels",
                              rid=rid):
            return
        eid = obj.get("eid", "") if isinstance(obj, dict) else ""
        if not isinstance(eid, str):
            eid = ""
        try:
            with self.mid._lock:
                removed = self.mid.remove_packet(eid, sender)
        except (ValueError, PermissionError) as e:
            self._send(conn, lock, MSG_LABEL_ACK,
                       self._with_rid(
                           {"ok": False, "error": str(e)}, rid))
            return
        self._send(conn, lock, MSG_LABEL_ACK,
                   self._with_rid(
                       {"ok": True, "eid": eid,
                        "removed": removed}, rid))

    def _on_label_query(self, conn, lock, sender, obj):
        rid = self._rid_of(obj)
        if not isinstance(obj, dict) or obj.get("_malformed_json") \
                or not isinstance(obj.get("q", ""), str) \
                or type(obj.get("limit", 10)) is not int:
            self._send(conn, lock, MSG_LABEL_RESULT,
                       self._with_rid(
                           {"ok": False, "hits": [],
                            "error": "label query malformed",
                            "denied": False}, rid))
            return
        level, owner = self._effective(sender, obj)
        # Bloom summary (high-layer shard selection) is identity-
        # gated, not payload-gated: only an owner / level-3-mapped
        # sender (the high layer) may receive it, because the
        # level-3 filter reveals approximate level-3 tag existence.
        # A forwarded query capped to a level-2 caller still counts
        # -- the summary goes to the high layer, never to the caller.
        summary_ok = sender in self.owners \
            or (sender in self.approved
                and self.levels.get(sender, 0) >= 3)
        want_summary = bool(obj.get("want_summary")) and summary_ok
        try:
            # R4 B4: outstanding revoke takedown is retried
            # before serving query or Bloom summary.
            if self.takedown:
                with self._lock:
                    self._retry_takedown_debt()
            if obj.get("summary_only"):
                if not summary_ok:
                    raise PermissionError(
                        "bloom summary requires owner/level-3 "
                        "identity (high layer only)")
                out = {"ok": True, "hits": [], "count": 0,
                       "summary_only": True}
            else:
                with self.mid._lock:
                    out = self.mid.query(
                        obj.get("q", ""), level=level,
                        owner=owner, limit=obj.get("limit", 10),
                        exclude_node_ids=tuple(self.revoked))
                out["ok"] = True
            if want_summary or obj.get("summary_only"):
                out["bloom"] = self.mid.bloom_summary()
            frm = self.approved.get(sender, ("node", self.role))[0]
            out["role"] = self.role
            out["index"] = "mid" if frm == "mid" or self.role == "mid" else "none"
            out["join"] = "approved" if self._is_approved(sender) else "pending"
        except (ValueError, PermissionError) as e:
            out = {"ok": False, "error": str(e),
                   "denied": isinstance(e, PermissionError),
                   "hits": []}
        if rid is not None:
            out = self._with_rid(out, rid)
        # Result-frame coordination: a large limit / bloom
        # summary must not produce an over-cap frame that the
        # receiver drops (caller hangs). Trim hits explicitly
        # (truncated=true, count keeps the true total), then
        # omit the bloom summary explicitly if still over.
        if not _frame_fits(out):
            hits = out.get("hits") or []
            while hits and not _frame_fits(out):
                hits.pop()
                out["truncated"] = True
                out["returned"] = len(hits)
            if not _frame_fits(out) and "bloom" in out:
                del out["bloom"]
                out["bloom_omitted"] = True
            if not _frame_fits(out):
                out = {"ok": False, "hits": [],
                       "error": "result too large for one frame; "
                                "lower limit",
                       "error_code": "result_too_large"}
        self._send(conn, lock, MSG_LABEL_RESULT,
                   self._with_rid(out, rid))

    def _on_fetch_request(self, conn, lock, sender, obj):
        eid = obj.get("eid", "") if isinstance(obj, dict) else ""
        if not isinstance(eid, str):
            eid = ""
        level, owner = self._effective(sender, obj)
        try:
            row = self.mid.authorize_fetch(eid, level=level,
                                           owner=owner)
        except (ValueError, PermissionError) as e:
            self._send(conn, lock, MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid, "error": str(e),
                        "denied": isinstance(e, PermissionError)})
            return
        except KeyError as e:
            self._send(conn, lock, MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid, "error": str(e),
                        "denied": False})
            return
        if row["node_id"] in self.revoked:
            # Label survived a failed takedown (debt): fetch
            # is denied, not routed (R4 B4).
            if self.takedown:
                with self._lock:
                    self._retry_takedown_debt()
            self._send(conn, lock, MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid,
                        "error": "node revoked",
                        "error_code": "revoked",
                        "denied": True})
            return
        with self._lock:
            node = self.nodes.get(row["node_id"])
        if node is None:
            self._send(conn, lock, MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid,
                        "error": "node offline; original stays on node",
                        "error_code": "node_offline",
                        "denied": False})
            return
        event = threading.Event()
        with self._lock:
            if eid in self._pending:
                self._send(conn, lock, MSG_FETCH_RESULT,
                           {"ok": False, "eid": eid,
                            "error": "fetch already in flight",
                            "error_code": "fetch_in_flight",
                            "denied": False})
                return
            self._pending[eid] = [event, None, row["node_id"],
                                  node[0], sender]
        t0 = time.perf_counter()
        try:
            try:
                self._send(node[0], node[1], MSG_FETCH_REQUEST,
                           {"eid": eid})
            except (ConnectionError, OSError, TimeoutError):
                # Stale route to a dead conn (node vanished
                # without a clean close the reader noticed):
                # drop the route and answer structured
                # node-offline at once. Letting this raise
                # sent no reply at all and the caller burned
                # its full fetch timeout (2026-12-26 probe).
                self._drop_route(row["node_id"], node[0])
                self._send(conn, lock, MSG_FETCH_RESULT,
                           {"ok": False, "eid": eid,
                            "error": "node offline; original "
                                     "stays on node",
                            "error_code": "node_offline",
                            "denied": False})
                return
            # Poll so a mid-flight revocation of caller or
            # target stops delivery immediately instead of
            # waiting for (and then returning) the body.
            deadline = time.time() + 5
            revoked = False
            while not event.wait(0.05):
                if not self._is_approved(row["node_id"]) or \
                        not self._is_approved(sender):
                    revoked = True
                    break
                if time.time() >= deadline:
                    break
            if revoked:
                self._send(conn, lock, MSG_FETCH_RESULT,
                           {"ok": False, "eid": eid,
                            "error": "revoked in flight",
                            "error_code": "revoked",
                            "denied": True})
                return
            if not event.is_set():
                self._send(conn, lock, MSG_FETCH_RESULT,
                           {"ok": False, "eid": eid,
                            "error": "node fetch timeout",
                            "error_code": "node_fetch_timeout",
                            "denied": False})
                return
            result = self._pending[eid][1] or {}
        finally:
            with self._lock:
                self._pending.pop(eid, None)
        if result.get("error"):
            self._send(conn, lock, MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid,
                        "error": str(result["error"]),
                        "error_code": str(result.get(
                            "error_code") or "node_fetch_error"),
                        "denied": result.get("error_code")
                        == "revoked"})
            return
        # Final recheck before the body leaves: caller/target
        # still approved, catalog row unchanged in level/node.
        level2, owner2 = self._effective(sender, obj)
        try:
            row2 = self.mid.authorize_fetch(
                eid, level=level2, owner=owner2)
        except (ValueError, PermissionError, KeyError):
            row2 = None
        if row2 is None or row2["node_id"] != row["node_id"] \
                or not self._is_approved(row["node_id"]) \
                or not self._is_approved(sender):
            self._send(conn, lock, MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid,
                        "error": "revoked in flight",
                        "error_code": "revoked", "denied": True})
            return
        row = row2
        title = result.get("title", "")
        text = result.get("text", "")
        if not isinstance(title, str) or not isinstance(text, str):
            self._send(conn, lock, MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid,
                        "error": "node result malformed",
                        "error_code": "node_fetch_error",
                        "denied": False})
            return
        if len(text) > MAX_TEXT_CHARS or len(title) > MAX_TITLE_CHARS:
            self._send(conn, lock, MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid,
                        "error": "node result over text cap",
                        "error_code": "result_too_large",
                        "denied": False})
            return
        now_hash = content_hash(title, text)
        # R5 B-H3: mark whether this eid is eid_proof-verified.
        # A squatter's first-reporter claim is bound
        # provisionally, so its body arrives eid_verified=false
        # -- never presented as the real owner's content.
        ev = self.mid.eid_verified(eid)
        # Chunked when needed (part/parts extension); a result
        # that fits keeps the exact single-frame shape.
        for payload in _chunk_text_frames({
                "ok": True, "eid": eid, "node_id": row["node_id"],
                "node_name": row["node_name"], "title": title,
                "category": row["category"],
                "stale": now_hash != row["content_hash"],
                "eid_verified": ev,
                "source": "live-node",
                "latency_ms": round(
                    (time.perf_counter() - t0) * 1000, 3)}, text):
            self._send(conn, lock, MSG_FETCH_RESULT, payload)


    def _send_raw(self, conn, lock, mtype, text):
        with lock:
            send_all(conn, pack_raw_frame(self.identity, mtype, text))

    def _cap_reply(self, conn, lock, call_id, ok, result):
        text = "%s\n%s\n%s" % (call_id,
                               "ok" if ok else "error", result)
        if len(text.encode("utf-8")) > MAX_FRAME_BYTES:
            # Explicit refusal, never an over-cap frame the
            # receiver drops while the caller hangs.
            text = ("%s\nerror\nresult_too_large: capability "
                    "result over frame cap" % call_id)
        self._send_raw(conn, lock, MSG_CAP_RESULT, text)

    def _on_cap_declare(self, conn, lock, sender, obj):
        """Declare capabilities. Shared core policy: unknown /
        never-pool capabilities and declarations below the core
        floor are refused as a whole batch -- a level-3
        capability can never be declared at level 2 here."""
        raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
        lines = raw.split("\n")
        if not self._is_approved(sender):
            self._send_text(conn, lock, "err cap pending join approval")
            return
        if self._mapped_level(sender) < 2:
            self._send_text(
                conn, lock,
                "err cap level 1 (presence) may not declare "
                "capabilities")
            return
        if not lines or lines[0] != "cap1" or len(lines) > 65:
            self._send_text(conn, lock, "err cap declare malformed")
            return
        caps = {}
        try:
            for line in lines[1:]:
                if line == "":
                    continue
                parts = line.split(":", 2)
                if len(parts) not in (2, 3) \
                        or parts[1] not in ("1", "2", "3") \
                        or not parts[0] or len(parts[0]) > 64:
                    raise ValueError("malformed cap line")
                eff = _cap_effective_level(parts[0], int(parts[1]))
                if eff is None:
                    raise ValueError(
                        "capability %s cannot be declared at "
                        "level %s" % (parts[0], parts[1]))
                caps[parts[0]] = eff
        except Exception as e:
            self._send_text(conn, lock,
                            "err cap declare denied: %s" % e)
            return
        with self._lock:
            self.caps[sender] = caps
        self._register_node(sender, conn, lock)
        self._send_text(conn, lock, "ok cap declared %d" % len(caps))

    def _on_cap_call(self, conn, lock, sender, obj):
        """CAP_CALL caller->mid->node (frozen type 27).

        Caller level from verified sender (owner=3, approved
        levels map, approved=2, stranger denied; revocation is
        immediate). Effective capability level is
        max(declared, core floor); parameters must pass the
        shared whitelist; level-3 additionally needs
        confirm=1 AND an owner-signed proof1 bound to
        call/target/cap/caller/args -- self-reported confirm
        alone never authorizes. Federation fed1 only caps."""
        raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
        parts = raw.split("\n", 4)
        if len(parts) < 4:
            self._cap_reply(conn, lock, parts[0] if parts else "?",
                            False, "cap call malformed")
            return
        call_id, target, cap, confirm = parts[:4]
        rest = parts[4] if len(parts) > 4 else ""
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", call_id) \
                or confirm not in ("0", "1") or len(target) > 128 \
                or len(cap) > 64:
            self._cap_reply(conn, lock, call_id[:64], False,
                            "cap call malformed")
            return
        args, proof, fed_level, fed_owner = _parse_cap_rest(rest)
        if sender in self.owners or sender == self.identity.id:
            level, owner = 3, sender in self.owners
        elif sender in self.approved:
            level, owner = self.levels.get(sender, 2), False
        else:
            level, owner = 1, False
        if fed_level is not None:
            level = min(level, fed_level)
            owner = owner and bool(fed_owner)
        with self._lock:
            declared = dict(self.caps.get(target) or {})
            node = self.nodes.get(target)
        try:
            floors, never, args_ok = _cap_policy()
        except Exception:
            self._cap_reply(conn, lock, call_id, False,
                            "capability policy unavailable")
            return
        if cap not in floors or cap in never \
                or cap.startswith(("data.", "perm")):
            self._cap_reply(conn, lock, call_id, False,
                            "unknown or never-pool capability")
            return
        if cap not in declared:
            self._cap_reply(conn, lock, call_id, False,
                            "capability not declared by target")
            return
        eff = _cap_effective_level(cap, declared[cap])
        if eff is None:
            self._cap_reply(conn, lock, call_id, False,
                            "capability declaration invalid")
            return
        # Level semantics, consistent both ways: an approved
        # level-1 caller may call floor-1 capabilities
        # (code.list) but nothing above its level; an
        # unapproved stranger may call nothing, floor-1
        # included (presence is not a capability grant).
        if not self._is_approved(sender) or level < eff:
            self._cap_reply(
                conn, lock, call_id, False,
                "denied level-%d capability needs approved "
                "level-%d caller" % (eff, eff))
            return
        if not args_ok(cap, args):
            self._cap_reply(conn, lock, call_id, False,
                            "capability arguments not allowed")
            return
        if not self._is_approved(target):
            self._cap_reply(conn, lock, call_id, False,
                            "target not approved")
            return
        if eff >= 3:
            # Caller candidates: the verified sender, plus the
            # proof signer only when the sender is an owner or
            # an approved mid/high relay (federation forwards an
            # owner-signed proof). An ordinary approved node
            # presenting a captured owner proof as bearer no
            # longer verifies (R3 proof bearer first-use); the
            # proof is not consumed by the failed attempt.
            signer = proof.split(":")[1] \
                if proof and proof.count(":") >= 1 else None
            relay = sender in self.owners \
                or sender == self.identity.id \
                or self.approved.get(sender, ("node",))[0] \
                in ("mid", "high")
            candidates = (sender, signer if relay else None)
            if confirm != "1" or not _verify_owner_proof(
                    proof, call_id, target, cap, args,
                    candidates, self.owners):
                self._cap_reply(
                    conn, lock, call_id, False,
                    "denied level-3 capability needs owner "
                    "confirm and owner-signed proof")
                return
        # confirm below level 3 grants nothing and is ignored
        # (federation forwards the caller's flag verbatim).
        if node is None:
            self._cap_reply(conn, lock, call_id, False,
                            "target node offline")
            return
        if eff >= 3 and not self._proofs.consume(proof):
            # Single-use: replayed / registry-full / persistence
            # failure all refuse here, before anything forwards.
            self._cap_reply(
                conn, lock, call_id, False,
                "denied owner proof already used or proof "
                "registry unavailable")
            return
        if not self._is_approved(target) \
                or not self._is_approved(sender):
            self._cap_reply(conn, lock, call_id, False,
                            "revoked in flight")
            return
        event = threading.Event()
        with self._lock:
            if call_id in self._cap_pending:
                self._cap_reply(conn, lock, call_id, False,
                                "call_id already in flight")
                return
            self._cap_pending[call_id] = [event, None, target,
                                          node[0], sender]
        fwd = args + ("\n" + proof if proof else "")
        try:
            try:
                self._send_raw(node[0], node[1], MSG_CAP_CALL,
                               "%s\n%s\n%s\n%s\n%s" % (
                                   call_id, target, cap, confirm,
                                   fwd))
            except (ConnectionError, OSError, TimeoutError):
                self._drop_route(target, node[0])
                self._cap_reply(conn, lock, call_id, False,
                                "target node offline")
                return
            deadline = time.time() + 5
            revoked = False
            while not event.wait(0.05):
                if not self._is_approved(target) \
                        or not self._is_approved(sender):
                    revoked = True
                    break
                if time.time() >= deadline:
                    break
            if revoked:
                self._cap_reply(conn, lock, call_id, False,
                                "revoked in flight")
                return
            if not event.is_set():
                self._cap_reply(conn, lock, call_id, False,
                                "node cap timeout")
                return
            result = self._cap_pending[call_id][1] or ""
        finally:
            with self._lock:
                self._cap_pending.pop(call_id, None)
        # Result is not relayed if approval vanished meanwhile.
        with self._lock:
            still = (self.caps.get(target) or {}).get(cap) == declared[cap]
        if not still or not self._is_approved(target) \
                or not self._is_approved(sender):
            self._cap_reply(conn, lock, call_id, False,
                            "revoked in flight")
            return
        rparts = result.split("\n", 2)
        ok = len(rparts) >= 2 and rparts[1] == "ok"
        body = rparts[2] if len(rparts) > 2 else ""
        self._cap_reply(conn, lock, call_id, ok, body)

class MidClient:
    """Frame client for node / top roles (one TCP connection).

    A background reader dispatches replies; FETCH_REQUEST frames
    from mid are answered by fetch_handler(eid) -> {title,text}
    when set (node role).

    Mid identity pinning (R2 G2): expected_mid_id (or
    $IPIN_EXPECTED_MID_ID) pins the one mid identity whose
    FETCH_REQUEST / CAP_CALL frames may be served and whose
    replies are accepted. Serving originals/capabilities
    without a pin is refused by default -- a stranger fake
    server the node was pointed at must not be able to fetch
    originals or call level-2 capabilities just by asking.
    allow_unpinned_mid=True is the explicit legacy opt-in.
    Direct owner_ids senders may also be served. Caller use
    is pinned too (R3 N2): unpinned label_query/fetch/cap/
    label_report calls refuse fast and unpinned replies are
    dropped, so a fake shard cannot feed forged hits to a
    caller that never pinned the real shard identity.
    join_request alone may go unpinned (it only asks for
    approval; its status-text reply carries no hits/body and
    grants nothing by itself)."""

    def __init__(self, host, port, identity, fetch_handler=None,
                 connect_timeout=10, cap_handler=None,
                 fetch_identity=None, fetch_concurrency=0,
                 cap_replay_window=0, cap_state_provider=None,
                 owner_ids=None, expected_mid_id=None,
                 allow_unpinned_mid=False, served_ids=None,
                 proof_state_path=None, cap_identity=None):
        self.identity = identity
        self.fetch_handler = fetch_handler
        # eid -> Identity for multi-node-on-one-connection hosts:
        # mid only accepts FETCH_RESULT signed by the owning node
        self.fetch_identity = fetch_identity
        self.cap_handler = cap_handler
        # Generic capability-state registry: status replies carry
        # every declared capability's current state as a JSON
        # suffix (caps={...}) after the handler's own status
        # text, so old prefix parsers keep working. States come
        # from cap_state_provider() (host truth, e.g. initial
        # light state), set_cap_state(), or auto-recording of a
        # successful non-status call whose result ends in
        # "=value" (e.g. "simulated light=on" -> light.sim=on).
        self.cap_state_provider = cap_state_provider
        # Owner ids allowed to authorize level-3 capability
        # calls to this node (proof1 signer). Unset = node-side
        # level-3 fails closed.
        self.owner_ids = set(owner_ids or [])
        self.expected_mid_id = expected_mid_id or os.environ.get(
            "IPIN_EXPECTED_MID_ID") or None
        if self.expected_mid_id is not None and \
                _identity_class().pub_from_id(
                    self.expected_mid_id) is None:
            raise ValueError(
                "expected_mid_id is not a valid ipin identity: %r"
                % (self.expected_mid_id,))
        self.allow_unpinned_mid = bool(allow_unpinned_mid)
        # Identities this connection serves capabilities for
        # (multi-node hosts). Default: only self.identity --
        # a proof/call bound to another node is refused here
        # even if relayed to this connection (R2 G3).
        self.served_ids = set(served_ids or [])
        # target id -> Identity for signing CAP_RESULT on
        # multi-node hosts (mid only accepts the target's reply)
        self.cap_identity = cap_identity
        self._proofs = _ProofRegistry(
            state_path=proof_state_path
            or os.environ.get("IPIN_MID_PROOF_STATE") or None)
        self._fetch_parts = {}
        self._dropped_unpinned = 0
        self._cap_declared = {}
        self._cap_states = {}
        self._cap_state_lock = threading.Lock()
        self._cap_seen = {}  # call_id -> retain-until epoch
        self._cap_seen_lock = threading.Lock()
        self.sock = socket.create_connection(
            (host, port), timeout=connect_timeout)
        self.sock.settimeout(None)
        self._send_lock = threading.Lock()
        # reply type -> FIFO deque of [Event, obj]. Keying a single
        # waiter by type meant concurrent same-type calls overwrote
        # each other: 7 of 8 reproduced calls timed out while the
        # shard was healthy (root cause, 2026-12-26).
        self._waiters = {}
        self._lock = threading.Lock()
        # R5 B-H1: request ids for keyed request/reply matching
        # (query/fetch/label). One counter per connection plus a
        # random tag, so a stale reply from an earlier connection
        # can never match a waiter of this one.
        self._rid_seq = 0
        self._rid_tag = os.urandom(4).hex()
        # The raw-text protocol (MSG_RESULT: join/ping/declare)
        # has no rid field at all; calls on it are serialised so
        # two of them cannot take each other's text reply.
        self._raw_lock = threading.Lock()
        # Concurrent FETCH answers on this connection (scale
        # knob; excess fetches get an explicit "fetch busy").
        if int(fetch_concurrency) < 0 \
                or int(cap_replay_window) < 0:
            raise ValueError(
                "fetch_concurrency/cap_replay_window must be "
                ">= 0 (0 = env/default)")
        self._fetch_sem = threading.BoundedSemaphore(
            int(fetch_concurrency) or _env_cap(
                "IPIN_MID_FETCH_CONCURRENCY", 8))
        # SECURITY: cap call_id replay registry bound. Entries
        # are retained 600s and never evicted unexpired to make
        # room (the old 128-entry evicting window let a replay
        # through after 128 intervening calls); a full registry
        # refuses new cap calls explicitly. Env-tunable for
        # high call rates per node/shard.
        self._cap_replay_window = (
            int(cap_replay_window) or _env_cap(
                "IPIN_MID_CAP_REPLAY_WINDOW", 8192))
        self.alive = True
        threading.Thread(target=self._reader, daemon=True).start()

    @property
    def pinned(self):
        return self.expected_mid_id is not None

    def _sender_may_serve(self, sender):
        """May this frame sender ask us for originals/caps?
        Only the pinned mid, a configured owner, or -- with
        the explicit legacy opt-in -- anyone."""
        if sender in self.owner_ids:
            return True
        if self.expected_mid_id is not None:
            return sender == self.expected_mid_id
        return self.allow_unpinned_mid

    def _sender_may_reply(self, sender, mtype=None):
        if self.expected_mid_id is not None:
            return sender == self.expected_mid_id
        if self.allow_unpinned_mid:
            return True
        # Unpinned: only the join-request status text may be
        # accepted (see class docstring); hits, bodies, acks
        # and cap results from an unpinned shard are dropped.
        return mtype == MSG_RESULT

    def _require_pinned(self, what):
        if self.expected_mid_id is None \
                and not self.allow_unpinned_mid:
            raise ConnectionError(
                "mid identity not pinned: refusing %s to an "
                "unpinned shard (pass expected_mid_id=<shard "
                "identity> or $IPIN_EXPECTED_MID_ID; "
                "allow_unpinned_mid=True is the explicit "
                "unsafe legacy opt-in)" % what)

    def _reader(self):
        try:
            while True:
                mtype, sender, obj = recv_frame(self.sock)
                if mtype == MSG_CAP_CALL:
                    if self.cap_handler:
                        threading.Thread(target=self._serve_cap,
                                         args=(sender, obj),
                                         daemon=True).start()
                    else:
                        # Explicit refusal, not silence: a node
                        # without a cap handler used to swallow
                        # the call and the caller timed out.
                        raw = obj.get("_raw", "") \
                            if isinstance(obj, dict) else ""
                        cid = raw.split("\n", 1)[0] or "?"
                        try:
                            with self._send_lock:
                                send_all(self.sock, pack_raw_frame(
                                    self.identity, MSG_CAP_RESULT,
                                    "%s\nerror\ncapability handler "
                                    "not supported" % cid))
                        except (ConnectionError, OSError,
                                TimeoutError):
                            pass
                    continue
                if mtype == MSG_FETCH_REQUEST and \
                        not self.fetch_handler:
                    # Same: explicit not-supported reply signed
                    # as the owning node (fetch_identity for
                    # multi-node hosts) so mid accepts it and
                    # the caller fails fast, structured.
                    eid = obj.get("eid", "") \
                        if isinstance(obj, dict) else ""
                    try:
                        ident = (self.fetch_identity(eid)
                                 if self.fetch_identity
                                 else None) or self.identity
                        with self._send_lock:
                            send_all(self.sock, pack_frame(
                                ident, MSG_FETCH_RESULT,
                                {"eid": eid,
                                 "error": "fetch not supported "
                                          "by node",
                                 "error_code":
                                     "fetch_not_supported"}))
                    except (ConnectionError, OSError,
                            TimeoutError):
                        pass
                    continue
                if mtype == MSG_FETCH_REQUEST and self.fetch_handler \
                        and not self._sender_may_serve(sender):
                    # Fake/unpinned mid: never hand over the
                    # original. Explicit structured refusal.
                    eid = obj.get("eid", "") \
                        if isinstance(obj, dict) else ""
                    try:
                        ident = (self.fetch_identity(eid)
                                 if self.fetch_identity
                                 else None) or self.identity
                        with self._send_lock:
                            send_all(self.sock, pack_frame(
                                ident, MSG_FETCH_RESULT,
                                {"eid": eid,
                                 "error": "fetch refused: mid "
                                          "identity not pinned/"
                                          "not the expected mid",
                                 "error_code":
                                     "unauthorized_mid"}))
                    except (ConnectionError, OSError,
                            TimeoutError):
                        pass
                    continue
                if mtype == MSG_FETCH_REQUEST and self.fetch_handler:
                    # Off the reader thread: a slow fetch_handler
                    # used to block every reply on this connection
                    # behind it (reproduced 2.7s), making a live
                    # node/shard look dead to callers.
                    if self._fetch_sem.acquire(blocking=False):
                        threading.Thread(
                            target=self._serve_fetch,
                            args=(sender, obj),
                            daemon=True).start()
                    else:
                        # Sign as owning node or mid drops it
                        # and the caller times out instead.
                        eid = obj.get("eid", "")
                        ident = (self.fetch_identity(eid)
                                 if self.fetch_identity
                                 else None) or self.identity
                        try:
                            with self._send_lock:
                                send_all(self.sock, pack_frame(
                                    ident, MSG_FETCH_RESULT,
                                    {"eid": eid,
                                     "error": "fetch busy",
                                     "error_code": "fetch_busy"}))
                        except (ConnectionError, OSError,
                                TimeoutError):
                            pass
                    continue
                if not self._sender_may_reply(sender, mtype):
                    # Pinned: replies from any other identity
                    # (fake mid injecting results) are dropped,
                    # never delivered to a waiter.
                    self._dropped_unpinned += 1
                    continue
                if mtype == MSG_FETCH_RESULT:
                    try:  # R5 mid: malformed part must never kill
                        merged = _merge_fetch_part(  # the reader
                            self._fetch_parts,
                            (sender, obj.get("eid", "")
                             if isinstance(obj, dict) else ""), obj)
                    except Exception:
                        merged = None
                    if merged is None:
                        continue  # more parts coming
                    obj = merged
                with self._lock:
                    queue = self._waiters.get(mtype)
                    waiter = None
                    if queue:
                        # CAP_RESULT carries call_id: match the
                        # asking waiter, not FIFO (concurrent
                        # cap_calls on one connection otherwise
                        # get each other's results, 2026-12-26).
                        if mtype == MSG_CAP_RESULT:
                            cid = obj.get("_raw", "").split(
                                "\n", 1)[0] \
                                if isinstance(obj, dict) else ""
                            for w in queue:
                                if len(w) > 2 and w[2] == cid:
                                    waiter = w
                                    break
                            if waiter is None and not any(
                                    len(w) > 2 and w[2]
                                    for w in queue):
                                waiter = queue[0]
                            # unmatched keyed reply (timed-out
                            # call) is dropped, never misdelivered
                        else:
                            # R5 B-H1: query/fetch/label replies on
                            # one connection used to go to queue[0]
                            # (FIFO), so two concurrent calls got
                            # each other's body. Deliver only to
                            # the waiter that owns the reply key:
                            # fetch matches on the echoed eid (every
                            # fetch reply carries it), label/query
                            # replies match on the client rid the
                            # server echoes back. A reply key that
                            # matches nobody (timed-out call, stale
                            # reply) is dropped, never misdelivered.
                            # A reply with no key at all comes from
                            # an old server: keep FIFO for it.
                            if mtype == MSG_FETCH_RESULT:
                                rk = ("eid:" + str(obj.get(
                                    "eid", ""))
                                    if isinstance(obj, dict) else None)
                            else:
                                rid = obj.get("rid") \
                                    if isinstance(obj, dict) else None
                                rk = ("rid:" + rid) \
                                    if isinstance(rid, str) \
                                    and rid else None
                            if rk is not None:
                                for w in queue:
                                    if len(w) > 2 and w[2] == rk:
                                        waiter = w
                                        break
                            else:
                                waiter = queue[0]
                        if waiter is not None:
                            queue.remove(waiter)
                    if queue is not None and not queue:
                        del self._waiters[mtype]
                if waiter:
                    waiter[1] = obj
                    waiter[0].set()
        except (ConnectionError, OSError, TimeoutError):
            self.alive = False
            with self._lock:
                queues = list(self._waiters.values())
                self._waiters.clear()
            for queue in queues:
                for waiter in queue:
                    waiter[0].set()

    def set_cap_state(self, cap, state):
        """Record a capability's current state for status."""
        with self._cap_state_lock:
            self._cap_states[str(cap)] = str(state)

    def cap_states(self):
        """Declared capabilities -> current state (generic)."""
        with self._cap_state_lock:
            states = {cap: self._cap_states.get(cap, "declared")
                      for cap in self._cap_declared}
            states.update(self._cap_states)
        if self.cap_state_provider:
            try:
                provided = self.cap_state_provider() or {}
                states.update({str(k): str(v)
                               for k, v in provided.items()})
            except Exception:
                pass
        return states

    def _consume_call_id(self, call_id):
        """Atomically record call_id; False on replay/full.
        Unexpired entries are never evicted (see __init__)."""
        now = time.time()
        with self._cap_seen_lock:
            self._cap_seen = {k: v for k, v in
                              self._cap_seen.items() if v > now}
            if call_id in self._cap_seen:
                return False
            if len(self._cap_seen) >= self._cap_replay_window:
                return False
            self._cap_seen[call_id] = now + 600
            return True

    def _call_id_seen(self, call_id):
        now = time.time()
        with self._cap_seen_lock:
            return self._cap_seen.get(call_id, 0) > now

    def _serve_cap(self, sender, obj):
        """Node-side capability execution. Re-verifies the shared
        core policy itself (never trusts the relay): sender is
        the pinned mid/owner, target IS this node (a proof/call
        bound to another node forwarded here is refused, R2
        G3), known cap, floor, parameter whitelist, and for
        level 3 an owner-signed proof1 (signer in owner_ids) +
        confirm=1, single-use consumed. The handler only runs
        after every check passes; unauthorized/mistargeted
        calls consume neither call_id nor proof."""
        raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
        parts = raw.split("\n", 4)
        if len(parts) < 4:
            return
        call_id, target, cap, confirm = parts[:4]
        rest = parts[4] if len(parts) > 4 else ""
        args, proof, _fed_l, _fed_o = _parse_cap_rest(rest)
        ok, body = False, "denied"
        served = {self.identity.id} | self.served_ids
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", call_id):
            body = "malformed call_id"
        elif target not in served:
            body = ("denied cap target is not this node "
                    "(cross-node call/proof refused)")
        elif not self._sender_may_serve(sender):
            body = ("denied mid identity not pinned/not the "
                    "expected mid")
        elif self._call_id_seen(call_id):
            body = "replay call_id refused"
        else:
            try:
                floors, never, args_ok = _cap_policy()
            except Exception:
                floors = {}
                body = "capability policy unavailable"
            declared = self._cap_declared.get(cap)
            eff = (_cap_effective_level(cap, declared)
                   if declared is not None else None)
            if cap not in floors or cap in never \
                    or cap.startswith(("data.", "perm")):
                body = "unknown or never-pool capability"
            elif eff is None:
                body = "capability not declared by this node"
            elif not args_ok(cap, args):
                body = "capability arguments not allowed"
            elif eff >= 3 and (confirm != "1"
                               or not _verify_owner_proof(
                                   proof, call_id, target, cap,
                                   args,
                                   (sender,
                                    proof.split(":")[1]
                                    if proof and ":" in proof
                                    else None),
                                   self.owner_ids)):
                body = ("denied level-3 capability needs owner "
                        "confirm and owner-signed proof")
            elif not self._consume_call_id(call_id):
                # R5 mid: call_id reservation comes BEFORE the
                # single-use proof consume. The old order spent the
                # owner proof first; a call_id pre-occupied /
                # raced by a cheap level-2 call then made this
                # call fail with "replay call_id" while the proof
                # was already burned.
                body = "replay call_id refused"
            elif eff >= 3 and not self._proofs.consume(proof):
                body = ("denied owner proof already used or "
                        "proof registry unavailable")
            elif not self.alive:
                # Revoked/disconnected before execution started:
                # do not run the side effect for a dead relay.
                body = "denied connection closed before execution"
            else:
                try:
                    ok, body = self.cap_handler(cap, args, confirm,
                                                sender)
                except Exception as e:
                    ok, body = False, str(e)
                if ok and cap == "status":
                    states = self.cap_states()
                    if states:
                        body = "%s caps=%s" % (
                            body, json.dumps(
                                states, sort_keys=True,
                                separators=(",", ":")))
                elif ok and "=" in str(body):
                    tail = str(body).rsplit("=", 1)[1].strip()
                    if tail and " " not in tail and len(tail) <= 64:
                        self.set_cap_state(cap, tail)
        text = "%s\n%s\n%s" % (call_id[:64],
                               "ok" if ok else "error", body)
        if len(text.encode("utf-8")) > MAX_FRAME_BYTES:
            text = ("%s\nerror\nresult_too_large: capability "
                    "result over frame cap" % call_id[:64])
        try:
            ident = (self.cap_identity(target)
                     if self.cap_identity else None) \
                or self.identity
            with self._send_lock:
                send_all(self.sock, pack_raw_frame(
                    ident, MSG_CAP_RESULT, text))
        except (ConnectionError, OSError, TimeoutError,
                ValueError):
            pass

    def _serve_fetch(self, sender, obj):
        eid = obj.get("eid", "")
        try:
            if not self._sender_may_serve(sender):
                reply = {"eid": eid,
                         "error": "fetch refused: mid identity "
                                  "not pinned/not the "
                                  "expected mid",
                         "error_code": "unauthorized_mid"}
                payloads = [reply]
            elif not self.alive:
                payloads = [{"eid": eid,
                             "error": "connection closed",
                             "error_code": "node_disconnected"}]
            else:
                got = self.fetch_handler(eid)
                title, text = str(got["title"]), str(got["text"])
                if len(text) > MAX_TEXT_CHARS \
                        or len(title) > MAX_TITLE_CHARS:
                    payloads = [{"eid": eid,
                                 "error": "result over text cap",
                                 "error_code": "result_too_large"}]
                else:
                    payloads = _chunk_text_frames(
                        {"eid": eid, "title": title}, text)
        except Exception as e:
            payloads = [{"eid": eid, "error": str(e)}]
        finally:
            self._fetch_sem.release()
        try:
            ident = (self.fetch_identity(eid)
                     if self.fetch_identity else None) or self.identity
            with self._send_lock:
                for payload in payloads:
                    send_all(self.sock, pack_frame(
                        ident, MSG_FETCH_RESULT, payload))
        except (ConnectionError, OSError, TimeoutError,
                ValueError):
            pass

    def _send(self, mtype, obj):
        with self._send_lock:
            send_all(self.sock,
                     pack_frame(self.identity, mtype, obj))

    def _drop_waiter(self, reply_type, waiter):
        """Remove a waiter that will never be answered (timeout
        or send failure). Leaving it queued lets a stale waiter
        swallow the next call's reply, hanging that call too."""
        with self._lock:
            queue = self._waiters.get(reply_type)
            if queue is not None and waiter in queue:
                queue.remove(waiter)
                if not queue:
                    del self._waiters[reply_type]

    def _next_rid(self):
        """Fresh request id for one request/reply pair (R5 B-H1)."""
        with self._lock:
            self._rid_seq += 1
            return "%s-%d" % (self._rid_tag, self._rid_seq)

    def _call(self, mtype, obj, reply_type, timeout=10, key=None):
        # R5 B-H1: key the waiter. Every request carries a fresh
        # rid the server echoes back (key "rid:<rid>"); a fetch is
        # keyed by its eid instead (key "eid:<eid>"), because every
        # fetch reply already carries the eid. Concurrent calls on
        # one connection can no longer be handed each other's reply.
        rid = self._next_rid()
        if isinstance(obj, dict):
            obj = dict(obj)
            obj["rid"] = rid
        if key is None:
            key = "rid:" + rid
        waiter = [threading.Event(), None, key]
        with self._lock:
            if not self.alive:
                raise ConnectionError("connection closed")
            self._waiters.setdefault(reply_type, deque()).append(
                waiter)
        try:
            self._send(mtype, obj)
        except Exception:
            self._drop_waiter(reply_type, waiter)
            raise
        if not waiter[0].wait(timeout):
            self._drop_waiter(reply_type, waiter)
            raise TimeoutError("no reply type %d" % reply_type)
        if waiter[1] is None:
            raise ConnectionError("connection closed waiting reply")
        return waiter[1]

    def label_report(self, packet):
        self._require_pinned("label_report")
        return self._call(MSG_LABEL_REPORT, packet, MSG_LABEL_ACK)

    def label_report_batch(self, packets, chunk=0):
        """One signed frame + one mid commit per chunk.

        chunk 0 -> $IPIN_MID_LABEL_CHUNK (default 128), clamped
        to MAX_LABEL_BATCH so client chunking tracks the server
        batch cap when the operator raises both. Chunks are
        also split by encoded frame size: raising the batch
        cap must not produce an over-cap frame the shard drops."""
        self._require_pinned("label_report_batch")
        if int(chunk) < 0:
            raise ValueError("chunk must be >= 0 (0 = env/default)")
        chunk = int(chunk) or _env_cap("IPIN_MID_LABEL_CHUNK", 128)
        if MAX_LABEL_BATCH > 0:
            chunk = min(chunk, MAX_LABEL_BATCH)
        groups, cur, cur_bytes = [], [], 64
        for pkt in packets:
            size = len(json.dumps(pkt, ensure_ascii=False)
                       .encode("utf-8")) + 1
            if cur and (len(cur) >= chunk
                        or cur_bytes + size > MAX_FRAME_BYTES):
                groups.append(cur)
                cur, cur_bytes = [], 64
            if size + 64 > MAX_FRAME_BYTES:
                raise ValueError(
                    "single label packet over frame cap; refusing")
            cur.append(pkt)
            cur_bytes += size
        if cur:
            groups.append(cur)
        total = {"ok": True, "batch": 0, "added": 0, "changed": 0, "unchanged": 0}
        for group in groups:
            ack = self._call(MSG_LABEL_REPORT,
                             {"packets": group}, MSG_LABEL_ACK,
                             timeout=30)
            if not ack.get("ok"): return ack
            for k in ("batch", "added", "changed", "unchanged"): total[k] += int(ack.get(k, 0))
            total["catalog_entries"] = ack.get("catalog_entries")
        return total

    def _raw_call(self, mtype, text, timeout=10):
        # MSG_RESULT is raw text with no rid field: serialise raw
        # calls on this connection so two of them cannot swap
        # their replies (R5 B-H1, same class as the FIFO bug).
        with self._raw_lock:
            return self._raw_call_locked(mtype, text, timeout)

    def _raw_call_locked(self, mtype, text, timeout=10):
        waiter = [threading.Event(), None]
        with self._lock:
            if not self.alive:
                raise ConnectionError("connection closed")
            self._waiters.setdefault(MSG_RESULT, deque()).append(
                waiter)
        try:
            with self._send_lock:
                send_all(self.sock, pack_raw_frame(
                    self.identity, mtype, text))
        except Exception:
            self._drop_waiter(MSG_RESULT, waiter)
            raise
        if not waiter[0].wait(timeout) or waiter[1] is None:
            self._drop_waiter(MSG_RESULT, waiter)
            raise TimeoutError("no reply for type %d" % mtype)
        return waiter[1].get("_raw", "")

    def join_request(self, join_id, frm="node", to="mid",
                     name="", timeout=10):
        """Ask the shard for layer-join approval. Returns the
        shard reply: 'ok join approved...' / 'pending join
        approval <join_id>...' / 'err ...'. Unpinned, the
        reply is prefixed 'unverified ...': a fake shard can
        claim 'ok approved' and that must never read as a
        real approval (R4 B13)."""
        reply = self._raw_call(
            MSG_JOIN_REQUEST,
            "%s\n%s\n%s\n%s" % (join_id, frm, to, name),
            timeout=timeout)
        if self.expected_mid_id is None \
                and not self.allow_unpinned_mid:
            return "unverified join reply (mid not pinned): " \
                + reply
        return reply

    def join_decision(self, join_id, subject, frm, to, decision,
                      confirm=1, timeout=10, target_id=None):
        """Approver-signed join decision (this client's identity
        must be a join owner / the shard identity). The signed
        payload binds the target shard id (R4 B3): the pinned
        expected_mid_id by default; an explicit target_id is
        required when unpinned, an unbound decision is never
        sent."""
        self._require_pinned("join_decision")
        target = target_id or self.expected_mid_id
        if not target:
            raise ConnectionError(
                "join_decision target shard not pinned: pass "
                "expected_mid_id=<shard identity> or "
                "target_id=<shard identity>; refusing to send "
                "an unbound decision")
        return self._raw_call(
            MSG_JOIN_DECISION,
            "%s\n%s\n%s\n%s\n%s\n%d\n%s" % (
                join_id, subject, frm, to, decision, confirm,
                target),
            timeout=timeout)

    def label_remove(self, eid):
        self._require_pinned("label_remove")
        return self._call(MSG_LABEL_REMOVE, {"eid": eid},
                          MSG_LABEL_ACK)

    def label_query(self, q, level=None, owner=None, limit=10,
                    want_summary=False, summary_only=False, timeout=10):
        self._require_pinned("label_query")
        obj = {"q": q, "limit": limit}
        if level is not None:
            obj["level"] = level
        if owner is not None:
            obj["owner"] = owner
        if want_summary:
            obj["want_summary"] = True
        if summary_only:
            obj["summary_only"] = True
        return self._call(MSG_LABEL_QUERY, obj, MSG_LABEL_RESULT,
                          timeout=timeout)

    def fetch(self, eid, level=None, owner=None, timeout=10):
        self._require_pinned("fetch")
        obj = {"eid": eid}
        if level is not None:
            obj["level"] = level
        if owner is not None:
            obj["owner"] = owner
        # keyed by eid: every fetch reply, ok or error, carries the
        # eid it answers (R5 B-H1) -- concurrent fetches on one
        # connection must not receive each other's body
        return self._call(MSG_FETCH_REQUEST, obj, MSG_FETCH_RESULT,
                          timeout=timeout,
                          key="eid:" + str(eid))

    def cap_declare(self, caps, timeout=10):
        self._require_pinned("cap_declare")
        text = "cap1" + "".join(
            "\n%s:%d:declared" % (k, v) for k, v in sorted(caps.items()))
        reply = self._raw_call(MSG_CAP_DECLARE, text,
                               timeout=timeout)
        if reply.startswith("ok"):
            # Only a server-accepted declaration counts locally:
            # recording a refused declaration would let this
            # node execute caps the shard never approved.
            # Replace (not merge), mirroring the shard.
            with self._cap_state_lock:
                self._cap_declared = {
                    str(k): int(v) for k, v in caps.items()}
        return reply

    def cap_call(self, call_id, target, cap, confirm=0, args="",
                 fed_level=None, fed_owner=None, timeout=10,
                 proof=None, proof_identity=None):
        """Call a capability. Level-3 needs confirm=1 plus an
        owner-signed proof: pass proof_identity (owner Identity,
        signs proof1 bound to this call) or a prebuilt proof."""
        self._require_pinned("cap_call")
        if proof is None and proof_identity is not None:
            proof = proof_identity.cap_proof(
                1, call_id, target, cap, self.identity.id, args)
        text = "%s\n%s\n%s\n%d\n%s" % (call_id, target, cap,
                                       confirm, args)
        if proof:
            text += "\n" + proof
        if fed_level is not None:
            text += "\nfed1\n%d\n%d" % (fed_level,
                                        1 if fed_owner else 0)
        waiter = [threading.Event(), None, call_id]
        with self._lock:
            self._waiters.setdefault(MSG_CAP_RESULT,
                                     deque()).append(waiter)
        try:
            with self._send_lock:
                send_all(self.sock, pack_raw_frame(
                    self.identity, MSG_CAP_CALL, text))
        except Exception:
            self._drop_waiter(MSG_CAP_RESULT, waiter)
            raise
        if not waiter[0].wait(timeout) or waiter[1] is None:
            # Drop the stale waiter: left queued, it would
            # consume the next CAP_RESULT (another call's
            # reply) and hang that caller.
            self._drop_waiter(MSG_CAP_RESULT, waiter)
            raise TimeoutError("cap call no reply")
        raw = waiter[1].get("_raw", "")
        parts = raw.split("\n", 2)
        return {"call_id": parts[0] if parts else call_id,
                "ok": len(parts) >= 2 and parts[1] == "ok",
                "result": parts[2] if len(parts) > 2 else ""}

    def close(self):
        # shutdown first: close() alone does not send FIN while the
        # reader thread is blocked in recv (server would keep the
        # node registered and fetches would time out, measured)
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        self.alive = False


def make_label_packet(mid, node_id, node_name, owner, title, text,
                      min_level=3, eid_proof=False):
    """Node-side label extraction -> LABEL_REPORT payload.
    Title/body are used locally only; the packet has neither.
    Default min_level=3 (private isolation); level 2 sharing
    is an explicit opt-in by the owner. eid_proof=True is a
    separate explicit opt-in: it attaches {v:1, title} so the
    shard can verify eid ownership and displace a squatter,
    at the cost of revealing the title to that shard
    transiently (verified and stripped, never stored)."""
    for field, v in (("node_name", node_name), ("owner", owner)):
        if not isinstance(v, str) or len(v) > MAX_LABEL_CHARS \
                or _CONTROL_RE.search(v):
            raise ValueError(
                "%s must be a string <=%d chars without control "
                "characters; refusing, not truncating"
                % (field, MAX_LABEL_CHARS))
    if type(min_level) is not int or min_level not in (1, 2, 3):
        raise ValueError("min_level must be 1, 2 or 3")
    # R5 mid: the opt-in must be a strict bool -- a truthy string
    # such as "false"/"0" must never silently switch the
    # title-exposing ownership proof on, nor a non-bool pass as on.
    if type(eid_proof) is not bool:
        raise ValueError("eid_proof must be a strict bool")
    category, keywords, tf = mid.extract_labels(title, text)
    pkt = {"v": 1, "eid": entry_id(node_id, title),
           "node_name": node_name, "owner": owner,
           "category": category, "keywords": keywords,
           "vector": {k: float(tf.get(k, 1)) for k in keywords},
           "min_level": int(min_level),
           "content_hash": content_hash(title, text)}
    if eid_proof:
        pkt["eid_proof"] = {"v": 1, "title": title}
    return pkt


def main(argv=None):
    import argparse  # lazy: CLI only, keep shard RSS slim
    p = argparse.ArgumentParser(
        prog="ipin_midlayer.py",
        description="IPIN mid-layer navigation index (PARTIAL): "
                    "labels only, originals stay on nodes")
    p.add_argument("--db", default="midlayer.db")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("sync", help="incremental label sync from "
                                    "HQ store.txt/store.enc (level 3)")
    s.add_argument("--store", required=True)
    s.add_argument("--seed-file", default="",
                   help="owner seed file to decrypt store.enc")
    s.add_argument("--owner-id", default="",
                   help="owner id for store.enc (default: from seed)")
    s.add_argument("--level", type=int, default=3)
    s.add_argument("--default-level", type=int, default=3,
                   help="entry min_level when no perm-map match "
                        "(default 3 = private isolation; 2 is "
                        "explicit sharing)")
    s.add_argument("--perm-map", default="",
                   help='JSON {"title-substring": level}')
    s.add_argument("--owner-map", default="",
                   help='JSON {"node_id": "owner"}')
    s = sub.add_parser("ingest-labels",
                       help="ingest node label packets JSONL, "
                            "no bodies (level 3)")
    s.add_argument("--file", required=True)
    s.add_argument("--level", type=int, default=3)
    s = sub.add_parser("query", help="catalog-first hybrid query")
    s.add_argument("query")
    s.add_argument("--level", type=int, default=3,
                   help="local catalog view level (default 3)")
    s.add_argument("--owner", action="store_true")
    s.add_argument("--limit", type=int, default=10)
    s = sub.add_parser("fetch", help="fetch original from node")
    s.add_argument("eid")
    s.add_argument("--store", default="")
    s.add_argument("--seed-file", default="",
                   help="owner seed file to decrypt store.enc")
    s.add_argument("--owner-id", default="")
    s.add_argument("--level", type=int, default=3,
                   help="local catalog view level (default 3)")
    s.add_argument("--owner", action="store_true")
    s = sub.add_parser("neighbors", help="tag graph neighbors")
    s.add_argument("tag")
    s.add_argument("--level", type=int, default=3)
    s.add_argument("--owner", action="store_true")
    s = sub.add_parser("stats", help="catalog stats by level")
    s.add_argument("--level", type=int, default=3,
                   help="local catalog view level (default 3)")
    s.add_argument("--owner", action="store_true")
    s = sub.add_parser("serve", help="label-frame mid server "
                                     "(types 16-22)")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8096)
    s.add_argument("--seed", default="midlayer-seed",
                   help="mid identity seed file (32B, created 0600)")
    s.add_argument("--seed-hex", default="",
                   help="32B identity seed as hex (tests/ephemeral)")
    s.add_argument("--levels", default="",
                   help='JSON {"ipin1...": 1|2|3} sender level map')
    s.add_argument("--owners", default="",
                   help="comma-separated owner sender ids")
    s.add_argument("--role", default="mid", choices=("mid", "high"),
                   help="deployment role: same program, mid=index "
                        "duty, high=direct joins index=none")
    s.add_argument("--approved", default="",
                   help="comma-separated pre-approved sender ids")
    s.add_argument("--join-owners", default="",
                   help="comma-separated approver sender ids")
    s.add_argument("--join-state", default="",
                   help="persist approved joins (signed) to this "
                        "file (default: <db>.join-state)")
    s.add_argument("--no-join-state", action="store_true",
                   help="do not persist join approvals")
    s.add_argument("--external-anchor", default="",
                   help="paired-rollback external anchor: "
                        "http(s)://host (HQ/monotonic service) "
                        "or file:/path outside the state dir; "
                        "default $IPIN_MID_EXTERNAL_ANCHOR; "
                        "unreachable anchor fail-closed")
    s.add_argument("--external-anchor-stream", default="",
                   help="external anchor stream id (default "
                        "join-<shard id>)")
    s.add_argument("--allow-unsigned-join-state",
                   action="store_true",
                   help="one-time migration: load legacy unsigned "
                        "join-state (rewritten signed on save)")
    s.add_argument("--auto-approve", action="store_true",
                   help="TRUSTED LAN ONLY: approve every join "
                        "request immediately (recorded, "
                        "revocable). Default: approval required")
    s.add_argument("--interactive-approve", action="store_true",
                   help="approve pending joins from this "
                        "terminal (default on when stdin is a "
                        "tty): commands approve/reject <join_id>, "
                        "pending, revoke <subject_id>")
    s.add_argument("--no-interactive-approve",
                   action="store_true")
    s.add_argument("--join-pending-ttl", type=float, default=0,
                   help="pending join expiry seconds "
                        "(0 = $IPIN_MID_JOIN_PENDING_TTL_S or "
                        "3600)")
    s.add_argument("--proof-state", default="",
                   help="owner-proof single-use registry file "
                        "(default: <db>.proofs)")
    s.add_argument("--max-conns", type=int,
                   default=_env_cap("IPIN_MID_MAX_CONNS", 1024),
                   help="max simultaneous connections; must exceed "
                        "live node count or high-layer queries are "
                        "refused (default 1024 or $IPIN_MID_MAX_CONNS)")
    s.add_argument("--dispatch-workers", type=int, default=0,
                   help="frame dispatch threads (0 = auto-scale "
                        "with --max-conns; or "
                        "$IPIN_MID_DISPATCH_WORKERS)")
    s.add_argument("--max-join-pending", type=int, default=0,
                   help="per-shard pending join-approval cap "
                        "(0 = $IPIN_MID_MAX_JOIN_PENDING or 4096)")
    s.add_argument("--listen-backlog", type=int, default=0,
                   help="listen() backlog (0 = auto-scale with "
                        "--max-conns; or $IPIN_MID_LISTEN_BACKLOG)")
    s = sub.add_parser("identity", help="print identity id for a seed")
    s.add_argument("--seed", required=True)
    s = sub.add_parser("node", help="node: send label frames for a "
                                    "share dir, answer live fetches")
    s.add_argument("--mid", required=True, help="host:port")
    s.add_argument("--share", required=True)
    s.add_argument("--name", default="mid-node")
    s.add_argument("--owner", default="")
    s.add_argument("--seed", default="mid-node-seed")
    s.add_argument("--min-level", type=int, default=3,
                   help="label min_level (default 3 = private "
                        "isolation; 2 = explicit sharing with "
                        "approved level-2 readers)")
    s.add_argument("--mid-id", default="",
                   help="expected mid identity id to pin (from "
                        "serve startup output); without it this "
                        "node refuses fetch/cap serving")
    s.add_argument("--allow-unpinned-mid", action="store_true",
                   help="legacy opt-in: serve fetch/cap to any "
                        "mid identity (unsafe, fake-mid risk)")
    s.add_argument("--owner-ids", default="",
                   help="comma-separated owner ids allowed to "
                        "authorize level-3 caps / direct serve")
    s.add_argument("--join-id", default="",
                   help="join request id (default: generated)")
    s.add_argument("--eid-proof", action="store_true",
                   help="attach {v:1, title} eid ownership proof to "
                        "each LABEL_REPORT (opt-in; reveals the "
                        "title to the shard transiently so a "
                        "squatter's claim can be displaced; "
                        "default off)")
    s.add_argument("--join-wait", type=float, default=120,
                   help="seconds to wait for join approval")
    s.add_argument("--proof-state", default="",
                   help="proof single-use registry file "
                        "(default: <seed>.proofs)")
    s.add_argument("--duration", type=float, default=0,
                   help="seconds to stay online for fetches (0=until "
                        "Ctrl-C)")
    s = sub.add_parser("query-frame", help="LABEL_QUERY to a mid server")
    s.add_argument("query")
    s.add_argument("--mid", required=True)
    s.add_argument("--mid-id", default="",
                   help="expected mid identity id to pin replies "
                        "(required unless --allow-unpinned-mid)")
    s.add_argument("--allow-unpinned-mid", action="store_true",
                   help="legacy opt-in: accept replies from any "
                        "mid identity (unsafe, fake-shard risk)")
    s.add_argument("--seed", default="mid-top-seed")
    s.add_argument("--level", type=int, default=None,
                   help="claimed level cap (server map decides)")
    s = sub.add_parser("fetch-frame", help="FETCH_REQUEST via mid to "
                                           "the live node")
    s.add_argument("eid")
    s.add_argument("--mid", required=True)
    s.add_argument("--mid-id", default="",
                   help="expected mid identity id to pin replies "
                        "(required unless --allow-unpinned-mid)")
    s.add_argument("--allow-unpinned-mid", action="store_true",
                   help="legacy opt-in: accept replies from any "
                        "mid identity (unsafe, fake-shard risk)")
    s.add_argument("--seed", default="mid-top-seed")
    s.add_argument("--level", type=int, default=None)
    s = sub.add_parser("join-decision",
                       help="approver: sign a join decision frame")
    s.add_argument("--mid", required=True, help="host:port")
    s.add_argument("--mid-id", default="",
                   help="target mid identity id: pins replies "
                        "and binds the signed decision to that "
                        "shard (required)")
    s.add_argument("--allow-unpinned-mid", action="store_true",
                   help="legacy opt-in: accept replies from any "
                        "mid identity (unsafe, fake-shard risk; "
                        "--mid-id still required as decision "
                        "target)")
    s.add_argument("--seed", required=True,
                   help="approver identity seed file")
    s.add_argument("--join-id", required=True)
    s.add_argument("--subject", required=True)
    s.add_argument("--from-role", default="node")
    s.add_argument("--to-role", default="mid")
    s.add_argument("--decision", default="approve",
                   choices=("approve", "reject", "revoke"))
    args = p.parse_args(argv)
    mid = MidLayer(args.db)
    try:
        if args.cmd == "sync":
            out = mid.sync_store(
                args.store, level=args.level,
                seed_path=args.seed_file or None,
                owner_id=args.owner_id or None,
                owner_map=json.loads(args.owner_map)
                if args.owner_map else None,
                perm_map=json.loads(args.perm_map)
                if args.perm_map else None,
                default_level=args.default_level)
        elif args.cmd == "ingest-labels":
            packets = []
            with open(args.file, encoding="utf-8") as f:
                for line in f:
                    line = line.strip()
                    if line:
                        packets.append(json.loads(line))
            # R5 mid: ingest-labels is an ADDITIVE import. sync_packets
            # is a full-set delta: importing a partial JSONL removed
            # every catalog entry that was not listed in the file.
            # Use the batch upsert path (same as LABEL_REPORT frames,
            # empty batch refused), which never removes other entries.
            if not packets:
                raise ValueError("ingest-labels: empty import; refusing "
                                 "(an empty input must not look like "
                                 "a sync)")
            out = mid.upsert_packets(packets)
        elif args.cmd == "query":
            out = mid.query(args.query, level=args.level,
                            owner=args.owner, limit=args.limit)
        elif args.cmd == "fetch":
            out = mid.fetch(args.eid, level=args.level,
                            owner=args.owner,
                            store_path=args.store or None,
                            seed_path=args.seed_file or None,
                            owner_id=args.owner_id or None)
        elif args.cmd == "neighbors":
            out = mid.neighbors(args.tag, level=args.level,
                                owner=args.owner)
        elif args.cmd == "stats":
            out = mid.stats(level=args.level, owner=args.owner)
        elif args.cmd == "serve":
            Identity = _identity_class()
            interactive = (args.interactive_approve
                           or sys.stdin.isatty()) \
                and not args.no_interactive_approve

            def _on_pending(join_id, subject, frm, to, name):
                print("pending join %s subject=%s %s->%s name=%r "
                      "-- type: approve %s | reject %s"
                      % (join_id, subject, frm, to, name,
                         join_id, join_id), flush=True)

            join_state = None if args.no_join_state else (
                args.join_state or (
                    args.db + ".join-state"
                    if args.db != ":memory:" else None))
            server = MidServer(
                mid, Identity.from_seed(bytes.fromhex(args.seed_hex))
                if args.seed_hex else Identity(args.seed),
                levels=json.loads(args.levels) if args.levels else {},
                owners=[o for o in args.owners.split(",") if o],
                role=args.role,
                approved={o: ("node", args.role)
                          for o in args.approved.split(",") if o},
                join_owners=[o for o in args.join_owners.split(",") if o],
                join_state=join_state,
                max_conns=args.max_conns,
                dispatch_workers=args.dispatch_workers,
                listen_backlog=args.listen_backlog,
                max_join_pending=args.max_join_pending or None,
                join_pending_ttl_s=args.join_pending_ttl or None,
                auto_approve=args.auto_approve,
                on_pending=_on_pending if interactive else None,
                proof_state_path=args.proof_state or (
                    args.db + ".proofs"
                    if args.db != ":memory:" else None),
                allow_unsigned_join_state=
                args.allow_unsigned_join_state,
                external_anchor=args.external_anchor or None,
                external_anchor_stream=
                args.external_anchor_stream or None)
            port = server.serve(args.host, args.port)
            if args.auto_approve:
                approval = "auto-approve (trusted LAN only)"
            elif interactive:
                approval = ("interactive terminal: approve "
                            "<join_id> here")
            elif server.join_owners:
                approval = ("signed join-decision by "
                            "--join-owners identity")
            else:
                approval = ("NONE configured: joins will pend "
                            "until expiry -- restart with "
                            "--interactive-approve, --join-owners "
                            "<approver-id>, --approved <node-id>, "
                            "or --auto-approve (trusted LAN)")
            print(json.dumps({
                "mid": server.identity.id,
                "role": server.role,
                "listening": "%s:%d" % (args.host, port),
                "types": "16-22 label, 30-31 join",
                "join_approval": approval,
                "join_state": join_state,
                "join_state_error": server.join_state_error,
                "external_anchor": server.external_anchor_status,
                "node_hint": "node --mid %s:%d --mid-id %s"
                             % (args.host, port,
                                server.identity.id)}),
                flush=True)
            if interactive:
                def _approve_loop():
                    for line in sys.stdin:
                        cmd = line.strip().split()
                        if not cmd:
                            continue
                        if cmd[0] == "pending":
                            print(server.pending_joins(),
                                  flush=True)
                        elif cmd[0] in ("approve", "reject") \
                                and len(cmd) == 2:
                            print(server.decide_join(cmd[1],
                                                     cmd[0]),
                                  flush=True)
                        elif cmd[0] == "revoke" and len(cmd) == 2:
                            print(server.decide_join(
                                "local-revoke-%d-%s" % (
                                    int(time.time()),
                                    hashlib.sha256(
                                        os.urandom(8)
                                    ).hexdigest()[:8]),
                                "revoke", subject=cmd[1]),
                                flush=True)
                        else:
                            print("commands: approve <join_id> | "
                                  "reject <join_id> | pending | "
                                  "revoke <subject_id>",
                                  flush=True)
                threading.Thread(target=_approve_loop,
                                 daemon=True).start()
            server.serve_forever()
            return 0
        elif args.cmd == "identity":
            Identity = _identity_class()
            print(Identity(args.seed).id)
            return 0
        elif args.cmd in ("node", "query-frame", "fetch-frame",
                          "join-decision"):
            Identity = _identity_class()
            host, _, port = args.mid.rpartition(":")
            if args.cmd == "join-decision":
                client = MidClient(
                    host, int(port), Identity(args.seed),
                    expected_mid_id=args.mid_id or None,
                    allow_unpinned_mid=args.allow_unpinned_mid)
                try:
                    print(client.join_decision(
                        args.join_id, args.subject, args.from_role,
                        args.to_role, args.decision,
                        target_id=args.mid_id or None), flush=True)
                finally:
                    client.close()
                return 0
            if args.cmd == "node":
                if not args.mid_id \
                        and not os.environ.get(
                            "IPIN_EXPECTED_MID_ID") \
                        and not args.allow_unpinned_mid:
                    print(json.dumps({
                        "error": "mid identity not pinned: pass "
                                 "--mid-id <id from serve startup "
                                 "output> (node_hint), or "
                                 "--allow-unpinned-mid (unsafe "
                                 "legacy opt-in)"}), flush=True)
                    return 3
                ident = Identity(args.seed)
                files = {}
                for name in sorted(os.listdir(args.share)):
                    path = os.path.join(args.share, name)
                    if os.path.isfile(path):
                        with open(path, encoding="utf-8",
                                  errors="replace") as f:
                            files[entry_id(ident.id, name)] = \
                                (name, f.read().strip())
                client = MidClient(
                    host, int(port), ident,
                    fetch_handler=lambda eid: {
                        "title": files[eid][0],
                        "text": files[eid][1]},
                    expected_mid_id=args.mid_id or None,
                    allow_unpinned_mid=args.allow_unpinned_mid,
                    owner_ids=[o for o in
                               args.owner_ids.split(",") if o],
                    proof_state_path=args.proof_state
                    or (args.seed + ".proofs"))
                # Join first, wait for approval: a fresh node
                # against a default serve used to label-report
                # into "pending" forever with no entrance.
                join_id = args.join_id or "join-" + hashlib.sha256(
                    os.urandom(16)).hexdigest()[:12]
                reply = client.join_request(join_id, "node",
                                            "mid", args.name)
                wait_deadline = time.time() + args.join_wait
                while reply.startswith("pending") \
                        and time.time() < wait_deadline:
                    print(json.dumps({
                        "node": ident.id, "join": reply,
                        "hint": "approve on the serve terminal "
                                "(approve %s) or via "
                                "join-decision --join-id %s "
                                "--subject %s"
                                % (join_id, join_id, ident.id)}),
                        flush=True)
                    time.sleep(2)
                    reply = client.join_request(
                        join_id, "node", "mid", args.name)
                if not reply.startswith("ok"):
                    print(json.dumps({
                        "node": ident.id, "join": reply,
                        "error": "join not approved; labels not "
                                 "reported"}), flush=True)
                    client.close()
                    return 3
                acks = []
                for eid, (name, text) in files.items():
                    pkt = make_label_packet(
                        mid, ident.id, args.name, args.owner,
                        name, text, min_level=args.min_level,
                        eid_proof=bool(args.eid_proof))
                    acks.append(client.label_report(pkt))
                print(json.dumps({
                    "node": ident.id, "join": reply,
                    "mid_pinned": client.pinned,
                    "min_level": args.min_level,
                    "acks": acks}, ensure_ascii=False),
                    flush=True)
                if not client.pinned \
                        and not args.allow_unpinned_mid:
                    print("warning: no --mid-id pinned; fetch/cap "
                          "serving is refused until the expected "
                          "mid id (serve startup output) is "
                          "pinned", flush=True)
                deadline = time.time() + args.duration \
                    if args.duration else None
                try:
                    while client.alive and \
                            (deadline is None or time.time() < deadline):
                        time.sleep(0.2)
                except KeyboardInterrupt:
                    pass
                client.close()
                return 0
            client = MidClient(
                host, int(port), Identity(args.seed),
                expected_mid_id=args.mid_id or None,
                allow_unpinned_mid=args.allow_unpinned_mid)
            try:
                out = client.label_query(args.query,
                                         level=args.level) \
                    if args.cmd == "query-frame" else \
                    client.fetch(args.eid, level=args.level)
            finally:
                client.close()
    except ValueError as e:
        print(json.dumps({"error": str(e), "denied": False},
                         ensure_ascii=False))
        return 2
    except PermissionError as e:
        print(json.dumps({"error": str(e), "denied": True},
                         ensure_ascii=False))
        return 3
    except KeyError as e:
        print(json.dumps({"error": str(e), "denied": False},
                         ensure_ascii=False))
        return 4
    except (ConnectionError, TimeoutError, OSError) as e:
        print(json.dumps({"error": str(e), "denied": False},
                         ensure_ascii=False))
        return 2
    print(json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
