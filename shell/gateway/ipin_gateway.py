#!/usr/bin/env python3
"""IPIN gateway: one interface definition, three parallel forms.

Native signed frames stay in the C HQ (shell/linux/ipin).  This gateway is a
zero-third-party-dependency Python shell over the same HQ store.txt and adds:
  * HTTP API + Token        (GET /health /devices /search, POST /entries)
  * MCP over stdio          (JSON-RPC: initialize/tools/list/tools/call)
  * WebSocket shell         (/ws on the same port, minimal RFC 6455)
  * HTTPS                   (--tls CERT KEY; WS then becomes wss on same port)

Permission levels (same check in HTTP, MCP and WS):
  1 = presence only   /health says ok, /devices gives online flags only,
                      /search and writes are refused
  2 = read-only       token required by default; search/devices ok,
                      writes refused. No token = level 1 (presence
                      only) unless the operator explicitly opts in
                      with --allow-anonymous-level2 /
                      $IPIN_ALLOW_ANONYMOUS_LEVEL2=1
  3 = modify          write/delete entries
  owner token         level 3 + owner flag; highest, reported as owner=true
Capability calls (types 26/27/28, 2026-12-26): every capability and
every code/function capability is graded individually by the owner
(IPIN_CAP_LEVELS on the node may raise, never lower, the floor).
Level 1 lists what exists only (code.list). Level 2 reads data/code
(status/files.list/code.read). Level 3 controls, executes or modifies
code (light.sim/code.run native/code.write) and requires an OWNER
token (owner confirmation) plus the gateway identity allowlisted on
HQ+node (IPIN_CAP_LEVEL3_IDS). confirm=1/2 alone is refused by new
nodes: after the owner-token check (mode 1) or pool membership /
whitelist / rate / TTL check (mode 2), the gateway signs a
proof1:<signer>:<expiry>:<sig> bound to mode/call_id/target/
capability/caller/args (core ipin_cap_proof_sign) and forwards it.
Signer is the --proof-seed owner identity when configured, else the
gateway identity; the node must authorize that signer id
(IPIN_CAP_OWNER_IDS for level 3;
IPIN_CAP_POOL_IDS/IPIN_PRIMARY_HQ_IDS/owner for pool membership),
or the item must be pool-on in node-local state. GET /capabilities
lists at level 1.
Public marking (default nothing public): the owner marks an item
public / not public; internally a read-only copy is kept in the
separate public.db so public reads never touch private data.
Anyone then uses only marked items, no per-call owner verification
(GET /public/capabilities, POST /public/call, MCP ipin_public_*).
Legacy pool/shared names in code and APIs are compatibility
aliases, not a user concept. Data copies are read-only. Public
anonymous access is level 1 (presence/list) and level 2 (read)
only: any capability whose effective level is >= 3 (declared
level or core floor, e.g. light.sim/code.run/code.write) is
hard-refused on the public surface, with no enable_level3
override; pre-existing level-3 rows in public.db are disabled
and never listed or called. Capability rows, copied entry/device rows, the pool
enabled flag and the cap generation in public.db carry an
HMAC signature keyed by a separate 0600 key file beside
public.db (never inside the writable copy);
unsigned/tampered/out-of-range rows fail closed, so writing
public.db alone cannot mint a callable item, inject a served
entry/device, or borrow the gateway's signed proof. Legacy
unsigned copies stop being served until the owner re-copies
them. A public call also re-checks the node's CURRENT
capability grading in the private store before forwarding
(and again before delivering the result, together with the
signed cap generation): a capability raised to level 3 --
or above its marked level, dropped, or revoked+re-added --
after marking is not forwarded/delivered under the old row. Marking public
needs owner token + explicit confirmation + fresh switch_id,
all recorded; revoking takes effect on the next request.
Daily level-2 use (with a level-2 token) needs no repeated
verification. No normal
uninstall: `wipe` subcommand (double confirmation) erases identity,
private store copy, public copies and tokens; forgotten token, no
seed backup has no backdoor -- wipe and reinstall as a new identity.
An unknown/invalid token is rejected (401 / MCP error), never downgraded.

Dual databases (2026-12-26, owner decision): the private HQ store is
the default for everything and keeps the three calling levels (owner
highest).  The public database is a physically separate SQLite file
(public.db) with no private key; its data-copy surface is fixed
level-2 read-only. Public capability calls are separate:
only signed level-1/2 items marked public, under
whitelist/rate/TTL; level-3 control is never public.
Only items the owner marks public are copied one-way from the
private store into public.db; unmarking deletes the copy.  AI may
read those copies with no token/password via GET /public/search,
GET /public/entry, GET /public/devices, WS op public_search and MCP
tool ipin_public_search.  Public handlers query public.db only and
never open the private store, so tampering with public.db (or with a
legacy public.json mark file, now ignored) cannot reach private data.

Data source: HQ store.txt or store.enc (path parameter), format from
core/ipin_store.c:
  N\\tname\\tid\\taddr\\tcaps\\tlast_seen
  E\\tnode_id\\ttitle\\ttext          (\\t \\n \\\\ escaped inside fields)
The file is stat-checked on every request and re-parsed only when it
changed (inode/mtime_ns/size), so entries reported to HQ by native
nodes are visible through the gateway without a restart (parallel
forms) without paying a full parse per request (2026-12-26 speed pass:
store parse was ~62ms of a ~122ms /health at 2000 entries).
Search/devices read a read-only view of the cached parse (no
per-entry dict copies; load() still returns copies for callers that
mutate).  Each parse also hashes only the entry lines + node
id/name pairs: that content key keys the persistent TF-IDF index
(<store>.tfidf.db, 0600, see ipin_ranker.py), so HQ heartbeat saves
(last_seen/status only) do not invalidate the index, while any entry
change does.  Restart TF-IDF hits fetch only query-term postings.

Encrypted store (2026-12-26): --store may point at store.enc
(IPIN-STORE-ENC-1 | nonce24 | XChaCha20-Poly1305 ct | tag16, key =
SHA512("IPIN-STORE-ENC-KEY" || owner_seed || owner_id)[:32], AAD =
magic || owner_id; same format HQ writes).  Reads then decrypt in
memory only (libsodium via ctypes when the system library exists,
else a pure-Python XChaCha20-Poly1305 verified against the C core /
libsodium vectors in core/test_aead.c).  The owner seed comes only
from --store-seed FILE (0600, 32 raw bytes or 64 hex) /
$IPIN_STORE_SEED_FILE / $IPIN_STORE_SEED_HEX and is never printed;
owner_id is derived from it.  No seed, wrong seed, tampered file, a
missing .enc, or a store.txt with an authoritative sibling store.enc
all fail with an actionable StoreError (HTTP 503) -- never parsed as
plaintext and never silently served empty/stale.  Writes to an
encrypted store must go through --hq signed frames (HQ owns the
sealed file); the legacy direct-rewrite path refuses.  Note the HQ
frame path covers writes/deletes/capability calls, but native QUERY
returns at most 50 hits and there is no frame that dumps the whole
store, so gateway search/devices over store.enc still need the owner
seed for decryption; --hq alone does not replace it.  The TF-IDF
index holds plaintext terms, so for an encrypted store it is
in-memory only unless --tfidf-index/$IPIN_TFIDF_INDEX is set
explicitly by the operator.

Overflow (2026-12-26): per-shard defaults are 256 nodes / 4096
entries for one HQ/gateway shard (env-configurable, see
MAX_NODES/MAX_ENTRIES; not a protocol-wide network limit --
scale by sharding/federation).  A
write that would exceed either (legacy path, HQ pre-check, an HQ
"err store_full" reply, or HQ's masked "+0 dedup" at total=4096 for
an entry that did not already exist) raises StoreFullError
(HTTP 409, code store_full) instead of reporting ok.  A genuine
duplicate at the cap still returns ok with added=false/dedup=true.

Write path (2026-12-26): with --hq HOST:PORT the gateway is itself a
native node: it holds its own Ed25519 identity (seed file, 0600) and
writes/deletes through signed REGISTER/REPORT/DELETE frames into HQ, so
HQ's in-memory store and store.txt stay consistent and no HQ save can
overwrite gateway entries (concurrency-tested, see
shell/evidence-gateway2-2026-12-26.log).  Without --hq it falls back to
the legacy direct store.txt rewrite, which a running HQ can still
overwrite -- that mode is only for HQ-less setups and says so in /health
(write_path field).  DELETE is frame type 13 (appended per FREEZE.md);
HQ only deletes the sender's own entries, so in native mode gateway
entries live under the gateway node id and only those can be deleted.

Deployment-result collection (2026-12-26): POST /collect is
ANONYMOUS BY DESIGN (no token, no identity; consent is the
tool-side switch) and accepts only consented deployment results
(deploy ok/fail, device system, survival; tool menu 14, consent
on by default, can be turned off -- off means the tool records
and uploads nothing).  Because the write is anonymous it is
bounded on every dimension: body <= ipin_collect.MAX_BODY
(4096 B, not the generic 64 KiB JSON cap), strict field
whitelist {event, ok, system, machine, ts} (content/account/
location/identity fields refused), per-client + global accepted
rate, and a global attempt rate counting invalid posts too;
client IP is an in-memory rate-limit key only, never stored.
Reports land in collect.db (beside the store, separate from
private/public DBs); GET /collect/stats is owner-token only.
Same code runs standalone (ipin_collect.py) behind the 443
proxy in production.

Search ranking is pluggable (ipin_ranker.py): rule (fallback) / tfidf /
onnx local small embedding model / http embeddings API.  Responses carry
ranker + ranker_fallback fields stating what actually ran.
"""
import argparse
import base64
import collections
import hashlib
import hmac
import json
import os
import re
import secrets
import socket
import sqlite3
import ssl
import stat
import struct
import sys
import threading
import time
from collections.abc import Mapping, Sequence
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from types import MappingProxyType
from urllib.parse import urlparse, parse_qs, quote

ONLINE_WINDOW = 300  # seconds since last_seen -> online (node heartbeat=30s)
ANONYMOUS_LEVEL = 1  # no token presented (presence only, default)
DEFAULT_LEVEL = ANONYMOUS_LEVEL


def _env_flag(name):
    return os.environ.get(name, "").strip().lower() in ("1", "true", "yes")


def _env_int(name, default):
    """Operator scale knob from env; unset/invalid -> default.
    Scale caps: 0 (or negative) = no cap, explicit operator
    opt-in; defaults unchanged. Read at import: set before
    start. Security caps (frame/body/args sizes, rate limits)
    are NOT routed through this: see their comments."""
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


# ---------------------------------------------------------------- store.txt
def _unesc(s):
    if "\\" not in s:  # fast path: most fields carry no escapes
        return s
    out, i = [], 0
    while i < len(s):
        if s[i] == "\\" and i + 1 < len(s):
            nxt = s[i + 1]
            out.append("\t" if nxt == "t" else "\n" if nxt == "n" else "\\")
            i += 2
        else:
            out.append(s[i])
            i += 1
    return "".join(out)


def _esc(s):
    return s.replace("\\", "\\\\").replace("\t", "\\t").replace("\n", "\\n")


# Per-shard scale caps (env-tunable, 0 = no cap for this shard;
# defaults match one native HQ shard). These are NOT protocol
# network-wide limits: total scale grows by adding shards
# (more HQs/mids, federation), each shard configured for its
# own resources. NOTE: the C core enforces its own per-HQ
# IPIN_MAX_NODES / IPIN_MAX_ENTRIES; raising these only lifts
# the Python gateway's pre-checks / legacy store.txt path.
MAX_NODES = _env_int("IPIN_GW_MAX_NODES", 256)
MAX_ENTRIES = _env_int("IPIN_GW_MAX_ENTRIES", 4096)
STORE_ENC_MAGIC = b"IPIN-STORE-ENC-1"
# Sealed-store read cap (scale: grows with entries; 0 = no cap,
# operator accepts whole-file RAM). Default 64 MiB as before.
_STORE_ENC_MAX = _env_int("IPIN_GW_MAX_STORE_ENC_BYTES", 64 << 20)
# Search result cap (scale/DoS tradeoff, operator-tunable;
# 0 = no cap). Default 500 as before; note public search is
# anonymous, so raising it raises anonymous response size too.
MAX_SEARCH_LIMIT = _env_int("IPIN_GW_MAX_SEARCH_LIMIT", 500)
# SECURITY CAPS (retained fixed): frame payload, HTTP JSON
# body and WS message bounds stop one peer forcing unbounded
# allocation; cap args/content mirror the C core whitelist.
MAX_FRAME_BYTES = 1 << 20
MAX_HTTP_BODY = 65536
MAX_WS_MESSAGE = 65536


class StoreError(Exception):
    """Store unreadable/undecryptable/misconfigured: fail loud, not empty."""
    code = "store_error"


class StoreFullError(StoreError):
    """Write would exceed this shard's per-shard node/entry
    caps (defaults 256/4096, env-configurable; not a protocol
    network limit -- scale by adding shards/federation)."""
    code = "store_full"


# ------------------------------------------- XChaCha20-Poly1305 (store.enc)
# Standard construction (RFC 8439 ChaCha20-Poly1305 + HChaCha20 draft),
# same AEAD the C core implements in core/ipin_proto.c.  The system
# libsodium is preferred when present (audited, fast); the pure-Python
# path below is the zero-dependency fallback and is pinned to the
# libsodium/reference vectors in core/test_aead.c by the gateway tests.
def _rotl32(x, n):
    return ((x << n) | (x >> (32 - n))) & 0xFFFFFFFF


def _quarter(s, a, b, c, d):
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 16)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 12)
    s[a] = (s[a] + s[b]) & 0xFFFFFFFF
    s[d] = _rotl32(s[d] ^ s[a], 8)
    s[c] = (s[c] + s[d]) & 0xFFFFFFFF
    s[b] = _rotl32(s[b] ^ s[c], 7)


def _chacha_rounds(s):
    for _ in range(10):
        _quarter(s, 0, 4, 8, 12); _quarter(s, 1, 5, 9, 13)
        _quarter(s, 2, 6, 10, 14); _quarter(s, 3, 7, 11, 15)
        _quarter(s, 0, 5, 10, 15); _quarter(s, 1, 6, 11, 12)
        _quarter(s, 2, 7, 8, 13); _quarter(s, 3, 4, 9, 14)
    return s


def _hchacha20(key, nonce16):
    s = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    s += list(struct.unpack("<8I", key))
    s += list(struct.unpack("<4I", nonce16))
    _chacha_rounds(s)
    return struct.pack("<8I", s[0], s[1], s[2], s[3],
                       s[12], s[13], s[14], s[15])


def _chacha20_xor(key, nonce12, counter, data):
    consts = [0x61707865, 0x3320646E, 0x79622D32, 0x6B206574]
    key_words = list(struct.unpack("<8I", key))
    nonce_words = list(struct.unpack("<3I", nonce12))
    out = bytearray(len(data))
    for off in range(0, len(data), 64):
        s = consts + key_words + [counter] + nonce_words
        counter += 1
        w = _chacha_rounds(list(s))
        block = struct.pack("<16I", *[((a + b) & 0xFFFFFFFF)
                                      for a, b in zip(w, s)])
        chunk = data[off:off + 64]
        out[off:off + len(chunk)] = (
            int.from_bytes(chunk, "little")
            ^ int.from_bytes(block[:len(chunk)], "little")
        ).to_bytes(len(chunk), "little")
    return bytes(out)


def _poly1305_mac(msg, key32):
    r = int.from_bytes(key32[:16], "little") & 0x0FFFFFFC0FFFFFFC0FFFFFFC0FFFFFFF
    s = int.from_bytes(key32[16:], "little")
    acc = 0
    p = (1 << 130) - 5
    for off in range(0, len(msg), 16):
        chunk = msg[off:off + 16]
        acc = ((acc + int.from_bytes(chunk, "little")
                + (1 << (8 * len(chunk)))) * r) % p
    return ((acc + s) & ((1 << 128) - 1)).to_bytes(16, "little")


def _aead_mac_data(aad, ct):
    pad = lambda b: b"\0" * ((-len(b)) % 16)
    return (aad + pad(aad) + ct + pad(ct)
            + struct.pack("<QQ", len(aad), len(ct)))


def _aead_pure_encrypt(key, nonce24, aad, pt):
    sub = _hchacha20(key, nonce24[:16])
    nonce12 = b"\0" * 4 + nonce24[16:]
    poly_key = _chacha20_xor(sub, nonce12, 0, b"\0" * 32)
    ct = _chacha20_xor(sub, nonce12, 1, pt)
    return ct, _poly1305_mac(_aead_mac_data(aad, ct), poly_key)


def _aead_pure_decrypt(key, nonce24, aad, ct, tag):
    sub = _hchacha20(key, nonce24[:16])
    nonce12 = b"\0" * 4 + nonce24[16:]
    poly_key = _chacha20_xor(sub, nonce12, 0, b"\0" * 32)
    want = _poly1305_mac(_aead_mac_data(aad, ct), poly_key)
    if not hmac.compare_digest(want, tag):
        return None
    return _chacha20_xor(sub, nonce12, 1, ct)


_SODIUM = False  # False=untried, None=absent, else CDLL


def _libsodium():
    global _SODIUM
    if _SODIUM is not False:
        return _SODIUM
    _SODIUM = None
    try:
        import ctypes
        import ctypes.util
        for name in (ctypes.util.find_library("sodium"),
                     "libsodium.so.23", "libsodium.so",
                     "libsodium.dylib", "libsodium.dll"):
            if not name:
                continue
            try:
                lib = ctypes.CDLL(name)
            except OSError:
                continue
            if lib.sodium_init() < 0:
                continue
            # argtypes are load-bearing: without them ctypes passes
            # Python ints as C int where libsodium reads unsigned
            # long long lengths (garbage upper bits -> crash)
            vp = ctypes.c_void_p
            ull = ctypes.c_ulonglong
            lib.crypto_aead_xchacha20poly1305_ietf_decrypt_detached.argtypes = [
                vp, vp, vp, ull, vp, vp, ull, vp, vp]
            lib.crypto_aead_xchacha20poly1305_ietf_decrypt_detached.restype = ctypes.c_int
            lib.crypto_aead_xchacha20poly1305_ietf_encrypt_detached.argtypes = [
                vp, vp, vp, vp, ull, vp, ull, vp, vp, vp]
            lib.crypto_aead_xchacha20poly1305_ietf_encrypt_detached.restype = ctypes.c_int
            _SODIUM = lib
            break
    except Exception:
        _SODIUM = None
    return _SODIUM


def _aead_decrypt(key, nonce24, aad, ct, tag):
    """XChaCha20-Poly1305 open; bytes or None (auth failure)."""
    lib = _libsodium()
    if lib is not None:
        import ctypes
        out = ctypes.create_string_buffer(max(len(ct), 1))
        rc = lib.crypto_aead_xchacha20poly1305_ietf_decrypt_detached(
            out, None, ct, len(ct), tag, aad, len(aad), nonce24, key)
        return out.raw[:len(ct)] if rc == 0 else None
    return _aead_pure_decrypt(key, nonce24, aad, ct, tag)


def _aead_encrypt(key, nonce24, aad, pt):
    """Seal (tests/fixtures; the gateway itself never writes store.enc)."""
    lib = _libsodium()
    if lib is not None:
        import ctypes
        out = ctypes.create_string_buffer(max(len(pt), 1))
        mac = ctypes.create_string_buffer(16)
        rc = lib.crypto_aead_xchacha20poly1305_ietf_encrypt_detached(
            out, mac, None, pt, len(pt), aad, len(aad), None,
            nonce24, key)
        if rc != 0:
            raise StoreError("libsodium AEAD encrypt failed")
        return out.raw[:len(pt)], mac.raw
    return _aead_pure_encrypt(key, nonce24, aad, pt)


_SEED_DPAPI_MAGIC = b"IPINSEED-DPAPI1\x00"
def _read_seed_bytes(raw):
    """Raw 32-byte seed, or Windows DPAPI blob (Grid 2026-12-27,
    same format as deploy/native). Non-Windows DPAPI files fail
    explicitly, never silently truncate to a wrong identity."""
    # Magic FIRST: DPAPI truncated to 32 bytes must fail explicitly,
    # never be read as a plaintext seed (silent identity change).
    if raw.startswith(_SEED_DPAPI_MAGIC):
        if os.name != "nt":
            raise StoreError("seed is DPAPI-protected (Windows user "
                             "key); restore from seed backup here")
        import ctypes
        from ctypes import wintypes
        class _BLOB(ctypes.Structure):
            _fields_ = [("cbData", wintypes.DWORD),
                        ("pbData", ctypes.POINTER(ctypes.c_byte))]
        data = raw[len(_SEED_DPAPI_MAGIC):]
        buf = ctypes.create_string_buffer(data, len(data))
        inp = _BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
        out = _BLOB()
        if not ctypes.windll.crypt32.CryptUnprotectData(
                ctypes.byref(inp), None, None, None, None, 0x1,
                ctypes.byref(out)):
            raise StoreError("DPAPI unprotect failed for seed file")
        try:
            seed = ctypes.string_at(out.pbData, out.cbData)
        finally:
            ctypes.windll.kernel32.LocalFree(out.pbData)
        if len(seed) != 32:
            raise StoreError("DPAPI seed payload is not 32 bytes")
        return seed
    if len(raw) == 32:
        return raw
    return None

def _load_owner_seed(seed_path=None, seed_hex=None,
                     hex_env="IPIN_STORE_SEED_HEX",
                     file_env="IPIN_STORE_SEED_FILE",
                     arg_name="--store-seed", what="HQ owner seed"):
    """Seed from hex env/arg or a 0600 file; None if unset.

    Never echoes the seed in errors or logs. A named-but-missing
    file is an error, never silently replaced with a fresh seed.
    """
    if seed_hex is None:
        seed_hex = os.environ.get(hex_env) or None
    if seed_hex:
        try:
            seed = bytes.fromhex(seed_hex.strip())
        except ValueError:
            raise StoreError("%s is not valid hex "
                             "(want 64 hex chars = 32-byte seed)"
                             % hex_env)
        if len(seed) != 32:
            raise StoreError("seed must be 32 bytes (64 hex chars)")
        return seed
    if seed_path is None:
        seed_path = os.environ.get(file_env) or None
    if not seed_path:
        return None
    try:
        st = os.stat(seed_path)
    except OSError as e:
        raise StoreError("seed file unreadable: %s (%s); point "
                         "%s at the %s file (0600)"
                         % (seed_path, e.strerror or e, arg_name, what))
    if os.name != "nt" and st.st_mode & 0o077:
        raise StoreError("seed file %s must be mode 0600 "
                         "(chmod 600 %s); refusing a group/world-"
                         "readable seed" % (seed_path, seed_path))
    with open(seed_path, "rb") as f:
        raw = f.read(4096)
    seed = _read_seed_bytes(raw)
    if seed is not None:
        return seed
    text = raw.strip()
    try:
        seed = bytes.fromhex(text.decode("ascii"))
    except (ValueError, UnicodeDecodeError):
        seed = b""
    if len(seed) == 32:
        return seed
    raise StoreError("seed file %s must hold the 32-byte %s "
                     "(raw or 64 hex chars)" % (seed_path, what))


class _EntryView(Mapping):
    """Read-only entry dict + resolved node_name, without copying."""
    __slots__ = ("_d", "_node_name")

    def __init__(self, d, node_name):
        self._d = d
        self._node_name = node_name

    def __getitem__(self, key):
        if key == "node_name":
            return self._node_name
        return self._d[key]

    def __iter__(self):
        yield from self._d
        yield "node_name"

    def __len__(self):
        return len(self._d) + 1


class _ROSeq(Sequence):
    """Read-only sequence over the cached parse; items are views.

    Iteration/indexing allocate one small view per item, never a dict
    copy, and mutation of a view cannot pollute the store cache.
    """
    __slots__ = ("_items", "_names")

    def __init__(self, items, names=None):
        self._items = items
        self._names = names  # entries only: node_id -> node_name

    def __len__(self):
        return len(self._items)

    def _wrap(self, d):
        if self._names is not None:
            return _EntryView(d, self._names.get(d["node_id"], ""))
        return MappingProxyType(d)

    def __getitem__(self, idx):
        if isinstance(idx, slice):
            return [self._wrap(d) for d in self._items[idx]]
        return self._wrap(self._items[idx])

    def __iter__(self):
        for d in self._items:
            yield self._wrap(d)


def _content_key(nodes, entries):
    """Hash of what search ranking depends on: node id/name + entries.

    Heartbeat-only rewrites (last_seen/status/addr/caps) keep the same
    key, so the persistent TF-IDF index survives them.
    """
    h = hashlib.sha256()
    for n in nodes:
        h.update(b"N\t"); h.update(n["id"].encode())
        h.update(b"\t"); h.update(n["name"].encode()); h.update(b"\n")
    for e in entries:
        h.update(b"E\t"); h.update(e["node_id"].encode())
        h.update(b"\t"); h.update(e["title"].encode())
        h.update(b"\t"); h.update(e["text"].encode()); h.update(b"\n")
    return h.hexdigest()


def _check_entry_fields(node_id, title, text):
    """Core store field widths (63/127/511 bytes): protocol format
    shared with the C core, not a scale knob. Overlong or
    frame-breaking fields are refused, never silently truncated
    (truncation aliases distinct entries/tokens onto one row)."""
    for name, value, cap in (("node_id", node_id, 63),
                             ("title", title, 127),
                             ("text", text, 511)):
        if value is None and name == "text":
            continue
        if not isinstance(value, str):
            raise ValueError("%s must be a string" % name)
        if len(value.encode("utf-8")) > cap:
            raise ValueError(
                "%s over %d bytes; refusing (not truncating)"
                % (name, cap))
        if any(c in value for c in "\t\n\r\0"):
            raise ValueError("%s must not contain tab/newline" % name)
    if not title:
        raise ValueError("title required")


class Store:
    """Parsed view of the HQ store (store.txt or store.enc).

    Every access stats the file; the parse/decrypt is redone only when
    (inode, mtime_ns, size) changed, so native-node reports still show
    up without a restart.  Each reparse bumps a version counter and
    recomputes the content cache_key rankers key their indexes on.
    view() hands out read-only views (no dict copies); load() keeps
    the old copy semantics for callers that mutate.
    """

    def __init__(self, path, owner_seed=None, owner_seed_path=None,
                 owner_seed_hex=None):
        self.path = path
        # RLock: legacy write_entry/delete_entry hold the lock while
        # the refresh may need it again to reparse a changed store
        self.lock = threading.RLock()
        self._stat_key = object()  # sentinel: never parsed
        self._nodes = []
        self._entries = []
        self._names = {}
        self._version = 0
        self._cache_key = _content_key([], [])
        self.encrypted = False
        self._seed = owner_seed
        self._seed_path = owner_seed_path
        self._seed_hex = owner_seed_hex
        self._owner_id = None

    # -- encrypted-store plumbing
    def looks_encrypted(self):
        if self.path.endswith(".enc"):
            return True
        try:
            with open(self.path, "rb") as f:
                return f.read(len(STORE_ENC_MAGIC)) == STORE_ENC_MAGIC
        except OSError:
            return False

    def _sibling_enc(self):
        root, ext = os.path.splitext(self.path)
        if ext == ".enc":
            return None
        cand = root + ".enc"
        return cand if os.path.exists(cand) else None

    def _owner(self):
        """(seed, owner_id) or raise an actionable StoreError."""
        if self._seed is None:
            self._seed = _load_owner_seed(self._seed_path, self._seed_hex)
        if self._seed is None:
            raise StoreError(
                "%s is an encrypted store (store.enc) and no owner "
                "seed is configured: pass --store-seed FILE (0600, "
                "the HQ owner seed) or set IPIN_STORE_SEED_FILE / "
                "IPIN_STORE_SEED_HEX. --hq frames cover writes, but "
                "gateway search/devices need decryption (no frame "
                "dumps the whole store). Refusing to parse ciphertext "
                "as plaintext or serve an empty store." % self.path)
        if len(self._seed) != 32:
            raise StoreError("owner seed must be 32 bytes")
        if self._owner_id is None:
            self._owner_id = Identity.from_seed(self._seed).id
        return self._seed, self._owner_id

    def _decrypt(self, raw):
        if len(raw) < len(STORE_ENC_MAGIC) + 24 + 16:
            raise StoreError("%s: truncated store.enc (%d bytes); "
                             "refusing to serve it as empty"
                             % (self.path, len(raw)))
        if not raw.startswith(STORE_ENC_MAGIC):
            raise StoreError(
                "%s: missing IPIN-STORE-ENC-1 magic; not an encrypted "
                "store (refusing to parse it as plaintext). Point "
                "--store at the real store.enc, or at store.txt for "
                "a plaintext HQ." % self.path)
        seed, owner_id = self._owner()
        key = hashlib.sha512(b"IPIN-STORE-ENC-KEY" + seed
                             + owner_id.encode()).digest()[:32]
        aad = STORE_ENC_MAGIC + owner_id.encode()
        pt = _aead_decrypt(key, raw[16:40], aad, raw[40:-16], raw[-16:])
        if pt is None:
            raise StoreError(
                "%s: store.enc decrypt failed (wrong owner seed or "
                "tampered file); file untouched, refusing to serve "
                "an empty store. Check --store-seed is the HQ owner "
                "seed for this store." % self.path)
        return pt.decode("utf-8", "replace")

    # -- parsing
    @staticmethod
    def _parse_lines(lines):
        nodes, entries = [], []
        unesc = _unesc
        for line in lines:
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) >= 6 and parts[0] == "N":
                try:
                    last = int(parts[5])
                except ValueError:
                    last = 0
                nodes.append({
                    "name": unesc(parts[1]), "id": unesc(parts[2]),
                    "addr": unesc(parts[3]), "caps": unesc(parts[4]),
                    "last_seen": last,
                    # tail field (2026-12-26): heartbeat device status
                    "status": unesc(parts[6]) if len(parts) >= 7 else "",
                })
            elif len(parts) >= 4 and parts[0] == "E":
                entries.append({
                    "node_id": unesc(parts[1]), "title": unesc(parts[2]),
                    "text": unesc("\t".join(parts[3:])),
                })
        return nodes, entries

    def _read_and_parse(self):
        """(nodes, entries, encrypted) for the current file state."""
        sibling = self._sibling_enc()
        if sibling:
            raise StoreError(
                "%s exists beside %s and is authoritative (HQ "
                "encrypted mode ignores store.txt): point --store at "
                "%s with --store-seed FILE, or run HQ store-rollback "
                "first. Refusing to serve the stale plaintext."
                % (sibling, self.path, sibling))
        if self.path.endswith(".enc"):
            try:
                with open(self.path, "rb") as f:
                    raw = f.read(_STORE_ENC_MAX + 1) \
                        if _STORE_ENC_MAX > 0 else f.read()
            except FileNotFoundError:
                raise StoreError(
                    "%s not found: start HQ / run store-migrate first, "
                    "or point --store at store.txt for a plaintext HQ. "
                    "Refusing to serve a missing encrypted store as "
                    "empty." % self.path)
            if _STORE_ENC_MAX > 0 and len(raw) > _STORE_ENC_MAX:
                raise StoreError("%s: store.enc oversized (>%d bytes)"
                                 % (self.path, _STORE_ENC_MAX))
            text = self._decrypt(raw)
            nodes, entries = self._parse_lines(text.splitlines())
            return nodes, entries, True
        try:
            with open(self.path, "rb") as f:
                head = f.read(len(STORE_ENC_MAGIC))
                if head == STORE_ENC_MAGIC:
                    # encrypted content under a non-.enc name: decrypt
                    # it properly instead of parsing ciphertext lines
                    raw = head + (f.read(_STORE_ENC_MAX)
                                  if _STORE_ENC_MAX > 0
                                  else f.read())
                    if _STORE_ENC_MAX > 0 \
                            and len(raw) > _STORE_ENC_MAX:
                        raise StoreError(
                            "%s: store.enc oversized (>%d bytes)"
                            % (self.path, _STORE_ENC_MAX))
                    text = self._decrypt(raw)
                    nodes, entries = self._parse_lines(text.splitlines())
                    return nodes, entries, True
                f.seek(0)
                # stream lines: no whole-file text + splitlines copies
                text_lines = (raw.decode("utf-8", "replace")
                              for raw in f)
                nodes, entries = self._parse_lines(text_lines)
                return nodes, entries, False
        except FileNotFoundError:
            return [], [], False  # fresh HQ-less setup: empty is real

    def _cached(self):
        """(nodes, entries, version, cache_key) refs; do not mutate."""
        try:
            st = os.stat(self.path)
            key = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
        except FileNotFoundError:
            key = None
        if key == self._stat_key and not self._sibling_enc():
            return (self._nodes, self._entries, self._version,
                    self._cache_key)
        with self.lock:
            try:
                st = os.stat(self.path)
                key = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
            except FileNotFoundError:
                key = None
            if key != self._stat_key or self._sibling_enc():
                # parse first, commit after: a StoreError (no seed,
                # tampered, sibling .enc) leaves the old cache and
                # stat key untouched so the next request retries and
                # errors again instead of serving stale/empty data
                nodes, entries, encrypted = self._read_and_parse()
                self._nodes, self._entries = nodes, entries
                self._names = {n["id"]: n["name"] for n in nodes}
                self._cache_key = _content_key(nodes, entries)
                self.encrypted = encrypted
                self._version += 1
                self._stat_key = key  # last: fast-path readers key off it
            return (self._nodes, self._entries, self._version,
                    self._cache_key)

    def view(self):
        """(nodes, entries, version, cache_key) read-only, no copies."""
        nodes, entries, version, cache_key = self._cached()
        return (_ROSeq(nodes), _ROSeq(entries, self._names),
                version, cache_key)

    def load(self):
        nodes, entries, _, _ = self._cached()
        return [dict(n) for n in nodes], [dict(e) for e in entries]

    def load_versioned(self):
        nodes, entries, version, _ = self._cached()
        return ([dict(n) for n in nodes],
                [dict(e) for e in entries], version)

    def nodes(self):
        nodes, _, _, _ = self._cached()
        return [dict(n) for n in nodes]

    def counts(self):
        nodes, entries, _, _ = self._cached()
        return len(nodes), len(entries)

    def has_entry(self, node_id, title, text):
        _, entries, _, _ = self._cached()
        return any((e["node_id"], e["title"], e["text"])
                   == (node_id, title, text) for e in entries)

    def has_node(self, node_id):
        nodes, _, _, _ = self._cached()
        return any(n["id"] == node_id for n in nodes)

    def _rewrite(self, nodes, entries):
        """Legacy plaintext rewrite; takes ownership of both lists."""
        if self.encrypted or self.path.endswith(".enc"):
            raise StoreError(
                "encrypted store: gateway writes must go through "
                "--hq signed frames (HQ owns store.enc); refusing a "
                "direct plaintext rewrite of %s" % self.path)
        lines = []
        for n in nodes:
            row = ["N", _esc(n["name"]), _esc(n["id"]),
                   _esc(n["addr"]), _esc(n["caps"]), str(n["last_seen"])]
            if n.get("status"): row.append(_esc(n["status"]))
            lines.append("\t".join(row))
        for e in entries:
            lines.append("\t".join(["E", _esc(e["node_id"]),
                                    _esc(e["title"]), _esc(e["text"])]))
        tmp = self.path + ".gw-tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write("\n".join(lines) + ("\n" if lines else ""))
        os.replace(tmp, self.path)
        # we just wrote exactly this content: seed the cache with it
        # (adopted lists; no per-dict copies, callers must not mutate)
        self._nodes, self._entries = nodes, entries
        self._names = {n["id"]: n["name"] for n in nodes}
        self._cache_key = _content_key(nodes, entries)
        self.encrypted = False
        self._version += 1
        try:
            st = os.stat(self.path)
            key = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns, st.st_size)
        except FileNotFoundError:
            key = None
        self._stat_key = key  # last: fast-path readers key off this

    def write_entry(self, node_id, title, text):
        """Append with dedup+per-shard cap. Returns (added,total).

        Raises StoreFullError at this shard's entry cap for a new
        entry (a duplicate at the cap is a dedup, not an overflow).
        Overlong fields raise ValueError, never truncated.
        """
        _check_entry_fields(node_id, title, text)
        with self.lock:
            nodes, entries, _, _ = self._cached()
            for e in entries:
                if (e["node_id"], e["title"], e["text"]) == (node_id, title, text):
                    return False, len(entries)
            if MAX_ENTRIES > 0 and len(entries) >= MAX_ENTRIES:
                raise StoreFullError(
                    "store_full: entries at cap %d/%d; new entry "
                    "refused (delete entries or shard to another HQ)"
                    % (len(entries), MAX_ENTRIES))
            if self.encrypted or self.path.endswith(".enc"):
                raise StoreError(
                    "encrypted store: writes must go through --hq "
                    "signed frames; refusing direct rewrite")
            # new list of existing dict refs + the new dict: no copies
            entries = list(entries)
            entries.append({"node_id": node_id, "title": title,
                            "text": text})
            self._rewrite(list(nodes), entries)
            return True, len(entries)

    def delete_entry(self, node_id, title, text):
        """Delete entries matching title (and node_id/text when given)."""
        _check_entry_fields(node_id or "", title, text)
        with self.lock:
            nodes, entries, _, _ = self._cached()
            if self.encrypted or self.path.endswith(".enc"):
                raise StoreError(
                    "encrypted store: deletes must go through --hq "
                    "signed frames; refusing direct rewrite")
            kept = [e for e in entries if not (
                e["title"] == title
                and (not node_id or e["node_id"] == node_id)
                and (text is None or e["text"] == text))]
            removed = len(entries) - len(kept)
            if removed:
                self._rewrite(list(nodes), kept)
            return removed, len(kept)


# ------------------------------------------------------------------- tokens
def _valid_ipin_id(value):
    return (isinstance(value, str) and len(value) == 57
            and value.startswith("ipin1")
            and all(c in "abcdefghijklmnopqrstuvwxyz234567"
                    for c in value[5:]))


def _valid_binding_node(value):
    return (isinstance(value, str) and 1 <= len(value) <= 63
            and len(value.encode("utf-8")) <= 63
            and not any(c in value for c in "\t\n\r\0"))


class Tokens:
    """tokens.json: only SHA-256 hashes stored, file mode 0600.

    Records are validated fail-closed on load: malformed level /
    owner / label / binding fields make that record unusable
    (never coerced, never crash resolve). A level-3 token used
    for legacy store writes must be bound at issue time to one
    node_id + one owner_id (ipin1...); unbound legacy level-3
    tokens keep read/call rights but cannot legacy-write/delete
    arbitrary nodes. Revocation = removing the record; resolve
    re-reads on stat change (incl. ctime) every request."""

    def __init__(self, path, allow_anonymous_level2=False):
        self.path = path
        # Explicit operator opt-in only: anonymous callers get
        # level 2 read access to the *private* store. Default off:
        # no token = level 1 presence only.
        self.allow_anonymous_level2 = bool(allow_anonymous_level2)
        self._stat_key = None
        self._cached = []

    @staticmethod
    def _validate_record(rec):
        """Normalized record or None (fail closed, no coercion)."""
        if not isinstance(rec, dict):
            return None
        digest = rec.get("token_hash")
        if not isinstance(digest, str) or len(digest) != 64 or \
                any(c not in "0123456789abcdef" for c in digest):
            return None
        level = rec.get("level")
        if type(level) is not int or level not in (1, 2, 3):
            return None
        owner = rec.get("owner", False)
        if type(owner) is not bool or (owner and level != 3):
            return None
        label = rec.get("label", "")
        if not isinstance(label, str) or len(label) > 128:
            return None
        created = rec.get("created", 0)
        if type(created) is not int or created < 0:
            return None
        node_id = rec.get("node_id", "")
        owner_id = rec.get("owner_id", "")
        if node_id and not _valid_binding_node(node_id):
            return None
        if owner_id and not _valid_ipin_id(owner_id):
            return None
        if bool(node_id) != bool(owner_id):
            return None  # binding is node+owner together or absent
        return {"token_hash": digest, "level": level,
                "owner": owner, "label": label,
                "created": created, "node_id": node_id,
                "owner_id": owner_id}

    def _load(self):
        # stat-keyed cache: resolve() runs on every request.
        # ctime is in the key so an in-place same-size edit
        # (revoke/downgrade) is seen on the next request.
        try:
            st = os.stat(self.path)
            key = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns,
                   st.st_size)
        except FileNotFoundError:
            key = None
        if key == self._stat_key:
            return self._cached
        tokens = []
        try:
            # O_NONBLOCK + regular-file check: a FIFO planted at
            # the tokens path must fail closed, not hang every
            # request waiting for a writer.
            fd = os.open(self.path, os.O_RDONLY
                         | getattr(os, "O_NONBLOCK", 0)
                         | getattr(os, "O_BINARY", 0))
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) \
                        or st.st_size > 16 * 1024 * 1024:
                    raise ValueError("tokens file not regular/oversized")
                with os.fdopen(fd, "r", encoding="utf-8") as f:
                    fd = None
                    data = json.load(f)
            finally:
                if fd is not None:
                    os.close(fd)
            raw = data.get("tokens", []) if isinstance(
                data, dict) else []
            if isinstance(raw, list):
                seen = set()
                for rec in raw:
                    norm = self._validate_record(rec)
                    if norm and norm["token_hash"] not in seen:
                        seen.add(norm["token_hash"])
                        tokens.append(norm)
        except (OSError, ValueError, UnicodeDecodeError):
            tokens = []
        self._cached = tokens
        self._stat_key = key  # last, see Store._cached
        return tokens

    def _save(self, tokens):
        tmp = self.path + ".tmp"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump({"tokens": tokens}, f, ensure_ascii=False, indent=1)
        os.replace(tmp, self.path)
        os.chmod(self.path, 0o600)

    def generate(self, level, label, owner=False, node_id="",
                 owner_id=""):
        if type(level) is not int or level not in (1, 2, 3):
            raise ValueError("token level must be 1, 2 or 3")
        if type(owner) is not bool:
            raise ValueError("owner must be a boolean")
        if not isinstance(label, str) or len(label) > 128:
            raise ValueError("token label must be a string <=128 chars")
        if bool(node_id) != bool(owner_id):
            raise ValueError(
                "token binding needs both node_id and owner_id")
        if node_id and not _valid_binding_node(node_id):
            raise ValueError("bad token binding node_id")
        if owner_id and not _valid_ipin_id(owner_id):
            raise ValueError(
                "token binding owner_id must be an ipin1... id")
        token = "ipin_" + secrets.token_urlsafe(32)
        tokens = list(self._load())
        tokens.append({
            "token_hash": hashlib.sha256(token.encode()).hexdigest(),
            "level": 3 if owner else level,
            "owner": owner,
            "label": label,
            "created": int(time.time()),
            "node_id": node_id or "",
            "owner_id": owner_id or "",
        })
        self._save(tokens)
        self._stat_key = None  # force re-read on next resolve
        return token

    def resolve_full(self, presented):
        """-> record dict (level/owner/node_id/owner_id/label);
        no token = anonymous record; bad/revoked token = None.
        Called on every HTTP/WS/MCP request so revocation and
        downgrade take effect immediately, mid-session too."""
        if not presented:
            return {"level": (2 if self.allow_anonymous_level2
                              else ANONYMOUS_LEVEL),
                    "owner": False, "node_id": "", "owner_id": "",
                    "label": "", "anonymous": True}
        if not isinstance(presented, str) or len(presented) > 256:
            return None
        digest = hashlib.sha256(presented.encode()).hexdigest()
        for rec in self._load():
            if hmac.compare_digest(rec["token_hash"], digest):
                return dict(rec, anonymous=False)
        return None

    def resolve(self, presented):
        """-> (level, owner); no token = level 1 unless anonymous
        level-2 was explicitly opted in; bad token = None."""
        rec = self.resolve_full(presented)
        if rec is None:
            return None
        return rec["level"], rec["owner"]


# ------------------------------------------- Ed25519 (pure stdlib, RFC 8032)
# Needed so the gateway can sign native frames with zero third-party deps.
# Extended twisted-Edwards coordinates.  Speed pass 2026-12-26: fixed-base
# window table for [e]B (sign + half of verify), wNAF for variable-base
# [k]A, int.to_bytes encoding, decoded-point cache for repeat senders
# (HQ replies).  Before: ~2.9ms sign / ~6.7ms verify on the bench VM;
# signatures are deterministic and byte-identical to the plain version
# (checked against pre-change vectors, see evidence-opt-speed log).
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = x * _I % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = 4 * pow(5, _Q - 2, _Q) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY, 1, _BX * _BY % _Q)
_IDENT = (0, 1, 1, 0)


def _ed_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    a = (y1 - x1) * (y2 - x2) % _Q
    b = (y1 + x1) * (y2 + x2) % _Q
    c = 2 * _D * t1 * t2 % _Q
    dd = 2 * z1 * z2 % _Q
    e, f, g, h = (b - a) % _Q, (dd - c) % _Q, (dd + c) % _Q, (b + a) % _Q
    return (e * f % _Q, g * h % _Q, f * g % _Q, e * h % _Q)


def _ed_neg(P):
    x, y, z, t = P
    return (_Q - x, y, z, _Q - t)


def _ed_mul(P, e):
    """Variable-base [e]P via width-4 wNAF (~254 doubles + ~51 adds)."""
    if e == 0:
        return _IDENT
    # odd multiples P, 3P, ..., 15P
    p2 = _ed_add(P, P)
    odds = [P]
    for _ in range(7):
        odds.append(_ed_add(odds[-1], p2))
    digits = []
    while e > 0:
        if e & 1:
            d = e & 15
            if d >= 8:
                d -= 16
            e -= d
            digits.append(d)
        else:
            digits.append(0)
        e >>= 1
    Q = _IDENT
    for d in reversed(digits):
        Q = _ed_add(Q, Q)
        if d > 0:
            Q = _ed_add(Q, odds[d // 2])
        elif d < 0:
            Q = _ed_add(Q, _ed_neg(odds[(-d) // 2]))
    return Q


_B_TABLE = None  # lazy: _B_TABLE[w][d] = [d * 32**w]B, w in 0..50, d 1..31


def _ed_mul_base(e):
    """Fixed-base [e]B via 5-bit windows: ~51 adds, no doublings."""
    global _B_TABLE
    if _B_TABLE is None:
        table = []
        base = _B
        for _w in range(51):
            row = [None, base]
            for _d in range(2, 32):
                row.append(_ed_add(row[-1], base))
            table.append(row)
            for _ in range(5):
                base = _ed_add(base, base)
        _B_TABLE = table
    Q = _IDENT
    w = 0
    while e > 0:
        d = e & 31
        if d:
            Q = _ed_add(Q, _B_TABLE[w][d])
        e >>= 5
        w += 1
    return Q


def _ed_encode(P):
    x, y, z, _t = P
    zi = pow(z, _Q - 2, _Q)
    x, y = x * zi % _Q, y * zi % _Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


_DECODE_CACHE = {}


def _ed_decode(s):
    if len(s) != 32:
        return None
    cached = _DECODE_CACHE.get(s)
    if cached is not None:
        return cached
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _Q:
        return None
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7):
        x = _Q - x
    point = (x, y, 1, x * y % _Q)
    _dc_max = _env_int("IPIN_GW_DECODE_CACHE_MAX", 128)
    if _dc_max > 0 and len(_DECODE_CACHE) >= _dc_max:
        # repeat senders only; bound memory (0 = unbounded)
        _DECODE_CACHE.clear()
    _DECODE_CACHE[s] = point
    return point


# ------------------------------------------------ native Ed25519
# Pure-Python verify costs ~3-6ms/frame and holds the GIL: a
# 448-shard common-topic fan-out serializes 448 signs + 448
# verifies at the high layer (~10s measured 2026-12-26). When a
# system libsodium or OpenSSL libcrypto is present, sign/verify
# go through ctypes (no third-party Python dependency; ctypes
# releases the GIL, so fan-out threads verify in parallel).
# Signatures are standard deterministic Ed25519: native and pure
# outputs are byte-identical, each verifies under the other.
# Native verify is stricter (rejects small-order / non-canonical
# points the pure path might accept) -- a hardening, not a
# compatibility break for honestly generated signatures.
# IPIN_ED25519=python forces the pure path (A/B, debugging);
# =native prefers native but still falls back if no library is
# loadable, so a missing library never breaks signing.
_ED_BACKEND = None       # "libsodium" | "openssl" | "python"
_ED_LIB = None
_ED_LOCK = threading.Lock()
_ED_PKEY_CACHE = {}      # openssl: pub bytes -> EVP_PKEY* (int)


def _ed_load_native():
    global _ED_BACKEND, _ED_LIB
    if _ED_BACKEND is not None:
        return _ED_BACKEND
    with _ED_LOCK:
        if _ED_BACKEND is not None:
            return _ED_BACKEND
        mode = os.environ.get("IPIN_ED25519", "").strip().lower()
        if mode != "python":
            import ctypes
            import ctypes.util
            for name in ("libsodium.so.23", "libsodium.so",
                         "libsodium.dylib", "libsodium.dll",
                         ctypes.util.find_library("sodium")):
                if not name:
                    continue
                try:
                    lib = ctypes.CDLL(name)
                    if lib.sodium_init() < 0:
                        continue
                    # argtypes are load-bearing (see _libsodium):
                    # without them ctypes passes Python ints as
                    # C int, truncating 64-bit pointers/lengths
                    # (Windows OpenSSL path raised ArgumentError
                    # int-too-long on every sign, 2026-12-26).
                    vp, ull = ctypes.c_void_p, ctypes.c_ulonglong
                    lib.sodium_init.argtypes = []
                    lib.sodium_init.restype = ctypes.c_int
                    lib.crypto_sign_detached.argtypes = [
                        vp, ctypes.POINTER(ull), vp, ull, vp]
                    lib.crypto_sign_detached.restype = ctypes.c_int
                    lib.crypto_sign_verify_detached.argtypes = [
                        vp, vp, ull, vp]
                    lib.crypto_sign_verify_detached.restype = \
                        ctypes.c_int
                    lib.crypto_sign_seed_keypair.argtypes = [
                        vp, vp, vp]
                    lib.crypto_sign_seed_keypair.restype = \
                        ctypes.c_int
                    _ED_LIB, _ED_BACKEND = lib, "libsodium"
                    return _ED_BACKEND
                except Exception:
                    continue
            for name in ("libcrypto.so.3", "libcrypto.so",
                         "libcrypto.dylib", "libcrypto-3-x64.dll",
                         "libcrypto-3.dll",
                         ctypes.util.find_library("crypto")):
                if not name:
                    continue
                try:
                    lib = ctypes.CDLL(name)
                    # EVP_PKEY_ED25519 = 1087; probe the symbols
                    # we need so a partial lib falls back cleanly.
                    for sym in ("EVP_PKEY_new_raw_public_key",
                                "EVP_PKEY_new_raw_private_key",
                                "EVP_MD_CTX_new", "EVP_MD_CTX_free",
                                "EVP_DigestVerifyInit",
                                "EVP_DigestVerify",
                                "EVP_DigestSignInit",
                                "EVP_DigestSign", "EVP_PKEY_free"):
                        getattr(lib, sym)
                    # argtypes load-bearing: EVP_PKEY*/EVP_MD_CTX*
                    # are 64-bit pointers; without argtypes ctypes
                    # passes them back as C int and Windows raises
                    # ArgumentError (int too long) on every sign.
                    vp, szt = ctypes.c_void_p, ctypes.c_size_t
                    lib.EVP_PKEY_new_raw_public_key.argtypes = [
                        ctypes.c_int, vp, vp, szt]
                    lib.EVP_PKEY_new_raw_public_key.restype = vp
                    lib.EVP_PKEY_new_raw_private_key.argtypes = [
                        ctypes.c_int, vp, vp, szt]
                    lib.EVP_PKEY_new_raw_private_key.restype = vp
                    lib.EVP_MD_CTX_new.argtypes = []
                    lib.EVP_MD_CTX_new.restype = vp
                    lib.EVP_MD_CTX_free.argtypes = [vp]
                    lib.EVP_MD_CTX_free.restype = None
                    lib.EVP_PKEY_free.argtypes = [vp]
                    lib.EVP_PKEY_free.restype = None
                    for fn in ("EVP_DigestVerifyInit",
                               "EVP_DigestSignInit"):
                        getattr(lib, fn).argtypes = [vp] * 5
                        getattr(lib, fn).restype = ctypes.c_int
                    lib.EVP_DigestVerify.argtypes = [
                        vp, vp, szt, vp, szt]
                    lib.EVP_DigestVerify.restype = ctypes.c_int
                    lib.EVP_DigestSign.argtypes = [
                        vp, vp, ctypes.POINTER(szt), vp, szt]
                    lib.EVP_DigestSign.restype = ctypes.c_int
                    _ED_LIB, _ED_BACKEND = lib, "openssl"
                    return _ED_BACKEND
                except Exception:
                    continue
        _ED_BACKEND = "python"
        return _ED_BACKEND


def ed25519_backend():
    """Active Ed25519 backend name (loads native lib on first use)."""
    return _ed_load_native()


def _ed_native_sign(seed, pub, msg):
    """Native detached sign, or None if native path unavailable.
    Any native error falls back to pure Python: a broken library
    must never break signing (Windows argtypes bug, 2026-12-26)."""
    try:
        return _ed_native_sign_impl(seed, pub, msg)
    except Exception:
        return None


def _ed_native_sign_impl(seed, pub, msg):
    backend = _ed_load_native()
    if backend == "python":
        return None
    import ctypes
    lib = _ED_LIB
    if backend == "libsodium":
        pk = ctypes.create_string_buffer(32)
        sk = ctypes.create_string_buffer(64)
        if lib.crypto_sign_seed_keypair(pk, sk, seed) != 0:
            return None
        if pk.raw != pub:
            return None  # seed/pub mismatch: never sign wrong key
        sig = ctypes.create_string_buffer(64)
        siglen = ctypes.c_ulonglong(0)
        if lib.crypto_sign_detached(
                sig, ctypes.byref(siglen), msg, len(msg), sk) != 0 \
                or siglen.value != 64:
            return None
        return sig.raw
    # openssl
    pkey = lib.EVP_PKEY_new_raw_private_key(1087, None, seed, 32)
    if not pkey:
        return None
    ctx = lib.EVP_MD_CTX_new()
    try:
        if not ctx or lib.EVP_DigestSignInit(
                ctx, None, None, None, pkey) != 1:
            return None
        sig = ctypes.create_string_buffer(64)
        siglen = ctypes.c_size_t(64)
        if lib.EVP_DigestSign(ctx, sig, ctypes.byref(siglen),
                              msg, len(msg)) != 1 \
                or siglen.value != 64:
            return None
        return sig.raw
    finally:
        if ctx:
            lib.EVP_MD_CTX_free(ctx)
        lib.EVP_PKEY_free(pkey)


def _ed_native_verify(pub, msg, sig):
    """Native verify -> True/False, or None if unavailable.
    Native errors fall back to pure Python (never a false accept:
    the pure path re-verifies from scratch)."""
    try:
        return _ed_native_verify_impl(pub, msg, sig)
    except Exception:
        return None


def _ed_native_verify_impl(pub, msg, sig):
    backend = _ed_load_native()
    if backend == "python":
        return None
    import ctypes
    lib = _ED_LIB
    if backend == "libsodium":
        return lib.crypto_sign_verify_detached(
            sig, msg, len(msg), pub) == 0
    # openssl, with a bounded cache of EVP_PKEY per public key
    # (repeat shard senders; the key object is read-only shared).
    with _ED_LOCK:
        pkey = _ED_PKEY_CACHE.get(pub)
        if pkey is None:
            pkey = lib.EVP_PKEY_new_raw_public_key(
                1087, None, pub, 32)
            if not pkey:
                return False
            cap = _env_int("IPIN_GW_PKEY_CACHE_MAX", 1024)
            if cap > 0 and len(_ED_PKEY_CACHE) >= cap:
                for old in _ED_PKEY_CACHE.values():
                    lib.EVP_PKEY_free(old)
                _ED_PKEY_CACHE.clear()
            _ED_PKEY_CACHE[pub] = pkey
    ctx = lib.EVP_MD_CTX_new()
    if not ctx:
        return None
    try:
        if lib.EVP_DigestVerifyInit(ctx, None, None, None,
                                    pkey) != 1:
            return None
        return lib.EVP_DigestVerify(ctx, sig, 64, msg,
                                    len(msg)) == 1
    finally:
        lib.EVP_MD_CTX_free(ctx)


class Identity:
    """Gateway's own IPIN identity: seed file (32B raw, 0600) -> id."""

    B32 = "abcdefghijklmnopqrstuvwxyz234567"

    def __init__(self, seed_path):
        self.seed_path = seed_path
        try:
            with open(seed_path, "rb") as f:
                seed = f.read()
        except FileNotFoundError:
            seed = os.urandom(32)
            fd = os.open(seed_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_BINARY", 0), 0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(seed)
        seed = _read_seed_bytes(seed)
        if seed is None:
            raise ValueError("seed file must be 32 bytes or a DPAPI "
                             "blob: %s" % seed_path)
        os.chmod(seed_path, 0o600)
        self._init_from_seed(seed)

    @classmethod
    def from_seed(cls, seed):
        """Identity for an in-memory seed (no file touched)."""
        if len(seed) != 32:
            raise ValueError("seed must be 32 bytes")
        obj = cls.__new__(cls)
        obj.seed_path = None
        obj._init_from_seed(seed)
        return obj

    def _init_from_seed(self, seed):
        self._seed = bytes(seed)
        h = hashlib.sha512(seed).digest()
        self._h = h
        self._a = 2 ** 254 + sum(
            2 ** i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
        self.pub = _ed_encode(_ed_mul_base(self._a))
        self.id = self._id_encode(self.pub)

    @classmethod
    def _id_encode(cls, pub):
        bits = val = 0
        out = ["ipin1"]
        for byte in pub:
            val = (val << 8) | byte
            bits += 8
            while bits >= 5:
                bits -= 5
                out.append(cls.B32[(val >> bits) & 31])
        if bits:
            out.append(cls.B32[(val << (5 - bits)) & 31])
        return "".join(out)

    @classmethod
    def pub_from_id(cls, id_str):
        if not isinstance(id_str, str) \
                or not id_str.startswith("ipin1") or len(id_str) != 57:
            return None
        bits = val = 0
        out = bytearray()
        for ch in id_str[5:]:
            idx = cls.B32.find(ch)
            if idx < 0:
                return None
            val = (val << 5) | idx
            bits += 5
            if bits >= 8:
                bits -= 8
                if len(out) < 32:
                    out.append((val >> bits) & 255)
        return bytes(out) if len(out) == 32 else None

    def sign(self, msg):
        native = _ed_native_sign(self._seed, self.pub, msg)
        if native is not None:
            return native
        r = int.from_bytes(
            hashlib.sha512(self._h[32:] + msg).digest(), "little") % _L
        R = _ed_encode(_ed_mul_base(r))
        k = int.from_bytes(
            hashlib.sha512(R + self.pub + msg).digest(), "little")
        S = (r + k * self._a) % _L
        return R + S.to_bytes(32, "little")

    def cap_proof(self, mode, call_id, target, capability, caller_id,
                  args, expiry=None):
        """Core ipin_cap_proof_sign mirror: proof1:<signer>:<expiry>:<sig>.

        Binds mode/call_id/target/capability/caller/args/expiry, so a
        proof cannot be moved to another call. The node still checks
        signer authorization: owner ids for level 3 (mode 1 and pooled
        level 3), owner/HQ/pool ids for shared-pool membership
        (mode 2). confirm=1/2 alone is only a self-report."""
        if mode not in (1, 2):
            raise ValueError("cap proof mode must be 1 or 2")
        fields = (call_id, target, capability, caller_id, args or "")
        if (not all(isinstance(x, str) for x in fields)
                or any("\n" in x for x in fields)
                or not call_id or len(call_id) > 64
                or not target or len(target) > 63
                or not capability or len(capability) > 48
                or len(caller_id) != 57 or len(args or "") > 512):
            raise ValueError("invalid cap proof fields")
        expiry = int(expiry if expiry is not None else time.time() + 300)
        if expiry <= 0:
            raise ValueError("invalid cap proof expiry")
        msg = ("IPIN-CAP-PROOF-1\n%d\n%s\n%s\n%s\n%s\n%d\n%s"
               % (mode, call_id, target, capability, caller_id,
                  expiry, args or "")).encode("utf-8")
        return "proof1:%s:%d:%s" % (self.id, expiry,
                                    self.sign(msg).hex())

    @staticmethod
    def verify(pub, msg, sig):
        # Malformed types fail closed, never TypeError-crash the
        # caller (sig/pub/msg arrive from files and frames).
        if not isinstance(pub, (bytes, bytearray)) \
                or not isinstance(msg, (bytes, bytearray)) \
                or not isinstance(sig, (bytes, bytearray)):
            return False
        pub, msg, sig = bytes(pub), bytes(msg), bytes(sig)
        if len(sig) != 64 or len(pub) != 32:
            return False
        native = _ed_native_verify(pub, msg, sig)
        if native is not None:
            return native
        R, S = sig[:32], int.from_bytes(sig[32:], "little")
        if S >= _L:
            return False
        A, Rp = _ed_decode(pub), _ed_decode(R)
        if A is None or Rp is None:
            return False
        k = int.from_bytes(
            hashlib.sha512(R + pub + msg).digest(), "little") % _L
        return _ed_encode(_ed_mul_base(S)) == _ed_encode(
            _ed_add(Rp, _ed_mul(A, k)))


# ------------------------------------------------- native-frame HQ client
MSG_REGISTER, MSG_REPORT, MSG_HEARTBEAT, MSG_RESULT, MSG_DELETE = 1, 2, 3, 5, 13
MSG_CAP_CALL, MSG_CAP_RESULT = 27, 28
FRAME_HEAD = 4 + 1 + 1 + 57 + 4


def _gateway_name(name=None):
    """Gateway node name at HQ (default "gateway", $IPIN_GW_NAME).

    Seed rotation: a new gateway identity registering the SAME name
    is refused NAME_CONFLICT while the old identity is still
    approved. Two supported paths: (a) owner revokes the old
    identity first -- HQ then removes its node record and the new
    identity may register the same name; (b) run the successor
    under a fresh name (--name gateway2) and revoke the old one
    after. Refuse names the native store cannot hold (<64 bytes,
    no tab/newline) instead of silently truncating into a clash.
    """
    if name is None:
        name = os.environ.get("IPIN_GW_NAME") or "gateway"
    if not isinstance(name, str) or not name \
            or len(name.encode("utf-8")) >= 64 \
            or any(c in name for c in "\t\n\r"):
        raise ValueError(
            "gateway name must be 1..63 utf-8 bytes, no tab/newline: "
            "%r" % (name,))
    return name


class NativeHQ:
    """Persistent signed-frame connection to HQ; gateway acts as a node.

    One connection, writes serialized by a lock (HQ serializes on its
    store lock anyway).  On any IO/signature failure: reconnect,
    re-register, retry once -- REPORT dedup and DELETE idempotence make
    the retry safe.  A 60s heartbeat keeps the gateway node 'online'.

    Reply identity is pinned: with hq_id configured (--hq-id /
    $IPIN_HQ_ID) every reply frame must be signed by exactly
    that id; without it, the sender of the first successful
    REGISTER reply is pinned for this object's lifetime and any
    later different sender is refused (TOFU only on first
    connect -- configure hq_id to remove even that). Reply
    payloads are parsed strictly (exact grammars below); a
    reply that merely contains "ok ..." is a failure, never a
    fake success.
    """

    def __init__(self, addr, identity, name="gateway",
                 proof_identity=None, hq_id=None):
        host, _, port = addr.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError("--hq must be HOST:PORT, got %r" % addr)
        self.addr = addr
        self.host, self.port = host, int(port)
        self.identity = identity
        # Proof signer: the owner identity when the operator gives
        # the gateway an owner/proof seed, else the gateway identity
        # itself (which the node must then list as owner/pool
        # authorized). Never an unauthenticated caller-supplied id.
        self.proof_identity = proof_identity or identity
        if hq_id is None:
            hq_id = os.environ.get("IPIN_HQ_ID") or None
        if hq_id is not None and not _valid_ipin_id(hq_id):
            raise ValueError(
                "--hq-id must be an ipin1... id, got %r" % (hq_id,))
        self.hq_id = hq_id          # pinned reply identity
        self.hq_id_configured = hq_id is not None
        self.name = _gateway_name(name)
        self.lock = threading.Lock()
        self.sock = None
        self._hb_stop = threading.Event()
        self._hb = threading.Thread(target=self._heartbeat_loop,
                                    daemon=True)
        self._hb.start()

    # -- frame io
    def _pack(self, mtype, payload):
        body = payload.encode("utf-8")
        head = (b"IPIN" + bytes([1, mtype])
                + self.identity.id.encode()
                + len(body).to_bytes(4, "big") + body)
        return head + self.identity.sign(head)

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("HQ closed connection")
            buf += chunk
        return buf

    def _recv_frame(self, allow_senders=None):
        # RESULT frames must come from the pinned HQ identity.
        # CAP_RESULT ok is signed by the target node and relayed
        # by HQ (HQ itself only signs CAP_RESULT errors), so
        # call_capability passes allow_senders={hq_id, target
        # node id} and then requires ok to be node-signed; any
        # other signer is a fake success.
        head = self._recv_exact(FRAME_HEAD)
        if head[:4] != b"IPIN" or head[4] != 1:
            raise ConnectionError("bad frame from HQ")
        try:
            sender = head[6:63].decode("ascii")
        except UnicodeDecodeError:
            raise ConnectionError("bad sender id in HQ frame")
        if not _valid_ipin_id(sender):
            raise ConnectionError("bad sender id in HQ frame")
        allowed = allow_senders
        if allowed is None:
            allowed = {self.hq_id} if self.hq_id else None
        if allowed is not None and sender not in allowed:
            raise ConnectionError(
                "HQ reply from unpinned identity %s (pinned %s); "
                "refusing fake/foreign success"
                % (sender, self.hq_id))
        plen = int.from_bytes(head[63:67], "big")
        if plen > MAX_FRAME_BYTES:  # SECURITY CAP, see constants
            raise ConnectionError("oversized frame from HQ")
        rest = self._recv_exact(plen + 64)
        pub = Identity.pub_from_id(sender)
        if pub is None or not Identity.verify(pub, head + rest[:plen],
                                              rest[plen:]):
            raise ConnectionError("HQ reply signature invalid")
        try:
            payload = rest[:plen].decode("utf-8")
        except UnicodeDecodeError:
            raise ConnectionError("HQ reply payload not utf-8")
        return head[5], sender, payload

    def _recv_result(self):
        mtype, _sender, payload = self._recv_frame()
        if mtype != MSG_RESULT:
            raise ConnectionError("unexpected frame type %d" % mtype)
        return payload

    def _connect_locked(self):
        self._close_locked()
        self.sock = socket.create_connection((self.host, self.port),
                                             timeout=5)
        self.sock.settimeout(5)
        # small request/response frames: Nagle + delayed ACK would add
        # ~40ms to a report round trip
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # F1 freshness tail: name\naddr\ncaps\nts\nnonce. A legacy
        # REGISTER is replayable and is refused while another live
        # connection holds this identity's online route (e.g. HTTP
        # gateway + MCP gateway sharing one seed).
        payload = "%s\n%s\ngateway,report\n%d\n%s" % (
            self.name, self.addr, int(time.time()),
            secrets.token_hex(16))
        self.sock.sendall(self._pack(MSG_REGISTER, payload))
        mtype, sender, reply = self._recv_frame()
        if mtype != MSG_RESULT or not re.fullmatch(
                r"ok registered( nodes=\d+/\d+ entries=\d+/\d+)?",
                reply):
            raise ConnectionError("HQ register refused: %s" % reply)
        if self.hq_id is None:
            self.hq_id = sender  # TOFU pin, only on strict ok

    def _close_locked(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _call(self, mtype, payload):
        with self.lock:
            last_err = None
            for _attempt in range(2):
                try:
                    if self.sock is None:
                        self._connect_locked()
                    self.sock.sendall(self._pack(mtype, payload))
                    reply = self._recv_result()
                    # Registration-state refusal (revoked record
                    # removed then re-approved, or approval/name
                    # state changed under this connection): HQ did
                    # not apply the frame, so drop the connection
                    # and retry once -- reconnect re-registers
                    # under the current name/approval. A second
                    # refusal is returned/raised as-is, never looped.
                    if _attempt == 0 and (
                            "code=NOT_REGISTERED" in reply
                            or "pending join approval" in reply):
                        self._close_locked()
                        continue
                    return reply
                except (OSError, ConnectionError) as e:
                    last_err = e
                    self._close_locked()
            raise ConnectionError("HQ %s unreachable: %s"
                                  % (self.addr, last_err))

    def _heartbeat_loop(self):
        while not self._hb_stop.wait(60):
            try:
                self._call(MSG_HEARTBEAT, "")
            except ConnectionError:
                pass  # next write reconnects; health reports write_path

    # -- operations; replies parsed from HQ RESULT text
    def write_entry(self, title, text):
        _check_entry_fields("gateway", title, text or "")
        reply = self._call(MSG_REPORT, "%s\t%s" % (title, text or ""))
        # Strict grammar (old HQ: exact plain "ok reported").
        # Anything else -- including text merely containing
        # "ok reported"/"store_full" -- is a refusal, never a
        # fake success.
        if re.fullmatch(r"err store_full( [ -~]*)?", reply):
            raise StoreFullError(
                "store_full: HQ refused report at this shard's "
                "entry cap %d (%s)" % (MAX_ENTRIES, reply))
        if reply == "ok reported":
            return None, None, reply
        m = re.fullmatch(
            r"ok reported eid=[0-9a-f]{16}(?:[0-9a-f]{16})? \+(\d+) dedup=(\d+) "
            r"total=(\d+)( seen_full=1)?", reply)
        if not m:
            raise ConnectionError("HQ report refused: %s" % reply)
        added_n, dedup_n, total = (int(m.group(1)), int(m.group(2)),
                                   int(m.group(3)))
        if added_n > 1 or dedup_n > 1 or added_n + dedup_n > 1:
            raise ConnectionError(
                "HQ report reply inconsistent: %s" % reply)
        return added_n > 0, total, reply

    def call_capability(self, target, capability, args, confirm,
                        expected_sender=None):
        """Signed CAP_CALL via HQ; returns (ok, result_text, call_id).

        No retry after send: execute actions (light.sim toggle) are
        not idempotent, and node replay guard refuses a reused
        call_id anyway. Reconnect only happens before sending."""
        # Strict mode: bool is an int subclass, but True/False from
        # old callers means mode 1/0; anything else fails closed.
        if isinstance(confirm, bool):
            mode = 1 if confirm else 0
        elif isinstance(confirm, int) and confirm in (0, 1, 2):
            mode = confirm
        else:
            raise ValueError("capability confirm mode must be 0, 1 or 2")
        call_id = "cap-gw-" + secrets.token_hex(8)
        payload = "%s\n%s\n%s\n%d\n%s" % (
            call_id, target, capability, mode, args or "")
        if mode in (1, 2):
            # F1: confirm=1/2 self-report is refused by new nodes.
            # Gateway.call has already checked the owner token for
            # mode 1; Gateway.public_call has already checked pool
            # membership/whitelist/rate/TTL for mode 2. Only then
            # sign a short-lived proof bound to this exact call,
            # with caller = the gateway frame sender id.
            proof = self.proof_identity.cap_proof(
                mode, call_id, target, capability, self.identity.id,
                args or "")
            payload += "\n" + proof
        with self.lock:
            try:
                if self.sock is None:
                    self._connect_locked()
                self.sock.sendall(self._pack(MSG_CAP_CALL, payload))
            except (OSError, ConnectionError) as e:
                self._close_locked()
                raise ConnectionError("HQ %s unreachable: %s"
                                      % (self.addr, e)) from e
            try:
                allowed = {x for x in (self.hq_id, expected_sender)
                           if x} or None
                for _ in range(16):
                    mtype, sender, text = self._recv_frame(
                        allow_senders=allowed)
                    if mtype != MSG_CAP_RESULT:
                        continue
                    lines = text.split("\n", 2)
                    if len(lines) >= 2 and lines[0] == call_id:
                        if lines[1] not in ("ok", "error"):
                            raise ConnectionError(
                                "HQ cap result status not "
                                "ok/error: %r" % (lines[1],))
                        # An "ok" result is the target node's
                        # statement: only the node itself may sign
                        # it. HQ legitimately signs CAP_RESULT
                        # *errors* (unknown/offline/denied), but an
                        # HQ-signed ok would let HQ forge a node
                        # result that never executed. With no
                        # expected node id an ok is unverifiable
                        # and likewise refused.
                        if lines[1] == "ok" \
                                and sender != expected_sender:
                            raise ConnectionError(
                                "cap result ok signed by %s, not "
                                "the target node %s; refusing "
                                "forged/unverifiable success"
                                % (sender, expected_sender))
                        return (lines[1] == "ok",
                                lines[2] if len(lines) > 2 else "",
                                call_id)
                raise ConnectionError("no capability result for %s" % call_id)
            except (OSError, ConnectionError):
                self._close_locked()
                raise

    def delete_entry(self, title, text):
        _check_entry_fields("gateway", title, text)
        payload = title if text is None else "%s\t%s" % (title, text)
        reply = self._call(MSG_DELETE, payload)
        # Strict "ok deleted N total=M" only; old HQ ignores
        # type 13 -> timeout -> ConnectionError, never a silent
        # file-mode delete or a substring fake success.
        m = re.fullmatch(r"ok deleted (\d+) total=(\d+)", reply)
        if not m:
            raise ConnectionError("HQ delete refused: %s" % reply)
        return int(m.group(1)), int(m.group(2)), reply



# ------------------------------------------------- external anchor
# Paired-rollback external anchor (Grid residual A, 2026-12-27):
# local state+anchor pairs (join_state+.hwm, public.db+.anchor)
# cannot detect an attacker with directory write restoring BOTH
# files to an older consistent pair. An external anchor keeps
# the highest (stream, seq, digest) OUTSIDE that directory --
# on HQ, another device, or a monotonic-counter service -- and
# refuses to move backwards. Consumers sign each record with
# their own key (mid identity Ed25519 / gateway caps HMAC), so
# a dumb storage service cannot forge records; the service is
# trusted only for monotonicity/availability (a malicious
# service replaying an old signed record beside a rolled-back
# pair is indistinguishable -- run it on a host the rollback
# attacker cannot write). Fail-closed contract: when an
# external anchor is configured, unreachable/corrupt/conflicting
# anchor = the mutation is NOT reported successful and reads/
# load fail closed; never a silent local-only success. When
# none is configured, behaviour is the pre-existing local pair
# only and status says external_anchor=unconfigured (paired
# rollback residual remains, honestly). Production HQ wiring
# is NOT done (PARTIAL): reference file + HTTP service below,
# isolated-tested only; the HTTP reference has bearer-token
# auth but no TLS -- loopback/LAN or behind a TLS proxy only.
ANCHOR_MAX_BYTES = max(4096, _env_int("IPIN_ANCHOR_MAX_BYTES",
                                      4 << 20))
ANCHOR_TIMEOUT_S = min(30.0, max(
    0.1, float(_env_int("IPIN_ANCHOR_TIMEOUT_MS", 3000)) / 1000.0))
# R5: cap on how long a public call / pool-switch waits for the
# external anchor before failing. A slow anchor used to hold the
# whole public_call (and its pool lock) for the full default
# timeout, serialising every other public call behind it.
ANCHOR_PUBLIC_TIMEOUT_S = min(ANCHOR_TIMEOUT_S, max(
    0.05, _env_int("IPIN_ANCHOR_PUBLIC_TIMEOUT_MS", 1500) / 1000.0))
_ANCHOR_STREAM_RE = re.compile(r"[A-Za-z0-9._-]{1,128}")


class ExternalAnchorError(OSError):
    """External anchor unreachable/corrupt/conflicting.

    Raised instead of reporting a mutation successful without
    its external anchor record (fail closed, no fake success).
    """


def _anchor_record_ok(rec, stream=None):
    if not isinstance(rec, dict) or rec.get("v") != 1 \
            or type(rec.get("v")) is not int:
        return False
    if not isinstance(rec.get("stream"), str) \
            or not _ANCHOR_STREAM_RE.fullmatch(rec["stream"]) \
            or (stream is not None and rec["stream"] != stream):
        return False
    if type(rec.get("seq")) is not int \
            or not 1 <= rec["seq"] <= (1 << 62):
        return False
    if not re.fullmatch(r"[0-9a-f]{64}", str(rec.get("digest", ""))):
        return False
    if not re.fullmatch(r"[0-9a-f]{64}|[0-9a-f]{128}",
                        str(rec.get("sig", ""))):
        return False
    for field in ("revoked", "takedown"):
        v = rec.get(field, [])
        if not isinstance(v, list) or len(v) > 100000 or not all(
                isinstance(s, str) and len(s) <= 128 for s in v):
            return False
    return set(rec) <= {"v", "stream", "seq", "digest", "sig",
                        "revoked", "takedown"}


def _anchor_advance_check(existing, rec):
    """Monotonic CAS rule shared by file/HTTP stores."""
    if existing is None:
        return
    if rec["seq"] < existing["seq"]:
        raise ExternalAnchorError(
            "external anchor seq %d behind stored %d for %s; "
            "refusing rollback" % (rec["seq"], existing["seq"],
                                   rec["stream"]))
    if rec["seq"] == existing["seq"] and (
            rec["digest"] != existing["digest"]
            or rec["sig"] != existing["sig"]):
        raise ExternalAnchorError(
            "external anchor seq %d already recorded with a "
            "different digest for %s; refusing conflict"
            % (rec["seq"], rec["stream"]))


def _acquire_lock_fd(lock_path, timeout=30.0):
    """Open + exclusively lock lock_path (fcntl on POSIX, msvcrt on
    Windows). R5: a lock that could not be taken used to be silently
    skipped (lock_fd = None) so two writers raced the monotonic CAS.
    Now it raises ExternalAnchorError instead of running unlocked."""
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_EX)
            return fd
        except ImportError:
            pass
        import msvcrt
        if os.fstat(fd).st_size == 0:
            os.write(fd, b"\0")
        deadline = time.monotonic() + timeout
        while True:
            try:
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_LOCK, 1)
                return fd
            except OSError:
                if time.monotonic() >= deadline:
                    raise
                time.sleep(0.05)
    except Exception as e:
        try:
            os.close(fd)
        except OSError:
            pass
        raise ExternalAnchorError(
            "anchor file lock unavailable: %s" % e)


def _release_lock_fd(fd):
    if fd is None:
        return
    try:
        try:
            import fcntl
            fcntl.flock(fd, fcntl.LOCK_UN)
        except ImportError:
            try:
                import msvcrt
                os.lseek(fd, 0, os.SEEK_SET)
                msvcrt.locking(fd, msvcrt.LK_UNLCK, 1)
            except Exception:
                pass
    finally:
        try:
            os.close(fd)
        except OSError:
            pass


class FileExternalAnchor:
    """Anchor store in one JSON file. Only protects when the
    file lives outside the rollback attacker's write reach
    (another device/mount/private dir); same-directory is no
    stronger than the local pair and must not be claimed so."""

    def __init__(self, path):
        self.path = os.path.abspath(path)
        self._lock = threading.Lock()

    def _load(self):
        if os.path.islink(self.path):
            raise ExternalAnchorError(
                "external anchor file is a symlink; refusing")
        try:
            fd = os.open(self.path, os.O_RDONLY
                         | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            return {}
        except OSError as e:
            raise ExternalAnchorError(
                "external anchor unreadable: %s" % e)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) \
                    or st.st_size > ANCHOR_MAX_BYTES:
                raise ExternalAnchorError(
                    "external anchor file malformed/oversize")
            raw = b""
            while len(raw) <= ANCHOR_MAX_BYTES:
                chunk = os.read(fd, 65536)
                if not chunk:
                    break
                raw += chunk
        finally:
            os.close(fd)
        if len(raw) > ANCHOR_MAX_BYTES:
            raise ExternalAnchorError("external anchor oversize")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ExternalAnchorError("external anchor corrupt")
        if not isinstance(data, dict) or not all(
                _anchor_record_ok(v, k) for k, v in data.items()):
            raise ExternalAnchorError("external anchor corrupt")
        return data

    def read(self, stream):
        with self._lock:
            return self._load().get(stream)

    def advance(self, rec):
        if not _anchor_record_ok(rec):
            raise ExternalAnchorError("anchor record malformed")
        with self._lock:
            # Cross-process lock beside the store (fcntl / msvcrt).
            # R5: a lock that could not be taken used to be silently
            # skipped (lock_fd = None) so two writers raced the
            # monotonic CAS; it now raises instead.
            parent = os.path.dirname(self.path)
            if parent:
                os.makedirs(parent, exist_ok=True)
            lock_fd = _acquire_lock_fd(self.path + ".lock")
            try:
                data = self._load()
                _anchor_advance_check(data.get(rec["stream"]), rec)
                if data.get(rec["stream"]) == rec:
                    return rec  # idempotent retry
                data[rec["stream"]] = rec
                raw = json.dumps(data, sort_keys=True,
                                 separators=(",", ":")).encode()
                if len(raw) > ANCHOR_MAX_BYTES:
                    raise ExternalAnchorError(
                        "external anchor store over size cap; "
                        "refusing (raise IPIN_ANCHOR_MAX_BYTES)")
                parent = os.path.dirname(self.path)
                if parent:
                    os.makedirs(parent, exist_ok=True)
                tmp = "%s.tmp-%d-%s" % (self.path, os.getpid(),
                                        secrets.token_hex(6))
                fd = os.open(tmp, os.O_WRONLY | os.O_CREAT
                             | os.O_EXCL, 0o600)
                try:
                    with os.fdopen(fd, "wb") as f:
                        f.write(raw)
                        f.flush()
                        os.fsync(f.fileno())
                    os.replace(tmp, self.path)
                except BaseException:
                    try:
                        os.unlink(tmp)
                    except OSError:
                        pass
                    raise
                if os.name == "posix" and parent:
                    dfd = os.open(parent, os.O_RDONLY)
                    try:
                        os.fsync(dfd)
                    finally:
                        os.close(dfd)
                return rec
            except ExternalAnchorError:
                raise
            except OSError as e:
                raise ExternalAnchorError(
                    "external anchor write failed: %s" % e)
            finally:
                _release_lock_fd(lock_fd)


class HttpExternalAnchor:
    """Client for the monotonic-counter HTTP service (HQ /
    another device). Bearer token from $IPIN_ANCHOR_TOKEN;
    any transport/HTTP/shape failure raises (fail closed)."""

    def __init__(self, base_url, token=None, timeout=None):
        self.base = base_url.rstrip("/")
        self.token = (os.environ.get("IPIN_ANCHOR_TOKEN", "")
                      if token is None else token)
        self.timeout = ANCHOR_TIMEOUT_S if timeout is None \
            else float(timeout)

    def _call(self, method, stream, rec=None):
        import urllib.request
        import urllib.error
        url = "%s/anchor/%s" % (self.base, quote(stream, safe=""))
        body = None if rec is None else json.dumps(
            rec, sort_keys=True, separators=(",", ":")).encode()
        if body is not None and len(body) > ANCHOR_MAX_BYTES:
            raise ExternalAnchorError("anchor record oversize")
        req = urllib.request.Request(url, data=body, method=method)
        req.add_header("Content-Type", "application/json")
        if self.token:
            req.add_header("Authorization", "Bearer " + self.token)
        try:
            with urllib.request.urlopen(
                    req, timeout=self.timeout) as resp:
                raw = resp.read(ANCHOR_MAX_BYTES + 1)
        except urllib.error.HTTPError as e:
            if method == "GET" and e.code == 404:
                return None
            raise ExternalAnchorError(
                "external anchor service HTTP %d" % e.code)
        except (OSError, ValueError) as e:
            raise ExternalAnchorError(
                "external anchor unreachable: %s" % e)
        if len(raw) > ANCHOR_MAX_BYTES:
            raise ExternalAnchorError("anchor reply oversize")
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            raise ExternalAnchorError("anchor reply corrupt")
        if not _anchor_record_ok(data, stream):
            raise ExternalAnchorError("anchor reply malformed")
        return data

    def read(self, stream):
        return self._call("GET", stream)

    def advance(self, rec):
        if not _anchor_record_ok(rec):
            raise ExternalAnchorError("anchor record malformed")
        got = self._call("POST", rec["stream"], rec)
        if got["seq"] < rec["seq"] or (
                got["seq"] == rec["seq"]
                and got["digest"] != rec["digest"]):
            raise ExternalAnchorError(
                "external anchor did not record seq %d" % rec["seq"])
        return got


def make_external_anchor(spec):
    """Spec: object with read/advance, 'http(s)://...' URL,
    'file:/path', or a plain path. None/'' -> None (not
    configured); False -> explicitly off."""
    if spec is None or spec is False or spec == "":
        return None
    if hasattr(spec, "read") and hasattr(spec, "advance"):
        return spec
    if isinstance(spec, str) and spec.startswith(
            ("http://", "https://")):
        return HttpExternalAnchor(spec)
    if isinstance(spec, str) and spec.startswith("file:"):
        return FileExternalAnchor(spec[5:])
    if isinstance(spec, str):
        return FileExternalAnchor(spec)
    raise ValueError("external anchor spec invalid: %r" % (spec,))


def serve_anchor_http(store, host="127.0.0.1", port=0, token=None):
    """Reference monotonic-counter service over a FileExternal-
    Anchor store. Returns a ThreadingHTTPServer (caller serves).
    Token from $IPIN_ANCHOR_TOKEN when token is None; empty
    token = no auth (loopback reference only, documented)."""
    want = (os.environ.get("IPIN_ANCHOR_TOKEN", "")
            if token is None else token)

    max_conns = max(1, _env_int("IPIN_ANCHOR_MAX_CONNS", 64))
    sock_timeout = max(1, _env_int("IPIN_ANCHOR_HTTP_TIMEOUT_S", 10))

    class Handler(BaseHTTPRequestHandler):
        # R5: a slow-drip client (headers/body one byte at a time)
        # used to pin its handler thread forever (no socket timeout).
        timeout = sock_timeout

        def log_message(self, *args):
            pass

        def _reply(self, code, obj):
            raw = json.dumps(obj, sort_keys=True).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def _stream(self):
            parts = urlparse(self.path).path.split("/")
            if len(parts) != 3 or parts[1] != "anchor" \
                    or not _ANCHOR_STREAM_RE.fullmatch(parts[2]):
                return None
            return parts[2]

        def _authed(self):
            if not want:
                return True
            return hmac.compare_digest(
                self.headers.get("Authorization", ""),
                "Bearer " + want)

        def do_GET(self):
            stream = self._stream()
            if stream is None or not self._authed():
                return self._reply(403, {"error": "forbidden"})
            try:
                rec = store.read(stream)
            except ExternalAnchorError as e:
                return self._reply(500, {"error": str(e)})
            if rec is None:
                return self._reply(404, {"error": "no anchor"})
            return self._reply(200, rec)

        def do_POST(self):
            stream = self._stream()
            if stream is None or not self._authed():
                return self._reply(403, {"error": "forbidden"})
            try:
                n = int(self.headers.get("Content-Length", "0"))
            except ValueError:
                n = -1
            if n < 0 or n > ANCHOR_MAX_BYTES:
                return self._reply(413, {"error": "oversize"})
            try:
                rec = json.loads(self.rfile.read(n).decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                return self._reply(400, {"error": "malformed"})
            if not _anchor_record_ok(rec, stream):
                return self._reply(400, {"error": "malformed"})
            try:
                return self._reply(200, store.advance(rec))
            except ExternalAnchorError as e:
                return self._reply(409, {"error": str(e)})

    class _BoundedAnchorServer(ThreadingHTTPServer):
        # R5: ThreadingHTTPServer spawns one thread per connection
        # with no cap; an over-limit connection is closed instead of
        # forking another thread.
        daemon_threads = True

        def __init__(self, *a, **kw):
            self._slots = threading.BoundedSemaphore(max_conns)
            ThreadingHTTPServer.__init__(self, *a, **kw)

        def process_request(self, request, client_address):
            if not self._slots.acquire(blocking=False):
                try:
                    request.close()
                except OSError:
                    pass
                return
            try:
                ThreadingHTTPServer.process_request(
                    self, request, client_address)
            except Exception:
                self._slots.release()
                raise

        def process_request_thread(self, request, client_address):
            try:
                ThreadingHTTPServer.process_request_thread(
                    self, request, client_address)
            finally:
                self._slots.release()

    srv = _BoundedAnchorServer((host, port), Handler)
    srv.max_conns = max_conns
    return srv


# ------------------------------------------------------- dual databases
class PublicDB:
    """Physically separate public database (SQLite), fixed level 2.

    The private HQ store remains the default database.  This class is
    the only public-read path and it opens *only* public.db, read-only;
    it has no reference to private entries.  Owner-side copy/revoke
    methods are local filesystem operations (used by ipin-tool menu 11)
    and are never exposed on the public HTTP/WS/MCP surface.

    A legacy ``public.json`` mark file is deliberately ignored: if the
    configured path ends in .json, the sibling ``public.db`` is used and
    the marks are not read.  Tampering with marks therefore grants
    nothing. Capability rows and the enabled flag are HMAC-signed
    with a key in ``<public.db>.caps.key`` (0600, outside the
    writable copy): writing public.db alone cannot insert a
    callable capability, flip the pool on, or widen rate/window
    (unsigned, tampered, level>=3, or out-of-range rows fail
    closed and are neither listed nor called). Legacy unsigned
    rows stay disabled until the owner re-marks them.
    """

    def __init__(self, path=None, private_path=None,
                 external_anchor=None, external_anchor_stream=None):
        # External (paired-rollback) anchor: constructor spec
        # wins; None = $IPIN_GW_EXTERNAL_ANCHOR; False = off
        # even if env set. Unconfigured keeps local-pair-only
        # behaviour and status says so (residual, not hidden).
        if external_anchor is None:
            external_anchor = os.environ.get(
                "IPIN_GW_EXTERNAL_ANCHOR") or None
        self._ext_anchor = make_external_anchor(external_anchor)
        self._ext_stream_cfg = (
            external_anchor_stream
            or os.environ.get("IPIN_GW_EXTERNAL_ANCHOR_STREAM")
            or None)
        if self._ext_stream_cfg and not _ANCHOR_STREAM_RE.fullmatch(
                self._ext_stream_cfg):
            raise ValueError("external anchor stream invalid")
        self.external_anchor_status = (
            "configured" if self._ext_anchor else "unconfigured")
        self._ext_cache = None  # (monotonic, stream, record)
        self.private_path = (os.path.abspath(private_path)
                             if private_path else None)
        self.legacy_marks_ignored = bool(path and path.endswith(".json"))
        if self.legacy_marks_ignored:
            path = os.path.join(os.path.dirname(os.path.abspath(path)),
                                "public.db")
        self.path = os.path.abspath(path) if path else None
        self.blocked_reason = None
        self._key_refusal = None
        self._status_cache = None  # (stat signature, status dict)
        self._verify_key_cache = None  # (stat signature, key bytes)
        # Rows scanned per public read while verifying signatures
        # (scale knob; 0 = scan all). A tampered/huge public.db
        # must not force unbounded HMAC work per anonymous read.
        self._scan_max = _env_int("IPIN_GW_PUBLIC_SCAN_MAX", 100000)
        # Denied shared-pool calls are counted in memory only
        # (bounded ring, lost on restart): an anonymous caller
        # must not be able to force a SQLite INSERT+prune per
        # denied call (write amplification / lock contention).
        # Executed calls and pool-switch records still persist:
        # executed rows are the rate budget, switch rows are the
        # replay guard.
        _ring = _env_int("IPIN_GW_DENY_RING_MAX", 200)
        self._deny_ring = collections.deque(
            maxlen=_ring if _ring > 0 else None)
        self._deny_total = 0
        # In-memory switch replay guard (digests): deleting log
        # rows from public.db cannot resurrect a switch_id in
        # this process. Bounded FIFO, configurable security cap.
        self._switch_mem = collections.deque()
        self._switch_mem_set = set()
        self._switch_mem_max = max(
            100, _env_int("IPIN_GW_SWITCH_MEM_MAX", 10000))
        if self.path and self.private_path:
            same = self.path == self.private_path
            if not same:
                try:
                    same = os.path.samefile(self.path, self.private_path)
                except OSError:
                    same = False
            if same:
                self.blocked_reason = "public.db must not be the private store"

    # -- capability-row signing (key outside the writable copy) -----
    @property
    def _key_path(self):
        # Default beside public.db; $IPIN_GW_CAPS_KEY moves the
        # key into a private directory so write access to the
        # public.db directory alone cannot replace key+db and
        # mint signed rows. Same-directory write by the same uid
        # remains inside the trust boundary either way.
        override = os.environ.get("IPIN_GW_CAPS_KEY")
        if override:
            return os.path.abspath(override)
        return self.path + ".caps.key" if self.path else None

    def _cap_key(self, create=False):
        """32-byte HMAC key beside public.db, or None.

        Read path never creates it (a missing key = no valid
        capability rows, fail closed). Owner-side writes create
        it O_EXCL 0600. Symlink / wrong size / unreadable = None.
        On POSIX the key must also be a regular file owned by
        this uid with no group/other permission bits: a key
        pre-planted by another local user (or left world/group
        readable) is refused instead of adopted, so its planter
        cannot mint signed rows with a key they know. An owner
        write likewise refuses to adopt a pre-existing key when
        public.db holds no state signed by that key yet -- an
        absent, empty, or schema-only public.db does not count
        (planted/orphan key; remove it to start fresh). A key
        this process creates itself is unaffected, and an
        explicitly configured $IPIN_GW_CAPS_KEY path is the
        operator's own provisioning.
        """
        path = self._key_path
        self._key_refusal = None
        if not path or os.path.islink(path):
            return None
        try:
            # O_NONBLOCK: a FIFO planted at the key path must
            # refuse at once, never hang the gateway waiting
            # for a writer (regular files ignore the flag).
            fd = os.open(path, os.O_RDONLY
                         | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0)
                         | getattr(os, "O_BINARY", 0))
        except FileNotFoundError:
            fd = None
        except OSError:
            return None
        if fd is not None:
            try:
                st = os.fstat(fd)
                if not stat.S_ISREG(st.st_mode) or (
                        os.name == "posix" and (
                        st.st_uid != os.geteuid()
                        or st.st_mode & 0o077)):
                    self._key_refusal = (
                        "caps key %s must be a regular file owned "
                        "by this user with mode 0600" % path)
                    return None
                with os.fdopen(fd, "rb") as f:
                    fd = None
                    key = f.read(33)
                if len(key) != 32:
                    return None
                if create and self.path \
                        and not os.environ.get("IPIN_GW_CAPS_KEY") \
                        and not self._db_has_signed_state(key):
                    # First owner write, but a same-directory key
                    # already exists and public.db (absent,
                    # empty, or schema-only -- all plantable)
                    # holds nothing signed by it: planted or
                    # orphaned. Refuse to adopt a key someone
                    # else may know; removing it starts fresh.
                    # (An explicitly configured key path is the
                    # operator's own provisioning, trusted.)
                    self._key_refusal = (
                        "pre-existing caps key %s with no signed "
                        "public.db state; refusing to adopt it "
                        "(remove it to start fresh)" % path)
                    return None
                return key
            except OSError:
                return None
            finally:
                if fd is not None:
                    os.close(fd)
        if not create:
            return None
        parent = os.path.dirname(path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        key = os.urandom(32)
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
        except FileExistsError:
            # Raced with another creator (or a planter): only
            # adopt when public.db already holds state signed
            # by that key, i.e. an established pool, not a
            # first-enable plant beside an empty/schema-only db.
            raced = self._cap_key(create=False)
            if raced is None or (self.path
                                 and not os.environ.get(
                                     "IPIN_GW_CAPS_KEY")
                                 and not self._db_has_signed_state(
                                     raced)):
                self._key_refusal = (
                    "pre-existing caps key %s with no signed "
                    "public.db state; refusing to adopt it "
                    "(remove it to start fresh)" % path)
                return None
            return raced
        except OSError:
            return None
        with os.fdopen(fd, "wb") as f:
            f.write(key)
        return key

    @staticmethod
    def _hmac_parts(key, parts):
        msg = json.dumps(parts, ensure_ascii=False,
                         separators=(",", ":")).encode("utf-8")
        return hmac.new(key, msg, hashlib.sha256).hexdigest()

    def _sign_parts(self, parts, create=False):
        key = self._cap_key(create=create)
        if key is None:
            return None
        return self._hmac_parts(key, parts)

    def _verify_key(self):
        """Read-path key, stat-cached: verifying many signed
        public rows must not re-read the key file per row. A
        replaced key file changes the stat signature."""
        path = self._key_path
        if not path:
            return None
        try:
            st = os.stat(path)
            sig = (path, st.st_ino, st.st_mtime_ns, st.st_ctime_ns,
                   st.st_size)
        except OSError:
            self._verify_key_cache = None
            return None
        if self._verify_key_cache \
                and self._verify_key_cache[0] == sig:
            return self._verify_key_cache[1]
        key = self._cap_key(create=False)
        self._verify_key_cache = (sig, key) if key else None
        return key

    def _verify_parts(self, parts, sig):
        if not isinstance(sig, str) or len(sig) != 64:
            return False
        key = self._verify_key()
        return key is not None and hmac.compare_digest(
            self._hmac_parts(key, parts), sig)

    def _db_has_signed_state(self, key):
        """True when public.db already holds anything signed by
        `key` (enabled flag, cap generation, a cap/entry/device
        row, or the signed-state tombstone). An absent, empty,
        or schema-only db -- all plantable beside a planted
        key -- is not established state."""
        if not self.path or self.blocked_reason \
                or os.path.islink(self.path) \
                or not os.path.isfile(self.path):
            return False
        try:
            uri = "file:%s?mode=ro" % quote(self.path)
            con = sqlite3.connect(uri, uri=True, timeout=2)
            con.row_factory = sqlite3.Row
        except sqlite3.Error:
            return False
        try:
            def cols(table):
                return {r[1] for r in con.execute(
                    "PRAGMA table_info(%s)" % table)}
            if "meta" in {r[0] for r in con.execute(
                    "SELECT name FROM sqlite_master "
                    "WHERE type='table'")}:
                meta = dict(con.execute(
                    "SELECT key,value FROM meta").fetchall())
                if meta.get("enabled") in ("0", "1") and \
                        isinstance(meta.get("enabled_sig"), str) \
                        and hmac.compare_digest(
                            self._hmac_parts(
                                key, ["IPIN-PUBLIC-ENABLED-1",
                                      meta["enabled"]]),
                            meta["enabled_sig"]):
                    return True
                gen = meta.get("cap_gen")
                if isinstance(gen, str) and gen.isdigit() \
                        and isinstance(meta.get("cap_gen_sig"), str) \
                        and hmac.compare_digest(
                            self._hmac_parts(
                                key, ["IPIN-PUBLIC-CAP-GEN-1",
                                      int(gen)]),
                            meta["cap_gen_sig"]):
                    return True
                if isinstance(meta.get("signed_state"), str) \
                        and hmac.compare_digest(
                            self._hmac_parts(
                                key, ["IPIN-PUBLIC-STATE-1"]),
                            meta["signed_state"]):
                    return True
            checks = (
                ("public_caps",
                 "SELECT target,capability,level,rate_limit,"
                 "window_sec,expires_at,added_at,sig "
                 "FROM public_caps WHERE length(sig)=64 LIMIT ?",
                 lambda r: self._cap_parts(
                     r["target"], r["capability"], r["level"],
                     r["rate_limit"], r["window_sec"],
                     r["expires_at"], r["added_at"])),
                ("entries",
                 "SELECT node_id,node_name,title,text,copied_at,"
                 "sig FROM entries WHERE length(sig)=64 LIMIT ?",
                 lambda r: self._entry_parts(
                     r["node_id"], r["node_name"], r["title"],
                     r["text"], r["copied_at"])),
                ("devices",
                 "SELECT id,name,caps,status,last_seen,copied_at,"
                 "sig FROM devices WHERE length(sig)=64 LIMIT ?",
                 lambda r: self._device_parts(
                     r["id"], r["name"], r["caps"], r["status"],
                     r["last_seen"], r["copied_at"])),
            )
            for table, sql, parts in checks:
                if "sig" not in cols(table):
                    continue
                for r in con.execute(sql, (self._scan_limit(),)):
                    if isinstance(r["sig"], str) \
                            and len(r["sig"]) == 64 \
                            and hmac.compare_digest(
                                self._hmac_parts(key, parts(r)),
                                r["sig"]):
                        return True
            return False
        except (sqlite3.Error, TypeError, ValueError):
            return False
        finally:
            con.close()

    # -- cap generation: any owner mark/unmark/enable/disable
    # bumps a signed counter in public.db. A public call
    # captures it before executing and must see the same value
    # after: revoke+re-add (even identical row, same second,
    # another process) changes it, so the in-flight result is
    # suppressed instead of delivered under the new marking.
    def _cap_generation(self, con):
        """Signed generation, 0 for a legacy db without one,
        None when present but tampered/unsigned (fail closed)."""
        try:
            meta = dict(con.execute(
                "SELECT key,value FROM meta WHERE key IN "
                "('cap_gen','cap_gen_sig')").fetchall())
        except sqlite3.Error:
            return None
        if "cap_gen" not in meta and "cap_gen_sig" not in meta:
            return 0
        gen = meta.get("cap_gen")
        if not isinstance(gen, str) or not gen.isdigit() \
                or len(gen) > 18:
            return None
        if not self._verify_parts(
                ["IPIN-PUBLIC-CAP-GEN-1", int(gen)],
                meta.get("cap_gen_sig", "")):
            return None
        return int(gen)

    def _bump_cap_generation(self, con, trusted=False):
        """Increment inside the caller's rw transaction.

        The new value is signed only when the key is trusted:
        the caller just signed with create=True (key newly
        created by us, or pre-existing with signed state), or
        the db already holds state signed by this key. Signing
        unconditionally would let a safe-direction disable
        under a planted key mint the signed state that later
        "adopts" that key. Untrusted: the value still
        increments with an empty signature -- reads fail
        closed until an owner enable/add re-signs it."""
        try:
            row = con.execute(
                "SELECT value FROM meta WHERE key='cap_gen'"
            ).fetchone()
            cur = int(row[0]) if row and str(row[0]).isdigit() \
                else 0
        except (sqlite3.Error, TypeError, ValueError):
            cur = 0
        gen = cur + 1
        if not trusted:
            trusted = self._had_signed_state()
        sig = (self._sign_parts(["IPIN-PUBLIC-CAP-GEN-1", gen])
               if trusted else None) or ""
        for k, v in (("cap_gen", str(gen)), ("cap_gen_sig", sig)):
            con.execute(
                "INSERT INTO meta(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (k, v))
        return gen

    def _touch_signed_state(self, con, had_signed):
        """Leave a signed tombstone so removing the last copied
        row does not make the established key look orphaned.
        Only when state was already signed by this key: never
        let a planted key sign its own adoption ticket."""
        if not had_signed:
            return
        sig = self._sign_parts(["IPIN-PUBLIC-STATE-1"])
        if sig:
            con.execute(
                "INSERT INTO meta(key,value) VALUES('signed_state',?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (sig,))

    def _had_signed_state(self):
        key = self._verify_key()
        return bool(key) and self._db_has_signed_state(key)

    # -- rollback anchor (R4 C-1): public.db alone is a whole
    # file an attacker with directory write can snapshot and
    # restore, resurrecting revoked caps/entries, a disabled
    # pool, spent switch_ids and rate budget -- every row is
    # validly signed, so row signatures cannot see it. Every
    # completed owner mutation therefore advances a monotonic
    # sequence signed inside public.db (meta anchor_seq) AND
    # in an external anchor file (<public.db>.anchor, or
    # $IPIN_GW_PUBLIC_ANCHOR -- move it with $IPIN_GW_CAPS_KEY
    # into a private directory for the same reason), written
    # atomically after the DB commit and before the mutation
    # returns success. Reads fail closed when the anchor is
    # missing/corrupt beside signed state, when public.db is
    # missing beside an anchor, or when the DB sequence is
    # behind the anchor (rolled back). DB sequence ahead of
    # the anchor is the crash window between commit and anchor
    # write: accepted and healed by the next mutation, since
    # the DB itself is the newer state. Rolling back DB and
    # anchor together stays inside the same-directory trust
    # boundary (like replacing key+db) UNLESS an external
    # anchor is configured (see _external_anchor_reason:
    # paired rollback then fails closed). Safe-direction owner
    # ops (disable/remove) still run while blocked but never
    # advance the anchor over a rolled-back DB; dangerous ops
    # (enable/add/copy) refuse until the owner resets by
    # removing public.db, its .anchor and .caps.key and re-marking.
    # A pre-anchor legacy DB with signed state has no anchor
    # and fails closed the same way (single-delete and legacy
    # are indistinguishable); unsigned/schema-only DBs may
    # still be established by the first owner write.
    @property
    def _anchor_path(self):
        override = os.environ.get("IPIN_GW_PUBLIC_ANCHOR")
        if override:
            return os.path.abspath(override)
        return self.path + ".anchor" if self.path else None

    def _read_anchor(self):
        """(state, seq): state absent|ok|corrupt. FIFO, symlink,
        wrong owner/mode, oversized, malformed or bad-signature
        anchors are corrupt (fail closed), never a hang."""
        path = self._anchor_path
        if not path or os.path.islink(path):
            return ("corrupt", None) if path else ("absent", None)
        try:
            fd = os.open(path, os.O_RDONLY
                         | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_NONBLOCK", 0)
                         | getattr(os, "O_BINARY", 0))
        except FileNotFoundError:
            return ("absent", None)
        except OSError:
            return ("corrupt", None)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_size > 512 \
                    or (os.name == "posix" and (
                        st.st_uid != os.geteuid()
                        or st.st_mode & 0o077)):
                return ("corrupt", None)
            with os.fdopen(fd, "rb") as f:
                fd = None
                raw = f.read(513)
        except OSError:
            return ("corrupt", None)
        finally:
            if fd is not None:
                os.close(fd)
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return ("corrupt", None)
        if not isinstance(data, dict) \
                or set(data) != {"v", "seq", "sig"} \
                or data.get("v") != 1 \
                or type(data.get("v")) is not int \
                or type(data.get("seq")) is not int \
                or not 1 <= data["seq"] <= (1 << 62):
            return ("corrupt", None)
        if not self._verify_parts(
                ["IPIN-PUBLIC-ANCHOR-1", data["seq"]],
                data.get("sig", "")):
            return ("corrupt", None)
        return ("ok", data["seq"])

    @staticmethod
    def _meta_map(con):
        return dict(con.execute(
            "SELECT key,value FROM meta").fetchall())

    def _seq_from_meta(self, meta):
        """(absent|ok|corrupt, seq) for the signed DB sequence."""
        if "anchor_seq" not in meta and "anchor_seq_sig" not in meta:
            return ("absent", None)
        raw = meta.get("anchor_seq")
        if not isinstance(raw, str) or not raw.isdigit() \
                or len(raw) > 18 or int(raw) < 1:
            return ("corrupt", None)
        if not self._verify_parts(
                ["IPIN-PUBLIC-SEQ-1", int(raw)],
                meta.get("anchor_seq_sig", "")):
            return ("corrupt", None)
        return ("ok", int(raw))

    def _signed_meta_marker(self, meta):
        enabled = meta.get("enabled")
        if enabled in ("0", "1") and self._verify_parts(
                ["IPIN-PUBLIC-ENABLED-1", enabled],
                meta.get("enabled_sig", "")):
            return True
        gen = meta.get("cap_gen")
        if isinstance(gen, str) and gen.isdigit() \
                and len(gen) <= 18 and self._verify_parts(
                    ["IPIN-PUBLIC-CAP-GEN-1", int(gen)],
                    meta.get("cap_gen_sig", "")):
            return True
        return self._verify_parts(["IPIN-PUBLIC-STATE-1"],
                                  meta.get("signed_state", ""))

    def _has_signed_state_cached(self):
        sig = self._stat_sig() if self.path else None
        if sig is not None and getattr(
                self, "_signed_state_cache", None) \
                and self._signed_state_cache[0] == sig:
            return self._signed_state_cache[1]
        key = self._verify_key()
        result = bool(key) and self._db_has_signed_state(key)
        if sig is not None:
            self._signed_state_cache = (sig, result)
        return result

    @staticmethod
    def _anchor_reason_text(detail):
        return ("public.db rollback anchor mismatch: %s; pool "
                "fail-closed (owner reset: remove public.db, its .anchor "
                "and .caps.key files, then re-enable and re-mark)"
                % detail)

    def _anchor_reason(self, meta):
        """Block reason or None. meta=None means DB absent."""
        astate, aseq = self._read_anchor()
        if astate == "corrupt":
            return self._anchor_reason_text(
                "anchor file corrupt or unverifiable")
        if meta is None:
            if astate == "ok":
                return self._anchor_reason_text(
                    "public.db missing beside its anchor")
            return None
        seq_state, dseq = self._seq_from_meta(meta)
        if seq_state == "corrupt":
            return self._anchor_reason_text(
                "signed sequence in public.db corrupt")
        if astate == "absent":
            if seq_state == "ok" \
                    or self._signed_meta_marker(meta) \
                    or self._has_signed_state_cached():
                return self._anchor_reason_text(
                    "anchor file missing beside signed state")
            return None  # unsigned/fresh: first write establishes
        if seq_state == "absent":
            return self._anchor_reason_text(
                "public.db has no signed sequence beside its "
                "anchor (rolled back or replaced)")
        if dseq < aseq:
            return self._anchor_reason_text(
                "public.db sequence %d behind anchor %d "
                "(rolled back)" % (dseq, aseq))
        return None  # equal, or DB ahead = crash window, heal

    # -- external anchor (paired rollback) ----------------------
    def _ext_stream(self):
        if self._ext_stream_cfg:
            return self._ext_stream_cfg
        key = self._verify_key()
        if key:
            return "public-" + hashlib.sha256(key).hexdigest()[:24]
        return None

    def _ext_digest(self, seq, seq_sig):
        return hashlib.sha256(
            ("IPIN-PUBLIC-EXT-1\0%d\0%s" % (seq, seq_sig))
            .encode()).hexdigest()

    def _ext_read(self, stream):
        ttl = _env_int("IPIN_ANCHOR_CACHE_S", 0)
        now = time.monotonic()
        if ttl > 0 and self._ext_cache \
                and self._ext_cache[1] == stream \
                and now - self._ext_cache[0] < ttl:
            return self._ext_cache[2]
        rec = self._ext_anchor.read(stream)
        self._ext_cache = (now, stream, rec)
        return rec

    def _external_anchor_reason(self, meta):
        """Block reason from the external anchor, or None.
        meta=None means public.db absent. Local-pair checks
        already passed. Configured-but-unreachable/corrupt/
        missing-beside-signed-state all fail closed; local seq
        ahead of external is the crash/reported-failed window
        (accepted, healed by the next mutation, status marks
        pending) because that mutation was never reported
        successful. One-time adoption of a pre-existing signed
        DB needs $IPIN_GW_EXTERNAL_ANCHOR_ADOPT=1 for the run
        that first advances the external record."""
        if not self._ext_anchor:
            return None
        dseq = None
        if meta is not None:
            state, dseq = self._seq_from_meta(meta)
            if state != "ok":
                dseq = None
        stream = self._ext_stream()
        if stream is None:
            if dseq is not None:
                self.external_anchor_status = "blocked"
                return self._anchor_reason_text(
                    "external anchor configured but stream "
                    "unknown (set IPIN_GW_EXTERNAL_ANCHOR_STREAM)")
            return None  # fresh establishment creates key+record
        try:
            rec = self._ext_read(stream)
        except ExternalAnchorError as e:
            self.external_anchor_status = "blocked"
            return self._anchor_reason_text(
                "external anchor unreachable (%s); fail-closed" % e)
        if rec is None:
            if dseq is not None and not _env_flag(
                    "IPIN_GW_EXTERNAL_ANCHOR_ADOPT"):
                self.external_anchor_status = "blocked"
                return self._anchor_reason_text(
                    "external anchor record missing beside "
                    "signed public.db seq %d (paired rollback/"
                    "delete, anchor reset, or unadopted "
                    "migration; set IPIN_GW_EXTERNAL_ANCHOR_"
                    "ADOPT=1 once to adopt)" % dseq)
            self.external_anchor_status = (
                "adopting" if dseq is not None else "configured")
            return None
        key = self._verify_key()
        if key is None or not hmac.compare_digest(
                self._hmac_parts(key, [
                    "IPIN-PUBLIC-EXT-ANCHOR-1", stream,
                    rec["seq"], rec["digest"]]), rec["sig"]):
            self.external_anchor_status = "blocked"
            return self._anchor_reason_text(
                "external anchor record signature invalid")
        if dseq is None or rec["seq"] > dseq:
            self.external_anchor_status = "blocked"
            return self._anchor_reason_text(
                "public.db sequence %s behind external anchor "
                "%d (paired rollback of public.db+anchor)"
                % (dseq, rec["seq"]))
        if rec["seq"] == dseq and meta is not None \
                and rec["digest"] != self._ext_digest(
                    dseq, meta.get("anchor_seq_sig", "")):
            self.external_anchor_status = "blocked"
            return self._anchor_reason_text(
                "external anchor digest mismatch at seq %d "
                "(same-seq rewrite)" % dseq)
        self.external_anchor_status = (
            "pending" if rec["seq"] < dseq else "ok")
        return None

    def _advance_external_anchor(self, seq, key, public=False):
        """Advance the external record; raise on any failure
        so the mutation is never reported successful without
        it. No-op when unconfigured. public=True (a public call /
        pool switch) caps the anchor wait so a slow anchor can
        not stall the caller indefinitely."""
        if not self._ext_anchor:
            return
        stream = self._ext_stream_cfg or (
            "public-" + hashlib.sha256(key).hexdigest()[:24])
        seq_sig = self._hmac_parts(
            key, ["IPIN-PUBLIC-SEQ-1", seq])
        digest = self._ext_digest(seq, seq_sig)
        rec = {"v": 1, "stream": stream, "seq": seq,
               "digest": digest,
               "sig": self._hmac_parts(key, [
                   "IPIN-PUBLIC-EXT-ANCHOR-1", stream, seq,
                   digest])}
        # R5: verify the reply record the anchor returns. The HTTP
        # anchor's response was taken on trust before: a hijacked /
        # broken service could answer with any record. A record other
        # than the one we sent must carry a valid HMAC (we are the
        # only signer), and must not be behind the seq we sent.
        ext = self._ext_anchor
        old_to = getattr(ext, "timeout", None)
        capped = False
        if public and isinstance(old_to, (int, float)) and \
                float(old_to) > ANCHOR_PUBLIC_TIMEOUT_S:
            try:
                ext.timeout = ANCHOR_PUBLIC_TIMEOUT_S
                capped = True
            except Exception:
                capped = False
        try:
            got = ext.advance(rec)
        finally:
            if capped:
                try:
                    ext.timeout = old_to
                except Exception:
                    pass
        if isinstance(got, dict) and got != rec:
            gseq, gdig = got.get("seq"), got.get("digest")
            if type(gseq) is not int or gseq < 1 \
                    or not isinstance(gdig, str):
                raise ExternalAnchorError(
                    "external anchor reply malformed")
            want = self._hmac_parts(key, [
                "IPIN-PUBLIC-EXT-ANCHOR-1", stream, gseq, gdig])
            if not hmac.compare_digest(str(got.get("sig", "")), want):
                raise ExternalAnchorError(
                    "external anchor reply signature invalid")
            if gseq < seq:
                raise ExternalAnchorError(
                    "external anchor did not record seq %d" % seq)
        self._ext_cache = (time.monotonic(), stream, rec)
        self.external_anchor_status = "ok"

    def anchor_block_reason(self):
        """Standalone block reason (opens public.db read-only
        itself), or None when fresh/consistent/healable.
        Local pair first, then the external anchor (paired
        rollback) when configured."""
        if not self.path or self.blocked_reason \
                or os.path.islink(self.path):
            return None
        if not os.path.isfile(self.path):
            if os.path.lexists(self.path):
                return None  # symlink/other: existing paths refuse
            return self._anchor_reason(None) \
                or self._external_anchor_reason(None)
        try:
            uri = "file:%s?mode=ro" % quote(self.path)
            con = sqlite3.connect(uri, uri=True, timeout=2)
            try:
                meta = self._meta_map(con)
            finally:
                con.close()
        except sqlite3.Error:
            # Unreadable DB beside an anchor is a rollback/
            # replacement shape; without an anchor the existing
            # unreadable-DB paths already fail closed.
            if self._read_anchor()[0] != "absent":
                return self._anchor_reason_text(
                    "public.db unreadable beside its anchor")
            return None
        return self._anchor_reason(meta) \
            or self._external_anchor_reason(meta)

    def _anchor_guard(self, dangerous):
        reason = self.anchor_block_reason()
        if reason and dangerous:
            raise PermissionError(reason)
        return reason

    def _advance_anchor(self, con, trusted):
        """Bump the signed sequence inside the caller's rw
        transaction; returns (seq, key) to write to the anchor
        file after commit, or None. trusted=None means: only
        when the DB already carries a signed meta marker (so a
        planted key never signs its own adoption ticket, same
        rule as _touch_signed_state)."""
        try:
            meta = self._meta_map(con)
        except sqlite3.Error:
            return None
        if trusted is None:
            trusted = self._signed_meta_marker(meta)
        if not trusted:
            return None
        key = self._verify_key()
        if key is None:
            return None
        seq_state, dseq = self._seq_from_meta(meta)
        _astate, aseq = self._read_anchor()
        seq = max(dseq or 0, aseq or 0) + 1
        sig = self._hmac_parts(key, ["IPIN-PUBLIC-SEQ-1", seq])
        for k, v in (("anchor_seq", str(seq)),
                     ("anchor_seq_sig", sig)):
            con.execute(
                "INSERT INTO meta(key,value) VALUES(?,?) "
                "ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (k, v))
        return (seq, key)

    def _write_anchor(self, pending, public=False):
        """Advance external anchor (raises on failure: no fake
        success), then atomically replace the local anchor
        file (tmp+fsync+rename+dir fsync, 0600). Local-file
        failure leaves DB seq ahead of the local anchor, which
        the next mutation heals; that part never raises."""
        if not pending:
            return False
        seq, key = pending
        # External anchor first: failure raises, so the
        # mutation is never reported successful unanchored.
        self._advance_external_anchor(seq, key, public=public)
        path = self._anchor_path
        if not path:
            return False
        data = json.dumps(
            {"v": 1, "seq": seq,
             "sig": self._hmac_parts(
                 key, ["IPIN-PUBLIC-ANCHOR-1", seq])},
            separators=(",", ":"), sort_keys=True).encode()
        parent = os.path.dirname(path)
        tmp = "%s.tmp-%d-%s" % (path, os.getpid(),
                                secrets.token_hex(6))
        lock_fd = None
        try:
            if parent:
                os.makedirs(parent, exist_ok=True)
            # Serialize anchor writers across processes and
            # never regress: two mutations committing seq 10
            # and 11 must not let the seq-10 writer replace
            # the anchor after the seq-11 writer (that would
            # reopen a one-step rollback window).
            try:
                lock_fd = _acquire_lock_fd(path + ".lock")
            except ExternalAnchorError:
                raise
            astate, aseq = self._read_anchor()
            if astate == "ok" and aseq >= seq:
                return True
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(data)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp, path)
            try:
                os.chmod(path, 0o600)
            except OSError:
                pass
            if os.name == "posix" and parent:
                dfd = os.open(parent, os.O_RDONLY)
                try:
                    os.fsync(dfd)
                finally:
                    os.close(dfd)
            self._status_cache = None
            return True
        except ExternalAnchorError:
            raise  # R5: an unobtainable anchor lock is never silent
        except OSError:
            try:
                os.unlink(tmp)
            except OSError:
                pass
            return False
        finally:
            _release_lock_fd(lock_fd)


    @staticmethod
    def _cap_parts(target, capability, level, rate_limit,
                   window_sec, expires_at, added_at):
        return ["IPIN-PUBLIC-CAP-1", target, capability, level,
                rate_limit, window_sec, expires_at, added_at]

    @staticmethod
    def _entry_parts(node_id, node_name, title, text, copied_at):
        return ["IPIN-PUBLIC-ENTRY-1", node_id, node_name, title,
                text, copied_at]

    @staticmethod
    def _device_parts(dev_id, name, caps, status, last_seen,
                      copied_at):
        return ["IPIN-PUBLIC-DEVICE-1", dev_id, name, caps,
                status, last_seen, copied_at]

    def _valid_entry_row(self, row):
        """Signed owner-copied entry row or None. Writing
        public.db alone cannot inject/alter a served entry:
        unsigned legacy rows and tampered rows fail closed
        until the owner re-copies them."""
        try:
            node_id, node_name = row["node_id"], row["node_name"]
            title, text = row["title"], row["text"]
            copied, sig = row["copied_at"], row["sig"]
        except (KeyError, IndexError, TypeError):
            return None
        if not all(isinstance(v, str)
                   for v in (node_id, node_name, title, text)):
            return None
        if type(copied) is not int or copied < 0:
            return None
        try:
            _check_entry_fields(node_id, title, text)
        except ValueError:
            return None
        if len(node_name.encode("utf-8")) > 63 or any(
                c in node_name for c in "\t\n\r\0"):
            return None
        if not self._verify_parts(
                self._entry_parts(node_id, node_name, title, text,
                                  copied), sig):
            return None
        return {"node_id": node_id, "node_name": node_name,
                "title": title, "text": text, "copied_at": copied}

    def _valid_device_row(self, row):
        """Signed owner-copied device row or None (same
        fail-closed rule as entries; a tampered device row
        also cannot widen cap target aliases)."""
        try:
            dev_id, name = row["id"], row["name"]
            caps, status = row["caps"], row["status"]
            seen, copied, sig = (row["last_seen"],
                                 row["copied_at"], row["sig"])
        except (KeyError, IndexError, TypeError):
            return None
        if not all(isinstance(v, str)
                   for v in (dev_id, name, caps, status)):
            return None
        if not dev_id or len(dev_id.encode("utf-8")) > 128 \
                or len(name.encode("utf-8")) > 63 \
                or len(caps.encode("utf-8")) > 1024 \
                or len(status.encode("utf-8")) > 128 \
                or any(c in dev_id + name + caps + status
                       for c in "\t\n\r\0"):
            return None
        if type(seen) is not int or seen < 0 \
                or type(copied) is not int or copied < 0:
            return None
        if not self._verify_parts(
                self._device_parts(dev_id, name, caps, status,
                                   seen, copied), sig):
            return None
        return {"id": dev_id, "name": name, "caps": caps,
                "status": status, "last_seen": seen,
                "copied_at": copied}

    def _scan_limit(self):
        return self._scan_max if self._scan_max > 0 else -1

    def _signed_entries(self, con, where="", args=()):
        """(valid rows in title/node order, truncated flag)."""
        cols = {r[1] for r in con.execute(
            "PRAGMA table_info(entries)")}
        if "sig" not in cols:
            return [], False  # legacy unsigned copies: not served
        rows = con.execute(
            "SELECT node_id,node_name,title,text,copied_at,sig "
            "FROM entries " + where
            + " ORDER BY title,node_id LIMIT ?",
            tuple(args) + (self._scan_limit(),)).fetchall()
        valid = [v for v in (self._valid_entry_row(dict(r))
                             for r in rows) if v]
        truncated = bool(self._scan_max > 0
                         and len(rows) >= self._scan_max)
        return valid, truncated

    def _signed_devices(self, con):
        cols = {r[1] for r in con.execute(
            "PRAGMA table_info(devices)")}
        if "sig" not in cols:
            return [], False
        rows = con.execute(
            "SELECT id,name,caps,status,last_seen,copied_at,sig "
            "FROM devices ORDER BY name,id LIMIT ?",
            (self._scan_limit(),)).fetchall()
        valid = [v for v in (self._valid_device_row(dict(r))
                             for r in rows) if v]
        truncated = bool(self._scan_max > 0
                         and len(rows) >= self._scan_max)
        return valid, truncated

    def _valid_cap_row(self, row):
        """Normalized signed level<=2 cap row, or None.

        Every field is type/range checked fail-closed (negative
        window/rate, level>=3, never-pool, unknown capability,
        far-future expiry, l3_enabled=1, bad signature all
        disable the row). CAP_FLOORS is defined below this
        class; resolved at call time."""
        try:
            target, capability = row["target"], row["capability"]
            level, rate = row["level"], row["rate_limit"]
            window, expires = row["window_sec"], row["expires_at"]
            added, l3 = row["added_at"], row["l3_enabled"]
            sig = row["sig"]
        except (KeyError, IndexError, TypeError):
            return None
        if not isinstance(target, str) or not target.strip() \
                or len(target) > 128 \
                or any(c in target for c in "\t\n\r\0"):
            return None
        if capability not in CAP_FLOORS \
                or capability in self.NEVER_POOL \
                or capability.startswith(("data.", "perm")):
            return None
        floor = CAP_FLOORS[capability]
        if floor >= 3:
            return None  # level-3 is never public, no override
        if any(type(v) is not int for v in
               (level, rate, window, expires, added, l3)):
            return None
        rate_hi = _env_int("IPIN_GW_MAX_POOL_RATE", 10000)
        if not floor <= level <= 2:
            return None
        if rate < 1 or (rate_hi > 0 and rate > rate_hi):
            return None
        if not 1 <= window <= 86400:
            return None
        now = int(time.time())
        if not 0 <= added <= now + 300:
            return None
        if expires and not added < expires <= added + 31536000:
            return None
        if l3 != 0:
            return None
        if not self._verify_parts(
                self._cap_parts(target, capability, level, rate,
                                window, expires, added), sig):
            return None
        return {"target": target, "capability": capability,
                "level": level, "rate_limit": rate,
                "window_sec": window, "expires_at": expires,
                "added_at": added, "l3_enabled": False}

    def _valid_cap_rows(self, con):
        """(valid rows, truncated). Scan-bounded like entries/
        devices: a tampered/huge public_caps table must not
        force unbounded HMAC work per anonymous read; rows past
        the bound are simply not served (fail closed)."""
        try:
            cols = {r[1] for r in con.execute(
                "PRAGMA table_info(public_caps)")}
            if not cols:
                return [], False
            sig_col = "sig" if "sig" in cols else "'' AS sig"
            l3_col = ("l3_enabled" if "l3_enabled" in cols
                      else "0 AS l3_enabled")
            rows = con.execute(
                "SELECT target,capability,level,added_at,"
                "rate_limit,window_sec,expires_at,%s,%s "
                "FROM public_caps ORDER BY target,capability "
                "LIMIT ?" % (l3_col, sig_col),
                (self._scan_limit(),)).fetchall()
        except sqlite3.Error:
            return [], False
        truncated = bool(self._scan_max > 0
                         and len(rows) >= self._scan_max)
        gen = self._cap_generation(con)
        if gen is None:
            return [], truncated  # tampered generation: fail closed
        now = time.time()
        out = []
        for r in rows:
            valid = self._valid_cap_row(dict(r))
            if valid and (not valid["expires_at"]
                          or now < valid["expires_at"]):
                valid["_gen"] = gen
                out.append(valid)
        return out, truncated

    def _remember_switch(self, digest):
        if digest in self._switch_mem_set:
            return
        self._switch_mem.append(digest)
        self._switch_mem_set.add(digest)
        while len(self._switch_mem) > self._switch_mem_max:
            self._switch_mem_set.discard(self._switch_mem.popleft())

    # -- read side (gateway public surface; SQLite mode=ro) -------------
    def _connect_ro(self):
        if not self.path or self.blocked_reason or not os.path.isfile(self.path):
            return None
        if os.path.islink(self.path):
            # A symlink could be swapped to point at another database;
            # fail closed instead of following it on the public path.
            return None
        try:
            uri = "file:%s?mode=ro" % quote(self.path)
            con = sqlite3.connect(uri, uri=True, timeout=2)
            con.row_factory = sqlite3.Row
            # Validate this is an IPIN public DB, not some other file.
            rows = con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            names = {r[0] for r in rows}
            if not {"meta", "entries", "devices"}.issubset(names):
                con.close()
                return None
            # Rollback anchor: a restored snapshot, a deleted/
            # corrupt anchor, or a deleted DB beside its anchor
            # reads as no public DB at all (fail closed). The
            # external (paired-rollback) anchor is checked on
            # the read path too: mutations already refused to
            # fake-succeed without it, but a paired rollback
            # restored after the fact must not revive revoked
            # rows through search/entry/devices/caps either.
            meta = self._meta_map(con)
            if self._anchor_reason(meta) is not None \
                    or self._external_anchor_reason(meta) is not None:
                con.close()
                return None
            return con
        except sqlite3.Error:
            return None

    def _enabled(self, con):
        """Pool on only with a valid owner-side signature.

        Flipping meta.enabled in a tampered public.db (or a
        legacy unsigned DB) reads as off, fail closed."""
        try:
            rows = dict(con.execute(
                "SELECT key,value FROM meta WHERE key IN "
                "('enabled','enabled_sig')").fetchall())
        except sqlite3.Error:
            return False
        if rows.get("enabled") != "1":
            return False
        return self._verify_parts(
            ["IPIN-PUBLIC-ENABLED-1", "1"],
            rows.get("enabled_sig", ""))

    def _stat_sig(self):
        try:
            st = os.stat(self.path)
            sig = (st.st_ino, st.st_mtime_ns, st.st_ctime_ns,
                   st.st_size)
        except (OSError, TypeError):
            return None
        try:
            kst = os.stat(self._key_path)
            sig += (kst.st_ino, kst.st_mtime_ns, kst.st_ctime_ns,
                    kst.st_size)
        except (OSError, TypeError):
            sig += (None,)
        try:
            ast = os.stat(self._anchor_path)
            sig += (ast.st_ino, ast.st_mtime_ns, ast.st_ctime_ns,
                    ast.st_size)
        except (OSError, TypeError):
            sig += (None,)
        # External anchor file tamper/delete must also bust the
        # status cache (HTTP anchors have no local stat; their
        # read path rechecks on every _connect_ro).
        ext_path = getattr(self._ext_anchor, "path", None)
        if ext_path:
            try:
                est = os.stat(ext_path)
                sig += (est.st_ino, est.st_mtime_ns,
                        est.st_ctime_ns, est.st_size)
            except (OSError, TypeError):
                sig += (None,)
        return sig

    def status(self):
        # /health embeds this; opening SQLite + 3 COUNTs per health
        # check was the health hot path. Cache keyed on file stat:
        # any owner copy/revoke/enable rewrites the file and the
        # signature changes, so counts never go stale.
        sig = self._stat_sig() if self.path else None
        # R5: an HTTP external anchor has no local stat, so the
        # cached status kept reporting the old external_anchor
        # state (e.g. "ok") after the anchor went down or came
        # back. Never cache while a stat-less anchor is configured.
        if self._ext_anchor is not None and \
                getattr(self._ext_anchor, "path", None) is None:
            sig = None
        if sig is not None and self._status_cache \
                and self._status_cache[0] == sig:
            result = dict(self._status_cache[1])
        else:
            result = self._status_uncached()
            if sig is not None:
                self._status_cache = (sig, dict(result))
        # deny counters live in memory; never serve them stale
        result["pool_deny_total"] = self._deny_total
        result["pool_deny_ring"] = len(self._deny_ring)
        return result

    def _status_uncached(self):
        base = {"enabled": False, "entries": 0, "devices": 0,
                "marked_titles": 0, "marked_public": 0,
                "public_on": False, "caps_shared": False,
                "caps_count": 0,
                "level": 2, "token_required": False,
                "database": "public.db (separate copy)",
                "private_access": False,
                "legacy_marks_ignored": self.legacy_marks_ignored,
                "external_anchor": self.external_anchor_status}
        if self.blocked_reason:
            base["blocked"] = self.blocked_reason
            return base
        con = self._connect_ro()
        if con is None:
            reason = self.anchor_block_reason()
            if reason:
                base["blocked"] = reason
            return base
        try:
            base["enabled"] = self._enabled(con)
            # Counts are of signed (actually served) rows only:
            # tampered/unsigned rows inserted into public.db
            # must not inflate the reported public surface.
            entries, e_trunc = self._signed_entries(con)
            devices, d_trunc = self._signed_devices(con)
            base["entries"] = len(entries)
            base["devices"] = len(devices)
            base["marked_titles"] = len(
                {e["title"] for e in entries})
            base["marked_public"] = base["marked_titles"]
            if e_trunc or d_trunc:
                base["scan_truncated"] = True
            base["public_on"] = base["enabled"]
            # Truthful: shared means *valid signed level<=2*
            # capability rows exist and the pool is enabled.
            # Tampered/legacy/level-3 rows count as nothing.
            cap_rows, c_trunc = self._valid_cap_rows(con)
            if c_trunc:
                base["scan_truncated"] = True
            base["caps_count"] = len(cap_rows)
            base["caps_shared"] = bool(
                base["enabled"] and base["caps_count"] > 0)
            return base
        except sqlite3.Error:
            return base
        finally:
            con.close()

    def devices(self):
        con = self._connect_ro()
        if con is None or not self._enabled(con):
            if con: con.close()
            return {"devices": [], "count": 0, "public": True, "level": 2}
        try:
            now = int(time.time())
            signed, truncated = self._signed_devices(con)
            devs = [{"name": r["name"], "id": r["id"], "caps": r["caps"],
                     "status": r["status"],
                     "online": now - r["last_seen"] <= ONLINE_WINDOW}
                    for r in signed]
            out = {"devices": devs, "count": len(devs),
                   "public": True, "level": 2}
            if truncated:
                out["scan_truncated"] = True
            return out
        except sqlite3.Error:
            return {"devices": [], "count": 0, "public": True, "level": 2}
        finally:
            con.close()

    def search(self, query, limit=50):
        # SQL-side substring filter + LIMIT: fetching every row and
        # lower()-scanning in Python, then returning unbounded hits
        # (1538 hits / ~450KB JSON for a common word at 2200
        # entries), was the public-search bottleneck. Case folding
        # is SQLite lower() = ASCII; CJK unaffected.
        if query is not None and not isinstance(query, str):
            raise ValueError("query must be a string")
        if type(limit) is not int:
            raise ValueError("limit must be an integer")
        limit = max(1, limit)
        if MAX_SEARCH_LIMIT > 0:
            limit = min(limit, MAX_SEARCH_LIMIT)
        con = self._connect_ro()
        empty = {"query": query or "", "hits": [], "count": 0,
                 "total": 0, "limit": limit,
                 "public": True, "level": 2}
        if con is None or not self._enabled(con):
            if con: con.close()
            return empty
        try:
            q = (query or "").strip().lower()
            if q:
                where = ("WHERE instr(lower(title),?)>0 "
                         "OR instr(lower(text),?)>0 "
                         "OR instr(lower(node_name),?)>0")
                args = (q, q, q)
            else:
                where, args = "", ()
            # Only signed rows are hits/total: a tampered row
            # matching the query is neither served nor counted.
            signed, truncated = self._signed_entries(
                con, where, args)
            hits = [{"node_id": r["node_id"],
                     "node_name": r["node_name"],
                     "title": r["title"], "text": r["text"],
                     "public": True} for r in signed[:limit]]
            out = {"query": query or "", "hits": hits,
                   "count": len(hits), "total": len(signed),
                   "limit": limit, "public": True, "level": 2}
            if truncated:
                out["scan_truncated"] = True
                out["total_is_lower_bound"] = True
            return out
        except sqlite3.Error:
            return empty
        finally:
            con.close()

    def entry(self, title, node_id=""):
        if not isinstance(title, str) \
                or not isinstance(node_id or "", str):
            raise ValueError("title/node_id must be strings")
        con = self._connect_ro()
        if con is not None and self._enabled(con):
            try:
                where = "WHERE title=?"
                args = [title]
                if node_id:
                    where += " AND node_id=?"
                    args.append(node_id)
                signed, _trunc = self._signed_entries(
                    con, where, args)
                if signed:
                    row = signed[0]
                    return {"title": row["title"],
                            "text": row["text"],
                            "node_id": row["node_id"],
                            "public": True, "level": 2}
            except sqlite3.Error:
                pass
            finally:
                con.close()
        elif con is not None:
            con.close()
        raise PermissionError(
            "not marked public (owner has not marked it public)")

    # -- owner side (local copy/revoke; never a public route) ----------
    def _connect_rw(self):
        if not self.path:
            raise ValueError("public database path is not configured")
        if self.blocked_reason:
            raise PermissionError(self.blocked_reason)
        if os.path.islink(self.path):
            raise PermissionError("refusing to write public.db through a symlink")
        parent = os.path.dirname(self.path)
        if parent:
            os.makedirs(parent, exist_ok=True)
        if not os.path.exists(self.path):
            # create 0600 from the start (no umask window)
            fd = os.open(self.path,
                         os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            os.close(fd)
        con = sqlite3.connect(self.path, timeout=5)
        con.row_factory = sqlite3.Row
        con.executescript(
            "CREATE TABLE IF NOT EXISTS meta("
            " key TEXT PRIMARY KEY, value TEXT NOT NULL);"
            "CREATE TABLE IF NOT EXISTS entries("
            " node_id TEXT NOT NULL, node_name TEXT NOT NULL DEFAULT '',"
            " title TEXT NOT NULL, text TEXT NOT NULL,"
            " copied_at INTEGER NOT NULL DEFAULT 0,"
            " sig TEXT NOT NULL DEFAULT '',"
            " PRIMARY KEY(node_id,title,text));"
            "CREATE TABLE IF NOT EXISTS devices("
            " id TEXT PRIMARY KEY, name TEXT NOT NULL DEFAULT '',"
            " caps TEXT NOT NULL DEFAULT '',"
            " status TEXT NOT NULL DEFAULT '',"
            " last_seen INTEGER NOT NULL DEFAULT 0,"
            " copied_at INTEGER NOT NULL DEFAULT 0,"
            " sig TEXT NOT NULL DEFAULT '');"
            # Atomic cross-instance switch_id claims (digest PK):
            # two gateway processes cannot both execute the
            # same dangerous-direction switch.
            "CREATE TABLE IF NOT EXISTS switch_claims("
            " digest TEXT PRIMARY KEY, ts INTEGER NOT NULL);"
            "CREATE TABLE IF NOT EXISTS public_caps("
            " target TEXT NOT NULL, capability TEXT NOT NULL,"
            " level INTEGER NOT NULL, added_at INTEGER NOT NULL DEFAULT 0,"
            " rate_limit INTEGER NOT NULL DEFAULT 30,"
            " window_sec INTEGER NOT NULL DEFAULT 60,"
            " expires_at INTEGER NOT NULL DEFAULT 0,"
            " l3_enabled INTEGER NOT NULL DEFAULT 0,"
            " sig TEXT NOT NULL DEFAULT '',"
            " PRIMARY KEY(target,capability));"
            "CREATE TABLE IF NOT EXISTS public_call_log("
            " ts INTEGER NOT NULL, target TEXT NOT NULL,"
            " capability TEXT NOT NULL, ok INTEGER NOT NULL,"
            " reason TEXT NOT NULL DEFAULT '',"
            " executed INTEGER NOT NULL DEFAULT 0);"
            "INSERT OR IGNORE INTO meta(key,value) VALUES('enabled','0');"
            "INSERT OR IGNORE INTO meta(key,value) VALUES('level','2');"
            # entry(title) lookup: PK leads with node_id, so title
            # lookups full-scanned without this index
            "CREATE INDEX IF NOT EXISTS idx_public_entries_title"
            " ON entries(title,node_id);")
        # migrate older public.db files in place
        cols = {r[1] for r in con.execute(
            "PRAGMA table_info(public_call_log)")}
        if cols and "executed" not in cols:
            con.execute("ALTER TABLE public_call_log ADD COLUMN "
                        "executed INTEGER NOT NULL DEFAULT 0")
        cap_cols = {r[1] for r in con.execute(
            "PRAGMA table_info(public_caps)")}
        for col, ddl in (
                ("rate_limit", "INTEGER NOT NULL DEFAULT 30"),
                ("window_sec", "INTEGER NOT NULL DEFAULT 60"),
                ("expires_at", "INTEGER NOT NULL DEFAULT 0"),
                ("l3_enabled", "INTEGER NOT NULL DEFAULT 0"),
                ("sig", "TEXT NOT NULL DEFAULT ''")):
            if cap_cols and col not in cap_cols:
                con.execute("ALTER TABLE public_caps ADD COLUMN "
                            "%s %s" % (col, ddl))
        for table in ("entries", "devices"):
            tcols = {r[1] for r in con.execute(
                "PRAGMA table_info(%s)" % table)}
            if tcols and "sig" not in tcols:
                # Legacy unsigned copies get sig='' and stop
                # being served until the owner re-copies them
                # (signed); they are never auto-signed here,
                # which would bless possibly planted rows.
                con.execute("ALTER TABLE %s ADD COLUMN "
                            "sig TEXT NOT NULL DEFAULT ''" % table)
        # Pre-existing level-3 rows are disabled in place (and
        # read paths hard-refuse them regardless): public
        # anonymous access never includes level-3 control.
        con.execute(
            "UPDATE public_caps SET l3_enabled=0 WHERE "
            "l3_enabled<>0 AND (level>=3 OR capability IN "
            "('light.sim','code.run','code.write'))")
        con.commit()
        # 0600 even though contents are owner-shared copies: the
        # file also holds the call log / sharing switches, and
        # local users must not rewrite the pool behind the owner.
        for suffix in ("", "-wal", "-shm"):
            try:
                os.chmod(self.path + suffix, 0o600)
            except OSError:
                pass
        return con

    def set_enabled(self, enabled):
        value = "1" if enabled else "0"
        # Enabling over a rolled-back/anchorless signed DB
        # would resurrect revoked state: refuse. Disabling is
        # the safe direction and always runs (but never
        # advances the anchor over a mismatched DB, and never
        # creates a key/DB just to record "off" while blocked).
        blocked = self._anchor_guard(dangerous=bool(enabled))
        if blocked and not os.path.isfile(self.path or ""):
            return self.status()
        sig = None if blocked else self._sign_parts(
            ["IPIN-PUBLIC-ENABLED-1", value], create=True)
        if sig is None and enabled:
            raise PermissionError(
                "cannot create public-pool signing key beside "
                "public.db; refusing to enable unsigned"
                + (": " + self._key_refusal
                   if self._key_refusal else ""))
        if sig is None:
            # Safe direction: disabling must never be blocked by
            # a missing/planted/unusable key. enabled=0 reads as
            # off regardless of signature.
            sig = ""
        con = self._connect_rw()
        try:
            for key, val in (("enabled", value),
                             ("enabled_sig", sig)):
                con.execute(
                    "INSERT INTO meta(key,value) VALUES(?,?) "
                    "ON CONFLICT(key) DO UPDATE SET "
                    "value=excluded.value", (key, val))
            # disable+re-enable during a call must also
            # suppress its result (generation change)
            self._bump_cap_generation(con, trusted=bool(sig))
            if enabled:
                # R5: opening the pool must re-check existing rows.
                # Level-3 / never-public rows that were already in
                # public_caps (legacy or tampered inserts) stayed in
                # the table across enable; they are not servable, and
                # are deleted here so opening the pool never leaves
                # an elevated row one signature bug away from live.
                con.execute(
                    "DELETE FROM public_caps "
                    "WHERE level IS NULL OR level NOT IN (1, 2)")
            pending = (None if blocked else
                       self._advance_anchor(con, bool(sig)))
            con.commit()
        finally:
            con.close()
        self._write_anchor(pending)
        self._status_cache = None
        return self.status()

    def copy_entries(self, entries, node_names=None):
        """One-way snapshot copy private -> public (owner-selected).

        Every copied row is HMAC-signed with the caps key
        (outside public.db): later tampering with public.db
        cannot inject or alter a served entry. All rows are
        validated and signed before the db is touched, so a
        malformed copy writes nothing."""
        node_names = node_names or {}
        if not isinstance(node_names, dict):
            raise ValueError("node_names must be a dict")
        prepared = []
        copied_at = int(time.time())
        for e in entries:
            try:
                node_id, title, text = (e["node_id"], e["title"],
                                        e["text"])
            except (KeyError, TypeError, IndexError):
                raise ValueError("entry needs node_id/title/text")
            _check_entry_fields(node_id, title, text)
            node_name = node_names.get(node_id, "")
            if not isinstance(node_name, str) \
                    or len(node_name.encode("utf-8")) > 63 \
                    or any(c in node_name for c in "\t\n\r\0"):
                raise ValueError("bad node_name for %r" % (node_id,))
            prepared.append((node_id, node_name, title, text,
                             copied_at))
        if not prepared:
            return 0
        self._anchor_guard(dangerous=True)
        key = self._cap_key(create=True)
        if key is None:
            raise PermissionError(
                "cannot create public signing key beside "
                "public.db; refusing to copy unsigned entries"
                + (": " + self._key_refusal
                   if self._key_refusal else ""))
        signed = [row + (self._hmac_parts(
            key, self._entry_parts(*row)),) for row in prepared]
        con = self._connect_rw()
        try:
            for node_id, node_name, title, text, at, sig in signed:
                # Re-copy refreshes the snapshot for that node+title.
                con.execute("DELETE FROM entries WHERE node_id=? "
                            "AND title=?", (node_id, title))
                con.execute(
                    "INSERT OR REPLACE INTO entries"
                    "(node_id,node_name,title,text,copied_at,sig) "
                    "VALUES(?,?,?,?,?,?)",
                    (node_id, node_name, title, text, at, sig))
            self._touch_signed_state(con, True)
            pending = self._advance_anchor(con, True)
            con.commit()
        finally:
            con.close()
        self._write_anchor(pending)
        self._status_cache = None
        return len(signed)

    def remove_entries(self, title, node_id=""):
        if not isinstance(title, str) \
                or not isinstance(node_id or "", str):
            raise ValueError("title/node_id must be strings")
        if not self.path or self.blocked_reason \
                or not os.path.isfile(self.path) \
                or os.path.islink(self.path):
            return 0  # revoking nothing must not create public.db
        blocked = self._anchor_guard(dangerous=False)
        had_signed = self._had_signed_state()
        con = self._connect_rw()
        try:
            if node_id:
                cur = con.execute(
                    "DELETE FROM entries WHERE title=? AND node_id=?",
                    (title, node_id))
            else:
                cur = con.execute(
                    "DELETE FROM entries WHERE title=?", (title,))
            removed = cur.rowcount
            self._touch_signed_state(con, had_signed)
            pending = (None if blocked else
                       self._advance_anchor(con, had_signed))
            con.commit()
        finally:
            con.close()
        self._write_anchor(pending)
        self._status_cache = None
        return removed

    def copy_devices(self, devices):
        """Signed device copies (see copy_entries)."""
        prepared = []
        copied_at = int(time.time())
        for n in devices:
            try:
                dev_id = n["id"]
                name = n.get("name", "")
                caps = n.get("caps", "")
                status = n.get("status", "")
                seen = n.get("last_seen") or 0
            except (KeyError, TypeError, AttributeError):
                raise ValueError("device needs id/name/caps/status")
            if not all(isinstance(v, str)
                       for v in (dev_id, name, caps, status)) \
                    or not dev_id \
                    or len(dev_id.encode("utf-8")) > 128 \
                    or len(name.encode("utf-8")) > 63 \
                    or len(caps.encode("utf-8")) > 1024 \
                    or len(status.encode("utf-8")) > 128 \
                    or any(c in dev_id + name + caps + status
                           for c in "\t\n\r\0") \
                    or type(seen) is not int or seen < 0 \
                    or _dup_cap_declaration(caps):
                raise ValueError("bad device row: %r" % (dev_id,))
            prepared.append((dev_id, name, caps, status, seen,
                             copied_at))
        if not prepared:
            return 0
        self._anchor_guard(dangerous=True)
        key = self._cap_key(create=True)
        if key is None:
            raise PermissionError(
                "cannot create public signing key beside "
                "public.db; refusing to copy unsigned devices"
                + (": " + self._key_refusal
                   if self._key_refusal else ""))
        signed = [row + (self._hmac_parts(
            key, self._device_parts(*row)),) for row in prepared]
        con = self._connect_rw()
        try:
            for row in signed:
                con.execute(
                    "INSERT OR REPLACE INTO devices"
                    "(id,name,caps,status,last_seen,copied_at,sig) "
                    "VALUES(?,?,?,?,?,?,?)", row)
            self._touch_signed_state(con, True)
            pending = self._advance_anchor(con, True)
            con.commit()
        finally:
            con.close()
        self._write_anchor(pending)
        self._status_cache = None
        return len(signed)

    def remove_devices(self, node_id=""):
        if not isinstance(node_id or "", str):
            raise ValueError("node_id must be a string")
        if not self.path or self.blocked_reason \
                or not os.path.isfile(self.path) \
                or os.path.islink(self.path):
            return 0
        blocked = self._anchor_guard(dangerous=False)
        had_signed = self._had_signed_state()
        con = self._connect_rw()
        try:
            if node_id:
                cur = con.execute(
                    "DELETE FROM devices WHERE id=?", (node_id,))
            else:
                cur = con.execute("DELETE FROM devices")
            removed = cur.rowcount
            self._touch_signed_state(con, had_signed)
            pending = (None if blocked else
                       self._advance_anchor(con, had_signed))
            con.commit()
        finally:
            con.close()
        self._write_anchor(pending)
        self._status_cache = None
        return removed

    # Shared-pool capabilities: owner puts level-1/2 items in
    # one by one; the public uses only those signed items, with
    # no per-call owner verification. Level-3 control/execute/
    # modify (light.sim/code.run/code.write, declared or floor)
    # never enters the pool -- hard refuse, no override.
    NEVER_POOL = {"code.run", "code.write", "data.write",
                  "data.delete", "data.modify", "entry.write",
                  "entry.delete", "perm.set", "permission.set",
                  "pool.admin"}
    # Bounded call log: pruning keeps switch (replay-guard) and
    # executed rows longest. Denied (never-executed, non-switch)
    # calls are NOT written to SQLite at all any more -- memory
    # ring + counter only (see __init__); the deny cap remains
    # only to prune legacy deny rows already in old databases.
    # Log retention caps (scale; 0 = keep all). Pruning switch
    # rows shortens the pool-switch replay guard and pruning
    # executed rows shortens rate-limit memory: raise, don't
    # shrink, at scale. Env: IPIN_GW_LOG_CAP_<CLASS>.
    LOG_CAPS = {"deny": _env_int("IPIN_GW_LOG_CAP_DENY", 2000),
                "executed": _env_int("IPIN_GW_LOG_CAP_EXECUTED",
                                     8000),
                "switch": _env_int("IPIN_GW_LOG_CAP_SWITCH", 2000)}
    DENY_RING_MAX = _env_int("IPIN_GW_DENY_RING_MAX", 200)

    @staticmethod
    def _check_int(name, value, lo, hi):
        if not isinstance(value, int) or isinstance(value, bool) \
                or not lo <= value <= hi:
            raise ValueError("%s must be an integer %d..%d, got %r"
                             % (name, lo, hi, value))
        return value

    def add_cap(self, target, capability, level, rate_limit=30,
                window_sec=60, ttl_sec=0, l3_enabled=False):
        # Validate *before* touching the DB: an invalid add must
        # neither create public.db nor store a bogus row that a
        # later public call could trip over. CAP_FLOORS is defined
        # below this class; resolved at call time.
        if not isinstance(target, str) or not target.strip() \
                or len(target) > 128 \
                or any(c in target for c in "\t\n\r\0"):
            raise ValueError("bad shared-pool target: %r" % (target,))
        if not isinstance(capability, str) or not capability:
            raise ValueError("bad shared-pool capability: %r"
                             % (capability,))
        if capability in self.NEVER_POOL or capability.startswith(
                ("data.", "perm")):
            raise PermissionError(
                "never in shared pool: execute code / modify or "
                "delete data / change permissions")
        if capability not in CAP_FLOORS:
            raise ValueError("unknown shared-pool capability: %s "
                             "(known: %s)" % (capability,
                                              ",".join(sorted(set(CAP_FLOORS)-self.NEVER_POOL))))
        self._check_int("level", level, 1, 3)
        if level < CAP_FLOORS[capability]:
            raise ValueError(
                "level %d is below the floor %d for %s; refusing "
                "to store a downgraded shared item"
                % (level, CAP_FLOORS[capability], capability))
        _rate_hi = _env_int("IPIN_GW_MAX_POOL_RATE", 10000)
        self._check_int("rate_limit", rate_limit, 1,
                        _rate_hi if _rate_hi > 0 else 1 << 62)
        self._check_int("window_sec", window_sec, 1, 86400)
        self._check_int("ttl_sec", ttl_sec, 0, 31536000)
        if max(level, CAP_FLOORS[capability]) >= 3:
            # Hard refuse, no override: l3_enabled/enable_level3
            # are accepted only as legacy parameters and never
            # authorize public level-3 control.
            raise PermissionError(
                "level-3 capability can never be marked public: "
                "public anonymous access is level 1/2 only")
        self._anchor_guard(dangerous=True)
        added_at = int(time.time())
        expires_at = added_at + ttl_sec if ttl_sec else 0
        sig = self._sign_parts(
            self._cap_parts(target, capability, level, rate_limit,
                            window_sec, expires_at, added_at),
            create=True)
        if sig is None:
            raise PermissionError(
                "cannot create public-pool signing key beside "
                "public.db; refusing to store unsigned row"
                + (": " + self._key_refusal
                   if self._key_refusal else ""))
        con = self._connect_rw()
        try:
            con.execute(
                "INSERT OR REPLACE INTO public_caps"
                "(target,capability,level,added_at,rate_limit,"
                "window_sec,expires_at,l3_enabled,sig) "
                "VALUES(?,?,?,?,?,?,?,?,?)",
                (target, capability, level, added_at,
                 rate_limit, window_sec, expires_at, 0, sig))
            # add_cap's own create=True signature above is
            # what makes this key trusted for the bump
            self._bump_cap_generation(con, trusted=True)
            pending = self._advance_anchor(con, True)
            con.commit()
        finally:
            con.close()
        self._write_anchor(pending)
        self._status_cache = None
        return 1

    def _target_aliases(self, con, target):
        """Stored target plus its device name/id counterpart, so
        add-by-name can be called/revoked by id and vice versa.
        Only signed device rows may widen the alias set: a
        tampered devices row must not alias a victim name onto
        another node's signed cap row."""
        aliases = {target}
        try:
            signed, _trunc = self._signed_devices(con)
            matches = [r for r in signed
                       if target in (r["id"], r["name"])]
            if len({r["id"] for r in matches}) > 1:
                # name of one device == id of another (or a
                # duplicated name): widening would let one
                # node's cap be reached as the other's.
                # Exact-target only; grading refuses ambiguous.
                return aliases
            for r in matches:
                aliases.update(x for x in (r["id"], r["name"]) if x)
        except sqlite3.Error:
            pass
        return aliases

    def cap_row(self, target, capability):
        """Valid signed level<=2 row for target/capability, else
        None. Tampered/unsigned/level-3/out-of-range rows are
        indistinguishable from absent (fail closed)."""
        if not isinstance(target, str) \
                or not isinstance(capability, str):
            return None
        con = self._connect_ro()
        if con is None or not self._enabled(con):
            if con: con.close()
            return None
        try:
            aliases = self._target_aliases(con, target)
            for row in self._valid_cap_rows(con)[0]:
                if row["capability"] == capability \
                        and row["target"] in aliases:
                    return row
            return None
        finally:
            con.close()

    def log_call(self, target, capability, ok, reason="",
                 executed=False):
        """Append one bounded log row. Never creates public.db:
        a denied call against a pool that was never enabled must
        not conjure the database (or a log) into existence.
        Denied shared-pool calls (not executed, not pool-switch)
        never reach SQLite: bounded in-memory ring + counter,
        returns False. Executed and pool-switch rows persist.

        R5 C-H1: an anchor-bearing row (executed call, or a
        pool-switch row consuming a switch_id) must never be
        recorded silently when its persistence or its anchor
        advance fails. This used to `except Exception: return
        False` and every caller ignored the return, so a public
        call reported success and a rollback could revive an
        already-consumed switch. Now: an anchor-bearing row
        raises (anchor failure -> ExternalAnchorError) and only
        a plain audit row still returns False on failure."""
        if not executed and capability != "pool-switch":
            self._deny_total += 1
            self._deny_ring.append(
                (int(time.time()), str(target)[:128],
                 str(capability)[:64], str(reason)[:120]))
            return False
        if capability == "pool-switch":
            # Store only a digest of the switch_id: a long id
            # truncated into the 120-char reason column used to
            # defeat the replay LIKE check. Memory guard first,
            # so DB log deletion cannot resurrect it either.
            first, _, rest = str(reason).partition(" ")
            if first and first != "-" \
                    and not first.startswith("swsha256:"):
                digest = hashlib.sha256(
                    first.encode("utf-8")).hexdigest()
                self._remember_switch(digest)
                reason = "swsha256:%s %s" % (digest, rest)
            elif first.startswith("swsha256:"):
                self._remember_switch(first[len("swsha256:"):])
        anchor_row = bool(executed) \
            or str(reason).startswith("swsha256:")
        if not self.path or self.blocked_reason \
                or not os.path.isfile(self.path) \
                or os.path.islink(self.path):
            return False
        if self.anchor_block_reason() is not None:
            return False  # never write into a rolled-back DB
        try:
            con = self._connect_rw()
            try:
                con.execute(
                    "INSERT INTO public_call_log"
                    "(ts,target,capability,ok,reason,executed) "
                    "VALUES(?,?,?,?,?,?)",
                    (int(time.time()), str(target)[:128],
                     str(capability)[:64], 1 if ok else 0,
                     str(reason)[:200], 1 if executed else 0))
                self._prune_log(con)
                # Executed rows are the rate budget and consumed
                # switch rows the replay guard: anchor them so a
                # whole-file rollback cannot reset either.
                # Non-consumed switch audit rows stay unanchored
                # (anonymous attempts must not force anchor IO).
                pending = (self._advance_anchor(con, None)
                           if anchor_row else None)
                con.commit()
            finally:
                con.close()
        except Exception:
            if anchor_row:
                raise  # R5 C-H1: never swallow an anchor row failure
            return False
        # External anchor first: raises on failure, so an
        # anchor-bearing row is never reported recorded without
        # its anchor record (R5 C-H1). public=True caps the wait
        # (R5: a slow anchor no longer stalls public_call while it
        # holds the pool lock).
        self._write_anchor(pending, public=True)
        return True

    def _prune_log(self, con):
        # Keep newest N per class; rowid order = insertion order.
        classes = (
            ("switch", "capability='pool-switch'",
             self.LOG_CAPS["switch"]),
            ("executed",
             "capability<>'pool-switch' AND executed=1",
             self.LOG_CAPS["executed"]),
            ("deny",
             "capability<>'pool-switch' AND executed=0",
             self.LOG_CAPS["deny"]),
        )
        for _name, where, cap in classes:
            if cap <= 0:
                continue  # 0 = keep all (LIMIT 0 would delete all)
            con.execute(
                "DELETE FROM public_call_log WHERE %s AND rowid NOT IN "
                "(SELECT rowid FROM public_call_log WHERE %s "
                " ORDER BY rowid DESC LIMIT ?)" % (where, where),
                (cap,))

    def _db_absent(self):
        """True only when public.db legitimately does not exist
        yet (pool never enabled): then no switch was ever
        recorded and no call ever executed. A DB that exists
        but cannot be read (corrupt, symlink, blocked, wrong
        schema) is an error, not an empty history."""
        return bool(self.path) and not self.blocked_reason \
            and not os.path.islink(self.path) \
            and not os.path.lexists(self.path)

    def switch_seen(self, switch_id):
        """Replay guard for pool switch commands (recorded log).

        Fail closed: if the log cannot be read, answer "seen"
        so the dangerous direction (enable/add) is refused
        instead of waving a possible replay through. Only a
        genuinely absent DB (first enable) reads as unseen.
        Overlong/malformed ids are "seen" (refused), never
        truncated into a fresh-looking id."""
        if not isinstance(switch_id, str) \
                or not re.fullmatch(r"[A-Za-z0-9._-]{8,64}",
                                    switch_id):
            return True
        digest = hashlib.sha256(
            switch_id.encode("utf-8")).hexdigest()
        if digest in self._switch_mem_set:
            return True
        con = self._connect_ro()
        if con is None:
            return not self._db_absent()
        try:
            # digest form (current) + raw form (legacy rows,
            # switch_id charset has no LIKE wildcards but _
            # must be escaped)
            esc = switch_id.replace("\\", "\\\\").replace(
                "%", "\\%").replace("_", "\\_")
            if con.execute(
                    "SELECT COUNT(*) FROM public_call_log "
                    "WHERE capability='pool-switch' AND "
                    "(reason LIKE ? OR reason LIKE ? ESCAPE '\\')",
                    ("swsha256:%s %%" % digest,
                     esc + " %")).fetchone()[0] > 0:
                return True
            tables = {r[0] for r in con.execute(
                "SELECT name FROM sqlite_master WHERE type='table'")}
            if "switch_claims" in tables and con.execute(
                    "SELECT COUNT(*) FROM switch_claims "
                    "WHERE digest=?", (digest,)).fetchone()[0] > 0:
                return True
            return False
        except sqlite3.Error:
            return True
        finally:
            con.close()

    def claim_switch(self, switch_id):
        """Atomically claim a switch_id across processes.

        switch_seen()+record was check-then-act: two gateway
        instances sharing public.db could both pass and both
        execute the same dangerous switch. The claim is a
        digest PRIMARY KEY insert inside BEGIN IMMEDIATE,
        checked against the legacy executed-switch log in the
        same transaction. A claim whose execution then fails
        is released by the caller (failed attempts must not
        consume the id); a crash between claim and execution
        burns the id -- fail closed, owner uses a fresh one.
        Claims are owner-action records only (never anonymous),
        kept by default; $IPIN_GW_SWITCH_CLAIMS_MAX > 0 prunes
        oldest claims (shortening the replay guard, like the
        log cap -- operator tradeoff)."""
        if not isinstance(switch_id, str) \
                or not re.fullmatch(r"[A-Za-z0-9._-]{8,64}",
                                    switch_id):
            return False
        digest = hashlib.sha256(
            switch_id.encode("utf-8")).hexdigest()
        if digest in self._switch_mem_set:
            return False
        if not self.path or self.blocked_reason \
                or os.path.islink(self.path):
            return False
        if self.anchor_block_reason() is not None:
            return False  # rolled back: spent ids stay spent
        had_signed = self._had_signed_state()
        try:
            con = self._connect_rw()
        except Exception:
            return False
        try:
            con.execute("BEGIN IMMEDIATE")
            esc = switch_id.replace("\\", "\\\\").replace(
                "%", "\\%").replace("_", "\\_")
            seen = con.execute(
                "SELECT COUNT(*) FROM public_call_log "
                "WHERE capability='pool-switch' AND "
                "(reason LIKE ? OR reason LIKE ? ESCAPE '\\')",
                ("swsha256:%s %%" % digest,
                 esc + " %")).fetchone()[0] > 0
            if seen:
                con.rollback()
                self._remember_switch(digest)
                return False
            try:
                con.execute(
                    "INSERT INTO switch_claims(digest,ts) "
                    "VALUES(?,?)", (digest, int(time.time())))
            except sqlite3.IntegrityError:
                con.rollback()
                self._remember_switch(digest)
                return False
            cap = _env_int("IPIN_GW_SWITCH_CLAIMS_MAX", 0)
            if cap > 0:
                con.execute(
                    "DELETE FROM switch_claims WHERE digest NOT IN "
                    "(SELECT digest FROM switch_claims "
                    " ORDER BY ts DESC, rowid DESC LIMIT ?)",
                    (cap,))
            # Anchor the claim (established pools only; a
            # first-enable claim precedes the key and is anchored
            # by the enable/add that follows it).
            pending = self._advance_anchor(con, had_signed)
            con.commit()
            self._write_anchor(pending)
            self._remember_switch(digest)
            return True
        except sqlite3.Error:
            try:
                con.rollback()
            except sqlite3.Error:
                pass
            return False
        finally:
            con.close()

    def release_switch(self, switch_id):
        """Release a claim whose execution failed, unless an
        executed-switch log row already consumed it."""
        if not isinstance(switch_id, str):
            return False
        digest = hashlib.sha256(
            switch_id.encode("utf-8")).hexdigest()
        if not self.path or self.blocked_reason \
                or not os.path.isfile(self.path) \
                or os.path.islink(self.path):
            return False
        if self.anchor_block_reason() is not None:
            return False  # releasing into a rollback resurrects it
        had_signed = self._had_signed_state()
        try:
            con = self._connect_rw()
            try:
                con.execute("BEGIN IMMEDIATE")
                executed = con.execute(
                    "SELECT COUNT(*) FROM public_call_log "
                    "WHERE capability='pool-switch' AND "
                    "reason LIKE ?",
                    ("swsha256:%s %%" % digest,)).fetchone()[0]
                if executed:
                    con.rollback()
                    return False
                cur = con.execute(
                    "DELETE FROM switch_claims WHERE digest=?",
                    (digest,))
                pending = (self._advance_anchor(con, had_signed)
                           if cur.rowcount else None)
                con.commit()
                self._write_anchor(pending)
                if cur.rowcount:
                    self._switch_mem_set.discard(digest)
                    try:
                        self._switch_mem.remove(digest)
                    except ValueError:
                        pass
                return bool(cur.rowcount)
            finally:
                con.close()
        except sqlite3.Error:
            return False

    def recent_calls(self, target, capability, window_sec):
        """Executed calls in the window, success *or* failure:
        a failing node must still consume the rate budget, or a
        public caller can hammer it forever. Denied (never
        executed) calls do not count, so the limit cannot
        self-perpetuate.

        Fail closed: an unreadable log returns infinity, so the
        caller's rate-limit comparison refuses the call instead
        of treating a broken DB as a fresh budget. Only a
        genuinely absent DB reads as zero. A negative/huge/
        non-integer window (tampered row) also returns infinity:
        it must never widen the budget."""
        if type(window_sec) is not int \
                or not 1 <= window_sec <= 86400:
            return float("inf")
        con = self._connect_ro()
        if con is None:
            return 0 if self._db_absent() else float("inf")
        try:
            cols = {r[1] for r in con.execute(
                "PRAGMA table_info(public_call_log)")}
            if "executed" in cols:
                where = "executed=1"
            else:  # pre-migration DB: only successes were countable
                where = "ok=1"
            return con.execute(
                "SELECT COUNT(*) FROM public_call_log WHERE target=? "
                "AND capability=? AND %s AND ts>=?" % where,
                (target, capability,
                 int(time.time()) - int(window_sec))).fetchone()[0]
        except sqlite3.Error:
            return float("inf")
        finally:
            con.close()

    def remove_cap(self, target, capability):
        """Revoke by node name *or* node id. No DB = nothing to
        revoke (0), and revoking must not create public.db."""
        if not self.path or self.blocked_reason \
                or not os.path.isfile(self.path) \
                or os.path.islink(self.path):
            return 0
        blocked = self._anchor_guard(dangerous=False)
        had_signed = self._had_signed_state()
        con = self._connect_rw()
        try:
            aliases = sorted(self._target_aliases(con, target))
            marks = ",".join("?" * len(aliases))
            cur = con.execute(
                "DELETE FROM public_caps WHERE capability=? "
                "AND target IN (%s)" % marks,
                [capability] + aliases)
            removed = cur.rowcount
            if removed:
                self._bump_cap_generation(con, trusted=had_signed)
            pending = (None if blocked or not removed else
                       self._advance_anchor(con, had_signed))
            con.commit()
        finally:
            con.close()
        self._write_anchor(pending)
        self._status_cache = None
        return removed

    def caps(self):
        con = self._connect_ro()
        if con is None or not self._enabled(con):
            if con: con.close()
            return {"capabilities": [], "count": 0, "public": True,
                    "level": 2, "enabled": False}
        try:
            rows, truncated = self._valid_cap_rows(con)
            caps = [{"target": r["target"],
                     "capability": r["capability"],
                     "level": r["level"]} for r in rows]
            out = {"capabilities": caps, "count": len(caps),
                   "public": True, "level": 2, "enabled": True}
            if truncated:
                out["scan_truncated"] = True
            return out
        finally:
            con.close()

    def cap_level(self, target, capability):
        """Declared shared level, or None (not shared / pool off)."""
        row = self.cap_row(target, capability)
        return row["level"] if row else None

    def titles(self):
        con = self._connect_ro()
        if con is None:
            return []
        try:
            signed, _trunc = self._signed_entries(con)
            return sorted({e["title"] for e in signed})
        except sqlite3.Error:
            return []
        finally:
            con.close()


# Backwards-compatible name; semantics are now the separate public DB.
PublicPool = PublicDB

# Mirror of core/ipin_cap.c (native C decides; this Python shell
# mirrors the same floors + parameter whitelist and HQ/node
# re-decide in C, so a mirror bug cannot widen access).
CAP_FLOORS = {"code.list": 1, "status": 2, "files.list": 2,
              "code.read": 2, "light.sim": 3, "code.run": 3,
              "code.write": 3}
_CODE_NAME = None  # compiled lazily below


def cap_args_ok(capability, args):
    """Mirror of ipin_cap_args_ok in core/ipin_cap.c.

    SECURITY CAPS (retained): args <=512 chars and code.write
    content <=400 bytes mirror the C core whitelist; the node
    re-decides in C, so widening here alone would only create
    calls the node refuses."""
    import re
    # Strict types: False/0/[]/{} must not coerce to "" (empty
    # args are valid for status/code.list, so coercion would
    # turn a malformed call into an executable one).
    if not isinstance(capability, str) \
            or not isinstance(args, str):
        return False
    if len(args) > 512 or "\n" in args:
        return False
    if capability in ("code.list", "status"):
        return args == ""
    if capability == "files.list":
        return args in ("", ".")
    if capability == "light.sim":
        return args in ("on", "off", "toggle", "status")
    name = args.split(" ", 1)[0] if capability == "code.write" else args
    if capability in ("code.read", "code.run", "code.write"):
        if capability == "code.write" and " " not in args:
            return False
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,96}", name or ""):
            return False
        if name.startswith("."):
            return False
        if ".." in name:
            return False
        ext = name.rsplit(".", 1)[-1] if "." in name else ""
        if ext not in ("c", "h", "py", "js", "md", "txt"):
            return False
        if capability == "code.run" and ext != "py":
            return False
        if capability == "code.write":
            # mirror core content constraint: 1..400 bytes after
            # first space, no control chars (tab ok), no leading
            # second space
            content = args.split(" ", 1)[1]
            if not content or len(content.encode()) > 400 \
                    or content.startswith(" "):
                return False
            if any((ord(c) < 0x20 and c != "\t") or ord(c) == 0x7f
                   for c in content):
                return False
        return True
    return False

def parse_capabilities(caps):
    """caps ';act1:status=2,light.sim=3' -> [{name, level}, ...]

    A capability declared twice (any levels, either order) is
    rejected outright -- omitted, so grading reads it as not
    declared. Last-wins here disagreed with core/HQ (core
    ipin_cap_level takes the maximum, so status=3,status=2 is
    level 3 at the node): the gateway must never grade a
    duplicated declaration lower than the node will, and a
    duplicated declaration is a broken declaration, not a
    choice between two levels."""
    if not isinstance(caps, str):
        return []
    declared = {}
    for seg in caps.split(";"):
        if seg.startswith("act1:"):
            for item in seg[5:].split(","):
                name, eq, level = item.partition("=")
                if eq and name and level in ("1", "2", "3"):
                    declared[name] = (None if name in declared
                                      else int(level))
    return [{"name": name, "level": level}
            for name, level in declared.items()
            if level is not None]


def _dup_cap_declaration(caps):
    """True when a caps string declares one capability twice."""
    if not isinstance(caps, str):
        return False
    seen = set()
    for seg in caps.split(";"):
        if seg.startswith("act1:"):
            for item in seg[5:].split(","):
                name, eq, level = item.partition("=")
                if eq and name and level in ("1", "2", "3"):
                    if name in seen:
                        return True
                    seen.add(name)
    return False


# ------------------------------------------------------------- shared logic
class Gateway:
    def __init__(self, store_path, tokens_path, hq_addr=None,
                 seed_path=None, ranker="auto", embed_model=None,
                 public_path=None, collect_path=None,
                 store_seed_path=None, store_seed_hex=None,
                 tfidf_index_path=None,
                 allow_anonymous_level2=False,
                 trusted_proxies=None,
                 proof_seed_path=None, proof_seed_hex=None,
                 name=None, hq_id=None,
                 external_anchor=None, external_anchor_stream=None):
        self.store = Store(store_path, owner_seed_path=store_seed_path,
                           owner_seed_hex=store_seed_hex)
        # TF-IDF persistent index: default beside a plaintext store.
        # For an encrypted store the index would hold plaintext terms,
        # so it stays in-memory unless explicitly configured.
        if tfidf_index_path is None:
            tfidf_index_path = os.environ.get("IPIN_TFIDF_INDEX") or None
            if tfidf_index_path is None and \
                    not self.store.looks_encrypted():
                tfidf_index_path = store_path + ".tfidf.db"
        if tfidf_index_path in ("", "off", "none"):
            tfidf_index_path = None
        self.tfidf_index_path = tfidf_index_path
        self.allow_anonymous_level2 = bool(allow_anonymous_level2)
        self.tokens = Tokens(
            tokens_path,
            allow_anonymous_level2=self.allow_anonymous_level2)
        # Only these peers may assert X-Real-IP for /collect
        # rate limiting (explicit opt-in; default: nobody).
        self.trusted_proxies = trusted_proxies
        if public_path is None:  # default: separate public.db beside store
            public_path = os.path.join(
                os.path.dirname(os.path.abspath(store_path)), "public.db")
        self.public = PublicDB(
            public_path, private_path=store_path,
            external_anchor=external_anchor,
            external_anchor_stream=external_anchor_stream)
        # deployment-result collection (separate collect.db)
        sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
        import ipin_collect
        self._collect_mod = ipin_collect
        if collect_path is None:
            collect_path = os.path.join(
                os.path.dirname(os.path.abspath(store_path)), "collect.db")
        self.collect = ipin_collect.CollectDB(collect_path)
        self._collect_limiter = ipin_collect.RateLimiter()
        self._pool_lock = threading.Lock()  # rate/replay check+act
        # In-memory public-call rate budget (per target+cap):
        # deleting executed rows from public.db cannot reset
        # the budget inside this process.
        self._public_rate = {}
        self.hq = None
        self.identity = None
        self.proof_identity = None
        # node name this gateway registers as (seed rotation: see
        # _gateway_name); validated even without --hq so a bad
        # --name fails at startup, not at first write
        self.name = _gateway_name(name)
        if hq_addr:
            if not seed_path:
                seed_path = os.path.join(
                    os.path.dirname(os.path.abspath(tokens_path)),
                    "gateway.seed")
            self.identity = Identity(seed_path)
            proof_seed = _load_owner_seed(
                proof_seed_path, proof_seed_hex,
                hex_env="IPIN_PROOF_SEED_HEX",
                file_env="IPIN_PROOF_SEED_FILE",
                arg_name="--proof-seed",
                what="owner/proof seed")
            self.proof_identity = (Identity.from_seed(proof_seed)
                                   if proof_seed else self.identity)
            self.hq = NativeHQ(hq_addr, self.identity, name=self.name,
                               proof_identity=self.proof_identity,
                               hq_id=hq_id)
            try:  # register now so the gateway node shows in /devices;
                self.hq._call(MSG_HEARTBEAT, "")  # HQ down = retry on write
            except ConnectionError as e:
                sys.stderr.write("gateway: HQ not reachable yet (%s); "
                                 "will reconnect on first write\n" % e)
        # pluggable rankers; "auto" = best available (onnx > http >
        # tfidf), rule is always the fallback when a ranker is
        # unavailable or fails.  Import is local so a missing/broken
        # ranker module degrades to rule instead of killing the gateway.
        self.default_ranker = ranker or "auto"
        self.rankers = {}
        try:
            sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
            import ipin_ranker
            self.rankers = ipin_ranker.make_rankers(
                embed_model, tfidf_index_path=tfidf_index_path)
        except Exception as e:
            sys.stderr.write("ranker module unavailable (%s); rule only\n" % e)

    @property
    def write_path(self):
        return "native-frame" if self.hq else "store-file-legacy"

    def ranker_status(self):
        # available() touches the filesystem/imports for onnx; cache 5s
        now = time.monotonic()
        cached = getattr(self, "_ranker_status_cache", None)
        if cached and now - cached[0] < 5:
            return cached[1]
        status = {}
        for name, r in self.rankers.items():
            ok, why = r.available()
            status[name] = {"available": ok}
            # why/model details can embed filesystem paths or
            # endpoint URLs; /health must not leak either.
            if getattr(r, "model_name", ""):
                status[name]["model"] = os.path.basename(
                    str(r.model_name).rstrip("/"))
        self._ranker_status_cache = (now, status)
        return status

    def health(self, level, owner):
        if level < 2:  # presence only, no counts/content
            return {"status": "ok", "level": level, "owner": owner}
        n_nodes, n_entries = self.store.counts()
        # No filesystem paths, no HQ address, no gateway id:
        # /health is reachable at level 2 (and anonymously when
        # the operator opted in), so it reports state, not
        # deployment layout.
        pub = self.public.status()
        return {"status": "ok", "level": level, "owner": owner,
                "nodes": n_nodes, "entries": n_entries,
                "write_path": self.write_path,
                "store_encrypted": self.store.encrypted,
                "tfidf_index": bool(self.tfidf_index_path),
                "ranker_default": self.default_ranker,
                "anonymous_level2": self.allow_anonymous_level2,
                "public": pub, "public_pool": pub,
                "collect_reports": self.collect.stats()["total"],
                "rankers": self.ranker_status()}

    def collect_report(self, body, client_key):
        row = self._collect_mod.validate(body)  # ValueError = refuse
        if not self._collect_limiter.allow(client_key):
            raise PermissionError("rate limited")
        return {"recorded": True, "id": self.collect.add(row)}

    def collect_stats(self, owner):
        if not owner:
            raise PermissionError("owner token required")
        return self.collect.stats()

    def devices(self, level):
        nodes, _, _, _ = self.store.view()
        now = int(time.time())
        if level < 2:  # online flags only, no name/id/addr/caps
            devs = [{"online": now - n["last_seen"] <= ONLINE_WINDOW}
                    for n in nodes]
            return {"devices": devs, "count": len(devs),
                    "online_count": sum(d["online"] for d in devs),
                    "level": level}
        devs = [dict(n, online=now - n["last_seen"] <= ONLINE_WINDOW,
                     capabilities=parse_capabilities(n.get("caps", "")))
                for n in nodes]
        return {"devices": devs, "count": len(devs),
                "online_count": sum(d["online"] for d in devs),
                "level": level}

    # -- public database: no token, copies only, fixed level 2.
    # These delegates intentionally never touch self.store (private).
    def public_devices(self):
        return self.public.devices()

    def public_search(self, query, limit=50):
        return self.public.search(query, limit=limit)

    def public_entry(self, title, node_id=""):
        return self.public.entry(title, node_id)

    @staticmethod
    def _resolve_node(nodes, target):
        """(node, ambiguous). A target matching one node's name
        and another node's id (or a duplicated name) is
        ambiguous: first-match would let one node be called,
        graded or marked as the other. Callers fail closed."""
        matches = [n for n in nodes
                   if target in (n["name"], n["id"])]
        if len({n["id"] for n in matches}) > 1:
            return None, True
        return (matches[0] if matches else None), False

    def _current_grading(self, targets, capability):
        """(node, current effective level) from the private
        store's *current* node declaration, or (None, None).

        The signed public row records the grading at marking
        time; the node may since have raised it (e.g. status
        2 -> 3), dropped the capability, or left the store.
        Public forwarding/listing must follow the current
        grading, never the stale row alone (R3 C1). Store
        errors propagate: unverifiable grading fails closed
        at the caller, it does not default to the row."""
        nodes = self.store.view()[0]
        resolved = []
        for t in targets:
            if not t:
                continue
            node, ambiguous = self._resolve_node(nodes, t)
            if ambiguous:
                return None, None
            if node is not None:
                resolved.append(node)
        if len({n["id"] for n in resolved}) != 1:
            return None, None
        n = resolved[0]
        declared = None
        for c in parse_capabilities(n.get("caps", "")):
            if c["name"] == capability:
                declared = c["level"]
        if declared is None or capability not in CAP_FLOORS:
            return n, None
        return n, max(declared, CAP_FLOORS[capability])

    def public_capabilities(self):
        result = self.public.caps()
        if not result["capabilities"]:
            return result
        try:
            kept = []
            for cap in result["capabilities"]:
                _node, current = self._current_grading(
                    (cap["target"],), cap["capability"])
                # Hide stale rows: node gone, capability dropped,
                # or grading raised above the marked level
                # (incl. raised to level 3).
                if current is not None and current <= cap["level"] \
                        and current < 3:
                    kept.append(cap)
        except Exception:
            # Current grading unverifiable (store unreadable):
            # list nothing rather than stale public items.
            return {"capabilities": [], "count": 0, "public": True,
                    "level": 2, "enabled": result["enabled"],
                    "grading_unavailable": True}
        result = dict(result, capabilities=kept, count=len(kept))
        return result

    # Never in the pool (core ipin_cap.c enforces the same set):
    # execute code, modify/delete data, change permissions.
    PUBLIC_NEVER = {"code.run", "code.write", "data.write",
                    "data.delete", "data.modify", "entry.write",
                    "entry.delete", "perm.set", "permission.set",
                    "pool.admin"}
    PUBLIC_ARGS = {}

    def public_call(self, target, capability, args=""):
        # serialise check+execute so concurrent calls cannot all
        # pass the rate gate before any of them is logged
        with self._pool_lock:
            return self._public_call_locked(target, capability, args)

    def _public_call_locked(self, target, capability, args=""):
        # Strict: args=False/0/[]/null is a type error, never
        # coerced to the valid empty-args form.
        if not all(isinstance(x, str)
                   for x in (target, capability, args)):
            raise ValueError("target/capability/args must be strings")
        def deny(msg):
            self.public.log_call(target, capability, False, msg)
            raise PermissionError(msg)
        if capability in self.PUBLIC_NEVER or capability.startswith(
                ("data.", "perm")):
            deny("can never be marked public: execute code / modify "
                 "or delete data / change permissions")
        if capability not in CAP_FLOORS:
            deny("unknown public capability")
        if CAP_FLOORS[capability] >= 3:
            # Hard refuse before any row lookup: level-3 control
            # is never public-anonymous, enable flag or not, and
            # a tampered/legacy row cannot change that.
            deny("level-3 capability can never be called "
                 "publicly: public access is level 1/2 only")
        row = self.public.cap_row(target, capability)
        if row is None:
            # call by node id for a row marked by name (or vice
            # versa) without relying on public.db device copies
            try:
                node0, _lvl0 = self._current_grading(
                    (target,), capability)
            except Exception:
                node0 = None
            if node0 is not None:
                for alias in (node0["name"], node0["id"]):
                    row = self.public.cap_row(alias, capability)
                    if row is not None:
                        break
        if row is None:
            deny("not marked public (owner has not marked it, "
                 "or it was unmarked)")
        if row["expires_at"] and time.time() >= row["expires_at"]:
            deny("public marking expired (time window closed)")
        if max(row["level"], CAP_FLOORS[capability]) >= 3:
            deny("level-3 capability can never be called publicly")
        if not cap_args_ok(capability, args):
            deny("parameter outside whitelist for %s" % capability)
        # canonical stored target (call may use name or id)
        canonical = row.get("target") or target
        # R3 C1: re-check the node's CURRENT grading before
        # forwarding. A row marked public at level 1/2 must
        # not be forwarded after the node raises the capability
        # (above all to level 3), drops it, or leaves the
        # store; an unreadable store fails closed too.
        try:
            node, current = self._current_grading(
                (canonical,), capability)
        except Exception:
            deny("current capability grading unavailable; "
                 "public call refused")
        if node is None or current is None:
            deny("target node/capability no longer present; "
                 "stale public marking not forwarded")
        if current >= 3 or current > row["level"]:
            deny("capability grading raised to level %d since "
                 "it was marked public at level %d; old public "
                 "marking not forwarded"
                 % (current, row["level"]))
        # Rate budget: DB log AND in-memory (DB tamper deleting
        # executed rows cannot reset this process's budget).
        now = time.monotonic()
        key = (canonical, capability)
        if key not in self._public_rate:
            # Bound the in-memory rate table (env-tunable;
            # 0 = unbounded). Signed rows bound the key space
            # in practice; sweep long-expired keys first and
            # fail closed for a new key when still full.
            rate_max = _env_int("IPIN_GW_PUBLIC_RATE_KEYS_MAX",
                                10000)
            if rate_max > 0 and len(self._public_rate) >= rate_max:
                for old_key in [k for k, q in
                                self._public_rate.items()
                                if not q or now - q[-1] >= 86400]:
                    del self._public_rate[old_key]
                if len(self._public_rate) >= rate_max:
                    deny("public rate limit")
        hits = self._public_rate.setdefault(
            key, collections.deque())
        while hits and now - hits[0] >= row["window_sec"]:
            hits.popleft()
        if len(hits) >= row["rate_limit"] or \
                self.public.recent_calls(
                    canonical, capability,
                    row["window_sec"]) >= row["rate_limit"]:
            deny("public rate limit")
        hits.append(now)
        if not self.hq:
            self.public.log_call(
                canonical, capability, False,
                "gateway has no HQ connection for calls",
                executed=True)
            raise ConnectionError("gateway has no HQ connection for calls")
        # mode 2 = shared-pool call; HQ+node core policy re-checks
        # eligibility, args, signer allowlist and rate gate.
        # Success *and* failure consume the rate budget.
        try:
            expected = node["id"]
            ok, result, call_id = self.hq.call_capability(
                canonical, capability, args, confirm=2,
                expected_sender=expected)
        except Exception as e:
            self.public.log_call(canonical, capability, False,
                                 str(e)[:120], executed=True)
            raise
        # In-flight revocation recheck: the pool may have been
        # disabled / this item unmarked / its window closed
        # (e.g. by the owner tool editing public.db) while the
        # call was executing. The node-side effect cannot be
        # undone here, but the result must not be delivered as
        # a successful public call after revocation.
        row_now = self.public.cap_row(canonical, capability)
        try:
            _node_now, current_now = self._current_grading(
                (canonical,), capability)
        except Exception:
            current_now = None
        if row_now is None or (row_now["expires_at"]
                               and time.time() >= row_now["expires_at"]) \
                or row_now.get("_gen") != row.get("_gen") \
                or current_now is None or current_now >= 3 \
                or current_now > row["level"]:
            # _gen covers revoke+re-add of an identical row and
            # disable+re-enable during the call: delivery under
            # a marking that was not continuously in force is
            # refused even though a valid row exists again.
            self.public.log_call(
                canonical, capability, False,
                "revoked while call in flight; result suppressed",
                executed=True)
            raise PermissionError(
                "public marking revoked while call in flight; "
                "result suppressed")
        self.public.log_call(canonical, capability, ok,
                             "" if ok else result[:120],
                             executed=True)
        return {"ok": ok, "target": canonical, "capability": capability,
                "required_level": row["level"], "public": True,
                "level": 2, "call_id": call_id, "result": result}

    def public_pool_admin(self, *a, **kw):
        # serialise switch_id replay check + record (same race)
        with self._pool_lock:
            return self._public_pool_admin_locked(*a, **kw)

    def _public_pool_admin_locked(self, owner, action, target="",
                          capability="", rate_limit=30, window_sec=60,
                          ttl_sec=0, confirm=False, switch_id="",
                          enable_level3=False):
        """Owner marks capability items public / unmarks them.
        Actions mark_cap/unmark_cap are the user-facing names;
        add_cap/remove_cap/enable/disable are legacy aliases.

        Mirror of core ipin_cap_switch_decide: dangerous direction
        (enable pool / add item) needs owner token + explicit owner
        confirmation + a fresh switch_id (replay refused); safe
        direction (disable / remove) needs owner token only.
        Every attempt is recorded in public_call_log, but only a
        successfully executed switch consumes its switch_id: a
        failed attempt (above all a non-owner/anonymous one)
        must not pre-poison the id so the owner's later
        legitimate use is refused as a replay."""
        if not all(isinstance(x, str)
                   for x in (action, target, capability)):
            raise ValueError("action/target/capability must be strings")
        def record(ok, why="", consume=False):
            self.public.log_call(
                target or "-", "pool-switch", ok,
                "%s %s %s %s" % (
                    (switch_id or "-") if consume else "-",
                    action, capability or "-", why))
        if not owner:
            record(False, "not-owner")
            raise PermissionError(
                "marking public requires owner token")
        action = {"mark_cap": "add_cap", "unmark_cap": "remove_cap",
                  "mark": "enable", "unmark": "disable"}.get(
                      action, action)
        if action in ("enable", "add_cap"):
            # strict: only JSON true counts; "false"/1/[] must
            # never be truthy-coerced into owner confirmation
            if confirm is not True:
                record(False, "no-confirm")
                raise PermissionError(
                    "marking public requires owner confirmation")
            if not isinstance(switch_id, str) or not re.fullmatch(
                    r"[A-Za-z0-9._-]{8,64}", switch_id):
                # Overlong/malformed ids are refused, never
                # truncated into a replayable stored form.
                record(False, "bad-switch-id")
                raise PermissionError(
                    "marking public requires a switch_id "
                    "(8-64 chars [A-Za-z0-9._-])")
        if action == "disable":
            result = self.public.set_enabled(False)
            record(True, consume=bool(
                isinstance(switch_id, str) and re.fullmatch(
                    r"[A-Za-z0-9._-]{8,64}", switch_id)))
            return result
        if action == "enable":
            reason = self.public.anchor_block_reason()
            if reason:
                record(False, "anchor-blocked")
                raise PermissionError(reason)
            # Atomic cross-instance claim (not check-then-act):
            # two gateways sharing public.db cannot both
            # execute the same switch_id.
            if not self.public.claim_switch(switch_id):
                record(False, "replay")
                raise PermissionError("switch_id replay refused")
            try:
                result = self.public.set_enabled(True)
            except Exception:
                self.public.release_switch(switch_id)
                record(False, "enable-failed")
                raise
            record(True, consume=True)
            return result
        if action == "add_cap":
            if capability in self.PUBLIC_NEVER or capability.startswith(
                    ("data.", "perm")):
                raise PermissionError(
                    "can never be marked public: execute code / "
                    "modify or delete data / change permissions")
            node, ambiguous = self._resolve_node(
                self.store.view()[0], target)
            if ambiguous:
                raise ValueError(
                    "ambiguous target %s: matches one node's "
                    "name and another node's id" % target)
            if node is None:
                raise ValueError("unknown target: %s" % target)
            _by_name, name_ambiguous = self._resolve_node(
                self.store.view()[0], node["name"])
            if name_ambiguous:
                raise ValueError(
                    "ambiguous node name %s: collides with "
                    "another node's id/name; refusing to mark"
                    % node["name"])
            req = None
            for c in parse_capabilities(node.get("caps", "")):
                if c["name"] == capability:
                    req = c["level"]
            if req is None or capability not in CAP_FLOORS:
                raise ValueError("unknown capability %s on %s"
                                 % (capability, node["name"]))
            req = max(req, CAP_FLOORS[capability])
            if req >= 3:
                record(False, "level3-never-public")
                raise PermissionError(
                    "level-3 capability can never be marked "
                    "public: public access is level 1/2 only")
            reason = self.public.anchor_block_reason()
            if reason:
                record(False, "anchor-blocked")
                raise PermissionError(reason)
            # Claim only after every precondition above passed,
            # so a refused add does not burn the switch_id;
            # release again if the signed write itself fails.
            if not self.public.claim_switch(switch_id):
                record(False, "replay")
                raise PermissionError("switch_id replay refused")
            try:
                # add_cap validates types/ranges and signs the
                # row; bad values raise instead of being clamped.
                self.public.add_cap(node["name"], capability, req,
                                    rate_limit, window_sec, ttl_sec)
            except Exception:
                self.public.release_switch(switch_id)
                record(False, "add-failed")
                raise
            record(True, consume=True)
            return {"ok": True, "action": action,
                    "target": node["name"], "capability": capability,
                    "level": req, "l3_enabled": False}
        if action == "remove_cap":
            # Revoke by name or id: resolve through the private
            # node list (public.db device copies may be absent),
            # then delete every alias form.
            targets = {target}
            canonical = target
            try:
                # Safe direction: an ambiguous target (one
                # node's name, another's id) revokes *every*
                # matching node's aliases, never just the
                # first match's.
                matches = [n for n in self.store.view()[0]
                           if target in (n["name"], n["id"])]
                for n in matches:
                    targets.update((n["name"], n["id"]))
                if len({n["id"] for n in matches}) == 1:
                    canonical = matches[0]["name"]
            except Exception:
                pass
            removed = sum(self.public.remove_cap(t, capability)
                          for t in sorted(targets))
            record(True, consume=bool(
                isinstance(switch_id, str) and re.fullmatch(
                    r"[A-Za-z0-9._-]{8,64}", switch_id)))
            return {"ok": True, "action": action, "removed": removed,
                    "target": canonical, "capability": capability}
        raise ValueError("unknown action: %s" % action)

    def search(self, level, query, ranker=None, limit=50):
        # Bounded hits (default 50, like native QUERY): unbounded
        # results made a common-word search return 1518 hits /
        # ~450KB JSON and dominated HTTP latency at 2200 entries.
        # count = hits returned, total = all matches.
        if type(limit) is not int:
            raise ValueError("limit must be an integer")
        limit = max(1, limit)
        if MAX_SEARCH_LIMIT > 0:
            limit = min(limit, MAX_SEARCH_LIMIT)
        if not isinstance(query or "", str):
            raise ValueError("query must be a string")
        if level < 2:
            raise PermissionError("level 1 (presence) may not search content")
        # read-only view: no per-entry dict copies, node_name is
        # resolved by the view; cache_key keys persistent indexes
        nodes, entries, version, cache_key = self.store.view()
        wanted = (ranker or self.default_ranker or "auto").lower()
        if wanted == "auto":
            # resolving auto probes ranker availability; cache 5s
            now = time.monotonic()
            cached = getattr(self, "_auto_ranker_cache", None)
            if cached and now - cached[0] < 5:
                wanted = cached[1]
            else:
                wanted = next((n for n in ("onnx", "http", "tfidf")
                               if n in self.rankers
                               and self.rankers[n].available()[0]), "rule")
                self._auto_ranker_cache = (now, wanted)
        ranked, used, fallback = None, wanted, None
        r = self.rankers.get(wanted)
        if r is None:
            fallback = "unknown ranker %r" % wanted
        elif not (query or "").strip():
            fallback = "empty query"
        else:
            ok, why = r.available()
            if not ok:
                fallback = why
            else:
                # version/cache_key identify the corpus; rankers key
                # their prepared/persistent index on them (rebuilt
                # only when entry content changes)
                try:
                    ranked = r.rank(query, entries, version=version,
                                    cache_key=cache_key)
                except Exception as e:
                    ranked = None
                    fallback = "%s ranker failed: %s" % (wanted, e)
                if ranked is None:
                    ok, why = r.available()
                    fallback = why or "%s ranker failed" % wanted
        if ranked is None:
            used = "rule"
            if "rule" in self.rankers:
                ranked = self.rankers["rule"].rank(
                    query, entries, version=version,
                    cache_key=cache_key)
            else:  # ranker module missing entirely: inline rule scoring
                q = (query or "").strip().lower()
                ranked = []
                for i, e in enumerate(entries):
                    score = 1 if not q else (
                        (2 if q in e["title"].lower() else 0)
                        + (1 if q in e["text"].lower() else 0)
                        + (1 if q in e["node_name"].lower() else 0))
                    if score:
                        ranked.append((i, float(score)))
                ranked.sort(key=lambda h: -h[1])
        hits = [{"node_id": entries[i]["node_id"],
                 "node_name": entries[i]["node_name"],
                 "title": entries[i]["title"],
                 "text": entries[i]["text"], "score": score}
                for i, score in ranked[:limit]]
        return {"query": query or "", "hits": hits, "count": len(hits),
                "total": len(ranked), "limit": limit,
                "nodes": len(nodes), "entries": len(entries),
                "level": level, "ranker": used,
                "ranker_fallback": fallback}

    def capabilities(self, level, target=None):
        # Level 1: list what capabilities/code exist, nothing more.
        pass
        now = int(time.time())
        devs = []
        for n in self.store.view()[0]:
            if target and target not in (n["name"], n["id"]):
                continue
            dev = {"name": n["name"],
                   "online": now - n["last_seen"] <= ONLINE_WINDOW,
                   "capabilities": parse_capabilities(n.get("caps", ""))}
            if level >= 2:
                dev["id"] = n["id"]
            devs.append(dev)
        return {"devices": devs, "count": len(devs), "level": level}

    def call(self, level, owner, target, capability, args="",
             presented_token=None):
        if not all(isinstance(x, str)
                   for x in (target, capability, args)):
            raise ValueError("target/capability/args must be strings")
        if not target or not capability:
            raise ValueError("target and capability required")
        if len(args) > 512 or "\n" in args:
            raise ValueError("args too long or contains newline")
        node, ambiguous = self._resolve_node(
            self.store.view()[0], target)
        if ambiguous:
            raise ValueError(
                "ambiguous target %s: matches one node's name "
                "and another node's id" % target)
        if node is None:
            raise ValueError("unknown target: %s" % target)
        req = None
        for c in parse_capabilities(node.get("caps", "")):
            if c["name"] == capability:
                req = c["level"]
        if req is None or capability not in CAP_FLOORS:
            raise ValueError("unknown capability %s on %s"
                             % (capability, node["name"]))
        # core floor: a declared level below the floor never lowers it
        req = max(req, CAP_FLOORS[capability])
        if not cap_args_ok(capability, args):
            raise PermissionError(
                "parameter outside whitelist for %s" % capability)
        if level < req:
            raise PermissionError(
                "capability %s requires level %d" % (capability, req))
        if req == 3 and not (level >= 3 and owner):
            raise PermissionError(
                "level 3 execute requires owner token confirmation")
        if not self.hq:
            raise ConnectionError("gateway has no HQ connection for calls")
        ok, result, call_id = self.hq.call_capability(
            node["name"], capability, args,
            confirm=(req == 3), expected_sender=node["id"])
        # In-flight revocation recheck: if the caller's token
        # was revoked/downgraded while the call executed, do
        # not deliver the result as authorized. (The node-side
        # effect itself cannot be undone from here.)
        if presented_token:
            rec = self.tokens.resolve_full(presented_token)
            if rec is None or rec["level"] < req or (
                    req == 3 and not rec["owner"]):
                raise PermissionError(
                    "token revoked or downgraded while call in "
                    "flight; result suppressed")
        return {"ok": ok, "target": node["name"], "node_id": node["id"],
                "capability": capability, "required_level": req,
                "level": level, "owner": bool(owner),
                "call_id": call_id, "result": result}

    def write(self, level, action, title, text, node_id="gateway",
              owner=False, token_node_id="", token_owner_id=""):
        if not all(isinstance(x, str) for x in
                   (action or "", title or "", text or "",
                    node_id or "", token_node_id or "",
                    token_owner_id or "")):
            raise ValueError("action/title/text/node_id must be strings")
        if type(level) is not int or level < 3:
            raise PermissionError("write/delete requires level 3 token")
        if action not in ("write", "append", "", "delete"):
            raise ValueError("unknown action: %s" % action)
        # Overlong/frame-breaking fields refused, never truncated.
        _check_entry_fields(
            node_id or "gateway", title,
            None if action == "delete" and not text else (text or ""))
        if self.hq:
            # Native-frame path: entry owner is the gateway identity;
            # caller-supplied node_id is ignored (HQ stamps the verified
            # sender).  Delete can only remove gateway-owned entries.
            if action == "delete":
                removed, total, reply = self.hq.delete_entry(
                    title, text if text else None)
                return {"ok": True, "action": "delete",
                        "removed": removed, "entries": total,
                        "via": "native-frame", "hq_reply": reply,
                        "node_id": self.identity.id}
            # Overflow pre-check against the readable store snapshot.
            # HQ is the authority and its reply is checked below too;
            # an unreadable store (e.g. store.enc without owner seed)
            # must not block a frame write, it only loses the
            # dedup-vs-full distinction, handled after the reply.
            existed = None
            try:
                nodes, entries, _, _ = self.store.view()
                existed = self.store.has_entry(
                    self.identity.id, title, text or "")
                if not existed and MAX_ENTRIES > 0 \
                        and len(entries) >= MAX_ENTRIES:
                    raise StoreFullError(
                        "store_full: entries at cap %d/%d; new entry "
                        "refused before REPORT (delete entries or "
                        "shard to another HQ)"
                        % (len(entries), MAX_ENTRIES))
                if MAX_NODES > 0 and len(nodes) >= MAX_NODES and \
                        not self.store.has_node(self.identity.id):
                    raise StoreFullError(
                        "store_full: nodes at cap %d/%d and gateway "
                        "node is not registered; REPORT would land "
                        "without a node record, refused"
                        % (len(nodes), MAX_NODES))
            except StoreFullError:
                raise
            except StoreError:
                existed = None
            added, total, reply = self.hq.write_entry(title, text or "")
            if added is False and not existed and \
                    MAX_ENTRIES > 0 and total is not None \
                    and total >= MAX_ENTRIES:
                # HQ masks a full-store append as "+0 dedup=N": for an
                # entry that did not already exist that is an
                # overflow refusal, not a successful dedup
                raise StoreFullError(
                    "store_full: HQ reported +0 at total=%d (cap %d) "
                    "for a new entry; not stored (%s)"
                    % (total, MAX_ENTRIES, reply))
            return {"ok": True, "action": "write", "added": added,
                    "dedup": bool(added is False and existed),
                    "entries": total, "via": "native-frame",
                    "hq_reply": reply, "node_id": self.identity.id}
        # Legacy HQ-less mode: direct store.txt rewrite.  A running HQ
        # would overwrite this on its next save; /health says so.  An
        # encrypted store refuses here (Store raises StoreError).
        # A level-3 token here must be bound at issue time to one
        # node + one owner (gen-token --node-id/--owner-id): it can
        # only write/delete that node's entries, never another
        # node's, and delete never fans out across nodes. Unbound
        # legacy tokens are refused (reissue bound).
        if not _valid_binding_node(token_node_id) \
                or not _valid_ipin_id(token_owner_id):
            raise PermissionError(
                "legacy write/delete requires a level-3 token "
                "bound to node+owner (gen-token --node-id "
                "--owner-id); unbound token refused")
        if self.proof_identity is not None \
                and token_owner_id != self.proof_identity.id:
            raise PermissionError(
                "token owner binding does not match gateway owner")
        if node_id and node_id not in ("gateway", token_node_id):
            raise PermissionError(
                "token is bound to node %s; cannot write/delete "
                "as %s" % (token_node_id, node_id))
        if action == "delete":
            removed, total = self.store.delete_entry(
                token_node_id, title, text if text else None)
            return {"ok": True, "action": "delete", "removed": removed,
                    "entries": total, "via": "store-file-legacy",
                    "node_id": token_node_id}
        added, total = self.store.write_entry(token_node_id,
                                              title, text or "")
        return {"ok": True, "action": "write", "added": added,
                "dedup": not added,
                "entries": total, "via": "store-file-legacy",
                "node_id": token_node_id}

def _parse_limit(value, default=50):
    if isinstance(value, bool) \
            or not isinstance(value, (int, str)):
        return default
    try:
        limit = max(1, int(value))
    except (TypeError, ValueError):
        return default
    if MAX_SEARCH_LIMIT > 0:
        limit = min(limit, MAX_SEARCH_LIMIT)
    return limit


# --------------------------------------------------------------------- HTTP
WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"


LOG_REQUESTS = os.environ.get("IPIN_GW_LOG") == "1"


def make_handler(gw):
    _sock_timeout = _env_int("IPIN_GW_SOCKET_TIMEOUT", 30)
    _ws_timeout = _env_int("IPIN_GW_WS_TIMEOUT", 120)

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "ipin-gateway/0.1"
        # Slow-drip bound (same idea as collect's timeout=10):
        # a client trickling headers/body must not pin a handler
        # thread forever. <=0 in env does not disable it.
        timeout = _sock_timeout if _sock_timeout > 0 else 30
        ws_timeout = _ws_timeout if _ws_timeout > 0 else 120

        def handle(self):
            try:
                super().handle()
            except (TimeoutError, ConnectionError, BrokenPipeError):
                self.close_connection = True

        def log_message(self, fmt, *args):
            # per-request stderr logging serializes handler threads and
            # costs real latency under concurrency; opt in with
            # IPIN_GW_LOG=1 when debugging
            if LOG_REQUESTS:
                sys.stderr.write("gw %s %s\n"
                                 % (self.address_string(), fmt % args))

        # -- helpers
        def _auth(self, query, allow_query_token=False):
            # A credential that was presented but is empty or
            # malformed is an invalid token (401), never a
            # downgrade to anonymous: "Authorization: Bearer "
            # with nothing after it must not read as no-token.
            presented = None
            malformed_presented = False
            auth = self.headers.get("Authorization")
            if auth is not None:
                if auth.lower().startswith("bearer ") \
                        and auth[7:].strip():
                    presented = auth[7:].strip()
                else:
                    malformed_presented = True
            if presented is None \
                    and self.headers.get("X-IPIN-Token") is not None:
                if self.headers["X-IPIN-Token"].strip():
                    presented = self.headers["X-IPIN-Token"].strip()
                else:
                    malformed_presented = True
            if presented is None and allow_query_token \
                    and "token" in query:
                # WS only: browser WebSocket clients cannot set
                # headers. Plain HTTP query tokens leak into logs
                # and history, so they are refused there.
                if query["token"][0]:
                    presented = query["token"][0]
                else:
                    malformed_presented = True
            if presented is None and malformed_presented:
                return None
            rec = gw.tokens.resolve_full(presented)
            if rec is not None:
                rec["_presented"] = presented
            return rec

        def _send_json(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _read_json_body(self, max_len=MAX_HTTP_BODY):
            # bounded body: negative/huge Content-Length or a
            # non-object JSON must not hang or crash the handler.
            # Anonymous /collect passes the tighter collect cap.
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > max_len:
                self.close_connection = True  # body left unread
                return None
            # Total body deadline, not just per-recv inactivity:
            # a 1-byte-per-timeout drip must not pin the thread
            # for length x timeout. Env-tunable; <=0 = default.
            budget = _env_int("IPIN_GW_BODY_TIMEOUT", 30)
            if budget <= 0:
                budget = 30
            deadline = time.monotonic() + budget
            chunks = []
            remaining = length
            try:
                while remaining > 0:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        self.close_connection = True
                        return None
                    self.connection.settimeout(left)
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        self.close_connection = True
                        return None
                    chunks.append(chunk)
                    remaining -= len(chunk)
            except (TimeoutError, ConnectionError, OSError):
                self.close_connection = True
                return None
            finally:
                try:
                    self.connection.settimeout(self.timeout)
                except OSError:
                    pass
            raw = b"".join(chunks) if chunks else b"{}"
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                return None
            return body if isinstance(body, dict) else None

        def _guard(self, query, allow_query_token=False):
            if query.get("token") and not allow_query_token:
                self._send_json(401, {
                    "error": "token in query string refused; use "
                             "Authorization: Bearer (query token "
                             "is accepted for /ws only)"})
                return None
            auth = self._auth(query, allow_query_token)
            if auth is None:
                self._send_json(401, {"error": "invalid token"})
                return None
            return auth  # token record dict

        # -- routes
        def do_GET(self):
            u = urlparse(self.path)
            query = parse_qs(u.query, keep_blank_values=True)
            if u.path == "/ws":
                return self._ws(query)
            if u.path.startswith("/public/"):
                # public database: no token/password, fixed level 2,
                # owner-copied rows only (private store never opened)
                try:
                    if u.path == "/public/search":
                        self._send_json(200, gw.public_search(
                            query.get("q", [""])[0],
                            _parse_limit(query.get("limit", [None])[0])))
                    elif u.path == "/public/entry":
                        self._send_json(200, gw.public_entry(
                            query.get("title", [""])[0],
                            query.get("node_id", [""])[0]))
                    elif u.path == "/public/devices":
                        self._send_json(200, gw.public_devices())
                    elif u.path == "/public/capabilities":
                        self._send_json(200, gw.public_capabilities())
                    else:
                        self._send_json(404, {"error": "not found",
                                              "path": u.path})
                except PermissionError as e:
                    self._send_json(403, {"error": str(e), "public": False})
                return
            auth = self._guard(query)
            if auth is None:
                return
            level, owner = auth["level"], auth["owner"]
            try:
                if u.path == "/collect/stats":
                    self._send_json(200, gw.collect_stats(owner))
                elif u.path == "/health":
                    self._send_json(200, gw.health(level, owner))
                elif u.path == "/devices":
                    self._send_json(200, gw.devices(level))
                elif u.path == "/capabilities":
                    self._send_json(200, gw.capabilities(
                        level, query.get("target", [None])[0]))
                elif u.path == "/search":
                    self._send_json(200, gw.search(
                        level, query.get("q", [""])[0],
                        query.get("ranker", [None])[0],
                        _parse_limit(query.get("limit", [None])[0])))
                else:
                    self._send_json(404, {"error": "not found", "path": u.path})
            except PermissionError as e:
                self._send_json(403, {"error": str(e), "level": level})
            except StoreError as e:
                self._send_json(503, {"error": str(e), "code": e.code})
            except sqlite3.Error:
                self._send_json(
                    503, {"error": "collect store unavailable"})

        def _public_readonly(self):
            self._send_json(403, {
                "error": "public database is fixed level 2 read-only",
                "public": True, "level": 2})

        def do_PUT(self):
            if urlparse(self.path).path.startswith("/public/"):
                return self._public_readonly()
            self._send_json(404, {"error": "not found"})

        def do_PATCH(self):
            if urlparse(self.path).path.startswith("/public/"):
                return self._public_readonly()
            self._send_json(404, {"error": "not found"})

        def do_POST(self):
            u = urlparse(self.path)
            query = parse_qs(u.query, keep_blank_values=True)
            if u.path == "/collect":
                # ANONYMOUS BY DESIGN: consented deployment results
                # only; no token (consent is the tool-side menu-14
                # switch), strict whitelist, body <= collect
                # MAX_BODY, per-client + global + attempt rate
                # bounds, IP never stored
                if not gw._collect_limiter.allow_attempt():
                    return self._send_json(
                        429, {"error": "rate limited"})
                body = self._read_json_body(
                    max_len=gw._collect_mod.MAX_BODY)
                if body is None:
                    return self._send_json(
                        400, {"error": "invalid or oversized JSON body"})
                key = gw._collect_mod.client_key(
                    self.client_address[0], self.headers,
                    gw.trusted_proxies)
                try:
                    return self._send_json(
                        200, gw.collect_report(body, key))
                except PermissionError as e:
                    return self._send_json(429, {"error": str(e)})
                except ValueError as e:
                    return self._send_json(400, {"error": str(e)})
                except sqlite3.Error:
                    return self._send_json(
                        503, {"error": "collect store unavailable"})
            if u.path == "/public/call":
                # shared pool: no token, no per-call owner
                # verification; only owner-shared items (data
                # copies read-only, an explicitly shared light.sim
                # is control with whitelist/rate/ttl)
                body = self._read_json_body()
                if body is None:
                    return self._send_json(
                        400, {"error": "invalid or oversized JSON body",
                              "public": True, "level": 2})
                try:
                    result = gw.public_call(body.get("target", ""),
                                            body.get("capability", ""),
                                            body.get("args", ""))
                    return self._send_json(200, result)
                except PermissionError as e:
                    return self._send_json(
                        403, {"error": str(e), "public": True, "level": 2})
                except ConnectionError as e:
                    return self._send_json(502, {"error": str(e)})
                except ValueError as e:
                    return self._send_json(400, {"error": str(e)})
            if u.path.startswith("/public/"):
                return self._public_readonly()
            auth = self._guard(query)
            if auth is None:
                return
            level, owner = auth["level"], auth["owner"]
            if u.path not in ("/entries", "/call", "/public-pool"):
                return self._send_json(404, {"error": "not found", "path": u.path})
            body = self._read_json_body()
            if body is None:
                return self._send_json(
                    400, {"error": "invalid or oversized JSON body"})
            try:
                if u.path == "/public-pool":
                    result = gw.public_pool_admin(
                        owner, body.get("action", ""),
                        body.get("target", ""), body.get("capability", ""),
                        body.get("rate_limit", 30),
                        body.get("window_sec", 60),
                        body.get("ttl_sec", 0),
                        confirm=body.get("confirm"),
                        switch_id=body.get("switch_id", ""),
                        enable_level3=body.get("enable_level3"))
                    return self._send_json(200, result)
                if u.path == "/call":
                    result = gw.call(level, owner, body.get("target", ""),
                                     body.get("capability", ""),
                                     body.get("args", ""),
                                     presented_token=auth.get("_presented"))
                    return self._send_json(200, result)
                result = gw.write(
                    level, body.get("action", "write"),
                    body.get("title", ""), body.get("text", ""),
                    body.get("node_id", "gateway"), owner=owner,
                    token_node_id=auth.get("node_id", ""),
                    token_owner_id=auth.get("owner_id", ""))
                self._send_json(200, result)
            except StoreFullError as e:
                self._send_json(409, {"error": str(e), "code": e.code})
            except StoreError as e:
                self._send_json(503, {"error": str(e), "code": e.code})
            except PermissionError as e:
                self._send_json(403, {"error": str(e), "level": level})
            except ConnectionError as e:
                self._send_json(502, {"error": str(e)})
            except ValueError as e:
                self._send_json(400, {"error": str(e)})

        def do_DELETE(self):  # convenience alias; canonical is POST action=delete
            u = urlparse(self.path)
            query = parse_qs(u.query, keep_blank_values=True)
            if u.path.startswith("/public/"):
                return self._public_readonly()
            auth = self._guard(query)
            if auth is None:
                return
            level, owner = auth["level"], auth["owner"]
            if u.path != "/entries":
                return self._send_json(404, {"error": "not found", "path": u.path})
            try:
                result = gw.write(
                    level, "delete", query.get("title", [""])[0],
                    query.get("text", [None])[0],
                    query.get("node_id", ["gateway"])[0],
                    owner=owner,
                    token_node_id=auth.get("node_id", ""),
                    token_owner_id=auth.get("owner_id", ""))
                self._send_json(200, result)
            except StoreFullError as e:
                self._send_json(409, {"error": str(e), "code": e.code})
            except StoreError as e:
                self._send_json(503, {"error": str(e), "code": e.code})
            except PermissionError as e:
                self._send_json(403, {"error": str(e), "level": level})
            except ConnectionError as e:
                self._send_json(502, {"error": str(e)})
            except ValueError as e:
                self._send_json(400, {"error": str(e)})

        # -- WebSocket (minimal RFC 6455, text frames)
        def _ws(self, query):
            auth = self._guard(query, allow_query_token=True)
            if auth is None:
                return
            presented = auth.get("_presented")
            key = self.headers.get("Sec-WebSocket-Key")
            try:
                key_ok = bool(key) and len(base64.b64decode(
                    key, validate=True)) == 16
            except Exception:
                key_ok = False
            version = self.headers.get("Sec-WebSocket-Version")
            if (self.headers.get("Upgrade", "").lower() != "websocket"
                    or not key_ok
                    or (version is not None and version.strip() != "13")):
                return self._send_json(400, {"error": "websocket upgrade required"})
            accept = base64.b64encode(
                hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
            self.send_response(101, "Switching Protocols")
            self.send_header("Upgrade", "websocket")
            self.send_header("Connection", "Upgrade")
            self.send_header("Sec-WebSocket-Accept", accept)
            self.end_headers()
            self.close_connection = True
            # Idle/drip bound for the upgraded socket (longer
            # than the HTTP header/body timeout; env-tunable,
            # never disabled by <=0).
            try:
                self.connection.settimeout(self.ws_timeout)
            except OSError:
                return
            frag = b""
            frag_opcode = None
            while True:
                try:
                    frame = self._ws_recv()
                except (TimeoutError, ConnectionError, OSError,
                        struct.error, ValueError):
                    return
                if frame is None:
                    return
                fin, opcode, payload = frame
                try:
                    if opcode == 0x8:      # close
                        self._ws_send(0x8, payload[:125])
                        return
                    if opcode == 0x9:      # ping -> pong
                        self._ws_send(0xA, payload)
                        continue
                    if opcode == 0xA:      # pong: ignore
                        continue
                    if opcode in (0x1, 0x2):
                        if frag_opcode is not None:
                            return  # new message mid-fragment
                        frag_opcode = opcode
                    elif opcode == 0x0:
                        if frag_opcode is None:
                            return  # continuation without start
                    else:
                        return  # reserved opcode (recv also checks)
                    if len(frag) + len(payload) > MAX_WS_MESSAGE:
                        return  # SECURITY CAP, before appending
                    frag += payload
                    if not fin:
                        continue
                    message, frag = frag, b""
                    msg_opcode, frag_opcode = frag_opcode, None
                    if msg_opcode != 0x1:
                        # binary is not part of this shell's API
                        self._ws_send(0x8, struct.pack(">H", 1003))
                        return
                    try:
                        text = message.decode("utf-8")
                    except UnicodeDecodeError:
                        self._ws_send(0x8, struct.pack(">H", 1007))
                        return
                    # Re-resolve the token on EVERY message:
                    # revocation/downgrade mid-session takes
                    # effect now, not at reconnect.
                    auth = gw.tokens.resolve_full(presented)
                    if auth is None:
                        self._ws_send(0x1, json.dumps(
                            {"error": "token revoked or invalid"}
                        ).encode())
                        self._ws_send(0x8, b"")
                        return
                    self._ws_send(0x1, self._ws_dispatch(
                        auth, text, presented).encode())
                except (TimeoutError, ConnectionError, OSError,
                        struct.error, ValueError):
                    return

        def _ws_dispatch(self, auth, text, presented=None):
            level, owner = auth["level"], auth["owner"]
            req = {}
            try:
                req = json.loads(text)
                if not isinstance(req, dict):
                    raise ValueError("not an object")
                op = req.get("op", "search")
                if not isinstance(op, str):
                    op = "search"
                q = req.get("q", "")
                ranker = req.get("ranker")
                limit = _parse_limit(req.get("limit"))
            except ValueError:
                req = {}
                op, q, ranker, limit = "search", text, None, 50
                # plain text = query
            try:
                if op == "public_search":
                    result = gw.public_search(q, limit)
                elif op == "public_capabilities":
                    result = gw.public_capabilities()
                elif op == "public_call":
                    result = gw.public_call(req.get("target", ""),
                                            req.get("capability", ""),
                                            req.get("args", ""))
                elif op.startswith("public_"):
                    result = {"error": "public database is fixed level 2 read-only",
                              "public": True, "level": 2}
                elif op == "search":
                    result = gw.search(level, q, ranker, limit)
                elif op == "devices":
                    result = gw.devices(level)
                elif op == "capabilities":
                    result = gw.capabilities(level, req.get("target"))
                elif op == "call":
                    result = gw.call(level, owner, req.get("target", ""),
                                     req.get("capability", ""),
                                     req.get("args", ""),
                                     presented_token=presented)
                elif op == "health":
                    result = gw.health(level, owner)
                else:
                    result = {"error": "unknown op: %s" % op}
            except PermissionError as e:
                result = {"error": str(e), "level": level}
            except StoreError as e:
                result = {"error": str(e), "code": e.code}
            except ConnectionError as e:
                result = {"error": str(e)}
            except sqlite3.Error:
                result = {"error": "collect store unavailable",
                          "level": level}
            except (ValueError, TypeError, AttributeError,
                    KeyError) as e:
                # malformed op fields (non-string target/q/args
                # etc.): error reply, connection stays usable
                result = {"error": str(e)[:200], "level": level}
            return json.dumps(result, ensure_ascii=False)

        def _ws_recv(self):
            """One frame or None (close). Every malformed shape
            -- truncated header/extended-length/mask, RSV bits,
            reserved opcode, unmasked client frame, fragmented
            or oversized control frame, non-minimal length --
            returns None instead of raising into the handler."""
            # One deadline for the whole frame: per-recv
            # inactivity timeout alone lets a drip pin the
            # thread for payload x ws_timeout.
            deadline = time.monotonic() + self.ws_timeout
            def exact(n):
                data = b""
                while len(data) < n:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        raise TimeoutError("ws frame deadline")
                    self.connection.settimeout(left)
                    chunk = self.rfile.read(n - len(data))
                    if not chunk:
                        return None
                    data += chunk
                return data
            head = exact(2)
            if head is None:
                return None
            fin = bool(head[0] & 0x80)
            if head[0] & 0x70:
                return None  # RSV1-3: no extensions negotiated
            opcode = head[0] & 0x0F
            if opcode not in (0x0, 0x1, 0x2, 0x8, 0x9, 0xA):
                return None
            masked = bool(head[1] & 0x80)
            if not masked:
                return None  # client frames must be masked
            length = head[1] & 0x7F
            if length == 126:
                ext = exact(2)
                if ext is None:
                    return None
                length = struct.unpack(">H", ext)[0]
                if length < 126:
                    return None  # non-minimal length encoding
            elif length == 127:
                ext = exact(8)
                if ext is None:
                    return None
                if ext[0] & 0x80:
                    return None  # 64-bit length MSB must be 0
                length = struct.unpack(">Q", ext)[0]
                if length < 65536:
                    return None
            if opcode >= 0x8 and (not fin or length > 125):
                return None  # control frames: unfragmented, <=125
            if length > MAX_WS_MESSAGE:
                # SECURITY CAP: reject before reading the declared
                # payload (fragmented messages are still bounded
                # by the assembled-frag check in the caller).
                return None
            mask = exact(4)
            if mask is None:
                return None
            payload = exact(length) if length else b""
            if payload is None:
                return None
            payload = bytes(b ^ mask[i % 4]
                            for i, b in enumerate(payload))
            if opcode == 0x8 and len(payload) == 1:
                return None  # close body is empty or >=2 bytes
            return fin, opcode, payload

        def _ws_send(self, opcode, payload):
            head = bytes([0x80 | opcode])
            if len(payload) < 126:
                head += bytes([len(payload)])
            elif len(payload) < 65536:
                head += bytes([126]) + struct.pack(">H", len(payload))
            else:
                head += bytes([127]) + struct.pack(">Q", len(payload))
            self.wfile.write(head + payload)
            self.wfile.flush()

    return Handler


class _Server(ThreadingHTTPServer):
    daemon_threads = True
    # listen() backlog (scale knob; default 256, stdlib default
    # 5 resets bursts of writers)
    request_queue_size = max(1, _env_int("IPIN_GW_LISTEN_BACKLOG",
                                         256))
    tls_ctx = None

    def __init__(self, *args, max_threads=None, **kwargs):
        # Handler-thread bound (per-process scale knob, env
        # IPIN_GW_MAX_THREADS, default 128; 0 = unbounded
        # explicit operator opt-in). Without it a slow-drip
        # spray pins one thread per connection until the
        # socket timeout, unbounded.
        if max_threads is None:
            max_threads = _env_int("IPIN_GW_MAX_THREADS", 128)
        self._thread_slots = (threading.BoundedSemaphore(max_threads)
                              if max_threads > 0 else None)
        super().__init__(*args, **kwargs)

    def get_request(self):
        sock, addr = super().get_request()
        # headers and body go out as two small writes; without NODELAY
        # Nagle holds the body for the client's delayed ACK (~40ms)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        return sock, addr

    def process_request(self, request, client_address):
        if self._thread_slots is not None and not \
                self._thread_slots.acquire(blocking=False):
            # At the bound: refuse the new connection instead
            # of spawning another thread. Existing work and
            # the accept loop are unaffected.
            try:
                request.shutdown(socket.SHUT_RDWR)
            except OSError:
                pass
            self.shutdown_request(request)
            return
        try:
            super().process_request(request, client_address)
        except Exception:
            if self._thread_slots is not None:
                self._thread_slots.release()
            raise

    def process_request_thread(self, request, client_address):
        try:
            if self.tls_ctx is not None:
                # TLS handshake in the (bounded) worker thread
                # with its own timeout: wrapping the listening
                # socket made accept() handshake inline, so one
                # silent client blocked every other connection.
                hs = _env_int("IPIN_GW_TLS_HANDSHAKE_TIMEOUT", 10)
                request.settimeout(hs if hs > 0 else 10)
                try:
                    request = self.tls_ctx.wrap_socket(
                        request, server_side=True)
                except (ssl.SSLError, OSError):
                    try:
                        request.close()
                    except OSError:
                        pass
                    return
            super().process_request_thread(request, client_address)
        finally:
            if self._thread_slots is not None:
                self._thread_slots.release()


def serve(gw, host, port, tls=None):
    server = _Server((host, port), make_handler(gw))
    scheme = "http"
    if tls:
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        ctx.load_cert_chain(tls[0], tls[1])
        server.tls_ctx = ctx  # handshake per worker, see _Server
        scheme = "https"
    print("ipin gateway %s://%s:%d store=%s tokens=%s write_path=%s "
          "ranker=%s" % (scheme, host, port, gw.store.path,
                         gw.tokens.path, gw.write_path,
                         gw.default_ranker), flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass


# ---------------------------------------------------------------------- MCP
MCP_TOOLS = [
    {"name": "ipin_devices",
     "description": "List IPIN devices (level 1: online flags only).",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "ipin_search",
     "description": "Search IPIN entries (level >= 2). Optional ranker: auto|rule|tfidf|onnx|http. Optional limit: max hits returned (default 50, max 500 by default, operator may raise via IPIN_GW_MAX_SEARCH_LIMIT); total counts all matches.",
     "inputSchema": {"type": "object",
                     "properties": {"q": {"type": "string"},
                                    "ranker": {"type": "string"},
                                    "limit": {"type": "integer"}},
                     "required": ["q"]}},
    {"name": "ipin_public_search",
     "description": "Search entries the owner marked public (anyone can read): internal read-only copies only, fixed level 2, no token needed. Private entries are never returned. Optional limit: max hits returned (default 50, max 500 by default, operator may raise via IPIN_GW_MAX_SEARCH_LIMIT).",
     "inputSchema": {"type": "object",
                     "properties": {"q": {"type": "string"},
                                    "limit": {"type": "integer"}},
                     "required": ["q"]}},
    {"name": "ipin_capabilities",
     "description": "List callable device/code capabilities with per-capability levels (level 1 lists only). Optional target name/id.",
     "inputSchema": {"type": "object",
                     "properties": {"target": {"type": "string"}}}},
    {"name": "ipin_call",
     "description": "Call a device/code capability at its owner-set level: 1 list (code.list), 2 read (status/files.list/code.read), 3 control/execute/modify (light.sim/code.run native owner code/code.write) requires owner token confirmation. IPIN runs natively resident on the machine, not in a sandbox; sandbox is a tool trial option only.",
     "inputSchema": {"type": "object",
                     "properties": {"target": {"type": "string"},
                                    "capability": {"type": "string"},
                                    "args": {"type": "string"}},
                     "required": ["target", "capability"]}},
    {"name": "ipin_public_capabilities",
     "description": "List level-1/2 capability items the owner marked public (default none, no token needed). Level-3 items are never public.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "ipin_public_call",
     "description": "Call a level-1/2 capability the owner marked public (no per-call owner verification, whitelist+rate limit+ttl). Level-3 control/execute/modify/delete/permissions is always refused publicly.",
     "inputSchema": {"type": "object",
                     "properties": {"target": {"type": "string"},
                                    "capability": {"type": "string"},
                                    "args": {"type": "string"}},
                     "required": ["target", "capability"]}},
    {"name": "ipin_write",
     "description": "Write or delete an IPIN entry (level 3 only).",
     "inputSchema": {"type": "object",
                     "properties": {
                         "action": {"type": "string",
                                    "enum": ["write", "delete"]},
                         "title": {"type": "string"},
                         "text": {"type": "string"},
                         "node_id": {"type": "string"}},
                     "required": ["title"]}},
]


def run_mcp(gw, presented_token):
    auth = gw.tokens.resolve_full(presented_token)
    if auth is None:
        sys.stderr.write("mcp: invalid token\n")
        return 1
    out = sys.stdout

    def reply(mid, result=None, error=None):
        msg = {"jsonrpc": "2.0", "id": mid}
        if error is not None:
            msg["error"] = error
        else:
            msg["result"] = result
        out.write(json.dumps(msg, ensure_ascii=False) + "\n")
        out.flush()

    # Bounded line read (env-tunable; <=0 keeps the default):
    # one endless line must not buffer unbounded in memory.
    max_line = _env_int("IPIN_GW_MCP_MAX_LINE", 65536)
    if max_line <= 0:
        max_line = 65536
    while True:
        raw = sys.stdin.readline(max_line + 2)
        if not raw:
            break
        if len(raw) > max_line and not raw.endswith("\n"):
            # consume the rest of the overlong line in chunks
            while True:
                chunk = sys.stdin.readline(max_line + 2)
                if not chunk or chunk.endswith("\n"):
                    break
            reply(None, error={"code": -32600,
                               "message": "request too large"})
            continue
        line = raw.strip()
        if not line:
            continue
        try:
            req = json.loads(line)
        except ValueError:
            # JSON-RPC parse error, answered -- never silently
            # dropped (a client waiting on a reply would hang
            # and could not tell bad JSON from a dead server).
            reply(None, error={"code": -32700,
                               "message": "parse error"})
            continue
        # Malformed JSON-RPC shapes are answered, never fatal:
        # a non-object request / non-string method / non-object
        # params or arguments must not crash the MCP process.
        if not isinstance(req, dict):
            reply(None, error={"code": -32600,
                               "message": "invalid request"})
            continue
        method, mid = req.get("method", ""), req.get("id")
        if mid is not None and not isinstance(mid, (str, int)) \
                or isinstance(mid, bool):
            reply(None, error={"code": -32600,
                               "message": "invalid request id"})
            continue
        if not isinstance(method, str):
            if mid is not None:
                reply(mid, error={"code": -32600,
                                  "message": "invalid request"})
            continue
        # R5: a JSON-RPC message WITHOUT "id" is a notification and
        # must not be executed as a request. An id-less tools/call
        # used to run a WRITE with no reply, so the caller could not
        # even correlate it (and notification semantics were
        # ignored). Notifications are protocol no-ops here (only
        # notifications/* is meaningful); nothing is executed.
        if mid is None:
            continue
        params = req.get("params")
        if params is None:
            params = {}
        if not isinstance(params, dict):
            if mid is not None:
                reply(mid, error={"code": -32602,
                                  "message": "invalid params"})
            continue
        # Re-resolve on EVERY request: revocation/downgrade
        # mid-session takes effect now, not at process restart.
        auth = gw.tokens.resolve_full(presented_token)
        if auth is None:
            if mid is not None:
                reply(mid, error={
                    "code": -32001,
                    "message": "token revoked or invalid"})
            continue
        level, owner = auth["level"], auth["owner"]
        if method == "initialize":
            pv = params.get("protocolVersion", "2024-11-05")
            reply(mid, {
                "protocolVersion": pv if isinstance(pv, str)
                else "2024-11-05",
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "ipin-gateway", "version": "0.1"},
            })
        elif method.startswith("notifications/"):
            continue  # no reply
        elif method == "ping":
            reply(mid, {})
        elif method == "tools/list":
            reply(mid, {"tools": MCP_TOOLS})
        elif method == "tools/call":
            name = params.get("name", "")
            args = params.get("arguments")
            if args is None:
                args = {}
            try:
                if not isinstance(name, str) \
                        or not isinstance(args, dict):
                    raise ValueError(
                        "tools/call name/arguments malformed")
                if name == "ipin_devices":
                    result = gw.devices(level)
                elif name == "ipin_search":
                    result = gw.search(level, args.get("q", ""),
                                       args.get("ranker"),
                                       _parse_limit(args.get("limit")))
                elif name == "ipin_public_search":
                    result = gw.public_search(
                        args.get("q", ""), _parse_limit(args.get("limit")))
                elif name == "ipin_capabilities":
                    result = gw.capabilities(level, args.get("target"))
                elif name == "ipin_call":
                    result = gw.call(level, owner, args.get("target", ""),
                                     args.get("capability", ""),
                                     args.get("args", ""),
                                     presented_token=presented_token)
                elif name == "ipin_public_capabilities":
                    result = gw.public_capabilities()
                elif name == "ipin_public_call":
                    result = gw.public_call(args.get("target", ""),
                                            args.get("capability", ""),
                                            args.get("args", ""))
                elif name == "ipin_write":
                    result = gw.write(
                        level, args.get("action", "write"),
                        args.get("title", ""), args.get("text", ""),
                        args.get("node_id", "gateway"), owner=owner,
                        token_node_id=auth.get("node_id", ""),
                        token_owner_id=auth.get("owner_id", ""))
                else:
                    raise ValueError("unknown tool: %s" % name)
                reply(mid, {
                    "content": [{"type": "text",
                                 "text": json.dumps(result, ensure_ascii=False)}],
                    "structuredContent": result,
                    "isError": False,
                })
            except Exception as e:
                # Any tool-layer failure (incl. malformed argument
                # types surfacing as TypeError/AttributeError) is
                # an isError reply, never a dead MCP process.
                reply(mid, {
                    "content": [{"type": "text", "text": str(e)}],
                    "isError": True,
                })
        elif mid is not None:
            reply(mid, error={"code": -32601,
                              "message": "method not found: %s" % method})
    return 0


# ---------------------------------------------------------------------- CLI
def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    # bare flags (no subcommand) mean serve
    if not argv or argv[0].startswith("-"):
        argv = ["serve"] + argv
    p = argparse.ArgumentParser(prog="ipin_gateway.py",
                                description="IPIN gateway: HTTP+MCP+WS over HQ store.txt")
    sub = p.add_subparsers(dest="cmd", required=True)

    g = sub.add_parser("gen-token", help="generate a token bound to a level")
    g.add_argument("--level", type=int, choices=[1, 2, 3], default=2)
    g.add_argument("--owner", action="store_true",
                   help="owner token (highest: level 3 + owner)")
    g.add_argument("--label", default="")
    g.add_argument("--tokens", default="tokens.json")
    g.add_argument("--node-id", default="",
                   help="bind token to this node (with --owner-id; "
                        "required for legacy level-3 write/delete)")
    g.add_argument("--owner-id", default="",
                   help="bind token to this owner ipin1... id "
                        "(with --node-id)")

    s = sub.add_parser("serve", help="HTTP/WS(/HTTPS) gateway")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8443)
    s.add_argument("--store", required=True,
                   help="path to HQ store.txt or store.enc")
    s.add_argument("--tokens", default="tokens.json")
    s.add_argument("--tls", nargs=2, metavar=("CERT", "KEY"),
                   help="serve HTTPS/WSS with this cert+key")
    s.add_argument("--hq", default=os.environ.get("IPIN_HQ"),
                     help="HQ HOST:PORT; writes go via native signed "
                          "frames (recommended). Without it: legacy "
                          "store.txt rewrite, HQ can overwrite.")
    s.add_argument("--seed", default=os.environ.get("IPIN_GW_SEED"),
                     help="gateway identity seed file (default: "
                          "gateway.seed beside tokens, 0600)")
    s.add_argument("--hq-id", default=os.environ.get("IPIN_HQ_ID"),
                     help="pinned HQ reply identity ipin1... "
                          "(default: TOFU pin on first REGISTER; "
                          "configure to remove first-connect trust)")
    s.add_argument("--name", default=os.environ.get("IPIN_GW_NAME"),
                     help="node name to register at HQ (default: "
                          "gateway; seed rotation: revoke the old "
                          "identity to reuse the name, or run the "
                          "successor as e.g. gateway2)")
    s.add_argument("--proof-seed",
                   default=os.environ.get("IPIN_PROOF_SEED_FILE"),
                   help="owner/proof seed file (0600) used to sign "
                        "level-3/shared-pool cap proofs after owner-"
                        "token/pool checks; default: gateway identity "
                        "(node must list that id in IPIN_CAP_OWNER_IDS "
                        "for L3, IPIN_CAP_POOL_IDS/IPIN_PRIMARY_HQ_IDS "
                        "for pool). Or $IPIN_PROOF_SEED_HEX")
    s.add_argument("--ranker", default="auto",
                     choices=["auto", "rule", "tfidf", "onnx", "http"],
                     help="default search ranker (auto=best available, "
                          "rule fallback)")
    s.add_argument("--public", default=os.environ.get("IPIN_PUBLIC"),
                     help="separate public database (default: public.db "
                          "beside the private store; missing = off; "
                          "legacy public.json marks are ignored)")
    s.add_argument("--store-seed",
                   default=os.environ.get("IPIN_STORE_SEED_FILE"),
                   help="HQ owner seed file (0600) for decrypting "
                        "store.enc reads; or $IPIN_STORE_SEED_HEX. "
                        "Never printed.")
    s.add_argument("--tfidf-index",
                   default=os.environ.get("IPIN_TFIDF_INDEX"),
                   help="persistent TF-IDF index path (default: "
                        "<store>.tfidf.db for plaintext stores, "
                        "in-memory for store.enc; 'off' disables). "
                        "Index holds plaintext terms: setting it for "
                        "store.enc is an explicit operator opt-in.")
    s.add_argument("--embed-model",
                     default=os.environ.get("IPIN_EMBED_MODEL"),
                     help="ONNX embedding model dir (model.onnx + "
                          "tokenizer.json) for --ranker onnx")
    s.add_argument("--collect", default=os.environ.get("IPIN_COLLECT_DB"),
                     help="deployment-result collect.db (default: "
                          "collect.db beside the store)")
    s.add_argument("--allow-anonymous-level2", action="store_true",
                   default=_env_flag("IPIN_ALLOW_ANONYMOUS_LEVEL2"),
                   help="EXPLICIT OPT-IN: callers with no token get "
                        "level-2 read access to the private store. "
                        "Default off: no token = level 1 presence "
                        "only (private search/devices refused)")
    s.add_argument("--external-anchor",
                     default=os.environ.get("IPIN_GW_EXTERNAL_ANCHOR"),
                     help="external paired-rollback anchor spec: "
                          "file:/path, plain path, or http(s):// "
                          "anchor service (default: "
                          "$IPIN_GW_EXTERNAL_ANCHOR; unset = local "
                          "anchor pair only, status says "
                          "external_anchor=unconfigured)")
    s.add_argument("--external-anchor-stream",
                     default=os.environ.get(
                         "IPIN_GW_EXTERNAL_ANCHOR_STREAM"),
                     help="external anchor stream name (default: "
                          "$IPIN_GW_EXTERNAL_ANCHOR_STREAM or "
                          "derived from the public.db path)")
    s.add_argument("--trusted-proxy", action="append", default=None,
                   metavar="IP_OR_CIDR",
                   help="peer allowed to assert X-Real-IP for "
                        "/collect rate limiting (repeatable; or "
                        "$IPIN_TRUSTED_PROXIES comma list). Default: "
                        "none, X-Real-IP is ignored")

    m = sub.add_parser("mcp", help="MCP server over stdio")
    m.add_argument("--store", required=True,
                   help="path to HQ store.txt or store.enc")
    m.add_argument("--tokens", default="tokens.json")
    m.add_argument("--token", default=os.environ.get("IPIN_TOKEN"),
                   help="caller token (default: $IPIN_TOKEN; none = "
                        "level 1 presence only, private search "
                        "refused, unless --allow-anonymous-level2)")
    m.add_argument("--allow-anonymous-level2", action="store_true",
                   default=_env_flag("IPIN_ALLOW_ANONYMOUS_LEVEL2"),
                   help="EXPLICIT OPT-IN: no-token MCP callers get "
                        "level-2 private read access (default off)")
    m.add_argument("--hq", default=os.environ.get("IPIN_HQ"),
                     help="HQ HOST:PORT; writes go via native signed "
                          "frames (recommended). Without it: legacy "
                          "store.txt rewrite, HQ can overwrite.")
    m.add_argument("--seed", default=os.environ.get("IPIN_GW_SEED"),
                     help="gateway identity seed file (default: "
                          "gateway.seed beside tokens, 0600)")
    m.add_argument("--hq-id", default=os.environ.get("IPIN_HQ_ID"),
                     help="pinned HQ reply identity ipin1... "
                          "(see serve --hq-id)")
    m.add_argument("--name", default=os.environ.get("IPIN_GW_NAME"),
                     help="node name to register at HQ (default: "
                          "gateway; see serve --name)")
    m.add_argument("--proof-seed",
                   default=os.environ.get("IPIN_PROOF_SEED_FILE"),
                   help="owner/proof seed file (0600) for cap proofs; "
                        "default: gateway identity (see serve)")
    m.add_argument("--ranker", default="auto",
                     choices=["auto", "rule", "tfidf", "onnx", "http"],
                     help="default search ranker (auto=best available, "
                          "rule fallback)")
    m.add_argument("--public", default=os.environ.get("IPIN_PUBLIC"),
                     help="separate public database (default: public.db "
                          "beside the private store; missing = off; "
                          "legacy public.json marks are ignored)")
    m.add_argument("--store-seed",
                   default=os.environ.get("IPIN_STORE_SEED_FILE"),
                   help="HQ owner seed file (0600) for decrypting "
                        "store.enc reads; or $IPIN_STORE_SEED_HEX. "
                        "Never printed.")
    m.add_argument("--tfidf-index",
                   default=os.environ.get("IPIN_TFIDF_INDEX"),
                   help="persistent TF-IDF index path (default: "
                        "<store>.tfidf.db for plaintext stores, "
                        "in-memory for store.enc; 'off' disables). "
                        "Index holds plaintext terms: setting it for "
                        "store.enc is an explicit operator opt-in.")
    m.add_argument("--embed-model",
                     default=os.environ.get("IPIN_EMBED_MODEL"),
                     help="ONNX embedding model dir (model.onnx + "
                          "tokenizer.json) for --ranker onnx")

    m.add_argument("--external-anchor",
                     default=os.environ.get("IPIN_GW_EXTERNAL_ANCHOR"),
                     help="external paired-rollback anchor spec: "
                          "file:/path, plain path, or http(s):// "
                          "anchor service (default: "
                          "$IPIN_GW_EXTERNAL_ANCHOR; unset = local "
                          "anchor pair only, status says "
                          "external_anchor=unconfigured)")
    m.add_argument("--external-anchor-stream",
                     default=os.environ.get(
                         "IPIN_GW_EXTERNAL_ANCHOR_STREAM"),
                     help="external anchor stream name (default: "
                          "$IPIN_GW_EXTERNAL_ANCHOR_STREAM or "
                          "derived from the public.db path)")
    a = sub.add_parser(
        "anchor-serve",
        help="reference external-anchor HTTP service "
             "(monotonic counter; bearer token from "
             "$IPIN_ANCHOR_TOKEN, loopback/LAN or behind TLS "
             "proxy only)")
    a.add_argument("--host", default="127.0.0.1")
    a.add_argument("--port", type=int, default=0,
                   help="listen port (default: ephemeral, printed)")
    a.add_argument("--anchor-file", required=True,
                   help="anchor store file (outside the public.db "
                        "directory, on a host the rollback "
                        "attacker cannot write)")

    w = sub.add_parser("wipe", help="owner wipe: erase gateway identity, "
                       "private store copy, shared pool and tokens "
                       "(double confirmation; no normal uninstall)")
    w.add_argument("--store", required=True)
    w.add_argument("--tokens", default="tokens.json")
    w.add_argument("--seed", default=os.environ.get("IPIN_GW_SEED"))
    w.add_argument("--public", default=os.environ.get("IPIN_PUBLIC"))
    w.add_argument("--tfidf-index",
                   default=os.environ.get("IPIN_TFIDF_INDEX"))

    args = p.parse_args(argv)
    if args.cmd == "wipe":
        # No backdoor: forgotten owner token + no seed backup means
        # wipe and reinstall with a new identity, nothing else.
        public = args.public or os.path.join(
            os.path.dirname(os.path.abspath(args.store)), "public.db")
        seed = args.seed or os.path.join(
            os.path.dirname(os.path.abspath(args.tokens)), "gateway.seed")
        root, _ext = os.path.splitext(args.store)
        index = args.tfidf_index or (args.store + ".tfidf.db")
        # both store forms + the TF-IDF index (plaintext terms) are
        # private copies: wipe must not leave any of them behind
        targets = [args.store, root + ".enc", root + ".txt",
                   index, public, public + "-wal", public + "-shm",
                   public + ".caps.key", public + ".anchor",
                   public + ".anchor.lock",
                   args.tokens, seed]
        if os.environ.get("IPIN_GW_CAPS_KEY"):
            targets.append(os.path.abspath(
                os.environ["IPIN_GW_CAPS_KEY"]))
        if os.environ.get("IPIN_GW_PUBLIC_ANCHOR"):
            targets.append(os.path.abspath(
                os.environ["IPIN_GW_PUBLIC_ANCHOR"]))
        targets = list(dict.fromkeys(targets))
        print("wipe targets: %s" % ", ".join(targets))
        print("Type CONFIRM to continue: ", end="", flush=True)
        if sys.stdin.readline().strip() != "CONFIRM":
            print("wipe aborted"); return 2
        print("Second confirmation: type WIPE gateway : ",
              end="", flush=True)
        if sys.stdin.readline().strip() != "WIPE gateway":
            print("wipe aborted"); return 2
        removed = 0
        for path in targets:
            try:
                # Only regular files are overwritten: opening a
                # FIFO would hang the wipe, a symlink must not
                # redirect the overwrite onto its target.
                if stat.S_ISREG(os.lstat(path).st_mode):
                    fd = os.open(path, os.O_WRONLY
                                 | getattr(os, "O_NOFOLLOW", 0)
                                 | getattr(os, "O_NONBLOCK", 0))
                    with os.fdopen(fd, "wb") as f:
                        f.write(b"\0" * min(
                            os.path.getsize(path), 65536))
                os.remove(path); removed += 1
            except OSError:
                pass
        print("wiped: %d files removed; identity invalid, "
              "reinstall creates a new identity" % removed)
        return 0
    if args.cmd == "gen-token":
        tokens = Tokens(args.tokens)
        try:
            token = tokens.generate(
                args.level, args.label, args.owner,
                node_id=args.node_id, owner_id=args.owner_id)
        except ValueError as e:
            print("gen-token refused: %s" % e, file=sys.stderr)
            return 2
        print(token)
        print("level=%d owner=%s label=%s tokens=%s (mode 0600)"
              % (3 if args.owner else args.level, bool(args.owner),
                 args.label, args.tokens), file=sys.stderr)
        return 0
    if args.cmd == "anchor-serve":
        store = FileExternalAnchor(args.anchor_file)
        srv = serve_anchor_http(store, args.host, args.port)
        print("external anchor service listening %s:%d file=%s "
              "auth=%s" % (args.host, srv.server_address[1],
                           args.anchor_file,
                           "bearer" if os.environ.get(
                               "IPIN_ANCHOR_TOKEN") else "none"),
              flush=True)
        try:
            srv.serve_forever()
        except KeyboardInterrupt:
            pass
        return 0
    trusted = getattr(args, "trusted_proxy", None) or [
        x.strip() for x in
        os.environ.get("IPIN_TRUSTED_PROXIES", "").split(",")
        if x.strip()]
    gw = Gateway(args.store, args.tokens, hq_addr=args.hq,
                 seed_path=args.seed, ranker=args.ranker,
                 embed_model=args.embed_model, public_path=args.public,
                 collect_path=getattr(args, "collect", None),
                 store_seed_path=getattr(args, "store_seed", None),
                 tfidf_index_path=getattr(args, "tfidf_index", None),
                 allow_anonymous_level2=getattr(
                     args, "allow_anonymous_level2", False),
                 trusted_proxies=trusted or None,
                 proof_seed_path=getattr(args, "proof_seed", None),
                 name=getattr(args, "name", None),
                 hq_id=getattr(args, "hq_id", None),
                 external_anchor=getattr(
                     args, "external_anchor", None),
                 external_anchor_stream=getattr(
                     args, "external_anchor_stream", None))
    if args.cmd == "serve":
        serve(gw, args.host, args.port, args.tls)
        return 0
    if args.cmd == "mcp":
        return run_mcp(gw, args.token)
    return 2


if __name__ == "__main__":
    sys.exit(main())
