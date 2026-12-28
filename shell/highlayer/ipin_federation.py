#!/usr/bin/env python3
"""IPIN high-layer federation aggregation server (PARTIAL, 2026-12-26).

Closes the gap named in paper section 5.8: until now cross-shard
aggregation was client fan-out. This server is the high layer:

  mid shard --JOIN_REQUEST(30) mid->high-->  THIS SERVER
  approver  --JOIN_DECISION(31) approve--->  shard enters registry
  AI caller --LABEL_QUERY(18)------------->  server fans out to the
                                             approved shards whose
                                             Bloom tag summary may
                                             match (all of them when
                                             a summary is missing or
                                             expired), merges/dedupes
  AI caller --FETCH_REQUEST(20)----------->  routed to the shard
                                             holding the eid, which
                                             forwards to the live node;
                                             original returns through
                                             the high layer

No new frame types: only the frozen label/join frames (16-22,
30/31, core/FREEZE.md) are reused. The shard endpoint rides in the
JOIN_REQUEST name field as "shard-name@host:port"; the high layer
dials it only after an approver-signed JOIN_DECISION (confirm=1,
replay-guarded) or operator pre-approval in config. An unapproved
shard is never queried and its index never enters the private
retrieval surface. Revoke takes effect on the next query.

Permission model (same three levels):
  caller level is mapped server-side from the verified frame sender
  (--levels/--owners/--approved-callers); a payload level claim only
  caps, never raises. Level-1 / never-approved strangers are denied
  query and fetch with zero content and zero shard fan-out.
  Forwarding to a shard caps at the caller's level/owner flag
  (LABEL_QUERY/FETCH_REQUEST payload level+owner). The shard
  operator therefore registers the high identity at level 3 / owner
  and trusts the high layer to cap per caller -- that trust boundary
  is explicit: the shard does not see the original caller's
  signature (no such field in the frozen frames), so a compromised
  high layer could read level-3 entries of its approved shards.
  Entries' min_level is still enforced at the shard on every
  forwarded call.

Bloom shard selection (2026-12-26): each approved shard reports a
Bloom summary of its label tokens (payload extension inside frozen
frames 18/19, identity-gated to owner/level-3 senders at the shard;
two filters, level<=2 entries and all entries). A query fans out
only to shards whose summary may contain a query token. False
positives query an extra shard; a fresh summary has no false
negatives. A shard with a missing/expired summary is always
included (fallback), summaries are refreshed by a background
poller and piggybacked on forwarded queries, and a zero-hit
pruned query retries the pruned shards once -- so staleness inside
one refresh interval can at worst delay a partial hit, never turn
a hit into an empty result. --no-bloom restores full fan-out.

Root-cause isolation (2026-12-26): query, fetch and Bloom-refresh
each get their own shard connection, lock and circuit breaker. A
slow fetch (node wait up to 5s) or a summary poll used to hold the
single shard lock/connection and open the shared breaker, turning
one slow operation into a query dead zone on a live shard. The
fan-out executor is persistent and bounded; spawning an executor
per query leaked threads behind hung shards without bound.

Scale budgets (2026-12-26 128-shard root cause): query/fetch
in-flight budget scales with approved shard count (2 full fan-outs,
floor 128) instead of a fixed 128 == shard count; Bloom refresh
has its own executor+budget and can never occupy query workers or
query in-flight slots (refresh starved first query at 128 shards).

Dead-shard fast fail (2026-12-26): a shard call gets a short
deadline (--shard-timeout-s, default 2s connect+reply), a timeout
is never retried inside the same query, and any failure opens a
per-shard circuit breaker for --shard-cooldown-s (default 5s):
queries in the cooldown name the shard in shards_failed
immediately without dialing it, so dead/hung shards cannot drag
every query to the timeout. After the cooldown the next call is
the probe; success closes the breaker. Fan-out also stops
waiting at the deadline instead of blocking on executor shutdown.

Honest limits (PARTIAL): loopback-isolated tested only; no WAN/NAT
shard reachability (endpoint must be dialable by the high layer),
no shard discovery, no direct node->high index=none handling here
(that stays with MidServer role=high), capability-call federation
routes by node->shard learned from query hits (unknown node =
error, never fan-out an execute), registry state is a local JSON file, one in-flight
call per shard connection (serialized per shard, parallel across
shards).
"""
import argparse
from collections import deque
import json
import os
import re
import socket
import stat
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor, as_completed
from concurrent.futures import TimeoutError as _FutTimeout

HERE = os.path.dirname(os.path.abspath(__file__))
for _rel in ("../midlayer", "../gateway"):
    _p = os.path.normpath(os.path.join(HERE, _rel))
    if _p not in sys.path:
        sys.path.insert(0, _p)
import ipin_midlayer as M  # noqa: E402
from ipin_gateway import Identity  # noqa: E402

_NAME_RE = re.compile(r"^([A-Za-z0-9_.\-]{1,48})@"
                      r"([A-Za-z0-9_.\-]{1,253}):([0-9]{1,5})$")
def _env_int(name, default):
    """Operator scale knob from env; unset/invalid -> default.
    Scale caps: 0 (or negative) = no cap, explicit operator
    opt-in; defaults unchanged. Read at import: set before
    start (or use the serve CLI flags, which override)."""
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


# Scale caps (env/CLI-tunable, 0 = no cap; defaults unchanged).
# NOTE: raising MAX_LIMIT here only helps if shards also raise
# IPIN_MID_MAX_QUERY_LIMIT, else shards refuse the larger limit.
MAX_SHARDS = _env_int("IPIN_FED_MAX_SHARDS", 512)
MAX_LIMIT = _env_int("IPIN_FED_MAX_LIMIT", 1000)
# Learned eid/node -> shard route cache bound (0 = unbounded,
# the old behaviour; eviction is safe: fetch falls back to
# fan-out, cap calls need a fresh query to re-learn the route).
ROUTE_CACHE_MAX = _env_int("IPIN_FED_ROUTE_CACHE_MAX", 0)
# Join-approval bounds (per high instance, security caps, not
# network scale limits; R4 B10): pending shard joins expire
# and are capped globally + per sender, consumed decision ids
# are bounded oldest-first (a pruned approve replay still
# cannot revive a revoked shard: approve needs a fresh
# pending join, and the tombstone persists in state).
MAX_JOIN_PENDING = max(1, _env_int("IPIN_FED_MAX_JOIN_PENDING",
                                   4096))
MAX_JOIN_PENDING_PER_SENDER = max(
    1, _env_int("IPIN_FED_MAX_JOIN_PENDING_PER_SENDER", 8))
JOIN_PENDING_TTL_S = _env_int("IPIN_FED_JOIN_PENDING_TTL_S",
                              3600)
if JOIN_PENDING_TTL_S < 0:
    JOIN_PENDING_TTL_S = 3600
MAX_JOIN_DECIDED = max(1, _env_int("IPIN_FED_MAX_JOIN_DECIDED",
                                   8192))


def parse_shard_name(name):
    """'shard-name@host:port' -> (name, host, port) or None."""
    m = _NAME_RE.match(name or "")
    if not m:
        return None
    port = int(m.group(3))
    if not 1 <= port <= 65535:
        return None
    return m.group(1), m.group(2), port


class ShardDown(ConnectionError):
    """Circuit breaker open: shard failed recently, fail fast."""


class _Lane:
    """One operation lane to a shard: own connection/lock/breaker."""
    __slots__ = ("client", "lock", "down_until", "last_error")

    def __init__(self):
        self.client = None
        self.lock = threading.Lock()
        self.down_until = 0.0
        self.last_error = ""


class _Shard:
    __slots__ = ("sid", "name", "host", "port", "lanes",
                 "bloom", "bloom_at", "bloom_ttl", "bloom_meta")

    def __init__(self, sid, name, host, port):
        self.sid, self.name = sid, name
        self.host, self.port = host, port
        self.lanes = {name: _Lane()
                      for name in ("query", "fetch", "refresh", "cap")}
        self.bloom = None       # {2: BloomFilter, 3: BloomFilter}
        self.bloom_at = 0.0     # monotonic receipt time
        self.bloom_ttl = 0.0
        self.bloom_meta = {}

    def close(self):
        for lane in self.lanes.values():
            if lane.client is not None:
                lane.client.close()
                lane.client = None


class _Budget:
    """Non-blocking in-flight budget with a dynamic limit.
    Fixed BoundedSemaphore(128) equalled shard count at 128 shards:
    one full fan-out saturated it, queries failed fan-out saturated
    with breakers open on healthy shards."""
    def __init__(self):
        self._lock = threading.Lock(); self._used = 0
    def acquire(self, limit):
        with self._lock:
            if self._used >= max(1, int(limit)): return False
            self._used += 1; return True
    def release(self):
        with self._lock: self._used = max(0, self._used - 1)
    @property
    def used(self):
        with self._lock: return self._used


class FederationServer:
    """High layer: shard registry + cross-shard query/fetch merge.

    levels: {caller_id: 1|2|3}; owners: owner caller ids (level 3);
    approved_callers: caller ids approved at level 2;
    join_owners: approver ids allowed to sign JOIN_DECISION for
    shards (the server identity itself is also an approver);
    preapproved_shards: {shard_id: (name, host, port)} operator
    config, counts as approval; state_path: JSON registry file
    (approved shards + consumed decision ids) persisted atomically.
    bloom: shard selection by Bloom tag summary (missing/expired
    summary falls back to including the shard); bloom_ttl_s caps
    summary age regardless of the shard-declared TTL;
    bloom_refresh_s is the background summary poll interval;
    bloom_retry_on_empty retries pruned shards once on zero hits.
    """

    def __init__(self, identity, levels=None, owners=None,
                 approved_callers=None, join_owners=None,
                 preapproved_shards=None, state_path=None,
                 bloom=True, bloom_ttl_s=60.0, bloom_refresh_s=15.0,
                 bloom_retry_on_empty=True,
                 shard_timeout_s=2.0, shard_cooldown_s=5.0,
                 shard_fetch_timeout_s=6.0, max_conns=None,
                 max_shards=None, max_limit=None,
                 fanout_workers=0, refresh_workers=0,
                 dispatch_workers=0, dispatch_queue=0,
                 refresh_budget=0, listen_backlog=0,
                 route_cache_max=None, query_cache_s=None,
                 max_join_pending=None,
                 max_join_pending_per_sender=None,
                 join_pending_ttl_s=None, max_join_decided=None):
        # Scale knobs: None -> env/default constants above;
        # worker/budget/backlog 0 -> auto-scale with shard /
        # connection scale (formulas below preserve the old
        # fixed values at the old default scale: 512 shards /
        # 256 conns -> fanout 128, refresh 8+budget 16,
        # dispatch 32+128, backlog 256).
        self.max_shards = MAX_SHARDS if max_shards is None \
            else int(max_shards)
        self.max_limit = MAX_LIMIT if max_limit is None \
            else int(max_limit)
        self.route_cache_max = ROUTE_CACHE_MAX \
            if route_cache_max is None else int(route_cache_max)
        if max_conns is None:
            max_conns = _env_int("IPIN_FED_MAX_CONNS", 256)
        self.max_conns = max(1, int(max_conns))
        _shards_for_scale = self.max_shards if self.max_shards > 0 \
            else 512  # unlimited registry: size pools for 512,
            # operator raises worker env/CLI for larger fleets
        self.shard_timeout_s = max(0.1, float(shard_timeout_s))
        self.shard_cooldown_s = max(0.0, float(shard_cooldown_s))
        # Fetch legitimately waits on a live node (mid waits 5s);
        # giving it the 2s query deadline made healthy shards
        # trip the breaker on every slow fetch.
        self.shard_fetch_timeout_s = max(
            0.1, float(shard_fetch_timeout_s))
        self._conn_sem = threading.BoundedSemaphore(self.max_conns)
        # Persistent bounded fan-out pool + in-flight cap. A fresh
        # executor per query leaked its threads behind hung shards
        # (shutdown(wait=False)), growing without bound.
        try: threading.stack_size(256 * 1024)
        except (ValueError, RuntimeError): pass
        # One worker per shard at registry scale: fan-out is
        # network/native-verify bound (ctypes releases the GIL),
        # so 448 shards need 448 concurrent asks, not 448/4
        # waves. Thread stacks are 256K virtual (set above).
        self.fanout_workers = max(1, int(fanout_workers)
                                  or _env_int(
                                      "IPIN_FED_FANOUT_WORKERS", 0)
                                  or max(128, _shards_for_scale))
        self._executor = ThreadPoolExecutor(
            max_workers=self.fanout_workers)
        self._inflight = _Budget()
        self.refresh_workers = max(1, int(refresh_workers)
                                   or _env_int(
                                       "IPIN_FED_REFRESH_WORKERS", 0)
                                   or max(8, min(
                                       64, _shards_for_scale // 64)))
        self._refresh_executor = ThreadPoolExecutor(
            max_workers=self.refresh_workers)
        self._refresh_budget = _Budget()
        self.refresh_budget_limit = max(
            1, int(refresh_budget) or _env_int(
                "IPIN_FED_REFRESH_BUDGET", 0)
            or max(16, min(256, _shards_for_scale // 32)))
        # Caller-frame dispatch: inline handling made one slow
        # FETCH block later QUERY frames on the same caller
        # connection (reproduced 2.8s). Join stays inline.
        self.dispatch_workers = max(1, int(dispatch_workers)
                                    or _env_int(
                                        "IPIN_FED_DISPATCH_WORKERS",
                                        0)
                                    or max(32, min(
                                        256, self.max_conns // 8)))
        self._dispatch = ThreadPoolExecutor(
            max_workers=self.dispatch_workers)
        self._dispatch_sem = threading.BoundedSemaphore(max(
            1, int(dispatch_queue) or _env_int(
                "IPIN_FED_DISPATCH_QUEUE", 0)
            or 4 * self.dispatch_workers))
        self.listen_backlog = max(1, int(listen_backlog)
                                  or _env_int(
                                      "IPIN_FED_LISTEN_BACKLOG", 0)
                                  or max(128, min(
                                      4096, self.max_conns)))
        self.bloom_enabled = bool(bloom)
        self.bloom_ttl_s = float(bloom_ttl_s)
        self.bloom_refresh_s = float(bloom_refresh_s)
        self.bloom_retry_on_empty = bool(bloom_retry_on_empty)
        self._refresher_started = False
        self.identity = identity
        self.levels = dict(levels or {})
        # R5 mid: levels mapping must be validated like the
        # midlayer's. An unchecked value (e.g. 9, "3", True) used
        # to pass straight into _effective() and grant more than
        # the three-level model allows.
        for _k, _v in self.levels.items():
            if not isinstance(_k, str) or not _k \
                    or type(_v) is not int or _v not in (1, 2, 3):
                raise ValueError(
                    "levels[%r] must map a sender id to 1, 2 or 3"
                    % (_k,))
        self.owners = set(owners or [])
        self.approved_callers = set(approved_callers or []) \
            | set(self.levels) | self.owners
        self.join_owners = set(join_owners or []) | self.owners
        self.shards = {}        # shard_id -> _Shard (approved only)
        # pending: join_id -> (sid, name, host, port, expires)
        self.pending = {}
        self.decided = {}       # consumed decision ids (bounded)
        self.revoked = set()    # shard tombstones (persisted)
        self.state_error = None
        def _pos(value, default, name):
            v = default if value is None else int(value)
            if v < 1:
                raise ValueError("%s must be >= 1" % name)
            return v
        self.max_join_pending = _pos(
            max_join_pending, MAX_JOIN_PENDING,
            "max_join_pending")
        self.max_join_pending_per_sender = _pos(
            max_join_pending_per_sender,
            MAX_JOIN_PENDING_PER_SENDER,
            "max_join_pending_per_sender")
        self.max_join_decided = _pos(
            max_join_decided, MAX_JOIN_DECIDED,
            "max_join_decided")
        self.join_pending_ttl_s = (
            JOIN_PENDING_TTL_S if join_pending_ttl_s is None
            else float(join_pending_ttl_s))
        if self.join_pending_ttl_s < 0:
            raise ValueError(
                "join_pending_ttl_s must be >= 0 (0 = no expiry)")
        self.eid_shard = {}     # eid -> shard_id (learned from hits)
        self.node_shard = {}    # node_id -> shard_id (from hits)
        # Opt-in query-result cache (default OFF): repeated
        # identical queries within the TTL skip fan-out. Key
        # includes q/level/owner/limit + selected shard ids, so
        # join/revoke changes the key; only complete (no failed
        # shard) results are cached. Trade-off is explicit:
        # new reports / permission changes inside the TTL are
        # not seen. Operator opts in via param/env/CLI.
        self.query_cache_s = float(
            _env_int("IPIN_FED_QUERY_CACHE_S", 0)
            if query_cache_s is None else query_cache_s)
        self._query_cache = {}  # key -> (monotonic_at, result)
        self.state_path = state_path
        self._lock = threading.Lock()
        self.sock = None
        self.port = None
        for sid, (name, host, port) in \
                (preapproved_shards or {}).items():
            # R4 B13: an invalid shard id in config is an
            # explicit operator error at startup, not a
            # ValueError surfacing per query/fetch later.
            if Identity.pub_from_id(sid) is None:
                raise ValueError(
                    "preapproved shard id is not a valid ipin "
                    "identity: %r" % (sid,))
            if parse_shard_name("%s@%s:%s" % (name, host, port)) \
                    is None:
                raise ValueError(
                    "preapproved shard %s endpoint invalid: "
                    "%r@%r:%r" % (sid, name, host, port))
            self.shards[sid] = _Shard(sid, name, host, int(port))
        self._load_state()
        self._state_stamp_cached = self._state_stamp()

    # ------------------------------------------------------ registry
    def _state_stamp(self):
        """(ino, mtime_ns, size) of the state file, or None."""
        if not self.state_path:
            return None
        try:
            st = os.stat(self.state_path)
            return (st.st_ino, st.st_mtime_ns, st.st_size)
        except OSError:
            return None

    def _refresh_state_if_changed(self):
        """R5 B-H2: adopt a peer instance's revocation before
        serving a caller. One stat per frame; only a changed
        state file does IO (under the state lock + self._lock).
        Without this, instance A revoking a shard never reached
        instance B: B kept fanning queries out to it until a
        restart."""
        if not self.state_path:
            return
        cur = self._state_stamp()
        if cur is None or cur == self._state_stamp_cached:
            return
        lock_fd = None
        try:
            lock_fd = M._acquire_file_lock(
                self.state_path + ".lock")
            if lock_fd is None:
                raise OSError("federation state locking unavailable")
            with self._lock:
                self._refresh_state_locked()
        except Exception as e:  # fail closed like a load failure
            self.state_error = str(e)
            with self._lock:
                for sid in list(self.shards):
                    self._drop_shard(sid)
            print("federation state refresh refused: %s" % e,
                  file=sys.stderr)
        finally:
            M._release_file_lock(lock_fd)
            self._state_stamp_cached = self._state_stamp()
    def _parse_state_disk(self):
        """Validated registry state from disk, or None when no
        state file exists. Raises on symlink/FIFO/corrupt/
        invalid records; applies nothing. Old state files
        without "revoked" load with no tombstones."""
        if not self.state_path \
                or not os.path.exists(self.state_path):
            return None
        if os.path.islink(self.state_path):
            raise ValueError("federation state is a symlink")
        flags = (os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_NONBLOCK", 0))
        fd = os.open(self.state_path, flags)
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                raise ValueError(
                    "federation state is not a regular file")
            if st.st_size > (16 << 20):
                raise ValueError("federation state oversize")
            chunks = []
            while True:
                chunk = os.read(fd, 1 << 20)
                if not chunk:
                    break
                chunks.append(chunk)
            raw = b"".join(chunks)
        finally:
            os.close(fd)
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict) \
                or not isinstance(data.get("shards", {}), dict) \
                or not isinstance(data.get("decided", []), list) \
                or not isinstance(data.get("revoked", []), list):
            raise ValueError("federation state malformed")
        # R5 mid: the registry must be signed by THIS high
        # identity. Unsigned / wrongly signed state is refused
        # (fail closed): an editor could otherwise strip a
        # revoked tombstone, re-point a shard, or forge decided
        # ids without a trace.
        sig = data.get("sig")
        if not isinstance(sig, str) or \
                not re.fullmatch(r"[0-9a-f]{128}", sig):
            raise ValueError("federation state unsigned "
                             "(signature missing); refusing")
        _body = {k: v for k, v in data.items() if k != "sig"}
        _msg = b"IPIN-FED-STATE-1\n" + json.dumps(
            _body, sort_keys=True, separators=(",", ":")).encode()
        if not Identity.verify(self.identity.pub, _msg,
                               bytes.fromhex(sig)):
            raise ValueError("federation state signature invalid")
        revoked = set()
        for sid in data.get("revoked", []):
            if not isinstance(sid, str) \
                    or Identity.pub_from_id(sid) is None:
                raise ValueError(
                    "federation state revoked entry invalid")
            revoked.add(sid)
        shards = {}
        for sid, rec in (data.get("shards") or {}).items():
            if Identity.pub_from_id(sid) is None \
                    or not isinstance(rec, dict) \
                    or parse_shard_name(
                        "%s@%s:%s" % (rec.get("name"),
                                      rec.get("host"),
                                      rec.get("port"))) is None:
                raise ValueError(
                    "federation state shard entry invalid: %r"
                    % (sid,))
            if sid not in revoked:
                shards[sid] = (rec["name"], rec["host"],
                               int(rec["port"]))
        decided = {}
        for jid in data.get("decided", []):
            if not isinstance(jid, str) or not re.fullmatch(
                    r"[A-Za-z0-9._-]{1,64}", jid):
                raise ValueError(
                    "federation state decided entry invalid")
            decided[jid] = None
        while len(decided) > self.max_join_decided:
            decided.pop(next(iter(decided)))
        return {"shards": shards, "decided": decided,
                "revoked": revoked}

    def _load_state(self):
        if not self.state_path:
            return
        lock_fd = None
        try:
            lock_fd = M._acquire_file_lock(
                self.state_path + ".lock")
            if lock_fd is None:
                raise OSError(
                    "federation state locking unavailable")
            disk = self._parse_state_disk()
            if disk is None:
                return  # fresh registry: preapproved stand
            self.revoked = disk["revoked"]
            # Tombstones override preapproved config: a revoked
            # shard must not revive on restart (R4 B4 class).
            for sid in self.revoked:
                self.shards.pop(sid, None)
            for sid, (name, host, port) in \
                    disk["shards"].items():
                self.shards[sid] = _Shard(sid, name, host, port)
            self.decided = disk["decided"]
        except Exception as e:
            # Fail closed: unreadable/corrupt state drops every
            # config/state shard instead of reviving a revoked
            # one or crashing startup (R4 B1 class).
            self.state_error = str(e)
            self.shards.clear()
            self.decided = {}
            print("federation state refused: %s" % e,
                  file=sys.stderr)
        finally:
            M._release_file_lock(lock_fd)

    def _refresh_state_locked(self):
        """Merge a peer instance's persisted registry before a
        decision. Caller holds self._lock and the state file
        lock. Returns False (fail closed, registry cleared)
        when the disk state is unreadable."""
        if not self.state_path:
            return True
        try:
            disk = self._parse_state_disk()
        except Exception as e:
            self.state_error = str(e)
            self.shards.clear()
            print("federation state refresh refused: %s" % e,
                  file=sys.stderr)
            return False
        if disk is None:
            return True
        self.revoked |= disk["revoked"]
        for sid in self.revoked:
            shard = self.shards.pop(sid, None)
            if shard is not None:
                shard.close()
        for sid, (name, host, port) in disk["shards"].items():
            if sid not in self.shards \
                    and sid not in self.revoked:
                self.shards[sid] = _Shard(sid, name, host, port)
        decided = dict(disk["decided"])
        for jid in self.decided:
            decided.setdefault(jid, None)
        while len(decided) > self.max_join_decided:
            decided.pop(next(iter(decided)))
        self.decided = decided
        return True

    def _save_state(self):
        """Atomic durable registry save. Caller holds the
        state file lock (decision path) or is single-instance."""
        if not self.state_path:
            return
        st = {"v": 2, "shards": {sid: {"name": s.name, "host": s.host,
                               "port": s.port}
                         for sid, s in sorted(self.shards.items())
                         if sid not in self.revoked},
              "decided": list(self.decided),
              "revoked": sorted(self.revoked)}
        # R5 mid: the registry file is signed by this high
        # identity (Ed25519). Before this any local writer could
        # edit it: strip a revoked tombstone (revived shard),
        # point a shard at another host, or forge decided ids.
        body = {k: v for k, v in st.items() if k != "sig"}
        st["sig"] = self.identity.sign(
            b"IPIN-FED-STATE-1\n" + json.dumps(
                body, sort_keys=True,
                separators=(",", ":")).encode()).hex()
        M._atomic_write(
            self.state_path,
            json.dumps(st, sort_keys=True).encode())
        self._state_stamp_cached = self._state_stamp()

    def _prune_pending(self, now=None):
        if not self.join_pending_ttl_s:
            return 0
        now = time.time() if now is None else now
        dead = [j for j, v in self.pending.items()
                if len(v) > 4 and v[4] <= now]
        for j in dead:
            self.pending.pop(j, None)
        return len(dead)


    def _drop_shard(self, sid):
        shard = self.shards.pop(sid, None)
        if shard is not None:
            shard.close()
        self.eid_shard = {e: s for e, s in self.eid_shard.items()
                          if s != sid}
        self.node_shard = {n: s for n, s in
                           self.node_shard.items() if s != sid}

    # ------------------------------------------------------ plumbing
    def serve(self, host, port):
        self.sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind((host, port))
        self.sock.listen(self.listen_backlog)
        self.port = self.sock.getsockname()[1]
        return self.port

    def serve_forever(self):
        self._start_refresher()
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                time.sleep(0.05)  # transient; listener must live
                continue
            if not self._conn_sem.acquire(blocking=False):
                # Never silently close an over-limit connection:
                # the caller cannot tell a structured denial from
                # a dead server (518/1000 stranger calls measured
                # as bare "connection closed", 2026-12-27). Read
                # one frame and answer it with a structured busy
                # denial in the matching reply type, then close.
                threading.Thread(target=self._reject_busy,
                                 args=(conn,), daemon=True).start()
                continue
            threading.Thread(target=self._handle_guarded,
                             args=(conn,), daemon=True).start()

    def _handle_guarded(self, conn):
        try:
            self._handle(conn)
        finally:
            self._conn_sem.release()

    @staticmethod
    def _rid_of(obj):
        """Client request id echoed in the query reply (R5 B-H1)."""
        if isinstance(obj, dict):
            rid = obj.get("rid")
            if isinstance(rid, str) and 0 < len(rid) <= 64:
                return rid
        return None

    @staticmethod
    def _with_rid(out, rid):
        if rid is None or not isinstance(out, dict):
            return out
        out = dict(out)
        out["rid"] = rid
        return out

    def _reject_busy(self, conn):
        """Over-limit connection: structured denial, not silence."""
        lock = threading.Lock()
        try:
            mtype, sender, obj = M.recv_frame(
                conn, first_frame_timeout=5.0)
            msg = ("denied server busy: connection limit %d "
                   "reached, retry later" % self.max_conns)
            if mtype == M.MSG_CAP_CALL:
                raw = obj.get("_raw", "") \
                    if isinstance(obj, dict) else ""
                call_id = raw.split("\n", 1)[0] or "?"
                M.send_all(conn, M.pack_raw_frame(
                    self.identity, M.MSG_CAP_RESULT,
                    "%s\nerror\n%s" % (call_id, msg)))
            elif mtype == M.MSG_LABEL_QUERY:
                self._send(conn, lock, M.MSG_LABEL_RESULT,
                           self._with_rid(
                               {"ok": False, "denied": True,
                                "hits": [], "count": 0, "error": msg,
                                "error_code": "server_busy",
                                "shards_queried": 0,
                                "shards_failed": []},
                               self._rid_of(obj)))
            elif mtype == M.MSG_FETCH_REQUEST:
                eid = str(obj.get("eid", "")) \
                    if isinstance(obj, dict) else ""
                self._send(conn, lock, M.MSG_FETCH_RESULT,
                           {"ok": False, "eid": eid,
                            "denied": True, "error": msg,
                            "error_code": "server_busy",
                            "shards_queried": 0})
            else:
                self._send_text(conn, lock, "err " + msg)
        except (ConnectionError, OSError, TimeoutError):
            pass
        finally:
            try:
                conn.close()
            except OSError:
                pass

    def _start_refresher(self):
        if not self.bloom_enabled or self._refresher_started:
            return
        self._refresher_started = True
        threading.Thread(target=self._refresh_loop,
                         daemon=True).start()

    def _refresh_loop(self):
        while True:
            try:
                self.refresh_summaries()
            except Exception:
                pass  # per-shard failures handled inside; keep going
            time.sleep(max(0.2, self.bloom_refresh_s))

    def refresh_summaries(self, force=False):
        """Poll Bloom summaries from shards whose summary is
        missing or older than the refresh interval. Returns
        {shard_name: ok}. A shard that does not answer keeps its
        old summary, which then expires into fallback inclusion."""
        if not self.bloom_enabled:
            return {}
        now = time.monotonic()
        with self._lock:
            shards = list(self.shards.values())
        todo = [s for s in shards
                if force or s.bloom is None
                or now - s.bloom_at >= self.bloom_refresh_s]
        out = {}

        def poll(shard):
            try:
                resp = self._shard_call(
                    shard, lambda c: c.label_query(
                        "", limit=1, summary_only=True,
                        timeout=self.shard_timeout_s),
                    lane="refresh")
                return shard.name, self._update_bloom(shard, resp)
            except Exception:
                return shard.name, False

        # Waves of refresh_budget_limit: bounded concurrency, but
        # every stale shard is polled in this round (a single wave
        # would starve shards past the budget at 128 shards).
        wave = max(1, self.refresh_budget_limit)
        for base in range(0, len(todo), wave):
            futs = []
            for s in todo[base:base + wave]:
                if not self._refresh_budget.acquire(wave):
                    continue
                def _poll_guarded(shard=s):
                    try: return poll(shard)
                    finally: self._refresh_budget.release()
                futs.append(self._refresh_executor.submit(_poll_guarded))
            for fut in futs:
                try:
                    name, ok = fut.result(
                        timeout=self.shard_timeout_s + 1.0)
                except Exception:
                    continue
                out[name] = ok
        return out

    def _update_bloom(self, shard, resp):
        """Validate and store a shard Bloom summary from a
        LABEL_RESULT. Anything malformed/oversized is refused and
        the shard stays in fallback (always queried)."""
        try:
            s = resp.get("bloom") if isinstance(resp, dict) else None
            if not isinstance(s, dict) or s.get("kind") != "bloom" \
                    or s.get("v") != 1:
                return False
            m_bits, k = s["m_bits"], s["k"]
            if isinstance(m_bits, bool) or isinstance(k, bool) \
                    or not isinstance(m_bits, int) \
                    or not isinstance(k, int):
                return False
            levels = s["levels"]
            parsed = {lv: M.BloomFilter.from_b64(
                m_bits, k, levels[str(lv)]) for lv in (2, 3)}
            ttl = float(s.get("ttl_s") or self.bloom_ttl_s)
        except Exception:
            return False
        shard.bloom = parsed
        shard.bloom_at = time.monotonic()
        shard.bloom_ttl = max(0.0, min(ttl, self.bloom_ttl_s))
        shard.bloom_meta = {"m_bits": m_bits, "k": k,
                            "entries": s.get("entries"),
                            "tags": s.get("tags")}
        return True

    def _select_shards(self, shards, q, level, owner):
        """Split approved shards into (selected, pruned, fallback).

        Prune only on a fresh summary that cannot contain any
        query token; missing/expired summary, no query tokens, or
        bloom disabled all include the shard."""
        if not self.bloom_enabled:
            return list(shards), [], 0
        qtoks = M.bloom_query_tokens(q)
        if not qtoks:
            return list(shards), [], len(shards)
        lv = 3 if (owner or level >= 3) else 2
        now = time.monotonic()
        selected, pruned, fallback = [], [], 0
        for shard in shards:
            if shard.bloom is None \
                    or now - shard.bloom_at > shard.bloom_ttl:
                selected.append(shard)
                fallback += 1
            elif any(t in shard.bloom[lv] for t in qtoks):
                selected.append(shard)
            else:
                pruned.append(shard)
        return selected, pruned, fallback

    def start_background(self, host="127.0.0.1", port=0):
        self.serve(host, port)
        threading.Thread(target=self.serve_forever,
                         daemon=True).start()
        return self.port

    def _send(self, conn, lock, mtype, obj):
        with lock:
            M.send_all(conn, M.pack_frame(self.identity, mtype, obj))

    def _send_text(self, conn, lock, text):
        with lock:
            M.send_all(conn, M.pack_raw_frame(self.identity,
                                              M.MSG_RESULT, text))

    def _effective(self, sender, obj):
        if sender in self.owners:
            mapped, owner = 3, True
        elif sender in self.levels:
            mapped, owner = self.levels[sender], False
        elif sender in self.approved_callers:
            mapped, owner = 2, False
        else:
            mapped, owner = 1, False
        claim = obj.get("level") if isinstance(obj, dict) else None
        level = min(mapped, claim) if claim in (1, 2, 3) else mapped
        if isinstance(obj, dict) and obj.get("owner") is False:
            owner = False
        return level, owner

    def _sender_known(self, sender):
        return sender == self.identity.id \
            or sender in self.owners \
            or sender in self.join_owners \
            or sender in self.approved_callers \
            or sender in self.shards

    def _handle(self, conn):
        lock = threading.Lock()
        first = True
        known_senders = set()
        # Per-connection join token bucket (R4 B10), same
        # shape as the midlayer.
        join_burst = max(1, _env_int("IPIN_FED_JOIN_CONN_BURST",
                                     256))
        join_rate = max(1, _env_int("IPIN_FED_JOIN_CONN_RATE",
                                    64))
        join_tokens = float(join_burst)
        join_last = time.monotonic()
        unapproved_idle = max(0, _env_int(
            "IPIN_FED_UNAPPROVED_IDLE_TIMEOUT_S", 300))
        try:
            while True:
                # R4 B11: known-sender status is re-evaluated,
                # not sticky; a revoked shard/caller connection
                # falls back to the unapproved idle bound.
                if first:
                    wait = 30.0
                elif any(self._sender_known(s)
                         for s in known_senders):
                    wait = None
                else:
                    wait = unapproved_idle or None
                mtype, sender, obj = M.recv_frame(
                    conn, first_frame_timeout=wait)
                first = False
                # R5 B-H2: a peer instance may have revoked a
                # shard since our last frame (cheap stat; IO only
                # when the state file changed)
                self._refresh_state_if_changed()
                if self._sender_known(sender):
                    known_senders.add(sender)
                else:
                    known_senders.discard(sender)
                if mtype in (M.MSG_JOIN_REQUEST,
                             M.MSG_JOIN_DECISION):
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
                    if mtype == M.MSG_JOIN_REQUEST:
                        self._on_join_request(conn, lock, sender,
                                              obj)
                    else:
                        self._on_join_decision(conn, lock,
                                               sender, obj)
                elif mtype in (M.MSG_LABEL_QUERY,
                               M.MSG_FETCH_REQUEST,
                               M.MSG_CAP_CALL):
                    handler = {M.MSG_LABEL_QUERY: self._on_query,
                               M.MSG_FETCH_REQUEST: self._on_fetch,
                               M.MSG_CAP_CALL: self._on_cap_call}[mtype]
                    if self._dispatch_sem.acquire(blocking=False):
                        self._dispatch.submit(
                            self._dispatch_guarded, handler,
                            conn, lock, sender, obj)
                    else:
                        handler(conn, lock, sender, obj)
                else:
                    continue  # verified, ignored (FREEZE forward-compat)
        except (ConnectionError, OSError, TimeoutError):
            pass
        except Exception as e:
            print("federation handler error: %r" % (e,),
                  file=sys.stderr)
        finally:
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
            print("federation dispatch error: %r" % (e,),
                  file=sys.stderr)
        finally:
            self._dispatch_sem.release()

    # ------------------------------------------------------ joining
    def _on_join_request(self, conn, lock, sender, obj):
        raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
        parts = raw.split("\n")
        if len(parts) != 4:
            self._send_text(conn, lock, "err join malformed")
            return
        join_id, frm, to, name = parts
        if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", join_id):
            self._send_text(conn, lock, "err join malformed")
            return
        if (frm, to) != ("mid", "high"):
            self._send_text(
                conn, lock,
                "err federation accepts mid->high shard joins only "
                "(node->high direct index=none stays on MidServer "
                "role=high)")
            return
        parsed = parse_shard_name(name)
        if parsed is None:
            self._send_text(
                conn, lock,
                "err join shard name must be shard-name@host:port")
            return
        sname, host, port = parsed
        reply = None
        with self._lock:
            self._prune_pending()
            cur = self.shards.get(sender)
            if cur is not None and sender not in self.revoked \
                    and (cur.name, cur.host, cur.port) == \
                    (sname, host, port):
                reply = ("ok join approved mid->high index=mid "
                         "shard=%s endpoint=%s:%d"
                         % (sname, host, port))
            else:
                existing = self.pending.get(join_id)
                if existing is not None \
                        and existing[0] != sender:
                    reply = "err join id already pending"
                elif existing is not None \
                        and existing[1:4] != (sname, host, port):
                    # Bait-switch: approver sees the first
                    # endpoint; re-request must not swap it.
                    reply = ("err join id pending with different "
                             "parameters")
                elif existing is not None:
                    reply = ("pending join approval %s "
                             "mid->high shard=%s endpoint=%s:%d"
                             % (join_id, sname, host, port))
                elif len(self.pending) >= self.max_join_pending \
                        or sum(1 for v in self.pending.values()
                               if v[0] == sender) \
                        >= self.max_join_pending_per_sender:
                    reply = "err join pending full; retry later"
                elif self.max_shards > 0 and \
                        len(self.shards) + len(self.pending) \
                        >= self.max_shards \
                        and sender not in self.shards:
                    reply = "err shard registry full"
                else:
                    expires = (time.time()
                               + self.join_pending_ttl_s
                               if self.join_pending_ttl_s
                               else float("inf"))
                    self.pending[join_id] = (
                        sender, sname, host, port, expires)
                    reply = ("pending join approval %s "
                             "mid->high shard=%s endpoint=%s:%d"
                             % (join_id, sname, host, port))
        # approver must verify this endpoint out-of-band before
        # approving: approval is what authorizes the high layer
        # to dial it
        self._send_text(conn, lock, reply)

    def _on_join_decision(self, conn, lock, sender, obj):
        raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
        parts = raw.split("\n")
        # R4 B3: signed payload binds THIS high identity as
        # target; a decision for another high/shard replayed
        # here is denied, old 6-field form refused whole.
        if len(parts) != 7 or parts[6] != self.identity.id:
            self._send_text(conn, lock,
                            "err join decision malformed")
            return
        join_id, subject, frm, to, decision, confirm = parts[:6]
        authorized = (sender == self.identity.id
                      or sender in self.join_owners)
        ok = False
        err = "denied"
        lock_fd = None
        try:
            if self.state_path:
                lock_fd = M._acquire_file_lock(
                    self.state_path + ".lock")
                if lock_fd is None:
                    raise OSError(
                        "federation state locking unavailable")
            with self._lock:
                if not self._refresh_state_locked():
                    err = "state unavailable; decision refused"
                else:
                    self._prune_pending()
                    pend = self.pending.get(join_id)
                    ok = (authorized
                          and re.fullmatch(
                              r"[A-Za-z0-9._-]{1,64}", join_id)
                          and join_id not in self.decided
                          and Identity.pub_from_id(subject)
                          is not None
                          and (frm, to) == ("mid", "high")
                          and decision in ("approve", "reject",
                                           "revoke")
                          and (decision == "reject"
                               or confirm == "1")
                          and (pend is None
                               or pend[0] == subject)
                          # Approve needs a fresh pending join
                          # (or an already-approved shard): a
                          # replayed approve cannot revive a
                          # revoked tombstone.
                          and (decision != "approve"
                               or pend is not None
                               or (subject in self.shards
                                   and subject
                                   not in self.revoked))
                          and not (decision in ("reject",
                                                "revoke")
                                   and subject
                                   == self.identity.id))
                    if ok:
                        snapshot = (dict(self.shards),
                                    dict(self.pending),
                                    dict(self.decided),
                                    set(self.revoked),
                                    dict(self.eid_shard),
                                    dict(self.node_shard))
                        self.decided[join_id] = None
                        while len(self.decided) \
                                > self.max_join_decided:
                            self.decided.pop(
                                next(iter(self.decided)))
                        self.pending.pop(join_id, None)
                        if decision == "approve":
                            self.revoked.discard(subject)
                            if pend is not None:
                                _, sname, host, port = pend[:4]
                                self._drop_shard(subject)
                                self.shards[subject] = _Shard(
                                    subject, sname, host, port)
                        else:
                            self.revoked.add(subject)
                            self._drop_shard(subject)
                        try:
                            self._save_state()
                        except Exception as e:
                            (self.shards, self.pending,
                             self.decided, self.revoked,
                             self.eid_shard,
                             self.node_shard) = snapshot
                            ok = False
                            err = ("state persist failed: %s"
                                   % e)
        except (OSError, ValueError) as e:
            ok = False
            err = "state persist failed: %s" % e
        finally:
            M._release_file_lock(lock_fd)
        self._send_text(
            conn, lock,
            ("ok join %s %s mid->high" % (decision, subject))
            if ok else "err join decision %s" % err)


    # ------------------------------------------------------ fan-out
    def _shard_call(self, shard, fn, lane="query", timeout=None):
        """One serialized call on the shard's lane connection.

        Lanes (query/fetch/refresh) are isolated: a slow fetch or
        summary poll cannot hold the query lock, connection or
        breaker. Fast fail within the lane cooldown; a timeout is
        never retried in the same call; one reconnect retry only
        when a pre-existing connection died. Busy (previous call
        stuck past the deadline) also opens the lane breaker --
        before, busy raised without setting down_until, so every
        following query queued behind the stuck call again."""
        timeout = self.shard_timeout_s if timeout is None else timeout
        ln = shard.lanes[lane]
        if time.monotonic() < ln.down_until:
            raise ShardDown(
                "shard down (circuit open, last error: %s)"
                % (ln.last_error or "unknown"))
        if not ln.lock.acquire(timeout=timeout + 1.0):
            ln.down_until = time.monotonic() + self.shard_cooldown_s
            ln.last_error = "shard busy (previous call stuck)"
            raise ShardDown(ln.last_error)
        try:
            if time.monotonic() < ln.down_until:
                raise ShardDown(
                    "shard down (circuit open, last error: %s)"
                    % (ln.last_error or "unknown"))
            had_client = ln.client is not None and ln.client.alive
            for attempt in (0, 1):
                try:
                    if ln.client is None or not ln.client.alive:
                        # Pin the shard identity (R3 N2): the
                        # registry already knows shard.sid; an
                        # unpinned client accepted forged hits
                        # from a fake shard at this endpoint.
                        ln.client = M.MidClient(
                            shard.host, shard.port, self.identity,
                            connect_timeout=timeout,
                            expected_mid_id=shard.sid)
                    out = fn(ln.client)
                    ln.down_until = 0.0
                    ln.last_error = ""
                    return out
                except (ConnectionError, OSError, TimeoutError) as e:
                    if ln.client is not None:
                        ln.client.close()
                        ln.client = None
                    if attempt == 0 and had_client \
                            and not isinstance(e, TimeoutError):
                        had_client = False
                        continue
                    ln.down_until = time.monotonic() \
                        + self.shard_cooldown_s
                    ln.last_error = str(e)[:100]
                    raise
        finally:
            ln.lock.release()

    def _fanout_budget(self):
        # In-flight fan-out budget scales with registered shards
        # (2 per shard + slack); capped at 2*max_shards when a
        # registry cap is configured, uncapped (still 2n+32)
        # when it is not. Env override for operator tuning.
        override = _env_int("IPIN_FED_FANOUT_BUDGET", 0)
        if override > 0:
            return override
        with self._lock: n = len(self.shards)
        budget = max(128, 2 * n + 32)
        if self.max_shards > 0:
            budget = min(budget, max(128, 2 * self.max_shards))
        return budget

    def _trim_route_caches(self):
        # Caller holds _lock. Oldest-first eviction (dict order).
        cap = self.route_cache_max
        if cap <= 0:
            return
        for cache in (self.eid_shard, self.node_shard):
            while len(cache) > cap:
                cache.pop(next(iter(cache)))

    def _ask_guarded(self, ask, shard):
        try:
            return ask(shard)
        finally:
            self._inflight.release()

    def _on_query(self, conn, lock, sender, obj):
        rid = self._rid_of(obj)
        level, owner = self._effective(sender, obj)
        q = str(obj.get("q", "")) if isinstance(obj, dict) else ""
        limit = obj.get("limit", 10) if isinstance(obj, dict) else 10
        if not isinstance(limit, int) or isinstance(limit, bool) \
                or limit < 1 or (self.max_limit > 0
                                 and limit > self.max_limit):
            self._send(conn, lock, M.MSG_LABEL_RESULT,
                       self._with_rid(
                           {"ok": False, "denied": False, "hits": [],
                            "error": "limit must be 1..%d"
                                     % self.max_limit,
                            "shards_queried": 0,
                            "shards_failed": []}, rid))
            return
        if level < 2 and not owner:
            # stranger: denied before any fan-out, zero content
            self._send(conn, lock, M.MSG_LABEL_RESULT,
                       self._with_rid(
                           {"ok": False, "denied": True, "hits": [],
                            "count": 0,
                            "error": "level 1 (presence) may not query "
                                     "the federated catalog",
                            "role": "high", "index": "mid",
                            "federation": True,
                            "shards_queried": 0,
                            "shards_failed": []}, rid))
            return
        with self._lock:
            shards = list(self.shards.values())
        selected, pruned, fallback = self._select_shards(
            shards, q, level, owner)
        t0 = time.perf_counter()
        cache_key = None
        if self.query_cache_s > 0:
            cache_key = (q, level, bool(owner), limit,
                         tuple(sorted(s.sid for s in selected)))
            with self._lock:
                hit = self._query_cache.get(cache_key)
            if hit is not None and time.monotonic() - hit[0] \
                    < self.query_cache_s:
                cached = json.loads(json.dumps(hit[1]))
                cached["cached"] = True
                cached["latency_ms"] = round(
                    (time.perf_counter() - t0) * 1000, 3)
                self._send(conn, lock, M.MSG_LABEL_RESULT,
                           self._with_rid(cached, rid))
                return
        hits_by_eid, total, failed = {}, 0, []
        queried = 0

        def fan_out(targets):
            nonlocal total, queried
            if not targets:
                return
            now = time.monotonic()

            def ask(shard):
                want = self.bloom_enabled and (
                    shard.bloom is None
                    or now - shard.bloom_at >= self.bloom_refresh_s)
                out = self._shard_call(
                    shard, lambda c: c.label_query(
                        q, level=level, owner=owner, limit=limit,
                        want_summary=want,
                        timeout=self.shard_timeout_s))
                # Pre-tag hits in the worker (parallel) so the
                # aggregator thread only dedupes by eid.
                if out.get("ok"):
                    out = dict(out, hits=[
                        dict(h, shard=shard.name,
                             shard_id=shard.sid)
                        for h in out.get("hits", [])])
                return shard, out

            # Deadline wait on the persistent bounded pool: a hung
            # shard must not drag the query past the deadline, and
            # must not leak a fresh executor's threads per query.
            if True:
                futures = {}
                for s in targets:
                    if not self._inflight.acquire(self._fanout_budget()):
                        failed.append(
                            {"shard": s.name,
                             "error": "federation fan-out saturated",
                             "circuit_open": True})
                        continue
                    futures[self._executor.submit(
                        self._ask_guarded, ask, s)] = s
                deadline = time.monotonic() \
                    + self.shard_timeout_s + 1.0
                # Merge in completion order, not submission
                # order: one slow shard must not head-of-line
                # block merging the 447 replies already in.
                done = set()
                try:
                    for fut in as_completed(
                            futures,
                            timeout=max(
                                0.0, deadline - time.monotonic())):
                        done.add(fut)
                        shard = futures[fut]
                        try:
                            _, out = fut.result()
                        except Exception as e:  # down: partial
                            failed.append(
                                {"shard": shard.name,
                                 "error": str(e)[:120],
                                 "circuit_open": isinstance(
                                     e, ShardDown)})
                            continue
                        # R5 mid: validate the shard reply BEFORE
                        # merging. An unchecked reply (non-int
                        # count, non-list hits, hit without a str
                        # eid/score) raised out of this loop and
                        # the caller got NO reply at all until its
                        # timeout. A malformed reply is just a
                        # failed shard now.
                        try:
                            if not isinstance(out, dict):
                                raise ValueError("reply not an object")
                            ok_flag = out.get("ok")
                            cnt = out.get("count", 0)
                            if type(cnt) is bool or \
                                    not isinstance(cnt, int) or cnt < 0:
                                raise ValueError("count not a non-negative int")
                            clean_hits = []
                            if ok_flag is True:
                                raw_hits = out.get("hits")
                                if not isinstance(raw_hits, list):
                                    raise ValueError("hits not a list")
                                for h in raw_hits:
                                    if not isinstance(h, dict) or \
                                            not isinstance(h.get("eid"), str) or \
                                            not h["eid"] or \
                                            not isinstance(h.get("shard_id"), str):
                                        raise ValueError("hit malformed")
                                    sc = h.get("score", 0)
                                    if isinstance(sc, bool) or \
                                            not isinstance(sc, (int, float)) or \
                                            sc != sc:
                                        sc = 0.0
                                    clean_hits.append(dict(h, score=sc))
                            if self.bloom_enabled:
                                self._update_bloom(shard, out)
                        except Exception as e:
                            failed.append(
                                {"shard": shard.name,
                                 "error": ("malformed reply: %s"
                                           % str(e)[:100])})
                            continue
                        if ok_flag is not True:
                            err = out.get("error")
                            failed.append(
                                {"shard": shard.name,
                                 "error": (err if isinstance(err, str)
                                           else "shard error")[:120]})
                            continue
                        queried += 1
                        total += cnt
                        for h in clean_hits:
                            eid_h = h["eid"]
                            cur = hits_by_eid.get(eid_h)
                            if cur is None or h["score"] > cur.get(
                                    "score", 0):
                                hits_by_eid[eid_h] = h
                except _FutTimeout:
                    for fut, shard in futures.items():
                        if fut not in done:
                            failed.append(
                                {"shard": shard.name,
                                 "error": "shard deadline "
                                          "exceeded",
                                 "circuit_open": False})
        fan_out(selected)
        retried = False
        if pruned and not hits_by_eid and self.bloom_retry_on_empty:
            # Zero hits with pruned shards could be a summary that
            # went stale inside its TTL; retry them once rather
            # than return a possibly-wrong empty result.
            retried = True
            fan_out(pruned)
            pruned = []
        hits = sorted(hits_by_eid.values(),
                      key=lambda h: (-h.get("score", 0), h["eid"])
                      )[:limit]
        with self._lock:
            for h in hits:
                self.eid_shard[h["eid"]] = h["shard_id"]
                if h.get("node_id"):
                    self.node_shard[h["node_id"]] = h["shard_id"]
            self._trim_route_caches()
        # Every attempted shard failed (down, refused, or fan-out
        # saturated) is a failed query, not an empty success:
        # ok=True with count=0 would tell the caller "nothing
        # matches" when in fact nothing was searched. Partial
        # failure stays ok=True with shards_failed naming the
        # gaps; zero attempted shards (none registered, or all
        # Bloom-pruned) is a genuine empty result.
        all_failed = queried == 0 and bool(failed)
        result = {
            "ok": not all_failed, "query": q, "level": level,
            "owner": owner,
            "error": ("all %d attempted shard(s) failed; "
                      "no shard was searched" % len(failed)
                      if all_failed else None),
            "partial": bool(failed) and queried > 0,
            "hits": hits, "count": total,
            # count is the sum of per-shard match counts: the
            # same eid held by N shards counts N times, and it
            # is not capped by limit. hits are deduped by eid.
            # count_deduped_hits is the unique-eid count among
            # hits actually returned by shards (pre-limit).
            "count_semantics": "sum_of_per_shard_counts; same "
                               "eid on multiple shards counted "
                               "once per shard; hits deduped "
                               "by eid",
            "count_deduped_hits": len(hits_by_eid),
            "role": "high", "index": "mid", "federation": True,
            "shards_queried": queried,
            "shards_failed": failed,
            "shards_total": len(shards),
            "shards_pruned": [s.name for s in pruned],
            "bloom": {"enabled": self.bloom_enabled,
                      "selected": len(selected),
                      "pruned": len(pruned),
                      "fallback": fallback,
                      "retry_on_empty": retried},
            "latency_ms": round((time.perf_counter() - t0) * 1000, 3)}
        # R5 mid: the aggregated reply must fit one frame. An
        # oversized (>1MiB) result used to be framed anyway, the
        # receiver dropped it and the caller timed out with no
        # reply. Trim hits explicitly (truncated=true), then drop
        # the bloom summary, then answer with an explicit error.
        if not M._frame_fits(result):
            _hits = result.get("hits") or []
            while _hits and not M._frame_fits(result):
                _hits.pop()
                result["truncated"] = True
                result["returned"] = len(_hits)
            if not M._frame_fits(result) and "bloom" in result:
                del result["bloom"]
                result["bloom_omitted"] = True
            if not M._frame_fits(result):
                result = {
                    "ok": False, "denied": False, "query": q,
                    "level": level, "owner": owner, "hits": [],
                    "count": 0,
                    "error": "result too large for one frame; "
                             "lower limit",
                    "error_code": "result_too_large",
                    "shards_queried": queried,
                    "shards_failed": failed,
                    "role": "high", "index": "mid",
                    "federation": True}
        if cache_key is not None and result["ok"] \
                and not result["partial"] and not retried:
            with self._lock:
                if len(self._query_cache) >= 256:
                    self._query_cache.clear()
                self._query_cache[cache_key] = (
                    time.monotonic(),
                    json.loads(json.dumps(result)))
        self._send(conn, lock, M.MSG_LABEL_RESULT,
                   self._with_rid(result, rid))

    def _on_fetch(self, conn, lock, sender, obj):
        level, owner = self._effective(sender, obj)
        eid = str(obj.get("eid", "")) if isinstance(obj, dict) else ""
        if level < 2 and not owner:
            self._send(conn, lock, M.MSG_FETCH_RESULT,
                       {"ok": False, "eid": eid, "denied": True,
                        "error": "level 1 (presence) may not fetch "
                                 "originals",
                        "shards_queried": 0})
            return
        with self._lock:
            routed = self.eid_shard.get(eid)
            shards = list(self.shards.values())
        # R5 mid: a poisoned/stale eid route used to be the ONLY
        # shard tried (the list was filtered to it): one wrong or
        # dead route made the fetch fail with no fallback. Now the
        # remembered shard is tried first; if it fails for any
        # non-denial reason the route is dropped and the remaining
        # shards are tried. A denial stays terminal.
        primary = [s for s in shards if s.sid == routed] \
            if routed is not None else []
        others = [s for s in shards if s.sid != routed]

        # Parallel across shards: serial fetch multiplied the
        # per-shard timeout by the shard count when the eid route
        # was unknown (32 shards x 6s worst case).
        def ask_fetch(shard):
            return shard, self._shard_call(
                shard, lambda c: c.fetch(
                    eid, level=level, owner=owner,
                    timeout=self.shard_fetch_timeout_s),
                lane="fetch", timeout=self.shard_fetch_timeout_s)

        denied, errors, error_codes = False, [], []

        def try_group(targets):
            """(shard, out) on the first ok reply, else (None, None).
            Every shard reply is type-checked: a malformed reply is
            a failed shard, never an exception that kills the
            handler and leaves the caller hanging (R5 mid)."""
            nonlocal denied
            futures = {}
            for shard in targets:
                if not self._inflight.acquire(self._fanout_budget()):
                    errors.append("%s: federation fan-out saturated"
                                  % shard.name)
                    continue
                futures[self._executor.submit(
                    self._ask_guarded, ask_fetch, shard)] = shard
            deadline = time.monotonic() \
                + self.shard_fetch_timeout_s + 1.0
            for fut, shard in futures.items():
                try:
                    _, out = fut.result(timeout=max(
                        0.0, deadline - time.monotonic()))
                except Exception as e:
                    errors.append("%s: %s" % (shard.name, str(e)[:100]))
                    continue
                if not isinstance(out, dict):
                    errors.append("%s: malformed fetch reply"
                                  % shard.name)
                    continue
                if out.get("ok") is True:
                    return shard, out
                if out.get("denied"):
                    denied = True
                ec = out.get("error_code")
                if isinstance(ec, str) and ec:
                    error_codes.append(ec)
                errors.append("%s: %s" % (
                    shard.name, str(out.get("error"))[:100]))
            return None, None

        hit_shard, found = try_group(primary) if primary \
            else (None, None)
        if found is None and not denied and others:
            if primary:
                with self._lock:
                    if self.eid_shard.get(eid) == routed:
                        self.eid_shard.pop(eid, None)  # drop bad route
            hit_shard, found = try_group(others)
        if found is not None:
            out = dict(found, shard=hit_shard.name,
                       shard_id=hit_shard.sid,
                       via="federation-high")
            with self._lock:
                self.eid_shard[eid] = hit_shard.sid
                self._trim_route_caches()
            self._send(conn, lock, M.MSG_FETCH_RESULT, out)
            return
        self._send(conn, lock, M.MSG_FETCH_RESULT,
                   {"ok": False, "eid": eid, "denied": denied,
                    "error": "; ".join(errors) or
                    "no approved shard registered",
                    # Structured code survives federation: a
                    # stale-route node_offline from the holding
                    # shard stays machine-readable, not buried
                    # in the joined error string.
                    "error_code": (error_codes[0]
                                   if len(set(error_codes)) == 1
                                   else "fetch_failed"),
                    "shards_queried": len(shards)})


    def _on_cap_call(self, conn, lock, sender, obj):
        """CAP_CALL AI->high->shard->node (frozen type 27).

        Routes only to the shard learned to hold the target node
        (from query hits); an execute is never fanned out.
        Stranger/level-1 denied with zero shard contact. Caller
        level/owner caps ride the fed1 extension so the shard
        cannot lend the high layer's owner mapping to a level-2
        caller; shard and node re-verify level-3 + confirm."""
        raw = obj.get("_raw", "") if isinstance(obj, dict) else ""
        parts = raw.split("\n", 4)
        if len(parts) < 4:
            self._send_text(conn, lock, "err cap call malformed")
            return
        call_id, target, cap, confirm = parts[:4]
        args = parts[4] if len(parts) > 4 else ""
        # Owner proof forwarding (level-3 caps): parse the
        # proof1 tail, drop any caller-supplied fed1 (this
        # layer sets fed caps from the verified sender), and
        # require the proof signer to BE the caller -- a
        # captured proof presented by someone else is bearer
        # replay and is refused here, unconsumed.
        args, proof, _fed_l, _fed_o = M._parse_cap_rest(args)

        def reply(ok, body):
            with lock:
                M.send_all(conn, M.pack_raw_frame(
                    self.identity, M.MSG_CAP_RESULT,
                    "%s\n%s\n%s" % (call_id,
                                    "ok" if ok else "error", body)))

        if proof is not None and (
                proof.count(":") < 1
                or proof.split(":")[1] != sender):
            reply(False, "denied owner proof signer is not caller")
            return
        level, owner = self._effective(sender, {})
        if level < 2 and not owner:
            reply(False, "denied level 1 may not call capabilities")
            return
        with self._lock:
            sid = self.node_shard.get(target)
            shard = self.shards.get(sid) if sid else None
        if shard is None:
            reply(False, "target shard unknown; query first so the "
                         "high layer learns node->shard")
            return
        try:
            out = self._shard_call(
                shard, lambda c: c.cap_call(
                    call_id, target, cap,
                    confirm=1 if confirm == "1" else 0, args=args,
                    fed_level=level, fed_owner=owner, proof=proof,
                    timeout=self.shard_fetch_timeout_s),
                lane="cap", timeout=self.shard_fetch_timeout_s)
        except Exception as e:
            reply(False, "shard %s: %s" % (shard.name, str(e)[:100]))
            return
        reply(bool(out.get("ok")), str(out.get("result", "")))

class FedClient:
    """Wire client for shard registration / approver / AI caller.

    expected_high_id (or $IPIN_EXPECTED_HIGH_ID) pins the
    high-layer identity whose replies are accepted (R4 B5:
    a fake high must not feed forged hits/bodies/decisions).
    Query/fetch/cap/decision refuse unpinned by default;
    join_shard alone may go unpinned and its reply is marked
    unverified. allow_unpinned_high=True is the explicit
    unsafe legacy opt-in."""

    def __init__(self, host, port, identity, expected_high_id=None,
                 allow_unpinned_high=False):
        self.identity = identity
        self.expected_high_id = expected_high_id or os.environ.get(
            "IPIN_EXPECTED_HIGH_ID") or None
        if self.expected_high_id is not None and \
                Identity.pub_from_id(self.expected_high_id) is None:
            raise ValueError(
                "expected_high_id is not a valid ipin identity: "
                "%r" % (self.expected_high_id,))
        self.allow_unpinned_high = bool(allow_unpinned_high)
        self.sock = socket.create_connection((host, port), timeout=10)
        self.sock.settimeout(None)
        self._send_lock = threading.Lock()
        self._waiters = {}  # reply type -> deque of waiters (keyed, R5 B-H1)
        self._lock = threading.Lock()
        # R5 B-H1: per-request ids for keyed query replies
        self._rid_seq = 0
        self._rid_tag = os.urandom(4).hex()
        self.alive = True
        threading.Thread(target=self._reader, daemon=True).start()

    def _next_rid(self):
        with self._lock:
            self._rid_seq += 1
            return "%s-%d" % (self._rid_tag, self._rid_seq)

    def _reader(self):
        try:
            while True:
                mtype, sender, obj = M.recv_frame(self.sock)
                if self.expected_high_id is not None:
                    if sender != self.expected_high_id:
                        continue
                elif not self.allow_unpinned_high \
                        and mtype != M.MSG_RESULT:
                    # Unpinned: only join status text may be
                    # accepted; hits/bodies/cap results from a
                    # fake high are dropped (R4 B5).
                    continue
                with self._lock:
                    queue = self._waiters.get(mtype)
                    waiter = None
                    if queue:
                        # CAP_RESULT replies carry call_id: match
                        # the waiter that asked, not FIFO order.
                        # Concurrent cap_calls on one connection
                        # otherwise receive each other's results
                        # (32/32 mismatched, measured 2026-12-26).
                        if mtype == M.MSG_CAP_RESULT:
                            cid = obj.get("_raw", "").split(
                                "\n", 1)[0] \
                                if isinstance(obj, dict) else ""
                            for w in queue:
                                if len(w) > 2 and w[2] == cid:
                                    waiter = w
                                    break
                            if waiter is None and any(
                                    len(w) > 2 and w[2]
                                    for w in queue):
                                # reply for a timed-out call:
                                # drop it, never hand it to a
                                # different caller
                                waiter = None
                            elif waiter is None:
                                waiter = queue[0]
                        else:
                            # R5 B-H1: match the reply to the waiter
                            # that asked. Fetch is keyed by the
                            # echoed eid (every fetch reply carries
                            # it); a query reply is keyed by the
                            # client rid the high layer echoes
                            # back. A key that matches nobody
                            # (timed-out call) is dropped, never
                            # handed to another waiter. No key at
                            # all = old peer: legacy FIFO.
                            if mtype == M.MSG_FETCH_RESULT:
                                rk = "eid:" + str(obj.get(
                                    "eid", "")) \
                                    if isinstance(obj, dict) else None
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

    def _call(self, mtype, payload, reply_type, raw=False, timeout=15,
              match=None):
        waiter = [threading.Event(), None, match]
        with self._lock:
            if not self.alive:
                raise ConnectionError("connection closed")
            self._waiters.setdefault(reply_type, deque()).append(
                waiter)
        frame = (M.pack_raw_frame if raw else M.pack_frame)(
            self.identity, mtype, payload)
        try:
            with self._send_lock:
                M.send_all(self.sock, frame)
        except Exception:
            with self._lock:
                queue = self._waiters.get(reply_type)
                if queue is not None and waiter in queue:
                    queue.remove(waiter)
            raise
        if not waiter[0].wait(timeout):
            with self._lock:
                queue = self._waiters.get(reply_type)
                if queue is not None and waiter in queue:
                    queue.remove(waiter)
            raise TimeoutError("no reply type %d" % reply_type)
        if waiter[1] is None:
            raise ConnectionError("connection closed waiting reply")
        return waiter[1]

    @property
    def pinned(self):
        return self.expected_high_id is not None

    def _require_pinned(self, what):
        if self.expected_high_id is None \
                and not self.allow_unpinned_high:
            raise ConnectionError(
                "high identity not pinned: refusing %s to an "
                "unpinned high layer (pass "
                "expected_high_id=<high identity> or "
                "$IPIN_EXPECTED_HIGH_ID; "
                "allow_unpinned_high=True is the explicit "
                "unsafe legacy opt-in)" % what)

    def join_shard(self, join_id, shard_name, host, port):
        text = "%s\nmid\nhigh\n%s@%s:%d" % (join_id, shard_name,
                                            host, port)
        out = self._call(M.MSG_JOIN_REQUEST, text, M.MSG_RESULT,
                         raw=True)
        reply = out.get("_raw", "")
        if self.expected_high_id is None \
                and not self.allow_unpinned_high:
            return "unverified join reply (high not pinned): " \
                + reply
        return reply

    def decision(self, join_id, subject, decision, confirm=1,
                 target_id=None):
        self._require_pinned("decision")
        target = target_id or self.expected_high_id
        if not target:
            raise ConnectionError(
                "decision target high not pinned: pass "
                "expected_high_id=<high identity> or "
                "target_id=<high identity>; refusing to send "
                "an unbound decision")
        text = "%s\n%s\nmid\nhigh\n%s\n%d\n%s" % (
            join_id, subject, decision, confirm, target)
        out = self._call(M.MSG_JOIN_DECISION, text, M.MSG_RESULT,
                         raw=True)
        return out.get("_raw", "")

    def query(self, q, level=None, owner=None, limit=10,
              timeout=60):
        self._require_pinned("query")
        # R5 B-H1: rid echoed by the high layer keys the reply
        rid = self._next_rid()
        obj = {"q": q, "limit": limit, "rid": rid}
        if level is not None:
            obj["level"] = level
        if owner is not None:
            obj["owner"] = owner
        return self._call(M.MSG_LABEL_QUERY, obj, M.MSG_LABEL_RESULT,
                          timeout=timeout, match="rid:" + rid)

    def fetch(self, eid, level=None, owner=None, timeout=60):
        self._require_pinned("fetch")
        obj = {"eid": eid}
        if level is not None:
            obj["level"] = level
        if owner is not None:
            obj["owner"] = owner
        # keyed by the eid every fetch reply carries (R5 B-H1)
        return self._call(M.MSG_FETCH_REQUEST, obj,
                          M.MSG_FETCH_RESULT, timeout=timeout,
                          match="eid:" + str(eid))

    def cap_call(self, call_id, target, cap, confirm=0, args="",
                 proof=None, proof_identity=None):
        self._require_pinned("cap_call")
        # Level-3: owner-signed proof1 bound to this call
        # (proof_identity = owner Identity, caller = self).
        if proof is None and proof_identity is not None:
            proof = proof_identity.cap_proof(
                1, call_id, target, cap, self.identity.id, args)
        text = "%s\n%s\n%s\n%d\n%s" % (call_id, target, cap,
                                          confirm, args)
        if proof:
            text += "\n" + proof
        out = self._call(M.MSG_CAP_CALL, text, M.MSG_CAP_RESULT,
                         raw=True, match=call_id)
        raw = out.get("_raw", "")
        parts = raw.split("\n", 2)
        return {"call_id": parts[0] if parts else call_id,
                "ok": len(parts) >= 2 and parts[1] == "ok",
                "result": parts[2] if len(parts) > 2 else ""}

    def close(self):
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass
        self.alive = False


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="ipin_federation.py",
        description="IPIN high-layer federation aggregation "
                    "(PARTIAL): approved mid shards register, "
                    "queries fan out server-side, originals are "
                    "fetched live through the holding shard")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8097)
    s.add_argument("--seed", default="federation-seed")
    s.add_argument("--seed-hex", default="",
                   help="32B identity seed as hex (tests/ephemeral)")
    s.add_argument("--levels", default="",
                   help='JSON {"ipin1...": 1|2|3} caller level map')
    s.add_argument("--owners", default="")
    s.add_argument("--approved-callers", default="")
    s.add_argument("--join-owners", default="",
                   help="approver ids for shard JOIN_DECISION")
    s.add_argument("--preapproved-shards", default="",
                   help='JSON {"shard_id": ["name","host",port]}')
    s.add_argument("--preapproved-shards-file", default="",
                   help="file with preapproved JSON (448 shards "
                        "exceed Windows command-line length)")
    s.add_argument("--state", default="",
                   help="registry JSON file (approved shards + "
                        "consumed decision ids)")
    s.add_argument("--no-bloom", action="store_true",
                   help="disable Bloom shard selection "
                        "(full fan-out to every approved shard)")
    s.add_argument("--bloom-ttl-s", type=float, default=60.0,
                   help="max Bloom summary age before fallback "
                        "inclusion (default 60)")
    s.add_argument("--bloom-refresh-s", type=float, default=15.0,
                   help="Bloom summary poll interval (default 15)")
    s.add_argument("--no-bloom-retry-on-empty", action="store_true",
                   help="do not retry pruned shards on zero hits")
    s.add_argument("--shard-timeout-s", type=float, default=2.0,
                   help="per-shard connect/reply deadline; a "
                        "timeout is not retried (default 2)")
    s.add_argument("--shard-fetch-timeout-s", type=float, default=6.0,
                   help="per-shard fetch deadline (node wait is 5s; "
                        "default 6)")
    s.add_argument("--shard-cooldown-s", type=float, default=5.0,
                   help="circuit-breaker cooldown after a shard "
                        "failure; queries fail fast meanwhile "
                        "(default 5)")
    s.add_argument("--max-shards", type=int, default=None,
                   help="shard registry cap (default 512 or "
                        "$IPIN_FED_MAX_SHARDS; 0 = no cap)")
    s.add_argument("--max-limit", type=int, default=None,
                   help="max query limit (default 1000 or "
                        "$IPIN_FED_MAX_LIMIT; 0 = no cap; shards "
                        "must also raise IPIN_MID_MAX_QUERY_LIMIT)")
    s.add_argument("--max-conns", type=int, default=None,
                   help="max simultaneous caller connections "
                        "(default 256 or $IPIN_FED_MAX_CONNS)")
    s.add_argument("--fanout-workers", type=int, default=0,
                   help="shard fan-out threads (0 = auto-scale "
                        "with --max-shards)")
    s.add_argument("--refresh-workers", type=int, default=0,
                   help="Bloom refresh threads (0 = auto-scale)")
    s.add_argument("--dispatch-workers", type=int, default=0,
                   help="caller dispatch threads (0 = auto-scale "
                        "with --max-conns)")
    s.add_argument("--listen-backlog", type=int, default=0,
                   help="listen() backlog (0 = auto-scale)")
    s.add_argument("--query-cache-s", type=float, default=None,
                   help="opt-in identical-query result cache TTL "
                        "seconds (default 0 = off; stale within "
                        "TTL by design)")
    for name in ("register", "decision", "query", "fetch", "cap"):
        c = sub.add_parser(name)
        c.add_argument("--high", required=True, help="host:port")
        c.add_argument("--high-id", default="",
                       help="expected high identity id to pin "
                            "replies and bind decisions (from "
                            "serve startup output; required "
                            "unless --allow-unpinned-high)")
        c.add_argument("--allow-unpinned-high",
                       action="store_true",
                       help="legacy opt-in: accept replies from "
                            "any high identity (unsafe, "
                            "fake-high risk)")
        c.add_argument("--seed", required=True)
        if name == "register":
            c.add_argument("--join-id", required=True)
            c.add_argument("--shard-name", required=True)
            c.add_argument("--endpoint", required=True,
                           help="shard host:port the high layer dials")
        elif name == "decision":
            c.add_argument("--join-id", required=True)
            c.add_argument("--subject", required=True)
            c.add_argument("--decision", required=True,
                           choices=("approve", "reject", "revoke"))
            c.add_argument("--confirm", type=int, default=1)
        elif name == "query":
            c.add_argument("query")
            c.add_argument("--limit", type=int, default=10)
        elif name == "fetch":
            c.add_argument("eid")
        else:
            c.add_argument("target")
            c.add_argument("capability")
            c.add_argument("--confirm", type=int, default=0)
            c.add_argument("--args", default="")
            c.add_argument("--call-id", default="")
    args = p.parse_args(argv)
    if args.cmd == "serve":
        server = FederationServer(
            Identity.from_seed(bytes.fromhex(args.seed_hex))
            if args.seed_hex else Identity(args.seed),
            levels=json.loads(args.levels) if args.levels else {},
            owners=[o for o in args.owners.split(",") if o],
            approved_callers=[o for o in
                              args.approved_callers.split(",") if o],
            join_owners=[o for o in args.join_owners.split(",") if o],
            preapproved_shards={
                k: tuple(v) for k, v in json.loads(
                    open(args.preapproved_shards_file).read()
                    if args.preapproved_shards_file
                    else args.preapproved_shards).items()}
            if (args.preapproved_shards
                    or args.preapproved_shards_file) else {},
            state_path=args.state or None,
            bloom=not args.no_bloom,
            bloom_ttl_s=args.bloom_ttl_s,
            bloom_refresh_s=args.bloom_refresh_s,
            bloom_retry_on_empty=not args.no_bloom_retry_on_empty,
            shard_timeout_s=args.shard_timeout_s,
            shard_cooldown_s=args.shard_cooldown_s,
            shard_fetch_timeout_s=args.shard_fetch_timeout_s,
            max_conns=args.max_conns,
            max_shards=args.max_shards,
            max_limit=args.max_limit,
            fanout_workers=args.fanout_workers,
            refresh_workers=args.refresh_workers,
            dispatch_workers=args.dispatch_workers,
            listen_backlog=args.listen_backlog,
            query_cache_s=args.query_cache_s)
        port = server.serve(args.host, args.port)
        print(json.dumps({"high": server.identity.id, "role": "high",
                          "federation": True,
                          "listening": "%s:%d" % (args.host, port),
                          "bloom": server.bloom_enabled,
                          "approved_shards": len(server.shards)}),
              flush=True)
        server.serve_forever()
        return 0
    host, _, port = args.high.rpartition(":")
    client = FedClient(
        host, int(port), Identity(args.seed),
        expected_high_id=args.high_id or None,
        allow_unpinned_high=args.allow_unpinned_high)
    try:
        if args.cmd == "register":
            ehost, _, eport = args.endpoint.rpartition(":")
            out = client.join_shard(args.join_id, args.shard_name,
                                    ehost, int(eport))
        elif args.cmd == "decision":
            out = client.decision(
                args.join_id, args.subject, args.decision,
                args.confirm,
                target_id=args.high_id or None)
        elif args.cmd == "query":
            out = client.query(args.query, limit=args.limit)
        elif args.cmd == "fetch":
            out = client.fetch(args.eid)
        else:
            import uuid
            out = client.cap_call(
                args.call_id or uuid.uuid4().hex,
                args.target, args.capability,
                args.confirm, args.args,
                proof_identity=client.identity
                if args.confirm else None)
    finally:
        client.close()
    print(out if isinstance(out, str)
          else json.dumps(out, ensure_ascii=False, indent=1))
    return 0


if __name__ == "__main__":
    sys.exit(main())
