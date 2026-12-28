#!/usr/bin/env python3
"""IPIN deployment-result collection endpoint (PARTIAL, 2026-12-26).

Collects ONLY deployment results the owner consented to in the tool
(menu 14, consent on by default, can be turned off; off = no record,
no upload): deployment success/failure, device system/architecture
and survival.  No content, no account, no location, no identity,
no hostname.  Product wording says only "improve compatibility /
deployment" -- nothing else.

ANONYMOUS BY DESIGN: POST /collect takes no token and no
identity -- consent is the tool-side switch, and the endpoint
must work for a first-run device that has no account.  Because
the write is anonymous, every dimension of it is bounded
(Codex review round 3, 2026-12-26): body <= MAX_BODY (4096 B,
checked from Content-Length before reading, same cap on the
standalone and gateway paths), field whitelist, per-client
rate (30/600 s), GLOBAL accepted-report rate (600/600 s across
all clients), and a GLOBAL attempt rate (6000/600 s) that also
counts invalid/oversized posts, so an anonymous flood of junk
bodies is bounded too, not just accepted reports.  Socket
reads time out (10 s) so a slow-drip body cannot pin a thread.

Field whitelist is strict: any field outside {event, ok, system,
machine, ts} is refused (400), so a client cannot smuggle content,
account or location fields into the store.  The client IP is used
only as an in-memory rate-limit key (hashed, never stored);
X-Real-IP is honoured only from an explicitly trusted proxy peer
(--trusted-proxy), never from a direct client. Rows are pruned
after 90 days / 100000 rows, and system/machine cardinality is
capped (overflow folds into "other").

Usable two ways:
  * library: imported by ipin_gateway.py (POST /collect,
    GET /collect/stats owner-only);
  * standalone: `ipin_collect.py serve --db collect.db
    --tokens tokens.json` on localhost behind the 443 reverse
    proxy, so production can add collection without upgrading the
    whole gateway.  `ipin_collect.py stats --db collect.db` prints
    the aggregate (success rate / system distribution).
Stdlib only.
"""
import argparse
import collections
import ipaddress
import hashlib
import hmac
import json
import os
import re
import socket
import sqlite3
import stat
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse

EVENTS = ("deploy", "install", "remote_install", "survival")
# Retention / cardinality bounds: reports are aggregate deployment
# statistics, not an ever-growing log. Old rows are pruned, total
# rows are capped, and system/machine cardinality is capped (new
# values past the cap fold into "other") so a spray of invented
# system names cannot bloat the DB or the stats payload.
def _env_int(name, default):
    """Operator scale knob from env; unset/invalid -> default.
    Retention/row/cardinality caps: 0 = no cap (explicit
    operator opt-in; defaults unchanged). Rate limits keep
    their defaults and stay fail-closed on <= 0 (see
    RateLimiter): raising them for a large legit fleet is an
    operator decision via env/CLI, never automatic."""
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


RETENTION_DAYS = _env_int("IPIN_COLLECT_RETENTION_DAYS", 90)
MAX_ROWS = _env_int("IPIN_COLLECT_MAX_ROWS", 100000)
MAX_CARDINALITY = _env_int("IPIN_COLLECT_MAX_CARDINALITY", 64)
STATS_TOP = _env_int("IPIN_COLLECT_STATS_TOP", 64)
FIELDS = {"event", "ok", "system", "machine", "ts"}
_NAME = re.compile(r"^[a-z0-9][a-z0-9_.\-]{0,31}$")
# SECURITY CAP (retained fixed): anonymous POST body bound,
# checked from Content-Length before reading.
MAX_BODY = 4096
# SECURITY (rate limits, defaults retained; env/CLI raise only
# by explicit operator choice for a larger legit fleet):
PER_KEY_RATE = _env_int("IPIN_COLLECT_PER_KEY_RATE", 30)
RATE_WINDOW = _env_int("IPIN_COLLECT_RATE_WINDOW", 600)
GLOBAL_RATE = _env_int("IPIN_COLLECT_GLOBAL_RATE", 600)
ATTEMPT_GLOBAL_RATE = _env_int("IPIN_COLLECT_ATTEMPT_RATE", 6000)
# In-memory rate-key bound under spray (0 = unbounded).
RATE_KEYS_MAX = _env_int("IPIN_COLLECT_RATE_KEYS_MAX", 10000)


class CollectDB:
    """SQLite store of consented deployment-result reports."""

    def __init__(self, path, retention_days=RETENTION_DAYS,
                 max_rows=MAX_ROWS, max_cardinality=MAX_CARDINALITY):
        # Negative caps are a config error, never a meaning:
        # retention_days<0 would prune every row (cutoff in the
        # future), max_rows<0 is SQLite LIMIT -1 (no cap, the
        # opposite of the 0 = no cap convention). Refuse loudly
        # instead of deleting the table or silently uncapping.
        for _name, _val in (("retention_days", retention_days),
                            ("max_rows", max_rows),
                            ("max_cardinality", max_cardinality)):
            if not isinstance(_val, int) \
                    or isinstance(_val, bool) or _val < 0:
                raise ValueError(
                    "%s must be an integer >= 0 (0 = no cap), "
                    "got %r" % (_name, _val))
        if os.path.lexists(path) and not os.path.isfile(path):
            # FIFO/device/directory: sqlite would hang or fail
            # obscurely; refuse loudly at startup.
            raise ValueError(
                "collect db path is not a regular file: %s" % path)
        self.path = path
        self.retention_days = retention_days
        self.max_rows = max_rows
        self.max_cardinality = max_cardinality
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        with self._connect() as con:
            con.execute(
                "CREATE TABLE IF NOT EXISTS reports ("
                " id INTEGER PRIMARY KEY AUTOINCREMENT,"
                " received_ts INTEGER NOT NULL,"
                " client_ts INTEGER,"
                " event TEXT NOT NULL, ok INTEGER NOT NULL,"
                " system TEXT NOT NULL, machine TEXT NOT NULL)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_reports_event"
                        " ON reports(event, ok)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_reports_system"
                        " ON reports(system)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_reports_machine"
                        " ON reports(machine)")
            con.execute("CREATE INDEX IF NOT EXISTS idx_reports_ts"
                        " ON reports(received_ts)")
            self._prune(con)
        try:
            os.chmod(path, 0o600)
        except OSError:
            pass

    def _connect(self):
        return sqlite3.connect(self.path, timeout=5)

    def _prune(self, con, now=None):
        now = int(time.time()) if now is None else now
        if self.retention_days > 0:
            con.execute(
                "DELETE FROM reports WHERE received_ts < ?",
                (now - int(self.retention_days) * 86400,))
        if self.max_rows > 0:
            con.execute(
                "DELETE FROM reports WHERE id NOT IN "
                "(SELECT id FROM reports ORDER BY id DESC LIMIT ?)",
                (int(self.max_rows),))

    def _fold(self, con, column, value):
        """Bound cardinality: a brand-new system/machine value
        past the cap is stored as "other"."""
        if value == "other" or self.max_cardinality <= 0:
            return value
        known = con.execute(
            "SELECT COUNT(*) FROM (SELECT DISTINCT %s FROM reports)"
            % column).fetchone()[0]
        if known < self.max_cardinality:
            return value
        exists = con.execute(
            "SELECT 1 FROM reports WHERE %s=? LIMIT 1" % column,
            (value,)).fetchone()
        return value if exists else "other"

    def add(self, row):
        row = validate(row)  # library callers get the same gate
        with self._lock, self._connect() as con:
            system = self._fold(con, "system", row["system"])
            machine = self._fold(con, "machine", row["machine"])
            cur = con.execute(
                "INSERT INTO reports"
                " (received_ts, client_ts, event, ok, system, machine)"
                " VALUES (?,?,?,?,?,?)",
                (int(time.time()), row.get("ts"), row["event"],
                 1 if row["ok"] else 0, system, machine))
            self._prune(con)
            return cur.lastrowid

    def stats(self):
        with self._lock, self._connect() as con:
            total = con.execute("SELECT COUNT(*) FROM reports").fetchone()[0]
            by_event = {}
            for event, ok, n in con.execute(
                    "SELECT event, ok, COUNT(*) FROM reports"
                    " GROUP BY event, ok"):
                e = by_event.setdefault(event, {"ok": 0, "fail": 0})
                e["ok" if ok else "fail"] = n
            for e in by_event.values():
                t = e["ok"] + e["fail"]
                e["total"] = t
                e["success_rate"] = round(e["ok"] / t, 4) if t else None
            def top(column):
                rows = con.execute(
                    "SELECT %s, COUNT(*) FROM reports GROUP BY %s "
                    "ORDER BY COUNT(*) DESC, %s" % (column, column,
                                                    column)).fetchall()
                _top = STATS_TOP if STATS_TOP >= 0 else 64
                if _top > 0:
                    out = {k: n for k, n in rows[:_top]}
                    rest = sum(n for _k, n in rows[_top:])
                else:  # 0 = return every key
                    out = {k: n for k, n in rows}
                    rest = 0
                if rest:
                    out["other"] = out.get("other", 0) + rest
                return out
            by_system = top("system")
            by_machine = top("machine")
            last = con.execute(
                "SELECT MAX(received_ts) FROM reports").fetchone()[0]
        return {"total": total, "by_event": by_event,
                "by_system": by_system, "by_machine": by_machine,
                "last_received_ts": last,
                "fields_collected": ["deploy ok/fail", "device system",
                                     "survival"],
                "content_collected": False, "account_collected": False,
                "location_collected": False, "ip_stored": False,
                "retention_days": self.retention_days,
                "max_rows": self.max_rows,
                "max_cardinality": self.max_cardinality}


def validate(body):
    """-> cleaned row; raises ValueError with a plain reason.
    Every malformed shape (non-dict body, non-string keys,
    unhashable/wrong-typed values, trailing-newline names)
    is a ValueError, never a TypeError crash."""
    if not isinstance(body, dict):
        raise ValueError("body must be a JSON object")
    if any(not isinstance(k, str) for k in body):
        raise ValueError("field names must be strings")
    extra = set(body) - FIELDS
    if extra:
        raise ValueError("field not collected: %s"
                         % ",".join(sorted(extra)))
    event = body.get("event")
    if not isinstance(event, str) or event not in EVENTS:
        raise ValueError("unknown event")
    ok = body.get("ok")
    if not isinstance(ok, bool):
        raise ValueError("ok must be true/false")
    system, machine = body.get("system"), body.get("machine")
    # fullmatch: "$" in the pattern would accept "linux\n"
    if not (isinstance(system, str) and _NAME.fullmatch(system)):
        raise ValueError("bad system")
    if not (isinstance(machine, str)
            and _NAME.fullmatch(machine)):
        raise ValueError("bad machine")
    ts = body.get("ts")
    if ts is not None:
        if not isinstance(ts, int) or isinstance(ts, bool) \
                or not (1577836800 <= ts <= int(time.time()) + 86400):
            raise ValueError("bad ts")
    return {"event": event, "ok": ok, "system": system,
            "machine": machine, "ts": ts}


class RateLimiter:
    """Fixed-window per-key + global cap; keys hashed, never stored.

    Illegal config (any cap/window <= 0 or non-int) fails closed:
    allow()/allow_attempt() refuse everything instead of falling
    back to a permissive default. The per-key table is bounded
    (keys_max, env IPIN_COLLECT_RATE_KEYS_MAX, default 10000;
    0 = unbounded explicit operator opt-in): expired keys are
    swept (at most once a second, so refusal stays O(1) under
    spray), and a *new* key is refused while the table is full
    of active keys -- evicting an active key would reset its
    budget, so full means fail closed for newcomers only."""

    def __init__(self, per_key=PER_KEY_RATE, window=RATE_WINDOW,
                 global_cap=GLOBAL_RATE,
                 attempt_global_cap=ATTEMPT_GLOBAL_RATE,
                 keys_max=RATE_KEYS_MAX):
        self.per_key, self.window, self.global_cap = \
            per_key, window, global_cap
        self.attempt_global_cap = attempt_global_cap
        self.keys_max = keys_max
        self._valid = all(
            isinstance(v, int) and not isinstance(v, bool) and v > 0
            for v in (per_key, window, global_cap,
                      attempt_global_cap)) and (
            isinstance(keys_max, int)
            and not isinstance(keys_max, bool) and keys_max >= 0)
        self._hits = {}
        self._all = collections.deque()
        self._attempts = collections.deque()
        self._last_sweep = 0.0
        self._lock = threading.Lock()

    def allow_attempt(self):
        """Global bound on POST attempts, valid or not. Counted
        before the body is read/validated, so invalid or
        oversized anonymous posts cannot flood unbounded."""
        if not self._valid:
            return False
        now = time.monotonic()
        with self._lock:
            while self._attempts \
                    and self._attempts[0] <= now - self.window:
                self._attempts.popleft()
            if len(self._attempts) >= self.attempt_global_cap:
                return False
            self._attempts.append(now)
            return True

    def _sweep_expired(self, now):
        cutoff = now - self.window
        for digest in [d for d, q in self._hits.items()
                       if not q or q[-1] <= cutoff]:
            del self._hits[digest]
        self._last_sweep = now

    def allow(self, key):
        if not self._valid:
            return False
        now = time.monotonic()
        digest = hashlib.sha256(str(key).encode()).hexdigest()
        with self._lock:
            while self._all and self._all[0] <= now - self.window:
                self._all.popleft()
            if len(self._all) >= self.global_cap:
                return False
            q = self._hits.get(digest)
            if q is None:
                if self.keys_max > 0 \
                        and len(self._hits) >= self.keys_max:
                    if now - self._last_sweep >= 1.0:
                        self._sweep_expired(now)
                    if len(self._hits) >= self.keys_max:
                        return False
                q = self._hits[digest] = collections.deque()
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.per_key:
                return False
            q.append(now)
            self._all.append(now)
            return True


def owner_ok(tokens_path, presented):
    """True only for an owner token in the gateway tokens.json.

    Same fail-closed record validation as the gateway Tokens
    loader: malformed file shapes, non-dict records, a
    truthy-but-not-True owner flag ("false" is a string), a
    non-owner level, or a malformed hash are all simply
    not-owner, never a crash and never coerced."""
    if not isinstance(presented, str) or not presented \
            or len(presented) > 256 or not tokens_path:
        return False
    try:
        fd = os.open(tokens_path, os.O_RDONLY
                     | getattr(os, "O_NONBLOCK", 0)
                     | getattr(os, "O_BINARY", 0))
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) \
                    or st.st_size > 16 * 1024 * 1024:
                return False
            with os.fdopen(fd, encoding="utf-8") as f:
                fd = None
                data = json.load(f)
        finally:
            if fd is not None:
                os.close(fd)
    except (OSError, ValueError):
        return False
    tokens = data.get("tokens") if isinstance(data, dict) else None
    if not isinstance(tokens, list):
        return False
    digest = hashlib.sha256(presented.encode()).hexdigest()
    for rec in tokens:
        if not isinstance(rec, dict):
            continue
        token_hash = rec.get("token_hash")
        if rec.get("owner") is not True \
                or rec.get("level") != 3 \
                or type(rec.get("level")) is not int \
                or not isinstance(token_hash, str) \
                or len(token_hash) != 64 \
                or any(c not in "0123456789abcdef"
                       for c in token_hash):
            continue
        if hmac.compare_digest(token_hash, digest):
            return True
    return False


def parse_trusted_proxies(spec):
    """None / comma string / iterable of IP-or-CIDR -> networks.
    Invalid entries are dropped (fail closed: they trust nobody)."""
    if not spec:
        return []
    items = spec.split(",") if isinstance(spec, str) else list(spec)
    nets = []
    for item in items:
        item = str(item).strip()
        if not item:
            continue
        try:
            nets.append(ipaddress.ip_network(item, strict=False))
        except ValueError:
            continue
    return nets


def client_key(peer, headers, trusted_proxies=None):
    """Rate-limit key for a report.

    X-Real-IP is honoured *only* when the immediate peer is an
    explicitly trusted proxy (e.g. the local nginx) and the header
    is a valid IP. Otherwise the peer address is the key, so a
    direct client cannot spoof X-Real-IP to dodge the per-key
    rate limit."""
    peer = str(peer or "")
    nets = parse_trusted_proxies(trusted_proxies)
    if nets and headers is not None:
        try:
            peer_ip = ipaddress.ip_address(peer)
        except ValueError:
            peer_ip = None
        if peer_ip is not None and any(
                peer_ip.version == net.version and peer_ip in net
                for net in nets):
            real = headers.get("X-Real-IP") or ""
            try:
                return str(ipaddress.ip_address(real.strip()))
            except ValueError:
                pass
    return peer


def make_handler(db, limiter, tokens_path=None, trusted_proxies=None):
    _timeout = _env_int("IPIN_COLLECT_SOCKET_TIMEOUT", 10)
    # R5: GET /collect/stats had NO rate limit (only POST /collect
    # did): a valid owner token could hammer the SQLite aggregate
    # queries without bound. Per-client fixed window, bounded key
    # table; env-tunable (0/negative clamps to 1).
    stats_hits = {}
    stats_lock = threading.Lock()
    stats_rate = max(1, _env_int("IPIN_COLLECT_STATS_RATE", 30))
    stats_win = 60.0

    def stats_allowed(key):
        now = time.monotonic()
        with stats_lock:
            q = stats_hits.setdefault(key, [])
            while q and now - q[0] >= stats_win:
                q.pop(0)
            if len(q) >= stats_rate:
                return False
            q.append(now)
            if len(stats_hits) > 4096:
                for k in [k for k, v in stats_hits.items()
                          if not v or now - v[-1] >= stats_win]:
                    stats_hits.pop(k, None)
            return True

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"
        server_version = "ipin-collect/0.1"
        # slow-drip body cannot pin the thread (env-tunable,
        # <=0 keeps the default instead of disabling)
        timeout = _timeout if _timeout > 0 else 10

        def handle(self):
            try:
                super().handle()
            except (TimeoutError, ConnectionError,
                    BrokenPipeError):
                self.close_connection = True

        def log_message(self, fmt, *args):
            if os.environ.get("IPIN_COLLECT_LOG") == "1":
                self.server._log(fmt % args)

        def _send(self, code, obj):
            body = json.dumps(obj, ensure_ascii=False).encode()
            self.send_response(code)
            self.send_header("Content-Type",
                             "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _client_key(self):
            return client_key(self.client_address[0], self.headers,
                              trusted_proxies)

        def do_GET(self):
            path = urlparse(self.path).path
            if path == "/health":
                return self._send(200, {"status": "ok",
                                        "service": "ipin-collect"})
            if path == "/collect/stats":
                auth = self.headers.get("Authorization", "")
                presented = auth[7:].strip() \
                    if auth.lower().startswith("bearer ") else \
                    self.headers.get("X-IPIN-Token", "")
                if not owner_ok(tokens_path, presented):
                    return self._send(401, {"error": "owner token required"})
                if not stats_allowed(self._client_key()):
                    return self._send(429, {"error": "rate limited"})
                try:
                    return self._send(200, db.stats())
                except sqlite3.Error:
                    return self._send(
                        503, {"error": "collect store unavailable"})
            return self._send(404, {"error": "not found", "path": path})

        def do_POST(self):
            path = urlparse(self.path).path
            if path != "/collect":
                return self._send(404, {"error": "not found", "path": path})
            if not limiter.allow_attempt():
                return self._send(429, {"error": "rate limited"})
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = -1
            if length < 0 or length > MAX_BODY:
                self.close_connection = True  # body left unread
                return self._send(400, {"error": "invalid or oversized body"})
            # Total body deadline (per-recv timeout alone lets a
            # drip pin the thread for length x timeout).
            budget = _env_int("IPIN_COLLECT_BODY_TIMEOUT", 10)
            if budget <= 0:
                budget = 10
            deadline = time.monotonic() + budget
            chunks, remaining = [], length
            try:
                while remaining > 0:
                    left = deadline - time.monotonic()
                    if left <= 0:
                        self.close_connection = True
                        return self._send(
                            400, {"error": "body read timeout"})
                    self.connection.settimeout(left)
                    chunk = self.rfile.read(min(remaining, 65536))
                    if not chunk:
                        self.close_connection = True
                        return self._send(
                            400, {"error": "truncated body"})
                    chunks.append(chunk)
                    remaining -= len(chunk)
            except (TimeoutError, ConnectionError, OSError):
                self.close_connection = True
                return
            finally:
                try:
                    self.connection.settimeout(self.timeout)
                except OSError:
                    pass
            raw = b"".join(chunks) if chunks else b"{}"
            try:
                body = json.loads(raw.decode("utf-8") or "{}")
            except (ValueError, UnicodeDecodeError):
                return self._send(400, {"error": "invalid JSON"})
            try:
                row = validate(body)
            except ValueError as e:
                return self._send(400, {"error": str(e)})
            if not limiter.allow(self._client_key()):
                return self._send(429, {"error": "rate limited"})
            try:
                rid = db.add(row)
            except sqlite3.Error:
                return self._send(
                    503, {"error": "collect store unavailable"})
            return self._send(200, {"recorded": True, "id": rid})

    return Handler


class _CollectServer(ThreadingHTTPServer):
    """Thread-bounded collect server (per-process scale knob,
    env IPIN_COLLECT_MAX_THREADS, default 64; 0 = unbounded
    explicit operator opt-in). A slow-drip spray cannot pin
    unbounded handler threads; at the bound new connections
    are refused, existing work is unaffected."""

    daemon_threads = True

    def __init__(self, *args, max_threads=None, backlog=0,
                 **kwargs):
        if max_threads is None:
            max_threads = _env_int("IPIN_COLLECT_MAX_THREADS", 64)
        self._thread_slots = (
            threading.BoundedSemaphore(max_threads)
            if max_threads > 0 else None)
        if backlog > 0:  # scale knob; 0 = stdlib default
            self.request_queue_size = int(backlog)
        super().__init__(*args, **kwargs)

    def process_request(self, request, client_address):
        if self._thread_slots is not None and not \
                self._thread_slots.acquire(blocking=False):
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
            super().process_request_thread(request, client_address)
        finally:
            if self._thread_slots is not None:
                self._thread_slots.release()


def serve(host, port, db_path, tokens_path=None,
          per_key=PER_KEY_RATE, window=RATE_WINDOW,
          trusted_proxies=None, global_cap=GLOBAL_RATE,
          attempt_global_cap=ATTEMPT_GLOBAL_RATE,
          retention_days=RETENTION_DAYS, max_rows=MAX_ROWS,
          max_cardinality=MAX_CARDINALITY, backlog=0):
    db = CollectDB(db_path, retention_days=retention_days,
                   max_rows=max_rows,
                   max_cardinality=max_cardinality)
    limiter = RateLimiter(per_key=per_key, window=window,
                          global_cap=global_cap,
                          attempt_global_cap=attempt_global_cap)
    httpd = _CollectServer(
        (host, port),
        make_handler(db, limiter, tokens_path, trusted_proxies),
        backlog=backlog)
    httpd._log = lambda msg: print("collect", msg, flush=True)
    print("ipin-collect on %s:%d db=%s" % (host, port, db_path),
          flush=True)
    httpd.serve_forever()


def main(argv=None):
    p = argparse.ArgumentParser(prog="ipin_collect.py")
    sub = p.add_subparsers(dest="cmd", required=True)
    s = sub.add_parser("serve")
    s.add_argument("--host", default="127.0.0.1")
    s.add_argument("--port", type=int, default=8444)
    s.add_argument("--db", default=os.environ.get(
        "IPIN_COLLECT_DB", "collect.db"))
    s.add_argument("--tokens", default=os.environ.get("IPIN_TOKENS"))
    s.add_argument("--rate", type=int, default=PER_KEY_RATE,
                   help="max reports per client per window")
    s.add_argument("--global-rate", type=int, default=GLOBAL_RATE,
                   help="max accepted reports, all clients, "
                        "per window (anonymous-write bound)")
    s.add_argument("--window", type=int, default=RATE_WINDOW)
    s.add_argument("--attempt-global-rate", type=int,
                   default=ATTEMPT_GLOBAL_RATE,
                   help="max POST attempts incl. invalid, per "
                        "window (anonymous-flood bound)")
    s.add_argument("--retention-days", type=int,
                   default=RETENTION_DAYS,
                   help="prune reports older than N days "
                        "(0 = keep forever)")
    s.add_argument("--max-rows", type=int, default=MAX_ROWS,
                   help="keep newest N rows (0 = no cap)")
    s.add_argument("--max-cardinality", type=int,
                   default=MAX_CARDINALITY,
                   help="distinct system/machine values kept "
                        "(0 = no cap)")
    s.add_argument("--backlog", type=int, default=0,
                   help="listen() backlog (0 = stdlib default)")
    s.add_argument("--trusted-proxy", action="append", default=None,
                   metavar="IP_OR_CIDR",
                   help="peer allowed to assert X-Real-IP "
                        "(repeatable; or $IPIN_TRUSTED_PROXIES). "
                        "Default none: X-Real-IP ignored, so set "
                        "--trusted-proxy 127.0.0.1 behind local nginx")
    t = sub.add_parser("stats")
    t.add_argument("--db", default=os.environ.get(
        "IPIN_COLLECT_DB", "collect.db"))
    a = p.parse_args(argv)
    if a.cmd == "serve" and (a.retention_days < 0 or a.max_rows < 0
                             or a.max_cardinality < 0):
        p.error("--retention-days/--max-rows/--max-cardinality "
                "must be >= 0 (0 = no cap)")
    if a.cmd == "serve":
        trusted = a.trusted_proxy or [
            x.strip() for x in
            os.environ.get("IPIN_TRUSTED_PROXIES", "").split(",")
            if x.strip()]
        serve(a.host, a.port, a.db, a.tokens, a.rate, a.window,
              trusted_proxies=trusted or None,
              global_cap=a.global_rate,
              attempt_global_cap=a.attempt_global_rate,
              retention_days=a.retention_days,
              max_rows=a.max_rows,
              max_cardinality=a.max_cardinality,
              backlog=a.backlog)
    else:
        print(json.dumps(CollectDB(a.db).stats(),
                         ensure_ascii=False, indent=1))


if __name__ == "__main__":
    main()
