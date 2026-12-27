#!/usr/bin/env python3
"""IPIN bridges: CoAP / MQTT / BLE tiny-node reports -> signed IPIN frames.

Why: many existing tiny devices already speak CoAP or MQTT and cannot run
the IPIN core. A bridge on a strong node receives their reports and
re-issues them as signed IPIN REPORT frames (type 2, frozen v1 layout)
under the bridge's own identity.

Trust boundary (read this): the bridge vouches for the device. Servers
bind loopback by default (--host 127.0.0.1). Binding a non-loopback
address requires --token (shared secret the device must include;
the MQTT broker likewise requires its --token as the CONNECT
password) and every server/bridge path is rate limited per source.
The device itself is NOT authenticated by IPIN beyond that shared
secret. Entries
are titled "<proto>:<device>" so bridged data is never confused with a
native node's own signed data. HQ dedups identical title+text, so every
forwarded report carries the device sequence (or a bridge counter) and a
timestamp; a retransmitted CoAP CON / MQTT QoS1 duplicate is dropped at
the bridge instead of double-reporting.

Stdlib only. Product surface is English CLI, no GUI.

Commands:
  coap-serve   --hq HOST:PORT [--port 5683] [--seed F] [--name N]
               [--token T] [--run-seconds N]
  coap-send    --to HOST:PORT --device D --text T [--seq N] [--token T]
               [--non] [--count N]
  mqtt-broker  [--port 1883] [--run-seconds N]     (test-grade broker)
  mqtt-bridge  --hq HOST:PORT --broker HOST:PORT [--topic ipin/report/+]
               [--seed F] [--name N] [--token T] [--run-seconds N]
  mqtt-pub     --broker HOST:PORT --device D --text T [--seq N]
               [--token T] [--qos 0|1] [--count N]
  ble-sim      --hq HOST:PORT [--seed F] [--mtu 23] [--loss 0.2]
               [--seed-rng 7]   (fragment/NACK simulation, then forward)
  ble-scan     probe for real Bluetooth hardware on this machine

Status: PARTIAL. CoAP/MQTT verified on loopback against a local native
HQ; not verified against third-party CoAP stacks, mosquitto, real
sensors, or any BLE radio (this VM has none). See README.md.
"""
import argparse
import collections
import hashlib
import ipaddress
import hmac
import json
import os
import random
import shutil
import signal
import socket
import struct
import sys
import threading
import time
import secrets

# ------------------------------------------------- Ed25519 (pure stdlib, RFC 8032)
# Same construction as shell/gateway/ipin_gateway.py (extended twisted
# Edwards coordinates, fixed-base window table, wNAF). Kept self-contained
# so the bridge runs alone on a strong node; keep the two in sync.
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
    if e == 0:
        return _IDENT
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


_B_TABLE = None


def _ed_mul_base(e):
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
    if len(_DECODE_CACHE) >= 128:
        _DECODE_CACHE.clear()
    _DECODE_CACHE[s] = point
    return point


class Identity:
    """Bridge identity: seed file (32B raw, 0600) -> ipin1 id."""

    B32 = "abcdefghijklmnopqrstuvwxyz234567"

    def __init__(self, seed_path):
        self.seed_path = seed_path
        try:
            with open(seed_path, "rb") as f:
                seed = f.read()
        except FileNotFoundError:
            seed = os.urandom(32)
            fd = os.open(seed_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
            with os.fdopen(fd, "wb") as f:
                f.write(seed)
        if len(seed) != 32:
            raise ValueError("seed file must be 32 bytes: %s" % seed_path)
        os.chmod(seed_path, 0o600)
        h = hashlib.sha512(seed).digest()
        self._h = h
        self._a = 2 ** 254 + sum(
            2 ** i * ((h[i // 8] >> (i % 8)) & 1) for i in range(3, 254))
        self.pub = _ed_encode(_ed_mul_base(self._a))
        bits = val = 0
        out = ["ipin1"]
        for byte in self.pub:
            val = (val << 8) | byte
            bits += 8
            while bits >= 5:
                bits -= 5
                out.append(self.B32[(val >> bits) & 31])
        if bits:
            out.append(self.B32[(val << (5 - bits)) & 31])
        self.id = "".join(out)

    @classmethod
    def pub_from_id(cls, id_str):
        if not id_str.startswith("ipin1") or len(id_str) != 57:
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
        r = int.from_bytes(
            hashlib.sha512(self._h[32:] + msg).digest(), "little") % _L
        R = _ed_encode(_ed_mul_base(r))
        k = int.from_bytes(
            hashlib.sha512(R + self.pub + msg).digest(), "little")
        S = (r + k * self._a) % _L
        return R + S.to_bytes(32, "little")

    @staticmethod
    def verify(pub, msg, sig):
        if len(sig) != 64:
            return False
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
MSG_REGISTER, MSG_REPORT, MSG_HEARTBEAT, MSG_RESULT = 1, 2, 3, 5
FRAME_HEAD = 4 + 1 + 1 + 57 + 4


def pack_frame(identity, mtype, payload_bytes):
    head = (b"IPIN" + bytes([1, mtype]) + identity.id.encode()
            + len(payload_bytes).to_bytes(4, "big") + payload_bytes)
    return head + identity.sign(head)


def unpack_frame(buf):
    """-> (type, sender_id, payload) or None if forged/malformed."""
    if len(buf) < FRAME_HEAD + 64 or buf[:4] != b"IPIN" or buf[4] != 1:
        return None
    sender = buf[6:63].decode("ascii", "replace")
    plen = int.from_bytes(buf[63:67], "big")
    if len(buf) != FRAME_HEAD + plen + 64:
        return None
    pub = Identity.pub_from_id(sender)
    if pub is None or not Identity.verify(
            pub, buf[:FRAME_HEAD + plen], buf[FRAME_HEAD + plen:]):
        return None
    return buf[5], sender, buf[FRAME_HEAD:FRAME_HEAD + plen]


class NativeHQ:
    """Persistent signed-frame connection; the bridge acts as a node."""

    def __init__(self, addr, identity, name):
        host, _, port = addr.rpartition(":")
        if not host or not port.isdigit():
            raise ValueError("--hq must be HOST:PORT, got %r" % addr)
        self.addr, self.identity, self.name = addr, identity, name
        self.lock = threading.Lock()
        self.sock = None

    def _recv_exact(self, n):
        buf = b""
        while len(buf) < n:
            chunk = self.sock.recv(n - len(buf))
            if not chunk:
                raise ConnectionError("HQ closed connection")
            buf += chunk
        return buf

    def _recv_result(self):
        head = self._recv_exact(FRAME_HEAD)
        plen = int.from_bytes(head[63:67], "big")
        if plen > 1 << 20:
            raise ConnectionError("oversized frame from HQ")
        rest = self._recv_exact(plen + 64)
        parsed = unpack_frame(head + rest)
        if parsed is None or parsed[0] != MSG_RESULT:
            raise ConnectionError("HQ reply invalid or not RESULT")
        return parsed[2].decode("utf-8", "replace")

    def _connect_locked(self):
        self._close_locked()
        host, _, port = self.addr.rpartition(":")
        self.sock = socket.create_connection((host, int(port)), timeout=5)
        self.sock.settimeout(5)
        self.sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # F1 freshness tail ts+nonce (legacy REGISTER refused while
        # a live route for this identity is held).
        payload = ("%s\n%s\nbridge,report\n%d\n%s"
                   % (self.name, self.addr, int(time.time()),
                      secrets.token_hex(16))).encode()
        self.sock.sendall(pack_frame(self.identity, MSG_REGISTER, payload))
        reply = self._recv_result()
        if not reply.startswith("ok registered"):
            raise ConnectionError("HQ register refused: %s" % reply)

    def _close_locked(self):
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def report(self, title, text):
        """-> HQ reply text. Retries once on a fresh connection; HQ dedup
        makes the retry safe."""
        payload = ("%s\t%s" % (title, text)).encode("utf-8")
        with self.lock:
            last = None
            for _ in range(2):
                try:
                    if self.sock is None:
                        self._connect_locked()
                    self.sock.sendall(
                        pack_frame(self.identity, MSG_REPORT, payload))
                    return self._recv_result()
                except (OSError, ConnectionError) as e:
                    last = e
                    self._close_locked()
            raise ConnectionError("HQ %s unreachable: %s" % (self.addr, last))


# ------------------------------------------------- shared report handling
def _sanitize(s, max_bytes):
    s = str(s).replace("\t", " ").replace("\n", " ").replace("\r", " ")
    b = s.encode("utf-8", "replace")
    if len(b) > max_bytes:
        s = b[:max_bytes].decode("utf-8", "ignore")
    return s


def is_loopback_host(host):
    if host in ("localhost", ""):
        return True
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def require_token_for_host(host, token, what):
    """Non-loopback exposure without a shared secret is refused."""
    if not is_loopback_host(host) and not token:
        raise SystemExit(
            "refuse: %s on non-loopback host %s requires --token "
            "(default bind is loopback; a LAN/public bridge with "
            "no shared secret would let anyone forge device "
            "reports)" % (what, host))


class RateLimiter:
    """Fixed-window per-key + global cap (failed attempts count)."""

    def __init__(self, per_key=300, window=60, global_cap=3000):
        self.per_key = max(1, int(per_key))
        self.window = max(1, int(window))
        self.global_cap = max(self.per_key, int(global_cap))
        self._hits = collections.defaultdict(collections.deque)
        self._all = collections.deque()
        self._lock = threading.Lock()

    def allow(self, key):
        now = time.monotonic()
        with self._lock:
            while self._all and self._all[0] <= now - self.window:
                self._all.popleft()
            if len(self._all) >= self.global_cap:
                return False
            q = self._hits[str(key)]
            while q and q[0] <= now - self.window:
                q.popleft()
            if len(q) >= self.per_key:
                return False
            q.append(now)
            self._all.append(now)
            if len(self._hits) > 10000:
                self._hits = collections.defaultdict(
                    collections.deque,
                    {k: v for k, v in self._hits.items()
                     if v and v[-1] > now - self.window})
            return True


class Bridge:
    """Normalizes tiny-node reports and forwards them to HQ."""

    def __init__(self, hq_addr, seed_path, name, token=None,
                 rate_limit=300, rate_window=60):
        self.identity = Identity(seed_path)
        self.hq = NativeHQ(hq_addr, self.identity, name)
        self.name = name
        self.token = token
        self.counter = 0
        self.stats = {"received": 0, "forwarded": 0, "rejected": 0,
                      "duplicates": 0, "hq_errors": 0,
                      "rate_limited": 0}
        self._lock = threading.Lock()
        self._limiter = RateLimiter(per_key=rate_limit,
                                    window=rate_window)

    def check_token(self, presented):
        if not self.token:
            return True
        return presented is not None and hmac.compare_digest(
            str(presented), self.token)

    def forward(self, proto, device, body, token=None, source=None):
        """body: bytes, JSON object or plain text.
        JSON fields: text/value/v (reading), seq, ts, k (token).
        -> (ok, detail)"""
        with self._lock:
            self.stats["received"] += 1
            self.counter += 1
            counter = self.counter
        text, seq, ts = None, None, None
        raw = body.decode("utf-8", "replace").strip()
        try:
            obj = json.loads(raw)
            if isinstance(obj, dict):
                if token is None:
                    token = obj.get("k")
                text = obj.get("text", obj.get("value", obj.get("v")))
                if text is None:  # forward the whole reading set
                    text = json.dumps(
                        {k: v for k, v in obj.items()
                         if k not in ("k", "seq", "ts")},
                        ensure_ascii=False, separators=(",", ":"))
                seq, ts = obj.get("seq"), obj.get("ts")
        except (ValueError, TypeError):
            pass
        if text is None:
            text = raw
        # Rate limit first (bad-token sprays count too), keyed by
        # transport source when known, else proto+device.
        if not self._limiter.allow(
                source or "%s:%s" % (proto, device or "unknown")):
            with self._lock:
                self.stats["rejected"] += 1
                self.stats["rate_limited"] += 1
            return False, "rate limited"
        if not self.check_token(token):
            with self._lock:
                self.stats["rejected"] += 1
            return False, "bad or missing token"
        device = _sanitize(device or "unknown", 48).replace(" ", "-")
        title = _sanitize("%s:%s" % (proto, device), 127)
        stamp = ts if ts is not None else int(time.time())
        seq_part = seq if seq is not None else counter
        full = _sanitize("%s seq=%s ts=%s via=%s" % (
            text, seq_part, stamp, proto), 511)
        try:
            reply = self.hq.report(title, full)
        except ConnectionError as e:
            with self._lock:
                self.stats["hq_errors"] += 1
            return False, str(e)
        # HQ RESULT text is "ok reported ..." on success and
        # "err ..." on refusal (rate limit, store full, not
        # registered, persist failure). A refusal frame is still
        # a well-formed reply, so without this check forward()
        # reported success (and MQTT QoS1 got PUBACKed) for
        # reports HQ never stored.
        if not (reply == "ok" or reply.startswith("ok ")):
            with self._lock:
                self.stats["hq_errors"] += 1
                self.stats["rejected"] += 1
            print("forward refused %s %s -> %s" % (
                proto, title, reply), flush=True)
            return False, reply
        with self._lock:
            self.stats["forwarded"] += 1
        print("forwarded %s %s -> %s" % (proto, title, reply), flush=True)
        return True, reply


# ------------------------------------------------- CoAP (RFC 7252 subset)
# CON/NON, GET/POST/PUT, Uri-Path/Uri-Query/Content-Format, piggyback ACK.
# No Block-wise, no Observe, no DTLS: payload cap 1024 bytes, LAN trust or
# --token. That is the honest subset a tiny sensor needs to report.
COAP_CON, COAP_NON, COAP_ACK, COAP_RST = 0, 1, 2, 3
COAP_GET, COAP_POST, COAP_PUT = 1, 2, 3
OPT_URI_PATH, OPT_CONTENT_FORMAT, OPT_URI_QUERY = 11, 12, 15


def _coap_opt_encode(number, value, prev):
    delta = number - prev
    out = bytearray()
    if delta < 13:
        d_nib, d_ext = delta, b""
    elif delta < 269:
        d_nib, d_ext = 13, bytes([delta - 13])
    else:
        d_nib, d_ext = 14, (delta - 269).to_bytes(2, "big")
    if len(value) < 13:
        l_nib, l_ext = len(value), b""
    elif len(value) < 269:
        l_nib, l_ext = 13, bytes([len(value) - 13])
    else:
        l_nib, l_ext = 14, (len(value) - 269).to_bytes(2, "big")
    out.append((d_nib << 4) | l_nib)
    out += d_ext + l_ext + value
    return bytes(out)


def coap_build(mtype, code, mid, token, options, payload=b""):
    """options: list of (number, bytes), any order."""
    out = bytearray([0x40 | (mtype << 4) | len(token), code])
    out += struct.pack(">H", mid)
    out += token
    prev = 0
    for number, value in sorted(options):
        out += _coap_opt_encode(number, value, prev)
        prev = number
    if payload:
        out.append(0xFF)
        out += payload
    return bytes(out)


def coap_parse(data):
    if len(data) < 4 or (data[0] >> 6) != 1:
        return None
    mtype = (data[0] >> 4) & 3
    tkl = data[0] & 15
    if tkl > 8 or len(data) < 4 + tkl:
        return None
    code = data[1]
    mid = struct.unpack(">H", data[2:4])[0]
    token = data[4:4 + tkl]
    pos, number, options, payload = 4 + tkl, 0, [], b""
    while pos < len(data):
        if data[pos] == 0xFF:
            payload = data[pos + 1:]
            break
        delta, length = data[pos] >> 4, data[pos] & 15
        pos += 1
        for nib, is_delta in ((delta, True), (length, False)):
            if nib == 13:
                if pos >= len(data):
                    return None
                val = data[pos] + 13
                pos += 1
            elif nib == 14:
                if pos + 2 > len(data):
                    return None
                val = int.from_bytes(data[pos:pos + 2], "big") + 269
                pos += 2
            elif nib == 15:
                return None
            else:
                val = nib
            if is_delta:
                delta = val
            else:
                length = val
        number += delta
        if pos + length > len(data):
            return None
        options.append((number, data[pos:pos + length]))
        pos += length
    return {"type": mtype, "code": code, "mid": mid, "token": token,
            "options": options, "payload": payload}


def _opt_values(msg, number):
    return [v.decode("utf-8", "replace")
            for n, v in msg["options"] if n == number]


def _udp_disconnect(sock):
    """Disconnect a UDP socket via connect(AF_UNSPEC); Python's socket
    API cannot express it, so go through libc. Returns True on success."""
    try:
        import ctypes
        import ctypes.util
        libc = ctypes.CDLL(ctypes.util.find_library("c") or "libc.so.6",
                           use_errno=True)

        class Sockaddr(ctypes.Structure):
            _fields_ = [("sa_family", ctypes.c_ushort),
                        ("sa_data", ctypes.c_char * 14)]
        sa = Sockaddr(0, b"\0" * 14)
        return libc.connect(sock.fileno(), ctypes.byref(sa),
                            ctypes.sizeof(sa)) == 0
    except Exception:
        return False


def _udp_reply(sock, port, data, addr):
    """sendto, with a connected-socket fallback: some sandboxes only
    allow UDP send on connected sockets. Fallback connects the server
    socket to the client, sends, then disconnects (AF_UNSPEC). An
    earlier SO_REUSEPORT reply-socket version could steal the client's
    next packet and lose it, causing 1s CON retransmits; this version
    has no second socket on the port."""
    try:
        sock.sendto(data, addr)
        return
    except PermissionError:
        pass
    sock.connect(addr)
    try:
        sock.send(data)
    finally:
        if not _udp_disconnect(sock):
            # last resort: keep serving this client only is wrong, so
            # surface it instead of silently going deaf
            print("warning: UDP disconnect failed; restart bridge",
                  flush=True)


def coap_serve(args):
    require_token_for_host(args.host, args.token, "coap-serve")
    bridge = Bridge(args.hq, args.seed, args.name, args.token,
                    rate_limit=args.rate_limit,
                    rate_window=args.rate_window)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    if hasattr(socket, "SO_REUSEPORT"):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEPORT, 1)
    sock.bind((args.host, args.port))
    sock.settimeout(0.5)
    print("coap-bridge listening udp/%s:%d id=%s hq=%s token=%s" % (
        args.host, args.port, bridge.identity.id, args.hq,
        "on" if args.token else "off (loopback only)"), flush=True)
    signal.signal(signal.SIGTERM, lambda *_: (
        print("stats " + json.dumps(bridge.stats), flush=True),
        sys.exit(0)))
    seen = {}  # (addr, mid) -> (response bytes, expiry); CON dedup
    deadline = time.time() + args.run_seconds if args.run_seconds else None
    next_mid = random.randint(0, 65535)
    while deadline is None or time.time() < deadline:
        try:
            data, addr = sock.recvfrom(2048)
        except socket.timeout:
            continue
        msg = coap_parse(data)
        if msg is None:
            continue
        key = (addr, msg["mid"])
        now = time.time()
        if msg["type"] == COAP_CON and key in seen and seen[key][1] > now:
            bridge.stats["duplicates"] += 1
            _udp_reply(sock, args.port, seen[key][0], addr)  # resend ACK
            print("coap duplicate mid=%d from %s:%d, ACK resent" % (
                msg["mid"], addr[0], addr[1]), flush=True)
            continue
        path = "/".join(_opt_values(msg, OPT_URI_PATH))
        query = "&".join(_opt_values(msg, OPT_URI_QUERY))
        qtoken = None
        for part in query.split("&"):
            if part.startswith("k="):
                qtoken = part[2:]
        if msg["code"] == COAP_GET and path == ".well-known/core":
            code, payload = 69, b'</r>;rt="ipin.report";ct=50'  # 2.05
            opts = [(OPT_CONTENT_FORMAT, bytes([40]))]
        elif msg["code"] in (COAP_POST, COAP_PUT) and (
                path.startswith("r/") or path.startswith("report/")):
            device = path.split("/", 1)[1] or "unknown"
            if len(msg["payload"]) > 1024:
                code, payload, opts = 141, b"payload too large", []  # 4.13
            else:
                ok, detail = bridge.forward(
                    "coap", device, msg["payload"], qtoken,
                    source="coap:%s" % addr[0])
                code = 68 if ok else (165 if detail == "rate limited"
                                      else 129)  # 2.04 / 4.29 / 4.01
                payload = (b"ok " if ok else b"error ") + detail.encode()
                opts = []
        else:
            code, payload, opts = 132, b"not found", []  # 4.04
        if msg["type"] == COAP_CON:
            resp = coap_build(COAP_ACK, code, msg["mid"], msg["token"],
                              opts, payload)
            seen[key] = (resp, now + 60)
            if len(seen) > 512:
                seen = {k: v for k, v in seen.items() if v[1] > now}
        else:
            next_mid = (next_mid + 1) & 0xFFFF
            resp = coap_build(COAP_NON, code, next_mid, msg["token"],
                              opts, payload)
        _udp_reply(sock, args.port, resp, addr)
    print("stats " + json.dumps(bridge.stats), flush=True)
    return 0


def coap_send(args):
    host, _, port = args.to.rpartition(":")
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect((host, int(port)))  # connected UDP (sandbox-friendly)
    sock.settimeout(2)
    body = {"text": args.text, "seq": args.seq}
    if args.token:
        body["k"] = args.token
    rtts = []
    for i in range(args.count):
        body["seq"] = args.seq + i
        token = os.urandom(2)
        mid = random.randint(0, 65535)
        opts = [(OPT_URI_PATH, b"r"), (OPT_URI_PATH, args.device.encode()),
                (OPT_CONTENT_FORMAT, bytes([50]))]  # application/json
        packet = coap_build(COAP_NON if args.non else COAP_CON, COAP_POST,
                            mid, token, opts,
                            json.dumps(body).encode())
        start, timeout, reply = time.time(), 1.0, None
        for attempt in range(4):  # CON retransmit with backoff
            sock.send(packet)
            sock.settimeout(timeout)
            try:
                data, _ = sock.recvfrom(2048)
                reply = coap_parse(data)
                if reply and reply["token"] == token:
                    break
                reply = None
            except socket.timeout:
                timeout *= 2
        rtt = (time.time() - start) * 1000
        if reply is None:
            print("coap-send seq=%d NO REPLY" % body["seq"])
            return 1
        rtts.append(rtt)
        print("coap-send seq=%d code=%d.%02d rtt_ms=%.1f payload=%s" % (
            body["seq"], reply["code"] >> 5, reply["code"] & 31, rtt,
            reply["payload"].decode("utf-8", "replace")))
    if rtts:
        print("coap-send sent=%d rtt_ms min=%.1f max=%.1f" % (
            len(rtts), min(rtts), max(rtts)))
    return 0


# ------------------------------------------------- MQTT 3.1.1 subset
# Broker: CONNECT/CONNACK, PUBLISH QoS0/1 + PUBACK, SUBSCRIBE/SUBACK,
# wildcard + and #, retained messages, PINGREQ/PINGRESP, DISCONNECT.
# Test-grade (no TLS, no auth enforcement, no QoS2, no persistence);
# the bridge/pub clients speak plain MQTT 3.1.1 and should work against
# mosquitto, but that is unverified here (not installed on this VM).
def _mqtt_len(n):
    out = bytearray()
    while True:
        b = n % 128
        n //= 128
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _mqtt_packet(ptype_flags, body):
    return bytes([ptype_flags]) + _mqtt_len(len(body)) + body


def _mqtt_str(s):
    b = s.encode() if isinstance(s, str) else s
    return struct.pack(">H", len(b)) + b


def _mqtt_read_str(buf, pos):
    n = struct.unpack(">H", buf[pos:pos + 2])[0]
    return buf[pos + 2:pos + 2 + n].decode("utf-8", "replace"), pos + 2 + n


class MqttConn:
    def __init__(self, sock):
        self.sock = sock
        self.buf = b""

    def read_packet(self):
        while True:
            if len(self.buf) >= 2:
                pos, mult, length = 1, 1, 0
                while pos < len(self.buf) and pos <= 4:
                    length += (self.buf[pos] & 0x7F) * mult
                    mult *= 128
                    pos += 1
                    if not (self.buf[pos - 1] & 0x80):
                        break
                else:
                    if pos > 4:
                        raise ConnectionError("bad remaining length")
                if pos <= len(self.buf) and len(self.buf) >= pos + length:
                    packet = self.buf[:pos + length]
                    self.buf = self.buf[pos + length:]
                    return packet[0], packet[pos:]
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionError("closed")
            self.buf += chunk

    def send(self, data):
        self.sock.sendall(data)


def _topic_match(pattern, topic):
    pp, tp = pattern.split("/"), topic.split("/")
    for i, part in enumerate(pp):
        if part == "#":
            return True
        if i >= len(tp) or (part != "+" and part != tp[i]):
            return False
    return len(pp) == len(tp)


class MqttBroker:
    def __init__(self, port, host="127.0.0.1", token=None,
                 rate_limit=600, rate_window=60):
        require_token_for_host(host, token, "mqtt-broker")
        self.port = port
        self.host = host
        self.token = token
        self.clients = []  # {conn, subs:[(pattern,qos)], id}
        self.retained = {}
        self.lock = threading.Lock()
        self.stats = {"connects": 0, "publishes": 0, "delivered": 0,
                      "rejected": 0, "rate_limited": 0}
        self._limiter = RateLimiter(per_key=rate_limit,
                                    window=rate_window,
                                    global_cap=max(3000, rate_limit))

    def serve(self, run_seconds):
        srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        srv.bind((self.host, self.port))
        srv.listen(16)
        srv.settimeout(0.5)
        print("mqtt-broker listening tcp/%s:%d (test-grade, no TLS; "
              "auth=%s)" % (self.host, self.port,
                            "token" if self.token
                            else "off (loopback only)"), flush=True)
        signal.signal(signal.SIGTERM, lambda *_: (
            print("stats " + json.dumps(self.stats), flush=True),
            sys.exit(0)))
        deadline = time.time() + run_seconds if run_seconds else None
        while deadline is None or time.time() < deadline:
            try:
                conn, _ = srv.accept()
            except socket.timeout:
                continue
            threading.Thread(target=self._client, args=(conn,),
                             daemon=True).start()
        print("stats " + json.dumps(self.stats), flush=True)

    def _client(self, sock):
        conn = MqttConn(sock)
        me = {"conn": conn, "subs": [], "id": "?"}
        try:
            while True:
                head, body = conn.read_packet()
                ptype = head >> 4
                if ptype == 1:  # CONNECT
                    proto, pos = _mqtt_read_str(body, 0)
                    level = body[pos]
                    flags = body[pos + 1]
                    client_id, p2 = _mqtt_read_str(body, pos + 4)
                    # optional will / username / password fields
                    if flags & 0x04:
                        _t, p2 = _mqtt_read_str(body, p2)
                        _m, p2 = _mqtt_read_str(body, p2)
                    password = None
                    if flags & 0x80:
                        _u, p2 = _mqtt_read_str(body, p2)
                    if flags & 0x40:
                        password, p2 = _mqtt_read_str(body, p2)
                    if self.token and not (
                            password is not None and hmac.compare_digest(
                                password, self.token)):
                        with self.lock:
                            self.stats["rejected"] += 1
                        conn.send(_mqtt_packet(0x20, b"\x00\x04"))
                        break
                    me["id"] = client_id
                    with self.lock:
                        self.clients.append(me)
                        self.stats["connects"] += 1
                    print("mqtt connect id=%s proto=%s level=%d" % (
                        client_id, proto, level), flush=True)
                    conn.send(_mqtt_packet(0x20, b"\x00\x00"))
                elif ptype == 8:  # SUBSCRIBE
                    pid = struct.unpack(">H", body[:2])[0]
                    pos, granted = 2, []
                    while pos < len(body):
                        pattern, pos = _mqtt_read_str(body, pos)
                        qos = body[pos]
                        pos += 1
                        me["subs"].append((pattern, qos))
                        granted.append(min(qos, 1))
                        print("mqtt subscribe id=%s topic=%s qos=%d" % (
                            me["id"], pattern, qos), flush=True)
                    conn.send(_mqtt_packet(
                        0x90, struct.pack(">H", pid) + bytes(granted)))
                    for topic, payload in list(self.retained.items()):
                        if any(_topic_match(p, topic) for p, _ in me["subs"]):
                            self._deliver(me, topic, payload, 0, retain=True)
                elif ptype == 3:  # PUBLISH
                    if not self._limiter.allow(
                            "mqtt:%s" % me["id"]):
                        with self.lock:
                            self.stats["rate_limited"] += 1
                        # No PUBACK: the publish was dropped, not
                        # accepted. ACKing a rate-limited QoS1
                        # publish tells the device its report was
                        # delivered when it never left the broker;
                        # withholding the ACK lets it retry.
                        continue
                    qos = (head >> 1) & 3
                    retain = head & 1
                    topic, pos = _mqtt_read_str(body, 0)
                    pid = None
                    if qos:
                        pid = struct.unpack(">H", body[pos:pos + 2])[0]
                        pos += 2
                    payload = body[pos:]
                    with self.lock:
                        self.stats["publishes"] += 1
                        if retain:
                            if payload:
                                self.retained[topic] = payload
                            else:
                                self.retained.pop(topic, None)
                        targets = [c for c in self.clients
                                   if any(_topic_match(p, topic)
                                          for p, _ in c["subs"])]
                    print("mqtt publish id=%s topic=%s qos=%d bytes=%d "
                          "targets=%d" % (me["id"], topic, qos,
                                          len(payload), len(targets)),
                          flush=True)
                    delivered = sum(
                        1 for target in targets
                        if self._deliver(target, topic, payload, qos))
                    # PUBACK only if the broker actually took the
                    # message: stored as retained, no subscriber
                    # to lose it for, or delivered to >=1 target.
                    # All-target delivery failure gets no ACK so
                    # a QoS1 publisher retries instead of
                    # believing a dropped report landed.
                    if qos == 1 and pid is not None and (
                            retain or not targets or delivered):
                        conn.send(_mqtt_packet(0x40, struct.pack(">H", pid)))
                elif ptype == 12:  # PINGREQ
                    conn.send(_mqtt_packet(0xD0, b""))
                elif ptype == 14:  # DISCONNECT
                    break
                # PUBACK etc. need no action
        except (ConnectionError, OSError, IndexError, struct.error):
            pass
        finally:
            with self.lock:
                if me in self.clients:
                    self.clients.remove(me)
            try:
                sock.close()
            except OSError:
                pass

    def _deliver(self, target, topic, payload, qos, retain=False):
        flags = 0x30 | (min(qos, 1) << 1) | (1 if retain else 0)
        body = _mqtt_str(topic)
        if qos:
            body += struct.pack(">H", random.randint(1, 65535))
        body += payload
        try:
            target["conn"].send(_mqtt_packet(flags, body))
            with self.lock:
                self.stats["delivered"] += 1
            return True
        except OSError:
            return False


def _mqtt_connect(host, port, client_id, broker_token=None):
    sock = socket.create_connection((host, port), timeout=5)
    sock.settimeout(5)
    conn = MqttConn(sock)
    flags = 0x02 | (0xC0 if broker_token else 0)
    body = (_mqtt_str("MQTT") + bytes([4, flags])
            + struct.pack(">H", 60) + _mqtt_str(client_id))
    if broker_token:
        body += _mqtt_str("ipin") + _mqtt_str(broker_token)
    conn.send(_mqtt_packet(0x10, body))
    head, resp = conn.read_packet()
    if head >> 4 != 2 or resp[1] != 0:
        raise ConnectionError("CONNACK refused: %r" % resp)
    return conn


def mqtt_bridge(args):
    host, _, port = args.broker.rpartition(":")
    # A non-loopback broker means anyone can publish to it: the
    # device payload token is then mandatory, not optional.
    require_token_for_host(host, args.token, "mqtt-bridge broker")
    bridge = Bridge(args.hq, args.seed, args.name, args.token,
                    rate_limit=args.rate_limit,
                    rate_window=args.rate_window)
    deadline = time.time() + args.run_seconds if args.run_seconds else None
    print("mqtt-bridge id=%s broker=%s topic=%s hq=%s" % (
        bridge.identity.id, args.broker, args.topic, args.hq), flush=True)
    signal.signal(signal.SIGTERM, lambda *_: (
        print("stats " + json.dumps(bridge.stats), flush=True),
        sys.exit(0)))
    while deadline is None or time.time() < deadline:
        try:
            conn = _mqtt_connect(host, int(port),
                                 "ipin-bridge-" + args.name,
                                 getattr(args, "broker_token", None))
            conn.sock.settimeout(1)
            body = struct.pack(">H", 1) + _mqtt_str(args.topic) + bytes([1])
            conn.send(_mqtt_packet(0x82, body))
            # retained status so operators can see the bridge is up
            status = json.dumps({"bridge": args.name,
                                 "id": bridge.identity.id,
                                 "ts": int(time.time())}).encode()
            conn.send(_mqtt_packet(
                0x31, _mqtt_str("ipin/bridge/status") + status))
            while deadline is None or time.time() < deadline:
                try:
                    head, body = conn.read_packet()
                except socket.timeout:
                    continue
                if head >> 4 == 9:
                    print("mqtt-bridge subscribed %s" % args.topic,
                          flush=True)
                elif head >> 4 == 3:
                    qos = (head >> 1) & 3
                    topic, pos = _mqtt_read_str(body, 0)
                    pid = None
                    if qos:
                        pid = struct.unpack(">H", body[pos:pos + 2])[0]
                        pos += 2
                    device = topic.rsplit("/", 1)[-1]
                    fwd_ok, _detail = bridge.forward(
                        "mqtt", device, body[pos:],
                        source="mqtt:%s" % device)
                    # PUBACK only when HQ accepted the report.
                    # Forward failure (bad token, rate limited,
                    # HQ refusal/unreachable) must not be ACKed:
                    # the broker/device would treat a dropped
                    # report as delivered and never retry.
                    if fwd_ok and qos == 1 and pid is not None:
                        conn.send(_mqtt_packet(
                            0x40, struct.pack(">H", pid)))
            conn.send(_mqtt_packet(0xE0, b""))
        except (OSError, ConnectionError) as e:
            print("mqtt-bridge reconnect after error: %s" % e, flush=True)
            time.sleep(1)
    print("stats " + json.dumps(bridge.stats), flush=True)
    return 0


def mqtt_pub(args):
    host, _, port = args.broker.rpartition(":")
    conn = _mqtt_connect(host, int(port), "ipin-pub-" + args.device,
                         getattr(args, "broker_token", None))
    for i in range(args.count):
        body = {"text": args.text, "seq": args.seq + i}
        if args.token:
            body["k"] = args.token
        payload = json.dumps(body).encode()
        topic = "ipin/report/" + args.device
        packet_body = _mqtt_str(topic)
        pid = random.randint(1, 65535)
        if args.qos:
            packet_body += struct.pack(">H", pid)
        packet_body += payload
        start = time.time()
        conn.send(_mqtt_packet(0x30 | (args.qos << 1),
                               packet_body))
        if args.qos == 1:
            head, resp = conn.read_packet()
            assert head >> 4 == 4, "expected PUBACK, got %d" % (head >> 4)
        print("mqtt-pub seq=%d topic=%s qos=%d ack_ms=%.1f" % (
            body["seq"], topic, args.qos, (time.time() - start) * 1000))
    conn.send(_mqtt_packet(0xE0, b""))
    return 0


# ------------------------------------------------- BLE design, simulated
# Design: shell/deploy/BLE-iOS.md. Service UUID draft (unregistered):
BLE_SERVICE_UUID = "4950494e-0001-4000-8000-000000000000"
BLE_TX_UUID = "4950494e-0002-4000-8000-000000000000"  # notify
BLE_RX_UUID = "4950494e-0003-4000-8000-000000000000"  # write w/o response
# Fragment header 5 bytes: msg_id u16 | seq u16 | flags u8
# (bit0 = last fragment). seq is u16, not the u8 in the first draft:
# an 8 KiB frame at MTU 23 needs ~547 fragments, u8 would overflow.
FRAG_HEAD = 5
FLAG_LAST = 1


def ble_adv_encode(caps):
    """Advertising payload: flags + 128-bit service UUID + 1 caps byte
    (bit0 relay-capable, bit1 strong node). No node id, no user data."""
    uuid = bytes.fromhex(BLE_SERVICE_UUID.replace("-", ""))[::-1]
    return (bytes([2, 0x01, 0x06]) + bytes([17, 0x07]) + uuid
            + bytes([4, 0x16, 0x4E, 0x49, caps]))


def ble_adv_decode(data):
    pos, found = 0, {}
    while pos + 1 < len(data):
        length, ad_type = data[pos], data[pos + 1]
        value = data[pos + 2:pos + 1 + length]
        if ad_type == 0x07 and len(value) == 16:
            h = value[::-1].hex()
            found["uuid"] = "%s-%s-%s-%s-%s" % (
                h[:8], h[8:12], h[12:16], h[16:20], h[20:])
        elif ad_type == 0x16 and len(value) >= 3:
            found["caps"] = value[2]
        pos += 1 + length
    return found


def ble_fragment(msg_id, frame, mtu):
    chunk = mtu - 3 - FRAG_HEAD  # ATT header 3 + fragment header 5
    if chunk <= 0:
        raise ValueError("MTU too small: %d" % mtu)
    frags = []
    for seq, pos in enumerate(range(0, len(frame), chunk)):
        last = pos + chunk >= len(frame)
        head = struct.pack(">HHB", msg_id, seq, FLAG_LAST if last else 0)
        frags.append(head + frame[pos:pos + chunk])
    return frags


class BleReassembler:
    def __init__(self, timeout=30):
        self.timeout = timeout
        self.msgs = {}  # msg_id -> {seq: bytes, total, first_seen}
        self.duplicates = 0

    def feed(self, frag, now=None):
        now = now or time.time()
        msg_id, seq, flags = struct.unpack(">HHB", frag[:FRAG_HEAD])
        entry = self.msgs.setdefault(
            msg_id, {"parts": {}, "total": None, "first": now})
        if seq in entry["parts"]:
            self.duplicates += 1
        entry["parts"][seq] = frag[FRAG_HEAD:]
        if flags & FLAG_LAST:
            entry["total"] = seq + 1
        if entry["total"] and len(entry["parts"]) == entry["total"]:
            frame = b"".join(entry["parts"][i]
                              for i in range(entry["total"]))
            del self.msgs[msg_id]
            return frame
        return None

    def missing(self, msg_id):
        entry = self.msgs.get(msg_id)
        if not entry or not entry["total"]:
            return []
        return [i for i in range(entry["total"])
                if i not in entry["parts"]]


def ble_sim(args):
    """Simulated BLE link over UDP loopback with injected loss/dup/reorder.
    Proves fragmentation, NACK retransmit, reassembly and signature check
    of a real IPIN frame. It does NOT prove anything about a real radio,
    MTU negotiation, or OS Bluetooth stacks."""
    bridge = Bridge(args.hq, args.seed, args.name, None)
    adv = ble_adv_encode(caps=0x03)
    decoded = ble_adv_decode(adv)
    print("ble adv bytes=%d uuid=%s caps=%d roundtrip=%s" % (
        len(adv), decoded.get("uuid"), decoded.get("caps", -1),
        decoded.get("uuid") == BLE_SERVICE_UUID))
    title = "ble:sim-sensor"
    text = "ble-sim reading seq=%d ts=%d via=ble" % (
        int(time.time() * 1000) % 100000000, int(time.time()))
    frame = pack_frame(bridge.identity, MSG_REPORT,
                       ("%s\t%s" % (title, text)).encode())
    frags = ble_fragment(1, frame, args.mtu)
    rng = random.Random(args.seed_rng)
    rx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    rx.bind(("127.0.0.1", 0))
    rx.settimeout(2)
    tx = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    dst = rx.getsockname()
    tx.connect(dst)
    reassembler = BleReassembler()
    sent = dropped = duplicated = 0
    result = None
    rounds = 0
    pending = list(range(len(frags)))
    while pending and rounds < 10:
        rounds += 1
        order = pending[:]
        rng.shuffle(order)  # reorder
        for seq in order:
            if rounds == 1 and rng.random() < args.loss:
                dropped += 1
                continue  # simulated air loss, first round only
            tx.send(frags[seq])
            sent += 1
            if rounds == 1 and rng.random() < 0.1:
                tx.send(frags[seq])
                duplicated += 1
                sent += 1
        # drain what arrived
        rx.settimeout(0.3)
        while True:
            try:
                data, _ = rx.recvfrom(2048)
            except socket.timeout:
                break
            got = reassembler.feed(data)
            if got is not None:
                result = got
        if result is not None:
            break
        pending = reassembler.missing(1)  # NACK: resend only missing
        print("ble round=%d nack missing=%d" % (rounds, len(pending)))
    ok = result == frame
    parsed = unpack_frame(result) if result else None
    print("ble mtu=%d frame_bytes=%d fragments=%d sent=%d dropped=%d "
          "duplicated=%d rounds=%d reassembled=%s signature=%s" % (
              args.mtu, len(frame), len(frags), sent, dropped, duplicated,
              rounds, ok, bool(parsed)))
    if not ok or not parsed:
        print("ble-sim FAILED")
        return 1
    # forward the reassembled report to HQ through the normal path
    payload = parsed[2].decode()
    t, _, x = payload.partition("\t")
    reply = bridge.hq.report(t, x)
    print("ble forwarded to HQ: %s" % reply)
    return 0


def ble_scan(args):
    """Probe for real Bluetooth. Exit 3 with BLOCKED lines if none."""
    blockers = []
    if os.path.isdir("/sys/class/bluetooth"):
        print("bluetooth sysfs: %s" % os.listdir("/sys/class/bluetooth"))
    else:
        blockers.append("/sys/class/bluetooth missing (no adapter)")
    for tool in ("bluetoothctl", "hcitool", "hciconfig"):
        path = shutil.which(tool)
        print("%s: %s" % (tool, path or "not installed"))
        if not path:
            blockers.append("%s not installed" % tool)
    try:
        sock = socket.socket(socket.AF_BLUETOOTH, socket.SOCK_RAW,
                             socket.BTPROTO_HCI)
        sock.close()
        print("AF_BLUETOOTH HCI socket: opened")
    except (OSError, AttributeError) as e:
        print("AF_BLUETOOTH HCI socket: %s" % e)
        blockers.append("HCI socket unavailable: %s" % e)
    if blockers:
        for b in blockers:
            print("BLOCKED %s" % b)
        print("ble real-radio scan/advertise: NOT VERIFIED on this machine")
        return 3
    print("bluetooth present; real scan still needs a scan implementation "
          "and permission check (not done here)")
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="ipin-bridges", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    def bridge_args(sp, broker=False):
        sp.add_argument("--hq", required=True, help="HQ HOST:PORT")
        sp.add_argument("--seed", default="bridge.seed")
        sp.add_argument("--name", default="bridge")
        sp.add_argument("--token", default=None,
                        help="shared secret devices must present "
                             "(required for non-loopback exposure)")
        sp.add_argument("--rate-limit", type=int, default=300,
                        help="max reports per source per window")
        sp.add_argument("--rate-window", type=int, default=60)
        sp.add_argument("--run-seconds", type=float, default=0)

    sp = sub.add_parser("coap-serve")
    bridge_args(sp)
    sp.add_argument("--host", default="127.0.0.1",
                    help="bind host (default loopback; "
                         "non-loopback requires --token)")
    sp.add_argument("--port", type=int, default=5683)
    sp.set_defaults(fn=coap_serve)

    sp = sub.add_parser("coap-send")
    sp.add_argument("--to", required=True)
    sp.add_argument("--device", required=True)
    sp.add_argument("--text", required=True)
    sp.add_argument("--seq", type=int, default=1)
    sp.add_argument("--token", default=None)
    sp.add_argument("--non", action="store_true")
    sp.add_argument("--count", type=int, default=1)
    sp.set_defaults(fn=coap_send)

    sp = sub.add_parser("mqtt-broker")
    sp.add_argument("--host", default="127.0.0.1",
                    help="bind host (default loopback; "
                         "non-loopback requires --token)")
    sp.add_argument("--port", type=int, default=1883)
    sp.add_argument("--token", default=None,
                    help="CONNECT password clients must present "
                         "(required for non-loopback bind)")
    sp.add_argument("--rate-limit", type=int, default=600)
    sp.add_argument("--rate-window", type=int, default=60)
    sp.add_argument("--run-seconds", type=float, default=0)
    sp.set_defaults(fn=lambda a: (
        MqttBroker(a.port, a.host, a.token, a.rate_limit,
                   a.rate_window).serve(a.run_seconds), 0)[1])

    sp = sub.add_parser("mqtt-bridge")
    bridge_args(sp)
    sp.add_argument("--broker-token", default=None,
                    help="broker CONNECT password, if the broker "
                         "requires one")
    sp.add_argument("--broker", required=True, help="broker HOST:PORT")
    sp.add_argument("--topic", default="ipin/report/+")
    sp.set_defaults(fn=mqtt_bridge)

    sp = sub.add_parser("mqtt-pub")
    sp.add_argument("--broker", required=True)
    sp.add_argument("--device", required=True)
    sp.add_argument("--text", required=True)
    sp.add_argument("--seq", type=int, default=1)
    sp.add_argument("--token", default=None)
    sp.add_argument("--qos", type=int, default=1, choices=[0, 1])
    sp.add_argument("--broker-token", default=None)
    sp.add_argument("--count", type=int, default=1)
    sp.set_defaults(fn=mqtt_pub)

    sp = sub.add_parser("ble-sim")
    sp.add_argument("--hq", required=True)
    sp.add_argument("--seed", default="bridge.seed")
    sp.add_argument("--name", default="bridge")
    sp.add_argument("--mtu", type=int, default=23)
    sp.add_argument("--loss", type=float, default=0.2)
    sp.add_argument("--seed-rng", type=int, default=7)
    sp.set_defaults(fn=ble_sim)

    sp = sub.add_parser("ble-scan")
    sp.set_defaults(fn=ble_scan)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
