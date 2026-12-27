#!/usr/bin/env python3
"""IPIN third-party minimal implementation (independent, PARTIAL).

Written from the IPIN final specification
(notes/spec-final-2026-12-26.md, incl. the wire-format appendix
added 2026-12-26 after this exercise found the spec alone was not
sufficient to interoperate -- see README.md in this directory).
Imports NOTHING from the IPIN project: Ed25519 below is a plain
RFC 8032 implementation on Python big integers, base32/frame/TCP
are written from the spec text. Standard library only.

Scope: identity, signed v1 frames, REGISTER(1)/REPORT(2)/
HEARTBEAT(3)/QUERY(4)/RESULT(5)/JOIN_REQUEST(30)/
JOIN_DECISION(31) against a native HQ over TCP.
Not implemented: encryption envelopes, capabilities, mesh,
midlayer labels, gateway HTTP/MCP. Pure-Python Ed25519 is slow
(~ms per op) and NOT constant-time: interop proof only, do not
use for production keys.
"""
import hashlib
import os
import secrets
import socket
import time

# ---------------------------------------------------------------- Ed25519
# RFC 8032 parameters.
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q)
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_BX = _xrecover(_BY)
_B = (_BX, _BY)


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return x3, y3


def _scalarmult(P, e):
    if e == 0:
        return (0, 1)
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _encode_point(P):
    x, y = P
    bits = [(y >> i) & 1 for i in range(255)] + [x & 1]
    return bytes(sum(bits[i * 8 + j] << j for j in range(8))
                 for i in range(32))


def _decode_point(s):
    if len(s) != 32:
        raise ValueError("bad point length")
    y = sum(((s[i // 8] >> (i % 8)) & 1) << i for i in range(255))
    sign = (s[31] >> 7) & 1
    if y >= _Q:
        raise ValueError("non-canonical y")
    x = _xrecover(y)
    if x & 1 != sign:
        x = _Q - x
    return (x, y)


def _hint(m):
    h = hashlib.sha512(m).digest()
    return sum(h[i] << (8 * i) for i in range(64))


def _clamp(h):
    a = 2 ** 254
    for i in range(3, 254):
        if (h[i // 8] >> (i % 8)) & 1:
            a += 2 ** i
    return a


def ed25519_keypair(seed):
    """seed: 32 bytes -> (public_key 32 bytes, expanded secret)."""
    if len(seed) != 32:
        raise ValueError("seed must be 32 bytes")
    h = hashlib.sha512(seed).digest()
    a = _clamp(h)
    pub = _encode_point(_scalarmult(_B, a))
    return pub, (a, h[32:], pub)


def ed25519_sign(secret, msg):
    a, prefix, pub = secret
    r = _hint(prefix + msg) % _L
    R = _encode_point(_scalarmult(_B, r))
    S = (r + _hint(R + pub + msg) * a) % _L
    return R + S.to_bytes(32, "little")


def ed25519_verify(pub, msg, sig):
    if len(pub) != 32 or len(sig) != 64:
        return False
    try:
        R = _decode_point(sig[:32])
        A = _decode_point(pub)
    except ValueError:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _L:
        return False
    # [S]B == R + [H(R||A||M)]A
    return _scalarmult(_B, S) == _edwards(
        R, _scalarmult(A, _hint(sig[:32] + pub + msg) % _L))


# ---------------------------------------------------------------- identity
_B32 = "abcdefghijklmnopqrstuvwxyz234567"


def id_from_pub(pub):
    """'ipin1' + 52 lowercase base32 chars, RFC4648 alphabet,
    big-endian bit packing, zero padding bits (spec appendix)."""
    if len(pub) != 32:
        raise ValueError("pub must be 32 bytes")
    out, val, bits = [], 0, 0
    for byte in pub:
        val = (val << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(_B32[(val >> bits) & 31])
        val &= (1 << bits) - 1 if bits else 0
    if bits:
        out.append(_B32[(val << (5 - bits)) & 31])
    return "ipin1" + "".join(out)


def pub_from_id(id_str):
    if len(id_str) != 57 or not id_str.startswith("ipin1"):
        raise ValueError("bad id")
    out, val, bits = bytearray(), 0, 0
    for ch in id_str[5:]:
        idx = _B32.find(ch)
        if idx < 0:
            raise ValueError("bad base32 char")
        val = (val << 5) | idx
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((val >> bits) & 255)
        val &= (1 << bits) - 1 if bits else 0
    if len(out) != 32 or id_from_pub(bytes(out)) != id_str:
        raise ValueError("non-canonical id (padding bits)")
    return bytes(out)


class Identity:
    def __init__(self, seed=None):
        self.seed = seed if seed is not None else os.urandom(32)
        self.pub, self._secret = ed25519_keypair(self.seed)
        self.id = id_from_pub(self.pub)

    def sign(self, msg):
        return ed25519_sign(self._secret, msg)


# ---------------------------------------------------------------- frames
MSG_REGISTER = 1        # payload: name\naddr\ncaps\nts\nnonce (F1 freshness)
MSG_REPORT = 2          # payload: title\ttext per line
MSG_HEARTBEAT = 3       # payload: empty or addr
MSG_QUERY = 4           # payload: query word
MSG_RESULT = 5          # payload: result text
MSG_JOIN_REQUEST = 30   # payload: join_id\nfrom\nto\nname
MSG_JOIN_DECISION = 31  # payload: join_id\nsubject\nfrom\nto\ndecision\nconfirm

_HEAD = 4 + 1 + 1 + 57 + 4


def pack_frame(identity, mtype, payload):
    if isinstance(payload, str):
        payload = payload.encode()
    head = (b"IPIN" + bytes([1, mtype]) + identity.id.encode()
            + len(payload).to_bytes(4, "big"))
    return head + payload + identity.sign(head + payload)


def unpack_frame(buf):
    """Verify a signed v1 frame. Returns (type, sender_id, payload).
    Raises ValueError on any format/signature failure."""
    if len(buf) < _HEAD + 64:
        raise ValueError("short frame")
    if buf[:4] != b"IPIN" or buf[4] != 1 or buf[5] == 0:
        raise ValueError("bad magic/ver/type")
    sender = buf[6:63].decode()
    plen = int.from_bytes(buf[63:67], "big")
    if plen != len(buf) - _HEAD - 64:
        raise ValueError("length mismatch")
    pub = pub_from_id(sender)
    if not ed25519_verify(pub, buf[:_HEAD + plen], buf[_HEAD + plen:]):
        raise ValueError("bad signature")
    return buf[5], sender, buf[_HEAD:_HEAD + plen]


def _recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("closed after %d/%d bytes"
                                  % (len(buf), n))
        buf += chunk
    return buf


def exchange(host, port, identity, mtype, payload, timeout=10.0):
    """One signed frame over TCP, one signed reply frame back.
    Returns (reply_type, reply_sender_id, reply_payload_bytes).
    The reply signature is verified before returning."""
    frame = pack_frame(identity, mtype, payload)
    with socket.create_connection((host, port), timeout=timeout) as sk:
        sk.settimeout(timeout)
        sk.sendall(frame)
        head = _recv_exact(sk, _HEAD)
        plen = int.from_bytes(head[63:67], "big")
        rest = _recv_exact(sk, plen + 64)
    return unpack_frame(head + rest)


def send_raw(host, port, frame, timeout=3.0):
    """Send raw bytes, return whatever comes back (may be b'' /
    raise socket.timeout). For tamper/unknown-type probes."""
    with socket.create_connection((host, port), timeout=timeout) as sk:
        sk.settimeout(timeout)
        sk.sendall(frame)
        try:
            return sk.recv(65536)
        except socket.timeout:
            return None  # no reply within timeout


# ---------------------------------------------------------------- client
class ThirdPartyNode:
    """Minimal node speaking only the spec'd frames above."""

    def __init__(self, host, port, name, seed=None):
        self.host, self.port, self.name = host, port, name
        self.identity = Identity(seed)

    @property
    def id(self):
        return self.identity.id

    def _call(self, mtype, payload):
        rtype, sender, body = exchange(self.host, self.port,
                                       self.identity, mtype, payload)
        return rtype, sender, body.decode("utf-8", "replace")

    def register(self, addr="127.0.0.1", caps="thirdparty-python"):
        return self._call(MSG_REGISTER,
                          "%s\n%s\n%s\n%d\n%s"
                          % (self.name, addr, caps, int(time.time()),
                             secrets.token_hex(16)))

    def join_request(self, join_id, frm="node", to="mid"):
        return self._call(MSG_JOIN_REQUEST,
                          "%s\n%s\n%s\n%s" % (join_id, frm, to, self.name))

    def report(self, title, text):
        return self._call(MSG_REPORT, "%s\t%s" % (title, text))

    def query(self, word):
        return self._call(MSG_QUERY, word)

    def heartbeat(self):
        return self._call(MSG_HEARTBEAT, "")


def approve(host, port, approver, join_id, subject_id,
            frm="node", to="mid", decision="approve", confirm="1"):
    """Approver-signed JOIN_DECISION. `approver` is an Identity the
    HQ was configured to trust (or the HQ identity itself)."""
    rtype, sender, body = exchange(
        host, port, approver, MSG_JOIN_DECISION,
        "%s\n%s\n%s\n%s\n%s\n%s"
        % (join_id, subject_id, frm, to, decision, confirm))
    return rtype, sender, body.decode("utf-8", "replace")
