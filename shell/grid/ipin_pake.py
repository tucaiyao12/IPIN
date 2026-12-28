#!/usr/bin/env python3
"""IPIN by Tu Caiyao Ciallo~(∠・ω< )

PAKE remote login for IPIN Grid (2026-12-27, PARTIAL, UNAUDITED).

No mature OPAQUE/PAKE library is bundled (stdlib has none; no
third-party dependency is vendored), so this is an auditable
OPAQUE-core equivalent built from stdlib primitives, following
the OPAQUE structure (RFC 9807 family):

  registration: DH-OPRF evaluation of the password under a
    per-account server key, envelope sealed under the stretched
    OPRF output, client static DH key inside the envelope;
  login: blinded OPRF + envelope + 3DH AKE (ephemeral/ephemeral,
    client-static/server-ephemeral, server-static/client-
    ephemeral) with transcript-bound MACs both ways.

Group: RFC 3526 group 14 (2048-bit MODP safe prime p=2q+1),
generator 4 of the prime-order QR subgroup. Hash-to-group is
square-of-hash (2HashDH style). This is NOT RFC 9807 OPAQUE
(no ristretto255, no hash-to-curve), NOT constant-time (Python
bigints), and has had NO external audit. Do not deploy as-is
without audit; it exists so the flow, state machine wiring and
adversarial behaviour can be tested in isolation.

What the server stores per account (the "record"): short
address, long ID, fingerprint, client static public key,
envelope, seed envelope, release secret, KSF parameters.
It never stores the password, the OPRF output, the envelope
key or the seed in plaintext, and the password never reaches
the server (only a blinded group element).

Offline guessing, stated precisely:
- Record leak ALONE: a guessed password cannot be tested
  offline, because the envelope key needs the OPRF output,
  which needs the server OPRF seed. The OPRF seed and the
  server static secret are constructor inputs that MUST be
  kept separate from the records (separate service/HSM);
  they are never written into a record.
- Record + OPRF seed leak together: offline dictionary
  attack becomes possible (same class as OPAQUE server
  compromise), slowed by scrypt stretching of the OPRF
  output. Rate limiting cannot help after such a leak.
- Online guessing: one login run = one guess. The server
  counts the attempt BEFORE evaluating the OPRF (attempt
  gate in RemoteLogin) and locks the account after
  max_failures; unknown short addresses get a deterministic
  fake record of identical shape so responses do not reveal
  whether an account exists.

New-device policy is the existing RemoteLogin state machine:
a PAKE success mints a read-only session; full access needs
an existing trusted device's approval or the 24h delay. The
seed itself is additionally gated: the seed envelope is
sealed under a key needing both the password-derived OPRF
output AND a server-held release secret, and the release
secret is only sent (sealed under the AKE session key) once
the session is full. A read-only session therefore does not
hold the seed. A malicious HQ could release early to someone
who already proved the password; HQ is trusted for delay
enforcement, it cannot decrypt the seed envelope alone.

Password remains OPTIONAL (Grid reference authenticator);
default flow is zero-password. Transport to HQ is NOT
connected and nothing here is deployed (PARTIAL).
"""
import base64
import hashlib
import hmac
import json
import os
import secrets
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_grid as G

GridError = G.GridError
VERSION = "grid-pake-0.1-partial-unaudited"

# RFC 3526 group 14, 2048-bit MODP safe prime (verified in tests:
# p and q=(p-1)/2 both prime, 4 generates the order-q subgroup).
_P = int(
    "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD1"
    "29024E088A67CC74020BBEA63B139B22514A08798E3404DD"
    "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245"
    "E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED"
    "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3D"
    "C2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F"
    "83655D23DCA3AD961C62F356208552BB9ED529077096966D"
    "670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B"
    "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9"
    "DE2BCBF6955817183995497CEA956AE515D2261898FA0510"
    "15728E5A8AACAA68FFFFFFFFFFFFFFFF", 16)
_Q = (_P - 1) // 2
_GEN = 4
_ELEM_LEN = 256
_ENVELOPE_PLAIN_LEN = 1024
_ENVELOPE_LEN = len(G.MAGIC) + 16 + _ENVELOPE_PLAIN_LEN + 32
_SEED_ENVELOPE_LEN = len(G.MAGIC) + 16 + 32 + 32
_KSF = {"n": 131072, "r": 8, "p": 1}  # OWASP scrypt floor, as grid
_PENDING_TTL = 300
_MAX_PENDING = 4096


# ------------------------------------------------------------------ utils
def _b64(b):
    return base64.b64encode(b).decode()


def _ub64(s, want_len=None):
    raw = G._ub64(s)
    if want_len is not None and len(raw) != want_len:
        raise GridError("malformed field length")
    return raw


def _hkdf(ikm, salt, info, length=32):
    if salt is None:
        salt = b"\0" * 32
    prk = hmac.new(salt, ikm, hashlib.sha256).digest()
    out, block, i = b"", b"", 1
    while len(out) < length:
        block = hmac.new(prk, block + info + bytes([i]),
                         hashlib.sha256).digest()
        out += block
        i += 1
    return out[:length]


def _elem_bytes(x):
    return x.to_bytes(_ELEM_LEN, "big")


def _elem_from(s):
    x = int.from_bytes(_ub64(s, _ELEM_LEN), "big")
    if not (2 <= x <= _P - 2) or pow(x, _Q, _P) != 1:
        raise GridError("group element not in prime-order subgroup")
    return x


def _rand_exp():
    return secrets.randbelow(_Q - 2) + 2


def _hash_to_group(password):
    if not isinstance(password, str) or not password or \
            len(password) > 1024:
        raise GridError("invalid credentials")
    counter = 0
    while True:
        h = hashlib.sha512(b"ipin-pake-h2g\0" + bytes([counter])
                           + password.encode()).digest()
        x = int.from_bytes(h, "big") % _P
        elem = (x * x) % _P
        if elem not in (0, 1):
            return elem
        counter += 1


def _oprf_key(oprf_seed, short_canonical):
    raw = _hkdf(oprf_seed, b"ipin-pake-oprf",
                ("key:" + short_canonical).encode(), 64)
    return int.from_bytes(raw, "big") % (_Q - 1) + 1


def _stretch(oprf_output_elem, password, short_canonical, ksf):
    """rw: scrypt over OPRF output + password (OPAQUE KSF role)."""
    if not G._kdf_params_ok(ksf):
        raise GridError("ksf params out of bounds")
    ikm = _elem_bytes(oprf_output_elem) + b"\0" + password.encode()
    salt = hashlib.sha256(b"ipin-pake-ksf\0"
                          + short_canonical.encode()).digest()
    return hashlib.scrypt(ikm, salt=salt, n=ksf["n"], r=ksf["r"],
                          p=ksf["p"], dklen=32,
                          maxmem=320 * 1024 * 1024)


def _transcript(short, device_id, alpha, beta, a_pub, b_pub,
                envelope):
    h = hashlib.sha256(b"ipin-pake-transcript\0")
    for field in (short.encode(), device_id.encode(),
                  _elem_bytes(alpha), _elem_bytes(beta),
                  _elem_bytes(a_pub), _elem_bytes(b_pub),
                  hashlib.sha256(envelope).digest()):
        h.update(len(field).to_bytes(4, "big"))
        h.update(field)
    return h.digest()


def _session_keys(dh1, dh2, dh3, transcript):
    ikm = _elem_bytes(dh1) + _elem_bytes(dh2) + _elem_bytes(dh3)
    session = _hkdf(ikm, transcript, b"ipin-pake-session")
    server_mac_key = _hkdf(ikm, transcript, b"ipin-pake-server-mac")
    client_mac_key = _hkdf(ikm, transcript, b"ipin-pake-client-mac")
    return session, server_mac_key, client_mac_key


def _load_identity_cls():
    """Ed25519 identity from the gateway module (same repo)."""
    try:
        import ipin_gateway
        return ipin_gateway.Identity
    except ImportError:
        gw = os.path.join(os.path.dirname(
            os.path.abspath(__file__)), "..", "gateway")
        sys.path.insert(0, os.path.normpath(gw))
        import ipin_gateway
        return ipin_gateway.Identity


def canonical_long_id(long_id):
    """Canonical ipin1 ID whose Ed25519 public key is a
    non-identity point of the prime-order subgroup. Rejects
    small-order keys (e.g. ipin1aaa... = zero key), for which
    signature verification equations can be forged."""
    if not G.is_address(long_id):
        return False
    try:
        import ipin_gateway as gw
    except ImportError:
        _load_identity_cls()
        import ipin_gateway as gw
    pub = gw.Identity.pub_from_id(long_id)
    if pub is None or gw.Identity._id_encode(pub) != long_id:
        return False
    point = gw._ed_decode(pub)
    if point is None:
        return False
    identity_enc = gw._ed_encode(gw._IDENT)
    if pub == identity_enc:
        return False
    return gw._ed_encode(gw._ed_mul(point, gw._L)) == identity_enc


def _verify_owner_sig(long_id, msg, sig_hex):
    if not canonical_long_id(long_id) or \
            not isinstance(sig_hex, str):
        return False
    try:
        sig = bytes.fromhex(sig_hex)
    except ValueError:
        return False
    Identity = _load_identity_cls()
    pub = Identity.pub_from_id(long_id)
    return Identity.verify(pub, msg, sig)


def enroll_request_msg(short_canonical, long_id, alpha_b64):
    return ("IPIN-PAKE-ENROLL-1\n%s\n%s\n%s"
            % (short_canonical, long_id, alpha_b64)).encode()


def record_msg(record):
    body = {k: v for k, v in record.items() if k != "owner_sig"}
    return b"IPIN-PAKE-RECORD-1\n" + json.dumps(
        body, sort_keys=True, separators=(",", ":")).encode()


# ------------------------------------------------------------------ client
class PakeClient:
    """Client side. State dicts hold secrets (password, rw,
    session key): keep in memory only, never send or persist."""

    @staticmethod
    def _blind(password):
        r = _rand_exp()
        alpha = pow(_hash_to_group(password), r, _P)
        return r, alpha

    @staticmethod
    def _unblind(beta, r):
        return pow(beta, pow(r, -1, _Q), _P)

    def enroll_start(self, password, short_address, long_id, signer):
        """signer: gateway Identity for long_id (existing device)."""
        G.check_password_strength(password, short_address)
        short = G.normalize_short_address(short_address)
        if not G.is_address(long_id) or signer.id != long_id:
            raise GridError("enrollment signer must own the long ID")
        r, alpha = self._blind(password)
        alpha_b64 = _b64(_elem_bytes(alpha))
        msg = {"short_address": G.format_short_address(short),
               "long_id": long_id, "alpha": alpha_b64,
               "owner_sig": signer.sign(enroll_request_msg(
                   short, long_id, alpha_b64)).hex()}
        state = {"password": password, "short": short,
                 "long_id": long_id, "r": r, "signer": signer}
        return msg, state

    def enroll_finish(self, state, response, seed,
                      expected_server_pub=None, record_seq=None):
        # record_seq is the anti-replay counter signed into the
        # record (R5: an old owner-signed record replayed after a
        # password change rolled the password back). Default is
        # microsecond time; a client that persisted the server's
        # last accepted seq should pass last+1 explicitly (clock
        # rollback must not make re-enrollment impossible).
        short, password = state["short"], state["password"]
        beta = _elem_from(response["beta"])
        server_pub = _elem_from(response["server_pub"])
        if expected_server_pub is not None and \
                _b64(_elem_bytes(server_pub)) != expected_server_pub:
            raise GridError("server static key mismatch (pinning)")
        oprf_out = self._unblind(beta, state["r"])
        rw = _stretch(oprf_out, password, short, dict(_KSF))
        c = _rand_exp()
        client_pub = pow(_GEN, c, _P)
        release_secret = secrets.token_bytes(32)
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise GridError("seed must be 32 bytes")
        plain = json.dumps({
            "v": 1, "short": short, "long_id": state["long_id"],
            "fingerprint": G.identity_fingerprint(bytes(seed)),
            "c": _b64(c.to_bytes(_ELEM_LEN, "big")),
            "server_pub": _b64(_elem_bytes(server_pub)),
        }, sort_keys=True).encode()
        if len(plain) > _ENVELOPE_PLAIN_LEN:
            raise GridError("envelope plaintext too large")
        plain = plain + b" " * (_ENVELOPE_PLAIN_LEN - len(plain))
        env_key = _hkdf(rw, short.encode(), b"ipin-pake-envelope")
        envelope = G.seal(env_key, plain, b"ipin-pake-envelope",
                          short.encode())
        seed_key = _hkdf(rw, release_secret, b"ipin-pake-seed")
        seed_envelope = G.seal(seed_key, bytes(seed),
                               b"ipin-pake-seed", short.encode())
        record = {
            "v": 1, "kind": "ipin-pake-record",
            "short_address": G.format_short_address(short),
            "long_id": state["long_id"],
            "fingerprint": G.identity_fingerprint(bytes(seed)),
            "client_pub": _b64(_elem_bytes(client_pub)),
            "envelope": _b64(envelope),
            "seed_envelope": _b64(seed_envelope),
            "release_secret": _b64(release_secret),
            "ksf": dict(_KSF), "created": int(time.time()),
            "record_seq": (int(record_seq) if record_seq is not None
                           else time.time_ns() // 1000),
        }
        if type(record["record_seq"]) is not int or \
                record["record_seq"] < 1:
            raise GridError("record_seq must be a positive int")
        record["owner_sig"] = state["signer"].sign(
            record_msg(record)).hex()
        return record

    def login_start(self, password, short_address, device_id):
        short = G.normalize_short_address(short_address)
        if not isinstance(device_id, str) or \
                not (1 <= len(device_id) <= 128):
            raise GridError("invalid credentials")
        r, alpha = self._blind(password)
        a = _rand_exp()
        a_pub = pow(_GEN, a, _P)
        msg = {"short_address": G.format_short_address(short),
               "device_id": device_id,
               "alpha": _b64(_elem_bytes(alpha)),
               "a_pub": _b64(_elem_bytes(a_pub))}
        state = {"password": password, "short": short,
                 "device_id": device_id, "r": r, "a": a,
                 "alpha": alpha, "a_pub": a_pub}
        return msg, state

    def login_finish(self, state, response):
        """Verify server + envelope; return (m3, session_state).
        Wrong password fails here, client-side, as
        'invalid credentials' (same as unknown account)."""
        short = state["short"]
        try:
            beta = _elem_from(response["beta"])
            b_pub = _elem_from(response["b_pub"])
            envelope = _ub64(response["envelope"], _ENVELOPE_LEN)
            ksf = response.get("ksf") or dict(_KSF)
            oprf_out = self._unblind(beta, state["r"])
            rw = _stretch(oprf_out, state["password"], short, ksf)
            env_key = _hkdf(rw, short.encode(),
                            b"ipin-pake-envelope")
            plain = G.unseal(env_key, envelope,
                             b"ipin-pake-envelope", short.encode())
            info = json.loads(plain.decode())
            if info.get("v") != 1 or info.get("short") != short or \
                    not G.is_address(info.get("long_id", "")):
                raise GridError("invalid credentials")
            c = int.from_bytes(_ub64(info["c"], _ELEM_LEN), "big")
            server_pub = _elem_from(info["server_pub"])
            if not (2 <= c <= _Q - 1):
                raise GridError("invalid credentials")
        except GridError:
            raise GridError("invalid credentials")
        except Exception:
            raise GridError("invalid credentials")
        transcript = _transcript(short, state["device_id"],
                                 state["alpha"], beta,
                                 state["a_pub"], b_pub, envelope)
        dh1 = pow(b_pub, state["a"], _P)
        dh2 = pow(b_pub, c, _P)
        dh3 = pow(server_pub, state["a"], _P)
        session_key, server_mac_key, client_mac_key = \
            _session_keys(dh1, dh2, dh3, transcript)
        expect = hmac.new(server_mac_key, transcript,
                          hashlib.sha256).hexdigest()
        if not hmac.compare_digest(
                str(response.get("server_mac", "")), expect):
            raise GridError("invalid credentials")
        client_mac = hmac.new(client_mac_key, transcript,
                              hashlib.sha256).hexdigest()
        m3 = {"pending_id": response["pending_id"],
              "client_mac": client_mac}
        session_state = {"rw": rw, "short": short,
                         "long_id": info["long_id"],
                         "fingerprint": info["fingerprint"],
                         "session_key": session_key}
        return m3, session_state

    def open_release(self, session_state, release_blob_b64):
        """After approval/delay: open the released seed material."""
        blob = _ub64(release_blob_b64)
        raw = G.unseal(session_state["session_key"], blob,
                       b"ipin-pake-release",
                       session_state["short"].encode())
        payload = json.loads(raw.decode())
        release_secret = _ub64(payload["release_secret"], 32)
        seed_envelope = _ub64(payload["seed_envelope"],
                              _SEED_ENVELOPE_LEN)
        seed_key = _hkdf(session_state["rw"], release_secret,
                         b"ipin-pake-seed")
        seed = G.unseal(seed_key, seed_envelope, b"ipin-pake-seed",
                        session_state["short"].encode())
        if len(seed) != 32 or not hmac.compare_digest(
                G.identity_fingerprint(seed),
                session_state["fingerprint"]):
            raise GridError("released seed fingerprint mismatch")
        return seed


# ------------------------------------------------------------------ server
class PakeServer:
    """HQ side. oprf_seed / static_seed are server secrets kept
    SEPARATE from records (see module docstring). Records are
    held in memory here; persistence/transport to HQ is not
    connected (PARTIAL)."""

    def __init__(self, oprf_seed, static_seed, remote_login=None,
                 registry=None, registry_id=None):
        # registry (ShortAddressRegistry) or a pinned registry_id
        # + binding in the record: when either is supplied,
        # enrollment is refused unless the short address is
        # registry-bound to this long ID (first-come squatting
        # closed). Neither supplied = legacy first-come, PARTIAL.
        for name, value in (("oprf_seed", oprf_seed),
                            ("static_seed", static_seed)):
            if not isinstance(value, (bytes, bytearray)) or \
                    len(value) != 32:
                raise GridError("%s must be 32 bytes" % name)
        self._oprf_seed = bytes(oprf_seed)
        s_raw = _hkdf(bytes(static_seed), b"ipin-pake-static",
                      b"exponent", 64)
        self._s = int.from_bytes(s_raw, "big") % (_Q - 2) + 2
        self.server_pub = _b64(_elem_bytes(pow(_GEN, self._s, _P)))
        self.remote = remote_login or G.RemoteLogin()
        self.records = {}        # short canonical -> record
        self._seq_highwater = {}  # long_id -> max record_seq seen
        self.registry = registry
        self.registry_id = registry_id or \
            getattr(registry, "registry_id", None)
        self._pending = {}       # pending_id -> login state
        self._session_keys = {}  # token -> {key, short, fingerprint}
        self._lock = threading.RLock()

    def _check_registry(self, short, long_id, binding=None):
        if self.registry is None and self.registry_id is None:
            return
        if self.registry is not None:
            bound = self.registry.binding_for(short)
            if bound is None or bound.get("long_id") != long_id:
                raise GridError(
                    "short address is not registry-bound to this "
                    "identity; refusing")
            return
        # Pinned-registry mode: caller presents the binding.
        import ipin_registry as _reg
        if not _reg.verify_binding(binding, self.registry_id) or \
                G.normalize_short_address(
                    binding["short_address"]) != short or \
                binding.get("long_id") != long_id:
            raise GridError(
                "short address binding does not verify against "
                "the pinned registry; refusing")

    # -- enrollment
    def enroll_evaluate(self, msg, now=None):
        now = int(time.time()) if now is None else now
        with self._lock:
            short = G.normalize_short_address(msg["short_address"])
            long_id = msg["long_id"]
            alpha = _elem_from(msg["alpha"])
            if not _verify_owner_sig(
                    long_id,
                    enroll_request_msg(short, long_id, msg["alpha"]),
                    msg.get("owner_sig", "")):
                raise GridError("enrollment not authorized by "
                                "long-ID owner")
            self._check_registry(short, long_id,
                                 msg.get("binding"))
            existing = self.records.get(short)
            if existing is not None and \
                    existing["long_id"] != long_id:
                raise GridError("short address registered to "
                                "another identity")
            # OPRF evaluation is a guessing oracle if uncounted:
            # gate it like a login attempt (cleared on store).
            self.remote.attempt_gate("pake-enroll:" + short, now)
            beta = pow(alpha, _oprf_key(self._oprf_seed, short), _P)
            return {"beta": _b64(_elem_bytes(beta)),
                    "server_pub": self.server_pub}

    def enroll_store(self, record, now=None):
        now = int(time.time()) if now is None else now
        with self._lock:
            record = self._validate_record(record)
            short = G.normalize_short_address(record["short_address"])
            if not _verify_owner_sig(record["long_id"],
                                     record_msg(record),
                                     record.get("owner_sig", "")):
                raise GridError("record not signed by long-ID owner")
            self._check_registry(short, record["long_id"],
                                 record.get("binding"))
            existing = self.records.get(short)
            if existing is not None and \
                    existing["long_id"] != record["long_id"]:
                raise GridError("short address registered to "
                                "another identity")
            # Anti-replay (R5): a captured old record is still
            # owner-signed, so signature alone cannot stop it
            # rolling the password back after a change. Only a
            # strictly higher record_seq than any ever accepted
            # for this identity may replace the record; an exact
            # re-store of the current record is an idempotent
            # retry and changes nothing.
            seq = record["record_seq"]
            if existing is not None and existing == record:
                return {"short_address": record["short_address"],
                        "long_id": record["long_id"],
                        "record_seq": seq, "unchanged": True}
            if seq <= self._seq_highwater.get(record["long_id"], 0):
                raise GridError(
                    "stale/replayed PAKE record refused "
                    "(record_seq %d not above %d); re-enroll "
                    "with a higher record_seq"
                    % (seq, self._seq_highwater.get(
                        record["long_id"], 0)))
            # One short per long ID on this server: re-enrolling
            # the same identity under a new short drops the old
            # record (password change / rotation).
            for old_short, old in list(self.records.items()):
                if old["long_id"] == record["long_id"] and \
                        old_short != short:
                    del self.records[old_short]
            self.records[short] = record
            self._seq_highwater[record["long_id"]] = seq
            self.remote.clear_failures("pake-enroll:" + short)
            self.remote.clear_failures("pake:" + short)
            # Password/record change revokes live sessions.
            for token, s in list(self.remote.sessions.items()):
                if isinstance(s, dict) and s.get("fingerprint") == \
                        record["fingerprint"] and not s.get("revoked"):
                    self.remote.revoke(token, now)
                    self._session_keys.pop(token, None)
            return {"short_address": record["short_address"],
                    "long_id": record["long_id"],
                    "record_seq": seq}

    def _validate_record(self, record):
        if not isinstance(record, dict) or \
                record.get("kind") != "ipin-pake-record" or \
                type(record.get("v")) is not int or \
                record.get("v") != 1:
            raise GridError("malformed PAKE record")
        record = json.loads(json.dumps(record))  # deep copy, JSON only
        short = G.normalize_short_address(record["short_address"])
        if record["short_address"] != G.format_short_address(short):
            raise GridError("short address not canonical")
        if not G.is_address(record.get("long_id", "")):
            raise GridError("bad long ID")
        import re
        if not re.fullmatch(r"[0-9a-f]{64}",
                            str(record.get("fingerprint", ""))):
            raise GridError("bad fingerprint")
        _elem_from(record["client_pub"])
        _ub64(record["envelope"], _ENVELOPE_LEN)
        _ub64(record["seed_envelope"], _SEED_ENVELOPE_LEN)
        _ub64(record["release_secret"], 32)
        if not G._kdf_params_ok(record.get("ksf")):
            raise GridError("ksf params out of bounds")
        # record_seq is mandatory now: a seq-less record cannot
        # be ordered against a newer one, so accepting it would
        # reopen the replay rollback. Pre-fix records must be
        # re-enrolled (enroll_finish always emits a seq).
        if type(record.get("record_seq")) is not int or \
                not (1 <= record["record_seq"] < 2 ** 63):
            raise GridError(
                "PAKE record has no valid record_seq; re-enroll")
        return record

    # -- login
    def _fake_record(self, short):
        c_fake = int.from_bytes(_hkdf(
            self._oprf_seed, b"ipin-pake-fake",
            ("client:" + short).encode(), 64), "big") % (_Q - 2) + 2
        envelope = _hkdf(self._oprf_seed, b"ipin-pake-fake",
                         ("envelope:" + short).encode(),
                         _ENVELOPE_LEN)
        return {"client_pub": _b64(_elem_bytes(pow(_GEN, c_fake, _P))),
                "envelope": _b64(envelope), "ksf": dict(_KSF),
                "fingerprint": "", "long_id": "", "fake": True}

    def login_respond(self, msg, now=None):
        now = int(time.time()) if now is None else now
        with self._lock:
            self._purge_pending(now)
            try:
                short = G.normalize_short_address(
                    msg["short_address"])
                device_id = msg["device_id"]
                if not isinstance(device_id, str) or \
                        not (1 <= len(device_id) <= 128):
                    raise GridError("invalid credentials")
                alpha = _elem_from(msg["alpha"])
                a_pub = _elem_from(msg["a_pub"])
            except GridError:
                raise GridError("invalid credentials")
            except Exception:
                raise GridError("invalid credentials")
            # Count the guess BEFORE the OPRF evaluation, for
            # known and unknown addresses alike (uniform key:
            # lockout behaviour must not reveal existence).
            self.remote.attempt_gate("pake:" + short, now)
            record = self.records.get(short) or \
                self._fake_record(short)
            beta = pow(alpha, _oprf_key(self._oprf_seed, short), _P)
            b = _rand_exp()
            b_pub = pow(_GEN, b, _P)
            client_pub = _elem_from(record["client_pub"])
            envelope = _ub64(record["envelope"], _ENVELOPE_LEN)
            transcript = _transcript(short, device_id, alpha, beta,
                                     a_pub, b_pub, envelope)
            dh1 = pow(a_pub, b, _P)
            dh2 = pow(client_pub, b, _P)
            dh3 = pow(a_pub, self._s, _P)
            session_key, server_mac_key, client_mac_key = \
                _session_keys(dh1, dh2, dh3, transcript)
            server_mac = hmac.new(server_mac_key, transcript,
                                  hashlib.sha256).hexdigest()
            if len(self._pending) >= _MAX_PENDING:
                # R5: a full pending table used to refuse every new
                # login ("too many pending logins; try later"); an
                # attacker starting cheap bogus handshakes could
                # therefore lock legitimate accounts out for the
                # whole TTL window. Evict the OLDEST pending entry
                # (closest to expiry) and accept the new handshake:
                # a flood only costs the flooder their own oldest
                # attempts.
                oldest = min(self._pending,
                             key=lambda p: self._pending[p]["expires"])
                del self._pending[oldest]
            pending_id = secrets.token_hex(16)
            self._pending[pending_id] = {
                "short": short, "device_id": device_id,
                "transcript": transcript,
                "client_mac_key": client_mac_key,
                "session_key": session_key,
                "fingerprint": record.get("fingerprint", ""),
                "long_id": record.get("long_id", ""),
                "fake": bool(record.get("fake")),
                "expires": now + _PENDING_TTL}
            return {"pending_id": pending_id,
                    "beta": _b64(_elem_bytes(beta)),
                    "b_pub": _b64(_elem_bytes(b_pub)),
                    "envelope": record["envelope"],
                    "ksf": record.get("ksf") or dict(_KSF),
                    "server_mac": server_mac}

    def login_confirm(self, msg, now=None):
        now = int(time.time()) if now is None else now
        with self._lock:
            pending_id = msg.get("pending_id") if \
                isinstance(msg, dict) else None
            pending = self._pending.pop(pending_id, None) \
                if isinstance(pending_id, str) else None
            if pending is None or now >= pending["expires"] or \
                    pending["fake"]:
                raise GridError("invalid credentials")
            expect = hmac.new(pending["client_mac_key"],
                              pending["transcript"],
                              hashlib.sha256).hexdigest()
            if not hmac.compare_digest(
                    str(msg.get("client_mac", "")), expect):
                raise GridError("invalid credentials")
            self.remote.clear_failures("pake:" + pending["short"])
            session = self.remote.mint_after_external_auth(
                pending["fingerprint"], pending["device_id"], now,
                address=pending["long_id"])
            self._session_keys[session["token"]] = {
                "key": pending["session_key"],
                "short": pending["short"],
                "fingerprint": pending["fingerprint"]}
            return session

    def _purge_pending(self, now):
        for pid in [p for p, v in self._pending.items()
                    if now >= v["expires"]]:
            del self._pending[pid]
        live = {t for t, s in self.remote.sessions.items()
                if isinstance(s, dict) and not s.get("revoked")}
        for token in [t for t in self._session_keys
                      if t not in live]:
            del self._session_keys[token]

    # -- seed release, gated by approval / 24h delay
    def release_seed_material(self, token, now=None):
        now = int(time.time()) if now is None else now
        with self._lock:
            session = self.remote.refresh(token, now)
            if session["level"] != "full":
                raise GridError(
                    "new device is read-only: seed release needs "
                    "existing-device approval or the 24h delay")
            entry = self._session_keys.get(token)
            if entry is None or entry["fingerprint"] != \
                    session["fingerprint"]:
                raise GridError("session has no PAKE channel")
            record = self.records.get(entry["short"])
            if record is None or record["fingerprint"] != \
                    session["fingerprint"]:
                raise GridError("record changed; log in again")
            payload = json.dumps({
                "release_secret": record["release_secret"],
                "seed_envelope": record["seed_envelope"],
            }).encode()
            blob = G.seal(entry["key"], payload,
                          b"ipin-pake-release",
                          entry["short"].encode())
            return _b64(blob)

    def revoke_session(self, token, now=None):
        with self._lock:
            self._session_keys.pop(token, None)
            return self.remote.revoke(token, now)

    def export_records(self):
        """Records only: no OPRF seed, no static secret, no
        password material. Safe shape to persist at HQ."""
        with self._lock:
            return json.loads(json.dumps(
                list(self.records.values())))

    def export_state(self):
        """Records + seq high-water marks. Persist THIS, not
        records alone: without the high-water marks a restart
        forgets which seqs were superseded and an old record
        replay becomes possible again."""
        with self._lock:
            return {"records": self.export_records(),
                    "seq_highwater": dict(self._seq_highwater)}

    def import_state(self, state):
        """Restore export_state() output. Every record is
        re-validated and its owner signature re-verified; a
        record at/below its identity's high-water mark (other
        than the current one) is refused, fail-closed."""
        with self._lock:
            if self.records:
                raise GridError("import into a non-empty server "
                                "refused")
            highwater = {}
            for long_id, seq in (state.get("seq_highwater")
                                 or {}).items():
                if not G.is_address(long_id) or \
                        type(seq) is not int or seq < 0:
                    raise GridError("bad seq high-water state")
                highwater[long_id] = seq
            loaded = {}
            for raw in state.get("records") or []:
                record = self._validate_record(raw)
                short = G.normalize_short_address(
                    record["short_address"])
                if not _verify_owner_sig(
                        record["long_id"], record_msg(record),
                        record.get("owner_sig", "")):
                    raise GridError("record not signed by "
                                    "long-ID owner")
                if short in loaded:
                    raise GridError("duplicate short in state")
                loaded[short] = record
                highwater[record["long_id"]] = max(
                    highwater.get(record["long_id"], 0),
                    record["record_seq"])
            self.records = loaded
            self._seq_highwater = highwater
            return {"records": len(loaded)}
