#!/usr/bin/env python3
"""IPIN by Tu Caiyao Ciallo~(∠・ω< )

IPIN Grid password / remote-login / encrypted-backup layer
(2026-12-27, PARTIAL). Grid shell code only: this module does NOT
change the frozen IPIN frame protocol.

Honesty labels:
- KDF is stdlib scrypt (Argon2 is not available in the stdlib and
  no third-party dependency is bundled). Parameters are stored in
  the envelope so they can be raised later.
- Sealing is HMAC-CTR keystream + encrypt-then-MAC from stdlib
  primitives, the same composition family as the existing sealed
  store. It is NOT an audited AEAD. External audit still pending.
- Password is OPTIONAL and only for user-enabled remote recovery:
  the default flow is zero-password (install, system-unlock
  confirmation, mark public). Only after opt-in does the user set
  a password; they remember just the short IPIN address + that
  password. Seed, owner code, internal name and backup location
  are never shown. Password is one reference authenticator, never
  a protocol requirement, and no host is forced to offer it.
- Short address: 10 Crockford-base32 chars (50 bits) + 1 check
  char, displayed XXXXX-XXXXX-C. It is a public login identifier,
  not a secret. Global uniqueness needs the HQ registry (atomic
  allocation, signed short->long-ID binding, proof of seed
  ownership, random not user-chosen so no vanity squatting);
  registry transport is NOT connected yet (PARTIAL). Lookup/login
  must be rate-limited and PAKE-based before any claim that
  addresses cannot be enumerated or passwords guessed online.
- Encrypted backup retention is a per-device product policy
  (default 10 days rolling, configurable; NOT a protocol scale
  limit -- node/entry counts are unbounded by Grid, scaling is
  by sharding/federation). Older versions and their unreferenced
  chunks are really deleted. IMPORTANT truth until the registry
  is connected: the envelope and backup live ONLY on this same
  device/disk, wipe deletes them, and short address + password
  CANNOT recover anything remotely or after wipe. Do not claim
  remote recovery is on.
- PAKE: no mature stdlib/third-party OPAQUE library is bundled.
  shell/grid/ipin_pake.py is an isolated, UNAUDITED OPAQUE-core
  equivalent (DH-OPRF + envelope + 3DH AKE, MODP-2048) wired to
  this state machine; it is NOT deployed to HQ and the network
  transport is NOT connected, so do not claim production remote
  login is on. RemoteLogin below also keeps the local password
  verifier hook for the on-device reference flow.
- Backup manifest "signature" is an HMAC under a seed-derived key
  plus a hash chain (tamper/rollback evidence for the owner), not
  a public-key signature. HQ holding only ciphertext cannot forge
  a manifest the owner will accept, but third parties cannot
  verify it either.
"""
import base64
import hashlib
import hmac
import json
import os
import re
import secrets
import copy
import functools
import shutil
import threading
import struct
import time
import unicodedata

VERSION = "grid-0.1-partial"
# User-facing truth, machine-readable: password auth is opt-in only.
AUTH = {"password_required": False, "default_flow": "zero-password",
        "password_role": "optional remote-recovery reference only"}
MAGIC = b"IPINGRID1"
SCRYPT_DEFAULT = {"n": 131072, "r": 8, "p": 1}  # OWASP scrypt N=2^17,r=8,p=1 (~128 MiB)
# Weak-envelope floor (audit R2): envelopes below the OWASP
# parameter set are refused on unwrap too, not just never created
# by default. A legacy weak envelope must be reset (tool menu 16
# repair) and re-wrapped; it is never silently accepted.
MIN_SCRYPT_N = 131072
# Password is ONE optional Grid reference authenticator, not a protocol
# requirement: hosts may use Hello/PIN/pairing/hardware key instead;
# headless devices may use no password. Grid fixes assurance levels
# and the approval interface, not the authenticator.


class GridError(ValueError):
    pass


# ------------------------------------------------------------------ names
_NAME_RE = re.compile(r"^[^\s/\\\\]{1,64}$")


def normalize_name(name):
    """Human name: case-insensitive alias. NFKC + casefold, so
    'TuTu', 'tutu' and full-width variants map to one name.
    The IPIN address stays the true identity; a name is only an
    alias and must never look like an address."""
    if not isinstance(name, str):
        raise GridError("name must be text")
    n = unicodedata.normalize("NFKC", name).strip().casefold()
    if n.startswith("ipin1") and len(n) == 57:
        raise GridError("name must not look like an IPIN address")
    if not _NAME_RE.match(n) or any(
            not (c.isalnum() or c in "._-") for c in n) or \
            n[0] in "._-":
        raise GridError("name: 1-64 chars, letters (incl. Chinese)/"
                        "digits/._- only")
    return n


def is_address(s):
    return isinstance(s, str) and len(s) == 57 and s.startswith("ipin1")


# Short public address: 10 data chars + 1 check, Crockford base32
# (no I/L/O/U). 50-bit namespace; registry allocation makes it
# globally unique, the check char catches typos before any lookup.
SHORT_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"
SHORT_LEN = 10
BACKUP_RETENTION_DAYS = 10


def _short_check(data):
    total = sum((2 * i + 1) * SHORT_ALPHABET.index(c)
                for i, c in enumerate(data))
    return SHORT_ALPHABET[total % 32]


def format_short_address(raw):
    raw = normalize_short_address(raw)
    return "%s-%s-%s" % (raw[:5], raw[5:10], raw[10])


def new_short_address():
    data = "".join(secrets.choice(SHORT_ALPHABET)
                   for _ in range(SHORT_LEN))
    return format_short_address(data + _short_check(data))


def normalize_short_address(value):
    """Canonical 11-char form (no hyphens), or GridError.
    Input is case-insensitive, hyphens/spaces optional, and the
    Crockford typo aliases O->0, I/L->1 are accepted."""
    if not isinstance(value, str):
        raise GridError("short address must be text")
    v = re.sub(r"[\s-]", "", value.strip().upper())
    v = v.replace("O", "0").replace("I", "1").replace("L", "1")
    if len(v) != SHORT_LEN + 1 or any(
            c not in SHORT_ALPHABET for c in v):
        raise GridError("short address: XXXXX-XXXXX-C")
    if _short_check(v[:SHORT_LEN]) != v[SHORT_LEN]:
        raise GridError("short address check char mismatch (typo?)")
    return v


def is_short_address(value):
    try:
        normalize_short_address(value); return True
    except GridError:
        return False


# ------------------------------------------------------------------ crypto
def _b64(b):
    return base64.b64encode(b).decode()


def _ub64(s):
    if not isinstance(s, str):
        raise GridError("malformed base64 field")
    try:
        return base64.b64decode(s.encode(), validate=True)
    except (ValueError, UnicodeEncodeError):
        raise GridError("malformed base64 field")


def _kdf_params_ok(p):
    """OWASP floor and a hard ceiling (audit R3): an envelope is
    attacker-suppliable (recover / RemoteLogin register), so its
    parameters must not force unbounded memory/CPU per guess.
    Default N=131072,r=8,p=1 (~128 MiB); ceiling is 2x that."""
    if not isinstance(p, dict) or set(p) - {"n", "r", "p"}:
        return False
    q = dict(SCRYPT_DEFAULT); q.update(p)
    n, r, pp = q.get("n"), q.get("r"), q.get("p")
    return all(isinstance(x, int) and not isinstance(x, bool)
               for x in (n, r, pp)) and \
        MIN_SCRYPT_N <= n <= 262144 and n & (n - 1) == 0 and \
        8 <= r <= 16 and 1 <= pp <= 4 and \
        128 * n * r * pp <= 256 * 1024 * 1024


def derive_key(password, salt, params=None):
    """Password is case-sensitive and never normalized."""
    if not isinstance(password, str) or password == "" or \
            len(password) > 1024:
        raise GridError("password must be non-empty text")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) < 16:
        raise GridError("salt too short (min 16 bytes)")
    if params is not None and not _kdf_params_ok(params):
        raise GridError("kdf_params out of bounds")
    p = dict(SCRYPT_DEFAULT)
    if params:
        p.update(params)
    n, r, pp = p["n"], p["r"], p["p"]
    return hashlib.scrypt(password.encode(), salt=salt, n=n,
                          r=r, p=pp, dklen=32,
                          maxmem=320 * 1024 * 1024), p


_COMMON = {"password", "12345678", "qwerty123", "11111111",
           "password123", "ipin1234", "123456789", "1234567890",
           "qwertyuiop", "abcdefgh", "111111111", "00000000",
           "abc12345", "letmein1", "iloveyou", "admin123",
           "123123123", "11111111a", "qwerty1234", "password1",
           "passw0rd", "p@ssw0rd", "123456789a", "a12345678",
           "abcd1234", "aaa11111", "sunshine", "princess",
           "football", "baseball", "superman", "trustno1",
           "starwars", "whatever", "freedom1", "qazwsxedc",
           "1qaz2wsx", "zxcvbnm1", "asdfghjkl", "0987654321",
           "11223344", "12121212", "12344321", "87654321",
           "welcome1", "login123", "admin1234", "root1234",
           "test1234", "guest123", "user1234", "secret12",
           "monkey12", "dragon12", "master12", "killer12",
           "hunter12", "charlie1", "thomas12", "jordan12",
           "michael1", "jennifer", "computer", "internet",
           "samsung1", "pokemon1", "naruto12", "lol12345",
           "password1234", "changeme", "default1", "demo1234"}
_COMMON_SUBSTR = ("password", "qwerty", "letmein", "iloveyou",
                  "123456", "abcdef", "qazwsx", "1qaz2wsx",
                  "passw0rd", "p@ssw0rd", "welcome123")


def check_password_strength(password, *forbidden):
    """Min 8 chars with 3 character classes, or 10+ chars with 2+.
    Rejects common/sequential/repeated and passwords containing
    the account name or short address. (No breached-password
    corpus is bundled; that check is NOT claimed.)"""
    if not isinstance(password, str) or len(password) < 8:
        raise GridError("password too short (min 8 chars)")
    if len(password) > 1024:
        raise GridError("password too long")
    classes = sum(bool(any(f(c) for c in password)) for f in
                  (str.islower, str.isupper, str.isdigit))
    classes += any(not c.isalnum() for c in password)
    if classes < 2 or (len(password) < 10 and classes < 3):
        raise GridError("password too weak: mix upper/lower/"
                        "digits/symbols, or use 10+ chars")
    low = password.casefold()
    if low in _COMMON or len(set(password)) < 4 or \
            any(s in low for s in _COMMON_SUBSTR):
        raise GridError("password too weak/common")
    if low in ("0123456789", "9876543210") or \
            any(low[i:i+8] in "01234567890abcdefghijklmnopqrstuvwxyzqwertyuiopasdfghjklzxcvbnm"
                for i in range(len(low) - 7)):
        raise GridError("password too weak (sequence)")
    for word in forbidden:
        w = re.sub(r"[^0-9a-z]", "", str(word).casefold())
        if len(w) >= 4 and w in re.sub(r"[^0-9a-z]", "", low):
            raise GridError("password must not contain your "
                            "address/name")


def _subkeys(key, domain):
    enc = hmac.new(key, domain + b"-enc", hashlib.sha256).digest()
    mac = hmac.new(key, domain + b"-mac", hashlib.sha256).digest()
    return enc, mac


def _keystream(enc, nonce, length):
    out, i = [], 0
    while length > 0:
        block = hmac.new(enc, nonce + struct.pack(">Q", i),
                         hashlib.sha256).digest()
        out.append(block[:length]); length -= len(block); i += 1
    return b"".join(out)


def _xor(data, ks):
    if not data:
        return b""
    return (int.from_bytes(data, "big")
            ^ int.from_bytes(ks, "big")).to_bytes(len(data), "big")


def seal(key, plaintext, domain=b"ipin-grid", aad=b""):
    enc, mac = _subkeys(key, domain)
    nonce = os.urandom(16)
    ct = _xor(plaintext, _keystream(enc, nonce, len(plaintext)))
    body = MAGIC + nonce + ct
    tag = hmac.new(mac, aad + b"\0" + body, hashlib.sha256).digest()
    return body + tag


def unseal(key, blob, domain=b"ipin-grid", aad=b""):
    enc, mac = _subkeys(key, domain)
    if len(blob) < len(MAGIC) + 16 + 32 or not blob.startswith(MAGIC):
        raise GridError("not a sealed Grid blob")
    body, tag = blob[:-32], blob[-32:]
    expect = hmac.new(mac, aad + b"\0" + body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise GridError("wrong password/key or tampered blob")
    nonce, ct = body[len(MAGIC):len(MAGIC) + 16], body[len(MAGIC) + 16:]
    return _xor(ct, _keystream(enc, nonce, len(ct)))


def identity_fingerprint(seed):
    """Stable identity marker across password changes (not the
    wire ID; the wire ID comes from the Ed25519 public key)."""
    return hashlib.sha256(b"ipin-grid-id\0" + seed).hexdigest()


# ------------------------------------------------------- password envelope
def wrap_seed(name, password, seed, address="", params=None,
              short_address=""):
    """Encrypt the seed under a password-derived key. The envelope
    is what HQ may store: ciphertext only. Name/address are AAD,
    so an envelope cannot be transplanted to another identity."""
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise GridError("seed must be 32 bytes")
    seed = bytes(seed)
    if address and not is_address(address):
        raise GridError("address must be an IPIN long address")
    check_password_strength(password, name, short_address)
    nname = normalize_name(name)
    salt = os.urandom(16)
    key, p = derive_key(password, salt, params)
    short = (normalize_short_address(short_address)
             if short_address else "")
    aad = (nname + "\n" + address + "\n" + short).encode()
    blob = seal(key, seed, b"ipin-grid-seed", aad)
    return {"v": 1, "kind": "ipin-grid-seed-envelope",
            "name": nname, "address": address,
            "short_address": format_short_address(short) if short else "",
            "kdf": "scrypt", "kdf_params": p, "salt": _b64(salt),
            "blob": _b64(blob),
            "fingerprint": identity_fingerprint(seed)}


def envelope_shape_ok(envelope):
    """Structural envelope check WITHOUT deriving a key: kind,
    name, fingerprint format, salt/blob sizes, short-address
    binding format and KDF parameters at/above the weak floor.
    Status surfaces use this so a foreign/corrupt/weak envelope
    is never reported as set up. True does NOT prove the
    envelope belongs to a given identity (fingerprint compare
    is the caller's job) nor that a password opens it."""
    if not isinstance(envelope, dict):
        return False
    if envelope.get("kind") != "ipin-grid-seed-envelope":
        return False
    # v must be the int 1: True == 1 in Python, so a bool v
    # previously passed as version 1 (audit R4).
    if envelope.get("kdf") != "scrypt" or \
            type(envelope.get("v")) is not int or \
            envelope.get("v") != 1:
        return False
    try:
        salt = _ub64(envelope["salt"]); blob = _ub64(envelope["blob"])
        name = envelope["name"]
        fp = envelope.get("fingerprint", "")
        addr = envelope.get("address", "")
        # Exact sizes (audit R3): a seed envelope blob is always
        # MAGIC+nonce+32-byte seed+tag; a huge salt/blob is a
        # memory DoS dressed as an envelope, never a real one.
        if not isinstance(name, str) or not (16 <= len(salt) <= 64) or \
                len(blob) != len(MAGIC) + 16 + 32 + 32 or \
                not isinstance(addr, str) or \
                (addr and not is_address(addr)) or \
                not isinstance(envelope.get("short_address", ""), str) or \
                not re.fullmatch(r"[0-9a-f]{64}", fp or "") or \
                not _kdf_params_ok(envelope.get("kdf_params")):
            return False
        if normalize_name(name) != name:
            return False
        short_raw = envelope.get("short_address", "")
        if short_raw and format_short_address(short_raw) != short_raw:
            return False
    except Exception:
        return False
    return True


def unwrap_seed(envelope, password):
    if not isinstance(envelope, dict):
        raise GridError("malformed envelope")
    if envelope.get("kind") != "ipin-grid-seed-envelope":
        raise GridError("not a Grid seed envelope")
    if envelope.get("kdf") != "scrypt":
        raise GridError("unsupported kdf: %r" % envelope.get("kdf"))
    try:
        salt = _ub64(envelope["salt"]); blob = _ub64(envelope["blob"])
        name = envelope["name"]
        fp = envelope.get("fingerprint", "")
        if not isinstance(name, str) or \
                not envelope_shape_ok(envelope):
            raise GridError("malformed envelope")
        normalize_name(name)
    except GridError:
        raise
    except Exception:
        raise GridError("malformed envelope")
    key, _ = derive_key(password, salt, envelope.get("kdf_params"))
    short_raw = envelope.get("short_address", "")
    short = normalize_short_address(short_raw) if short_raw else ""
    # Legacy envelopes have no short field and the old AAD.
    aad = (name + "\n" + envelope.get("address", "")
           + ("\n" + short if "short_address" in envelope else "")
           ).encode()
    seed = unseal(key, blob, b"ipin-grid-seed", aad)
    if len(seed) != 32:
        raise GridError("envelope payload is not a seed")
    if not hmac.compare_digest(identity_fingerprint(seed),
                               envelope.get("fingerprint", "")):
        raise GridError("envelope fingerprint mismatch")
    return seed


def change_password(envelope, old_password, new_password, params=None):
    """Re-wrap the same seed under a new password. Identity
    (seed, fingerprint, address) does not change."""
    seed = unwrap_seed(envelope, old_password)
    return wrap_seed(envelope["name"], new_password, seed,
                     envelope.get("address", ""), params,
                     envelope.get("short_address", ""))


def recover_seed(envelope, short_address, password):
    """Wipe recovery core: short address + password -> seed.
    The envelope itself must come from the registry (PARTIAL:
    transport not connected); this verifies the address binding
    and password locally and never trusts a mismatched envelope."""
    want = normalize_short_address(short_address)
    have = envelope.get("short_address", "") if isinstance(
        envelope, dict) else ""
    if not have or normalize_short_address(have) != want:
        raise GridError("envelope is not for this short address")
    return unwrap_seed(envelope, password)


# ------------------------------------------------------------ backup store
def _write_private(path, data):
    d = os.path.dirname(os.path.abspath(path))
    # Never write through a symlinked final directory component
    # (audit R2: chunks/manifests swapped for a link must not
    # redirect writes/deletes outside the backup root). Ancestor
    # links (e.g. /tmp on macOS) are not the final component.
    if os.path.islink(d):
        raise GridError("refusing to write through symlinked "
                        "directory: %s" % os.path.basename(d))
    os.makedirs(d, exist_ok=True)
    if os.path.islink(d):
        raise GridError("refusing to write through symlinked "
                        "directory: %s" % os.path.basename(d))
    tmp = path + ".tmp-" + secrets.token_hex(8)
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0), 0o600)
    try:
        view = memoryview(data)
        while view:
            w = os.write(fd, view)
            if w <= 0:
                raise OSError("short write to %s" % path)
            view = view[w:]
        os.fsync(fd)
    finally:
        os.close(fd)
    try:
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise
    try:
        dfd = os.open(d, os.O_RDONLY)
        try:
            os.fsync(dfd)
        finally:
            os.close(dfd)
    except OSError:
        pass



def _store_locked(method):
    """R5 A-H4: serialise every BackupStore entry point on the
    instance RLock. Without it expire() (retention sweep, or a
    worker thread) could delete chunks/manifests while a put()
    was still writing them, or a restore() was reading them."""
    @functools.wraps(method)
    def wrapper(self, *a, **kw):
        with self._lock:
            return method(self, *a, **kw)
    return wrapper


class BackupStore:
    """Encrypted, versioned, incremental backup in one directory
    (local disk or an HQ file backend: the backend only ever sees
    ciphertext chunks and sealed manifests).

    Incremental: unchanged file chunks reuse the previous
    version's chunk ids, only changed chunks are written.
    Versions form a hash chain; restore verifies every manifest
    MAC and chain link, and refuses rollback below a caller-known
    head. Deletion is delayed; old versions are retained.
    """

    def __init__(self, root, seed, chunk_size=65536, keep_versions=10,
                 retention_days=BACKUP_RETENTION_DAYS):
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise GridError("seed must be 32 bytes")
        seed = bytes(seed)
        for _v, _n in ((chunk_size, "chunk_size"),
                       (keep_versions, "keep_versions"),
                       (retention_days, "retention_days")):
            if not isinstance(_v, int) or isinstance(_v, bool) or _v < 1:
                raise GridError("%s must be a positive int" % _n)
        # R5 A-H4: re-entrant lock guarding all backup dir IO
        self._lock = threading.RLock()
        self.retention_days = retention_days
        self.root = root
        self._seed = seed
        self.key = hmac.new(seed, b"ipin-grid-backup-key",
                            hashlib.sha256).digest()
        self.sign_key = hmac.new(seed, b"ipin-grid-backup-sign",
                                 hashlib.sha256).digest()
        self.chunk_size = chunk_size
        # keep_versions/retention_days are per-device product
        # policy (configurable), never a protocol/network scale
        # limit; chunk counts do not cap node data scale.
        self.keep_versions = keep_versions
        if os.path.islink(root):
            raise GridError("backup root is a symlink; refusing")
        os.makedirs(root, exist_ok=True)
        if os.path.islink(root):
            raise GridError("backup root is a symlink; refusing")
        for sub in ("chunks", "manifests"):
            self._ensure_subdir(root, sub)

    @staticmethod
    def _ensure_subdir(root, sub):
        """Create root/sub, refusing a symlinked subdir (audit
        R2): a planted chunks/manifests link must never redirect
        backup writes or retention deletes outside the root."""
        p = os.path.join(root, sub)
        if os.path.islink(p):
            raise GridError("backup %s is a symlink; refusing" % sub)
        os.makedirs(p, exist_ok=True)
        if os.path.islink(p) or not os.path.isdir(p):
            raise GridError("backup %s is not a real directory" % sub)
        if os.path.dirname(os.path.realpath(p)) != \
                os.path.realpath(root):
            raise GridError("backup %s escapes the backup root" % sub)
        return p

    def _check_subdirs(self):
        for sub in ("chunks", "manifests"):
            p = os.path.join(self.root, sub)
            if os.path.islink(p) or not os.path.isdir(p):
                raise GridError(
                    "backup %s missing or symlinked; refusing" % sub)

    # -- internals
    def _manifest_path(self, version):
        return os.path.join(self.root, "manifests",
                            "%08d.enc" % version)

    def _head(self):
        p = os.path.join(self.root, "head.json")
        if os.path.islink(p):
            raise GridError("backup head is a symlink; refusing")
        if not os.path.lexists(p):
            return None
        if not os.path.isfile(p):
            raise GridError("backup head corrupt")
        try:
            with open(p, encoding="utf-8") as f:
                head = json.load(f)
        except Exception:
            raise GridError("backup head corrupt")
        if not isinstance(head, dict):
            raise GridError("backup head corrupt")
        sig = head.get("sig", "")
        if not isinstance(sig, str) or \
                not isinstance(head.get("version"), int) or \
                isinstance(head.get("version"), bool) or \
                not isinstance(head.get("hash"), str):
            raise GridError("backup head corrupt")
        body = {k: v for k, v in head.items() if k != "sig"}
        expect = self._sign(b"ipin-grid-head\0" + json.dumps(
            body, sort_keys=True, separators=(",", ":")).encode())
        if not sig or not hmac.compare_digest(sig, expect):
            raise GridError("backup head unsigned/tampered (rollback?)")
        return head

    def _write_head(self, version, blob_hash, now):
        head = {"version": version, "hash": blob_hash, "updated": now}
        head["sig"] = self._sign(b"ipin-grid-head\0" + json.dumps(
            head, sort_keys=True, separators=(",", ":")).encode())
        _write_private(os.path.join(self.root, "head.json"),
                       json.dumps(head).encode())
        return head

    def _sign(self, data):
        return hmac.new(self.sign_key, data, hashlib.sha256).hexdigest()

    def _load_manifest(self, version):
        p = self._manifest_path(version)
        if os.path.islink(os.path.join(self.root, "manifests")) or \
                os.path.islink(p):
            raise GridError("backup manifest path is a symlink; "
                            "refusing")
        if not os.path.lexists(p):
            raise GridError("backup version %d missing" % version)
        # Audit R4 A-N5: a manifest replaced by a directory (or
        # FIFO/unreadable/oversized file) is corrupt data, not a
        # crash: expire/status must report it and retention must
        # still really delete expired chunks.
        if not os.path.isfile(p):
            raise GridError("backup manifest is not a regular "
                            "file (corrupt)")
        try:
            if os.path.getsize(p) > 64 * 1024 * 1024:
                raise GridError("backup manifest oversized (corrupt)")
            with open(p, "rb") as f:
                blob = f.read()
        except OSError:
            raise GridError("backup manifest unreadable (corrupt)")
        raw = unseal(self.key, blob, b"ipin-grid-manifest",
                     str(version).encode())
        try:
            m = json.loads(raw.decode())
        except (ValueError, UnicodeDecodeError):
            raise GridError("backup manifest corrupt")
        if not isinstance(m, dict) or not isinstance(
                m.get("files"), dict) or \
                not isinstance(m.get("created"), int) or \
                isinstance(m.get("created"), bool) or \
                not isinstance(m.get("prev_hash"), str) or \
                not isinstance(m.get("sig"), str) or \
                any(not isinstance(v, list) or any(
                    not isinstance(c, dict) or
                    not re.fullmatch(r"[0-9a-f]{64}",
                                     str(c.get("sha", ""))) or
                    not re.fullmatch(r"[0-9a-f]{64}",
                                     str(c.get("chunk", ""))) or
                    not isinstance(c.get("len"), int) or
                    isinstance(c.get("len"), bool) or c["len"] < 0
                    for c in v) for v in m["files"].values()):
            raise GridError("backup manifest corrupt")
        if m.get("version") != version:
            raise GridError("manifest version mismatch (rollback?)")
        if not hmac.compare_digest(m.get("sig", ""),
                                   self._sign(self._canon(m))):
            raise GridError("manifest signature mismatch (tampered)")
        m["_blob_hash"] = hashlib.sha256(blob).hexdigest()
        return m

    @staticmethod
    def _canon(m):
        c = {k: v for k, v in m.items() if k not in ("sig", "_blob_hash")}
        return json.dumps(c, sort_keys=True,
                          separators=(",", ":")).encode()

    @_store_locked
    def versions(self):
        out = []
        d = os.path.join(self.root, "manifests")
        if os.path.islink(d):
            raise GridError("backup manifests is a symlink; refusing")
        if not os.path.isdir(d):
            return []
        try:
            names = sorted(os.listdir(d))
        except OSError:
            raise GridError("backup manifests unreadable")
        for fn in names:
            if re.fullmatch(r"\d{8}\.enc", fn):
                out.append(int(fn[:-4]))
        return out

    # -- write
    @_store_locked
    def put(self, files, now=None):
        """files: {name: bytes}. Returns (version, new_chunks)."""
        if not isinstance(files, dict) or not files:
            raise GridError("nothing to back up (empty file set)")
        self._check_subdirs()
        now = int(time.time()) if now is None else now
        if not isinstance(now, int) or isinstance(now, bool) or \
                now < 0:
            raise GridError("backup timestamp out of range")
        # A future-dated manifest (clock jump / tamper) is not
        # refused here -- callers inject now for retention tests
        # -- but status/restore label and refuse it (audit R3).
        head = self._head()
        prev_version = head["version"] if head else 0
        prev = self._load_manifest(prev_version) if prev_version else None
        prev_chunks = {}
        if prev:
            for name, chunks in prev["files"].items():
                for c in chunks:
                    prev_chunks[(name, c["sha"])] = c["chunk"]
        manifest_files, new_chunks = {}, 0
        for name, data in sorted(files.items()):
            if not isinstance(name, str) or not name or \
                    name.startswith(("/", "\\")) or ".." in name.split("/") or \
                    "\\" in name or "\x00" in name:
                raise GridError("bad backup file name: %r" % (name,))
            if not isinstance(data, (bytes, bytearray)):
                raise GridError("backup values must be bytes")
            entries = []
            for off in range(0, max(len(data), 1), self.chunk_size):
                piece = bytes(data[off:off + self.chunk_size])
                sha = hashlib.sha256(piece).hexdigest()
                chunk_id = prev_chunks.get((name, sha))
                if chunk_id is not None:
                    cp = os.path.join(self.root, "chunks", chunk_id)
                    ok = False
                    if re.fullmatch(r"[0-9a-f]{64}", str(chunk_id)) and \
                            os.path.isfile(cp) and not os.path.islink(cp) \
                            and os.path.getsize(cp) <= \
                            self.chunk_size + 4096:
                        with open(cp, "rb") as _f:
                            raw = _f.read()
                        if hashlib.sha256(raw).hexdigest() == chunk_id:
                            try:
                                ok = hashlib.sha256(unseal(
                                    self.key, raw, b"ipin-grid-chunk",
                                    sha.encode())).hexdigest() == sha
                            except GridError:
                                ok = False
                    if not ok:
                        chunk_id = None  # corrupt reuse: rewrite
                if chunk_id is None:
                    blob = seal(self.key, piece, b"ipin-grid-chunk",
                                sha.encode())
                    chunk_id = hashlib.sha256(blob).hexdigest()
                    _write_private(os.path.join(
                        self.root, "chunks", chunk_id), blob)
                    new_chunks += 1
                entries.append({"sha": sha, "chunk": chunk_id,
                                "len": len(piece)})
            manifest_files[name] = entries
        version = prev_version + 1
        m = {"version": version, "created": now,
             "prev_hash": prev["_blob_hash"] if prev else "",
             "files": manifest_files}
        m["sig"] = self._sign(self._canon(m))
        blob = seal(self.key, json.dumps(m, sort_keys=True).encode(),
                    b"ipin-grid-manifest", str(version).encode())
        _write_private(self._manifest_path(version), blob)
        self._write_head(version, hashlib.sha256(blob).hexdigest(), now)
        self._prune(now=now)
        return version, new_chunks

    @_store_locked
    def _prune(self, now=None):
        # Rolling retention (default 10d, configurable per-device
        # policy): expired versions really go, including their
        # unreferenced chunks. The newest version is kept only
        # while inside the window; once expired it is deleted too
        # (status/restore must not claim it still exists).
        # Audit R3: a corrupt manifest must not dodge deletion
        # forever (fall back to file mtime), keep-versions excess
        # must not crash on a corrupt oldest manifest, orphan
        # chunks past retention are really deleted, and a corrupt
        # head left pointing at deleted versions is removed.
        self._check_subdirs()
        vs = self.versions()
        cutoff = None if now is None else \
            now - self.retention_days * 86400
        excess = []
        if cutoff is not None:
            for v in vs:
                try:
                    created = self._load_manifest(v)["created"]
                except GridError:
                    try:
                        # lstat: a symlinked manifest's own age
                        # decides, never its target's (audit R4:
                        # expired link residue dodged deletion).
                        created = int(os.lstat(
                            self._manifest_path(v)).st_mtime)
                    except OSError:
                        created = now  # unreadable: keep this round
                if created < cutoff:
                    excess.append(v)
        rest = [v for v in vs if v not in excess]
        if len(rest) > self.keep_versions:
            excess += rest[:-self.keep_versions]
        excess = sorted(set(excess))
        head = None
        try:
            head = self._head()
        except GridError:
            head = None
        for v in excess:
            try:
                m = self._load_manifest(v)
            except GridError:
                m = None  # corrupt: delete the file, no anchor
            if m is not None:
                anchor = {"version": v, "hash": m["_blob_hash"]}
                anchor["sig"] = self._sign(
                    b"ipin-grid-anchor\0" + json.dumps(
                        anchor, sort_keys=True,
                        separators=(",", ":")).encode())
                _write_private(os.path.join(self.root, "anchor.json"),
                               json.dumps(anchor).encode())
            mp = self._manifest_path(v)
            if os.path.islink(mp) or os.path.isfile(mp):
                os.remove(mp)  # link itself only, never target
            elif os.path.isdir(mp):
                # Directory squatting on an expired manifest name
                # (audit R4 A-N5): really delete it (rmtree does
                # not follow symlinks inside) so expire completes
                # and its chunks below are deleted too.
                shutil.rmtree(mp)
            elif os.path.lexists(mp):
                os.remove(mp)
        if excess or cutoff is not None:
            if not self.versions():
                for fn in ("head.json", "sync-state.json"):
                    fp = os.path.join(self.root, fn)
                    if os.path.islink(fp) or os.path.isfile(fp):
                        os.remove(fp)
                    elif os.path.isdir(fp):
                        shutil.rmtree(fp)
                    elif os.path.lexists(fp):
                        os.remove(fp)
            self._delete_unreferenced_chunks(cutoff=cutoff)

    @_store_locked
    def _delete_unreferenced_chunks(self, cutoff=None):
        """Delete chunk files no retained manifest references.
        With every retained manifest readable, all unreferenced
        chunks go. If a retained manifest is unreadable, only
        unreferenced chunks older than the retention cutoff go
        (audit R3: corrupt manifests previously kept every chunk
        on disk forever, breaking 10-day real deletion; fresh
        chunks are still kept fail-safe for a concurrent put)."""
        self._check_subdirs()
        referenced, unreadable = set(), False
        for v in self.versions():
            try:
                m = self._load_manifest(v)
            except GridError:
                unreadable = True
                continue
            for chunks in m["files"].values():
                for c in chunks:
                    referenced.add(c.get("chunk"))
        removed = 0
        d = os.path.join(self.root, "chunks")
        try:
            names = os.listdir(d)
        except OSError:
            raise GridError("backup chunks unreadable")
        for fn in names:
            if fn not in referenced and \
                    re.fullmatch(r"[0-9a-f]{64}", fn):
                fp = os.path.join(d, fn)
                if unreadable:
                    try:
                        age_ref = os.lstat(fp).st_mtime
                    except OSError:
                        continue
                    if cutoff is None or age_ref >= cutoff:
                        continue
                # Expired/unreferenced chunk entries really go,
                # whatever shape they squat in (audit R4): a
                # symlink is unlinked itself (target untouched),
                # a directory is removed as a tree.
                if os.path.islink(fp) or os.path.isfile(fp):
                    os.remove(fp); removed += 1
                elif os.path.isdir(fp):
                    shutil.rmtree(fp); removed += 1
                elif os.path.lexists(fp):
                    os.remove(fp); removed += 1
        return removed

    @_store_locked
    def expire(self, now=None):
        """Apply retention now (real deletion); returns versions left."""
        now = int(time.time()) if now is None else now
        self._prune(now=now)
        return self.versions()

    def _anchor(self):
        p = os.path.join(self.root, "anchor.json")
        if os.path.islink(p) or (os.path.lexists(p)
                                 and not os.path.isfile(p)):
            raise GridError("backup anchor corrupt")
        if not os.path.lexists(p):
            return None
        try:
            a = json.load(open(p, encoding="utf-8"))
        except Exception:
            raise GridError("backup anchor corrupt")
        if not isinstance(a, dict):
            raise GridError("backup anchor corrupt")
        if not isinstance(a.get("sig"), str) or \
                not isinstance(a.get("version"), int) or \
                isinstance(a.get("version"), bool) or \
                not isinstance(a.get("hash"), str):
            raise GridError("backup anchor corrupt")
        body = {k: v for k, v in a.items() if k != "sig"}
        expect = self._sign(b"ipin-grid-anchor\0" + json.dumps(
            body, sort_keys=True, separators=(",", ":")).encode())
        if not hmac.compare_digest(a.get("sig", ""), expect):
            raise GridError("backup anchor tampered")
        return a

    # -- read
    @_store_locked
    def restore(self, version=None, known_head_hash=None,
                min_version=0, now=None):
        """Restore one version (default head) to {name: bytes}.
        Verifies the chain from the oldest retained manifest up
        to the requested version. known_head_hash/min_version are
        the client's memory of the newest head: a backend that
        rolls back below them is refused."""
        head = self._head()
        if head is None:
            raise GridError("no backup yet")
        if head["version"] < min_version:
            raise GridError("backup rollback refused: head version "
                            "%d < known %d" % (head["version"], min_version))
        if known_head_hash and version is None and \
                not hmac.compare_digest(head["hash"], known_head_hash):
            raise GridError("backup head changed (rollback or tamper)")
        if self.versions() and max(self.versions()) > head["version"]:
            raise GridError("backup rollback refused: newer manifests "
                            "exist than signed head")
        version = head["version"] if version is None else version
        chain = [v for v in self.versions() if v <= version]
        if not chain or chain[-1] != version:
            raise GridError("backup version %d not retained" % version)
        anchor = self._anchor()
        prev_hash = None
        manifest = None
        for v in chain:
            manifest = self._load_manifest(v)
            if prev_hash is None and anchor and \
                    anchor["version"] == v - 1 and \
                    manifest["prev_hash"] != anchor["hash"]:
                raise GridError("backup chain anchor mismatch")
            if prev_hash is not None and \
                    manifest["prev_hash"] != prev_hash:
                raise GridError("backup chain broken at version %d" % v)
            prev_hash = manifest["_blob_hash"]
        if version == head["version"] and not hmac.compare_digest(
                str(head.get("hash", "")),
                manifest.get("_blob_hash", "")):
            raise GridError("backup head/manifest hash mismatch "
                            "(rollback or tamper)")
        now = int(time.time()) if now is None else now
        created = manifest.get("created", 0)
        if not isinstance(created, int) or created > now + 86400:
            raise GridError(
                "backup version %d is future-dated; not restorable "
                "(clock or tamper)" % version)
        if created < now - self.retention_days * 86400:
            raise GridError(
                "backup version %d expired (retention %d days); "
                "not restorable" % (version, self.retention_days))
        out = {}
        for name, chunks in manifest["files"].items():
            parts = []
            for c in chunks:
                if not re.fullmatch(r"[0-9a-f]{64}", str(c.get("chunk", ""))):
                    raise GridError("bad chunk id (traversal?)")
                p = os.path.join(self.root, "chunks", c["chunk"])
                if os.path.islink(os.path.join(self.root, "chunks")) \
                        or os.path.islink(p):
                    raise GridError("backup chunk path is a "
                                    "symlink; refusing")
                if not os.path.lexists(p):
                    raise GridError("backup chunk missing: %s" % name)
                if not os.path.isfile(p) or \
                        os.path.getsize(p) > self.chunk_size + 4096:
                    raise GridError("backup chunk corrupt: %s" % name)
                try:
                    with open(p, "rb") as f:
                        blob = f.read()
                except OSError:
                    raise GridError("backup chunk corrupt: %s" % name)
                piece = unseal(self.key, blob,
                               b"ipin-grid-chunk", c["sha"].encode())
                if hashlib.sha256(piece).hexdigest() != c["sha"] or \
                        len(piece) != c["len"]:
                    raise GridError("backup chunk corrupt: %s" % name)
                parts.append(piece)
            out[name] = b"".join(parts)
        return out

    # -- sync state (three states only: backed_up/pending/failed)
    @_store_locked
    def mark_pending(self, reason="changed"):
        _write_private(os.path.join(self.root, "sync-state.json"),
                       json.dumps({"state": "pending",
                                   "reason": reason}).encode())

    @_store_locked
    def sync_to(self, other_root):
        """Copy ciphertext to a second backend (own device / HQ).
        Returns state string; failure is reported, never faked."""
        try:
            if os.path.realpath(other_root) == os.path.realpath(self.root) or \
                    os.path.realpath(other_root).startswith(
                        os.path.realpath(self.root) + os.sep):
                raise GridError("sync destination inside source; refusing")
            self._check_subdirs()
            if os.path.islink(other_root):
                raise GridError("sync destination is a symlink; "
                                "refusing")
            # Audit R4: preflight EVERYTHING before touching the
            # destination. A failed sync (no head, corrupt chunk
            # or manifest, expired backup, symlinked destination
            # subdir) previously still copied into and deleted
            # stale files from the destination.
            head = self._head()
            if head is None:
                raise GridError("no backup version yet; "
                                "nothing to sync")
            self._anchor()
            for v in self.versions():
                self._load_manifest(v)
            for sub in ("chunks", "manifests"):
                for fn in os.listdir(os.path.join(self.root, sub)):
                    if sub == "chunks" and not re.fullmatch(
                            r"[0-9a-f]{64}", fn):
                        continue
                    if sub == "manifests" and not re.fullmatch(
                            r"\d{8}\.enc", fn):
                        continue
                    src = os.path.join(self.root, sub, fn)
                    if os.path.islink(src) or not os.path.isfile(src):
                        raise GridError("source %s entry is not a "
                                        "regular file: %s" % (sub, fn))
                    if sub == "chunks":
                        if os.path.getsize(src) > \
                                self.chunk_size + 4096:
                            raise GridError(
                                "source chunk corrupt: " + fn)
                        with open(src, "rb") as f:
                            if hashlib.sha256(f.read()).hexdigest() != fn:
                                raise GridError(
                                    "source chunk corrupt: " + fn)
            self.restore()  # source must actually restore first
            if os.path.isdir(other_root):
                for sub in ("chunks", "manifests"):
                    dst_sub = os.path.join(other_root, sub)
                    if os.path.islink(dst_sub) or \
                            (os.path.lexists(dst_sub)
                             and not os.path.isdir(dst_sub)):
                        raise GridError(
                            "sync destination %s is not a real "
                            "directory; refusing" % sub)
            elif os.path.lexists(other_root):
                raise GridError("sync destination is not a "
                                "directory; refusing")
            os.makedirs(other_root, exist_ok=True)
            if os.path.islink(other_root):
                raise GridError("sync destination is a symlink; "
                                "refusing")
            for sub in ("chunks", "manifests"):
                dst = self._ensure_subdir(other_root, sub)
                for fn in os.listdir(os.path.join(self.root, sub)):
                    if sub == "chunks" and not re.fullmatch(
                            r"[0-9a-f]{64}", fn):
                        continue
                    if sub == "manifests" and not re.fullmatch(
                            r"\d{8}\.enc", fn):
                        continue
                    src = os.path.join(self.root, sub, fn)
                    if os.path.islink(src) or not os.path.isfile(src):
                        raise GridError("source %s entry is not a "
                                        "regular file: %s" % (sub, fn))
                    with open(src, "rb") as f:
                        data = f.read()
                    if sub == "chunks" and hashlib.sha256(
                            data).hexdigest() != fn:
                        raise GridError("source chunk corrupt: " + fn)
                    _write_private(os.path.join(dst, fn), data)
            # delete stale destination files the source no longer
            # has (expired/pruned versions must not live on there)
            for sub in ("chunks", "manifests"):
                self._check_subdirs()
                src_names = set(os.listdir(os.path.join(self.root, sub)))
                dst = os.path.join(other_root, sub)
                if os.path.islink(dst):
                    raise GridError("sync destination %s is a "
                                    "symlink; refusing" % sub)
                for fn in os.listdir(dst):
                    if fn not in src_names and (
                            re.fullmatch(r"[0-9a-f]{64}", fn) or
                            re.fullmatch(r"\d{8}\.enc", fn)):
                        fp = os.path.join(dst, fn)
                        if os.path.islink(fp) or os.path.isfile(fp):
                            os.remove(fp)  # link itself only
                        elif os.path.isdir(fp):
                            shutil.rmtree(fp)
            if not os.path.lexists(os.path.join(self.root, "anchor.json")):
                stale = os.path.join(other_root, "anchor.json")
                if os.path.islink(stale) or os.path.isfile(stale):
                    os.remove(stale)  # link itself only
                elif os.path.isdir(stale):
                    shutil.rmtree(stale)
            if os.path.lexists(os.path.join(self.root, "anchor.json")):
                _write_private(
                    os.path.join(other_root, "anchor.json"),
                    open(os.path.join(self.root, "anchor.json"),
                         "rb").read())
            if head:
                _write_private(os.path.join(other_root, "head.json"),
                               json.dumps(head).encode())
                # Verify destination actually restores before claiming
                # backed_up: a corrupt copy must never report success.
                BackupStore(other_root, self._seed,
                            chunk_size=self.chunk_size).restore()
            _write_private(os.path.join(self.root, "sync-state.json"),
                           json.dumps({"state": "backed_up",
                                       "version": head["version"] if head else 0}).encode())
            return "backed_up"
        except (OSError, GridError) as e:
            try:
                _write_private(
                    os.path.join(self.root, "sync-state.json"),
                    json.dumps({"state": "failed",
                                "error": str(e)[:200]}).encode())
            except OSError:
                pass  # reporting failure must not crash the caller
            return "failed"

    @_store_locked
    def status(self, now=None):
        """Measured status: head/manifest/chunks are re-read now;
        a stale sync-state.json claiming backed_up is downgraded
        when the data is missing, corrupt or expired."""
        now = int(time.time()) if now is None else now
        p = os.path.join(self.root, "sync-state.json")
        state = "pending"
        saved_version = None
        if os.path.islink(p) or (os.path.lexists(p)
                                 and not os.path.isfile(p)):
            state = "failed"
        elif os.path.lexists(p):
            try:
                with open(p, encoding="utf-8") as f:
                    saved = json.load(f)
            except (OSError, ValueError):
                saved = {}
            if isinstance(saved, dict) and saved.get("state") in (
                    "backed_up", "pending", "failed"):
                state = saved["state"]
                if isinstance(saved.get("version"), int) and \
                        not isinstance(saved.get("version"), bool):
                    saved_version = saved["version"]
            else:
                state = "failed"
        measured = {"head_present": False, "manifest_ok": False,
                    "chunks_missing": 0, "chunks_present": 0,
                    "chunks_corrupt": 0}
        head = None
        try:
            head = self._head()
        except GridError:
            state = "failed"
        expires = None
        if head:
            measured["head_present"] = True
            try:
                m = self._load_manifest(head["version"])
                # Audit R4 A-N6: presence is not integrity. The
                # signed head must name THIS manifest blob, a
                # backed_up claim must name THIS head version,
                # and every chunk's bytes must hash to its id
                # (the id is the sealed blob's SHA-256), or the
                # state is failed -- never fake backed_up.
                if not hmac.compare_digest(
                        str(head.get("hash", "")),
                        m.get("_blob_hash", "")):
                    raise GridError("head/manifest hash mismatch")
                measured["manifest_ok"] = True
                expires = m.get("created", 0) + \
                    self.retention_days * 86400
                seen_chunks = set()
                for chunks in m["files"].values():
                    for c in chunks:
                        cid = str(c.get("chunk", ""))
                        if cid in seen_chunks:
                            continue
                        seen_chunks.add(cid)
                        cp = os.path.join(self.root, "chunks", cid)
                        if os.path.islink(cp) or \
                                not os.path.isfile(cp):
                            measured["chunks_missing"] += 1
                            continue
                        try:
                            if os.path.getsize(cp) > \
                                    self.chunk_size + 4096:
                                measured["chunks_corrupt"] += 1
                                continue
                            with open(cp, "rb") as f:
                                blob = f.read()
                        except OSError:
                            measured["chunks_corrupt"] += 1
                            continue
                        if hashlib.sha256(blob).hexdigest() != cid:
                            measured["chunks_corrupt"] += 1
                        else:
                            measured["chunks_present"] += 1
            except GridError:
                state = "failed"
            if measured["chunks_missing"] or \
                    measured["chunks_corrupt"]:
                state = "failed"
            if state == "backed_up" and \
                    saved_version != head["version"]:
                state = "failed"
                measured["sync_version_mismatch"] = True
        expired = bool(expires and now > expires)
        if head and measured["manifest_ok"] and expires and \
                expires - self.retention_days * 86400 > now + 86400:
            state = "failed"  # future-dated: not a live backup
            measured["future_dated"] = True
        elif expired:
            state = "expired"
        elif not head and state == "backed_up":
            state = "failed"
        try:
            retained = self.versions()
            self._check_subdirs()
        except GridError:
            retained = []
            if state != "expired":
                state = "failed"
            measured["subdir_symlink_or_missing"] = True
        return {"state": state,
                "version": head["version"] if head else 0,
                "versions_retained": retained,
                "retention_days": self.retention_days,
                "retention_policy": "per-device configurable, "
                                    "not a protocol limit",
                "expires_at": expires,
                "expired": expired,
                "measured": measured,
                "location": "this device only (same disk); "
                            "remote copy not connected"}

    # -- delayed deletion
    def request_delete(self, now=None, delay=7 * 86400):
        if not isinstance(delay, int) or isinstance(delay, bool) \
                or delay < 0:
            raise GridError("delete delay must be >= 0")
        now = int(time.time()) if now is None else now
        p = os.path.join(self.root, "delete-request.json")
        if os.path.lexists(p):
            # Repeated requests must not push the deadline back.
            try:
                with open(p, encoding="utf-8") as f:
                    old = json.load(f)
                if isinstance(old, dict) and \
                        isinstance(old.get("purge_after"), int) and \
                        not isinstance(old.get("purge_after"), bool):
                    return old
            except (OSError, ValueError, AttributeError):
                pass
            raise GridError("delete request corrupt; not resetting")
        rec = {"requested": now, "purge_after": now + delay}
        _write_private(p, json.dumps(rec).encode())
        return rec

    def cancel_delete(self):
        p = os.path.join(self.root, "delete-request.json")
        if os.path.islink(p) or os.path.isfile(p):
            os.remove(p)
            return True
        if os.path.isdir(p):
            shutil.rmtree(p)
            return True
        return False

    def purge_if_due(self, now=None):
        now = int(time.time()) if now is None else now
        p = os.path.join(self.root, "delete-request.json")
        if not os.path.exists(p):
            return False
        try:
            rec = json.load(open(p, encoding="utf-8"))
            purge_after = rec["purge_after"]
            if not isinstance(purge_after, int) or \
                    isinstance(purge_after, bool):
                raise GridError("delete request corrupt; not purging")
        except (OSError, ValueError, KeyError, TypeError,
                AttributeError):
            raise GridError("delete request corrupt; not purging")
        if now < purge_after:
            return False
        # A symlinked subdir is never rmtree'd through: refuse
        # and keep the request, rather than deleting outside
        # data or falsely reporting purged.
        self._check_subdirs()
        for sub in ("chunks", "manifests"):
            shutil.rmtree(os.path.join(self.root, sub),
                          ignore_errors=True)
            self._ensure_subdir(self.root, sub)
            # Never report purged while data remains (audit R4).
            if os.listdir(os.path.join(self.root, sub)):
                raise GridError("purge incomplete: %s not empty; "
                                "request kept" % sub)
        for fn in ("head.json", "anchor.json", "sync-state.json",
                   "delete-request.json"):
            fp = os.path.join(self.root, fn)
            if os.path.islink(fp) or os.path.isfile(fp):
                os.remove(fp)
            elif os.path.isdir(fp):
                shutil.rmtree(fp)
            elif os.path.lexists(fp):
                os.remove(fp)
            if os.path.lexists(fp):
                raise GridError("purge incomplete: %s remains" % fn)
        return True


# --------------------------------------------------------- remote login
class PakeNotConnected(GridError):
    """Raised by the network transport stub: PAKE/OPAQUE has no
    mature stdlib implementation; do not claim password secrecy
    from HQ until a real PAKE is wired in."""


def pake_login_transport(*args, **kwargs):
    raise PakeNotConnected(
        "PAKE transport to HQ not connected/not deployed; isolated "
        "unaudited equivalent in ipin_pake.py only (PARTIAL)")


class RemoteLogin:
    """Identity-roaming state machine.

    - Login by name XOR address, never both, name not glued to
      the password.
    - New device session starts read-only; full access needs an
      existing-device approval or the 24h delay to elapse.
    - Failures are rate-limited with lockout; sessions expire
      and can be revoked.
    The verifier hook checks the password locally against the
    stored envelope (first batch). A network deployment must
    replace it with PAKE; see pake_login_transport.
    """

    def __init__(self, max_failures=5, lockout=300, delay=86400,
                 session_ttl=7 * 86400, max_accounts=100000,
                 max_sessions_per_identity=32):
        # Audit R3: a negative delay silently bypassed the 24h
        # new-device wait; validate the state-machine parameters.
        # max_accounts / session caps are per-process memory
        # safety parameters (configurable; shard the registry),
        # never a protocol/network scale limit (audit R4 A-N8:
        # identifier/session tables were unbounded).
        for _v, _n, _lo in ((max_failures, "max_failures", 1),
                            (lockout, "lockout", 1),
                            (delay, "delay", 0),
                            (session_ttl, "session_ttl", 1),
                            (max_accounts, "max_accounts", 1),
                            (max_sessions_per_identity,
                             "max_sessions_per_identity", 1)):
            if not isinstance(_v, int) or isinstance(_v, bool) \
                    or _v < _lo:
                raise GridError("%s out of range" % _n)
        self._lock = threading.RLock()
        # session_ttl must exceed delay or the 24h path is dead.
        self.by_name = {}      # internal name -> envelope (not shown)
        self.by_address = {}   # long ID and short address -> envelope
        self.failures = {}     # identifier -> [count, locked_until]
        self.sessions = {}     # token -> session dict
        self.trusted_devices = {}  # fingerprint -> set(device_id)
        self._fps = set()     # registered fingerprints (O(1) cap)
        self.max_failures = max_failures
        self.lockout = lockout
        self.delay = delay
        self.session_ttl = session_ttl
        self.max_accounts = max_accounts
        self.max_sessions_per_identity = \
            max_sessions_per_identity

    def register(self, envelope, password=None):
        with self._lock:
            return self._register(envelope, password)

    def _register(self, envelope, password=None):
        if not envelope_shape_ok(envelope):
            raise GridError("malformed envelope; not registered")
        # R5 A-H3: registration used to trust any structurally
        # valid envelope. A stranger could register a forged
        # envelope carrying a victim's fingerprint (different
        # blob); the "password changed" path below then revoked
        # the victim's sessions, and by_name/by_address were
        # swapped to the attacker's claims. Proof of ownership is
        # now required: the caller must open THIS envelope with
        # its password. unwrap_seed checks the blob MAC/AAD
        # (name+address+short) and that fingerprint ==
        # identity_fingerprint(seed), so a forged fingerprint or a
        # transplanted envelope cannot pass. (In-process state
        # machine: a network deployment must present the same
        # proof through PAKE -- see pake_login_transport.)
        if not isinstance(password, str) or not password:
            raise GridError("registration requires proof of "
                            "ownership (the envelope password); "
                            "not registered")
        try:
            seed = unwrap_seed(envelope, password)
        except GridError:
            raise GridError("registration refused: password does "
                            "not open this envelope (ownership "
                            "not proven)")
        if not hmac.compare_digest(identity_fingerprint(seed),
                                   envelope.get("fingerprint", "")):
            raise GridError("registration refused: fingerprint "
                            "does not match the envelope seed")
        envelope = copy.deepcopy(envelope)  # caller mutation
        # after registration must not rewrite the stored envelope
        name = normalize_name(envelope["name"])
        addr = envelope.get("address", "")
        if name in self.by_name and \
                self.by_name[name].get("fingerprint") != envelope.get("fingerprint"):
            raise GridError("name already registered to another identity")
        short = envelope.get("short_address", "")
        short = normalize_short_address(short) if short else ""
        for key in (addr, short):
            if key:
                old = self.by_address.get(key)
                if old is not None and old.get("fingerprint") != \
                        envelope.get("fingerprint"):
                    raise GridError("address already registered to "
                                    "another identity")
        # Re-registering the same identity (password change) must
        # drop its stale identifiers: audit R3, an old short
        # address kept logging in with the old password.
        fp = envelope.get("fingerprint")
        if fp not in self._fps and \
                len(self._fps) >= self.max_accounts:
            raise GridError("registry full on this process; "
                            "shard the registry")
        old_env = next((v for v in self.by_name.values()
                        if v.get("fingerprint") == fp), None)
        if old_env is not None and \
                old_env.get("blob") != envelope.get("blob"):
            # Password changed: sessions minted under the old
            # password do not survive it.
            for s in self.sessions.values():
                if isinstance(s, dict) and \
                        s.get("fingerprint") == fp:
                    s["revoked"] = True
        self.by_name = {k: v for k, v in self.by_name.items()
                        if v.get("fingerprint") != fp}
        self.by_address = {k: v for k, v in self.by_address.items()
                           if v.get("fingerprint") != fp}
        self.by_name[name] = envelope
        self._fps.add(fp)
        for key in (addr, short):
            if key:
                self.by_address[key] = envelope
        return name

    def register_trusted_device(self, fingerprint, device_id):
        if not isinstance(fingerprint, str) or \
                not re.fullmatch(r"[0-9a-f]{64}", fingerprint) or \
                not isinstance(device_id, str) or \
                not (1 <= len(device_id) <= 128):
            raise GridError("bad trusted-device enrollment")
        """Enroll an existing device that may approve new ones.
        Caller must only call this after owner-confirmed enrollment
        (password/Hello/pairing/hardware key -- authenticator is
        host-chosen, Grid only records the assurance result).
        Unknown approvers are refused in approve()."""
        with self._lock:
            devices = self.trusted_devices.get(fingerprint)
            if devices is None:
                if len(self.trusted_devices) >= self.max_accounts:
                    raise GridError("registry full on this process")
                devices = self.trusted_devices[fingerprint] = set()
            if device_id not in devices and len(devices) >= 64:
                raise GridError("too many trusted devices for "
                                "this identity on this process")
            devices.add(device_id)

    def login(self, password, device_id, now=None, name=None,
              address=None):
        # Serialize verify+count (audit R3): parallel guesses all
        # passed the lock check before any failure was recorded.
        with self._lock:
            return self._login(password, device_id, now, name, address)

    def _login(self, password, device_id, now=None, name=None,
               address=None):
        if now is not None and (not isinstance(now, int)
                                or isinstance(now, bool)):
            raise GridError("invalid credentials")
        now = int(time.time()) if now is None else now
        if not isinstance(device_id, str) or \
                not (1 <= len(device_id) <= 128) or \
                not isinstance(password, str) or \
                len(password) > 1024:
            raise GridError("invalid credentials")
        if (name is not None and not isinstance(name, str)) or \
                (address is not None and
                 not isinstance(address, str)):
            raise GridError("invalid credentials")
        if bool(name) == bool(address):
            raise GridError("login by name OR address, exactly one")
        # Audit R4 A-N8: identifiers are bounded (name <=64 by
        # normalize, short address 11, long address 57) and a
        # malformed identifier is indistinguishable from an
        # unknown account -- no format/existence oracle, and no
        # unbounded string ever becomes a table key.
        if len(name or address or "") > 128:
            raise GridError("invalid credentials")
        self._purge_expired(now)
        env = None
        ident = ""
        try:
            if name:
                ident = normalize_name(name)
                env = self.by_name.get(ident)
            elif is_short_address(address):
                ident = normalize_short_address(address)
                env = self.by_address.get(ident)
            elif is_address(address):
                ident = address
                env = self.by_address.get(ident)
        except GridError:
            env = None
            ident = ""
        # Rate-limit per ACCOUNT, not per identifier spelling or
        # device_id (audit R3: name / short / long address were
        # three separate counters, tripling guesses before lock;
        # device_id is attacker-chosen and rotatable). Trade-off:
        # an attacker can lock the account for the lockout window;
        # that is preferable to unlimited online guessing.
        # Unknown/malformed identifiers key failures by hash:
        # bounded keys, and the raw sprayed string is not kept.
        fkey = env.get("fingerprint") if env is not None else \
            "unknown:" + hashlib.sha256(
                (name or address or "").encode(
                    "utf-8", "surrogatepass")).hexdigest()
        _f = self.failures.get(fkey, [0, 0, 0])
        count, locked_until = _f[0], _f[1]
        if now < locked_until:
            raise GridError("too many failures; try later")
        if env is None:
            # Dummy KDF so unknown-user timing ~= wrong-password.
            try:
                derive_key(password or "x", b"ipin-grid-dummy-salt")
            except GridError:
                pass
            self._fail(fkey, now)
            raise GridError("invalid credentials")
        try:
            seed = unwrap_seed(env, password)
        except GridError:
            self._fail(fkey, now)
            raise GridError("invalid credentials")
        self.failures.pop(fkey, None)
        self.failures.pop(ident, None)
        return self._mint_session(identity_fingerprint(seed),
                                  env["name"],
                                  env.get("address", ""),
                                  device_id, now)

    def _mint_session(self, fingerprint, name, address,
                      device_id, now):
        token = secrets.token_hex(32)
        session = {"token": token, "device_id": device_id,
                   "name": name, "address": address,
                   "fingerprint": fingerprint,
                   "level": "read_only", "created": now,
                   "full_after": now + self.delay,
                   "expires": now + self.session_ttl,
                   "approved_by": None, "revoked": False}
        # Bounded sessions per identity: oldest are revoked
        # first (per-process safety, not a protocol limit).
        mine = sorted(
            (s.get("created", 0), t)
            for t, s in self.sessions.items()
            if isinstance(s, dict)
            and s.get("fingerprint") == session["fingerprint"]
            and not s.get("revoked"))
        while len(mine) >= self.max_sessions_per_identity:
            _created, old_token = mine.pop(0)
            self.sessions.pop(old_token, None)
        self.sessions[token] = session
        return dict(session)  # copy: caller cannot tamper stored

    def mint_after_external_auth(self, fingerprint, device_id,
                                 now=None, name="", address=""):
        """Mint a read-only new-device session after an external
        authenticator (PAKE in ipin_pake.py, Hello, pairing...)
        has ALREADY verified the owner. This method performs no
        authentication itself; calling it without a completed
        verification would be an auth bypass. Approval/24h delay
        then apply exactly as for password login."""
        if now is not None and (not isinstance(now, int)
                                or isinstance(now, bool)):
            raise GridError("invalid credentials")
        now = int(time.time()) if now is None else now
        if not isinstance(fingerprint, str) or \
                not re.fullmatch(r"[0-9a-f]{64}", fingerprint) or \
                not isinstance(device_id, str) or \
                not (1 <= len(device_id) <= 128) or \
                not isinstance(name, str) or len(name) > 64 or \
                not isinstance(address, str) or len(address) > 128:
            raise GridError("invalid credentials")
        with self._lock:
            self._purge_expired(now)
            return self._mint_session(fingerprint, name, address,
                                      device_id, now)

    def attempt_gate(self, fkey, now=None):
        """Rate-limit gate for external authenticators where one
        protocol run equals one password guess (PAKE): refuse if
        the account is locked out, otherwise count this attempt
        up front (a run that never completes still consumed a
        guess). Clear with clear_failures() on success."""
        if now is not None and (not isinstance(now, int)
                                or isinstance(now, bool)):
            raise GridError("invalid credentials")
        now = int(time.time()) if now is None else now
        if not isinstance(fkey, str) or not (1 <= len(fkey) <= 128):
            raise GridError("invalid credentials")
        with self._lock:
            self._purge_expired(now)
            row = self.failures.get(fkey, [0, 0, 0])
            if now < row[1]:
                raise GridError("too many failures; try later")
            self._fail(fkey, now)

    def clear_failures(self, fkey):
        with self._lock:
            if isinstance(fkey, str):
                self.failures.pop(fkey, None)

    def _fail(self, ident, now):
        if len(self.failures) >= 10000 and ident not in self.failures:
            # Identifier-spray (R5 H9): NEVER evict a live failure
            # row to make room. The old eviction dropped every
            # unlocked row, so spraying 10000 unknown identifiers
            # reset a victim's pre-lockout count (guess 4, spray,
            # guess 4... never locks). Only truly stale rows
            # (lock passed AND idle a full day, same rule as
            # _purge_expired) may go; if the table is still full
            # of live rows, fail closed for NEW identifiers
            # instead of forgetting anyone's count. Trade-off:
            # a sprayer can delay first-failure logins for new
            # identifiers until rows go stale -- but they could
            # already lock any known account directly, and no
            # guess is ever un-counted.
            self.failures = {
                k: v for k, v in self.failures.items()
                if isinstance(v, list) and len(v) > 2
                and not (v[1] <= now and now - v[2] > 86400)}
            if len(self.failures) >= 10000:
                raise GridError("too many failures; try later")
        count = self.failures.get(ident, [0, 0, 0])[0]
        count += 1
        locked = now + min(self.lockout *
                           (2 ** min(count - self.max_failures, 12)),
                           max(self.lockout, 3600)) \
            if count >= self.max_failures else 0
        self.failures[ident] = [count, locked, now]

    def _purge_expired(self, now):
        """Drop expired/revoked sessions and stale failure rows
        so neither table grows without bound (audit R2). A
        failure row is stale only once its lockout has passed
        AND it has been idle a full day, so escalation memory
        is not reset by a short wait."""
        dead = [t for t, s in self.sessions.items()
                if not isinstance(s, dict) or s.get("revoked")
                or not isinstance(s.get("expires"), int)
                or now >= s["expires"]]
        for t in dead:
            self.sessions.pop(t, None)
        stale = [k for k, v in self.failures.items()
                 if not (isinstance(v, list) and len(v) >= 2)
                 or (v[1] <= now and len(v) > 2
                     and now - v[2] > 86400)]
        for k in stale:
            self.failures.pop(k, None)
        return len(dead)

    def approve(self, token, approver_device_id, now=None):
        with self._lock:
            return self._approve(token, approver_device_id, now)

    def _approve(self, token, approver_device_id, now=None):
        if not isinstance(approver_device_id, str) or \
                not (1 <= len(approver_device_id) <= 128):
            raise GridError("approver is not a registered trusted "
                            "device for this identity")
        s = self._session(token, now)
        if approver_device_id == s["device_id"]:
            raise GridError("a device cannot approve itself")
        if approver_device_id not in self.trusted_devices.get(
                s["fingerprint"], set()):
            raise GridError("approver is not a registered trusted "
                            "device for this identity")
        if s["level"] != "read_only":
            raise GridError("session not awaiting approval")
        s["level"] = "full"
        s["approved_by"] = approver_device_id
        return dict(s)

    def refresh(self, token, now=None):
        with self._lock:
            return self._refresh(token, now)

    def _refresh(self, token, now=None):
        """Apply the 24h delay: read-only becomes full once the
        delay elapsed without cancellation/revocation."""
        if now is not None and (not isinstance(now, int)
                                or isinstance(now, bool)):
            raise GridError("session revoked or unknown")
        now = int(time.time()) if now is None else now
        s = self._session(token, now)
        if s["level"] == "read_only" and now >= s["full_after"]:
            s["level"] = "full"
            s["approved_by"] = "delay"
        return dict(s)

    def revoke(self, token, now=None):
        """Revoke one session. Malformed tokens (unhashable,
        wrong type/length) return False, never crash (audit
        R2). Expired sessions are purged on the way through."""
        if now is not None and (not isinstance(now, int)
                                or isinstance(now, bool)):
            now = None
        now = int(time.time()) if now is None else now
        if not isinstance(token, str) or \
                not re.fullmatch(r"[0-9a-f]{64}", token):
            self._purge_expired(now)
            return False
        s = self.sessions.get(token)
        live = isinstance(s, dict) and s.get("token") == token \
            and not s.get("revoked") \
            and isinstance(s.get("expires"), int) \
            and now < s["expires"]
        self._purge_expired(now)
        if not live:
            return False
        s["revoked"] = True
        return True

    def _session(self, token, now=None):
        if now is not None and (not isinstance(now, int)
                                or isinstance(now, bool)):
            raise GridError("session revoked or unknown")
        now = int(time.time()) if now is None else now
        s = self.sessions.get(token) if isinstance(token, str) else None
        if not isinstance(s, dict) or s.get("revoked") is not False or \
                s.get("level") not in ("read_only", "full") or \
                not re.fullmatch(r"[0-9a-f]{64}",
                                 str(s.get("fingerprint", ""))) or \
                not isinstance(s.get("expires"), int) or \
                not isinstance(s.get("full_after"), int) or \
                s.get("token") != token:
            raise GridError("session revoked or unknown")
        if now >= s["expires"]:
            raise GridError("session expired")
        return s


# ---------------------------------------------------------- force uninstall
class ForceWipe:
    """Local-only wipe state machine, isolated-directory safe.

    Owner-confirmed wipe is immediate. An unauthenticated wipe
    request only schedules: it notifies (callback) and waits out
    the delay, during which the owner can cancel. The backup
    directory is never touched; overlapping local/backup paths
    are refused outright.
    """

    def __init__(self, local_dir, backup_dir, state_dir,
                 delay=86400, notify=None):
        if not isinstance(delay, int) or isinstance(delay, bool) \
                or delay < 0:
            raise GridError("wipe delay must be >= 0")
        # Audit R3: realpath() hid a symlinked local dir and the
        # wipe erased the link TARGET. Refuse linked dirs outright.
        for _d in (local_dir, backup_dir, state_dir):
            if os.path.islink(_d):
                raise GridError("wipe dirs must not be symlinks")
        self.local = os.path.realpath(local_dir)
        self.backup = os.path.realpath(backup_dir)
        self.state = os.path.realpath(state_dir)
        self.delay = delay
        self.notify = notify or (lambda event: None)
        dirs = (self.local, self.backup, self.state)
        for a in dirs:
            for b in dirs:
                if a is not b and (a == b or a.startswith(b + os.sep)):
                    raise GridError(
                        "local/backup/state dirs must not overlap")
        home = os.path.realpath(os.path.expanduser("~"))
        if self.local in (os.path.realpath(os.sep), home) or \
                len([x for x in self.local.split(os.sep) if x]) < 2:
            raise GridError("local dir too broad to wipe")
        os.makedirs(self.state, exist_ok=True)

    def _pending_path(self):
        return os.path.join(self.state, "wipe-pending.json")

    last_residuals = None

    def owner_wipe(self, owner_confirmed):
        # Boundary: the boolean is NOT authentication. The caller
        # (tool/host shell) must first verify the owner via its
        # chosen authenticator (password/Hello/PIN/hardware key);
        # Grid only executes the wipe state machine.
        if owner_confirmed is not True:
            raise GridError("owner confirmation required for immediate wipe")
        residuals = self._erase_local()
        self.notify("owner_wipe_done" if not residuals
                    else "owner_wipe_incomplete")
        return {"wiped": not residuals, "scope": "local_only",
                "residuals": residuals}

    def request_wipe(self, now=None):
        now = int(time.time()) if now is None else now
        p = self._pending_path()
        if os.path.exists(p):
            # Repeated requests must NOT push the deadline back.
            try:
                old = json.load(open(p, encoding="utf-8"))
                if isinstance(old.get("wipe_after"), int) and \
                        not isinstance(old.get("wipe_after"), bool):
                    return old
            except (OSError, ValueError, AttributeError):
                raise GridError("wipe request corrupt; not resetting")
        rec = {"requested": now, "wipe_after": now + self.delay}
        _write_private(self._pending_path(), json.dumps(rec).encode())
        self.notify("wipe_requested")
        return rec

    def cancel_wipe(self):
        p = self._pending_path()
        if os.path.exists(p):
            os.remove(p)
            self.notify("wipe_cancelled")
            return True
        return False

    def execute_if_due(self, now=None):
        now = int(time.time()) if now is None else now
        p = self._pending_path()
        if not os.path.exists(p):
            return False
        try:
            rec = json.load(open(p, encoding="utf-8"))
            wipe_after = rec["wipe_after"]
            if not isinstance(wipe_after, int) or \
                    isinstance(wipe_after, bool):
                raise GridError("wipe request corrupt; not wiping")
        except (OSError, ValueError, KeyError, TypeError,
                AttributeError):
            raise GridError("wipe request corrupt; not wiping")
        if now < wipe_after:
            return False
        residuals = self._erase_local()
        if residuals:
            self.notify("delayed_wipe_incomplete")
            return False  # pending kept; not reported as wiped
        os.remove(p)
        self.notify("delayed_wipe_done")
        return True

    def _erase_local(self):
        # Crypto-shredding first (destroy key material), then files.
        for fn in ("seed", "seed.dpapi", "grid-envelope.json",
                   "store.enc", "data-key"):
            p = os.path.join(self.local, fn)
            if os.path.isfile(p) and not os.path.islink(p):
                with open(p, "r+b") as f:
                    f.write(os.urandom(os.path.getsize(p)))
                    f.flush()
                    os.fsync(f.fileno())
        residuals = []
        if os.path.islink(self.local):
            os.remove(self.local)  # link itself only, never target
        elif os.path.isdir(self.local):
            def _onerr(fn, path, exc):
                residuals.append(os.path.relpath(path, self.local))
            shutil.rmtree(self.local, onerror=_onerr)
        os.makedirs(self.local, exist_ok=True)
        # Anything still present (unknown files, failed removals,
        # symlink targets are NOT followed/erased) is reported.
        for dirpath, dirnames, filenames in os.walk(self.local):
            for fn in filenames + dirnames:
                residuals.append(os.path.relpath(
                    os.path.join(dirpath, fn), self.local))
        self.last_residuals = sorted(set(residuals))
        return self.last_residuals
