#!/usr/bin/env python3
"""IPIN by Tu Caiyao Ciallo~(∠・ω< )

Offsite encrypted-backup backend + short-address recovery
(2026-12-27, PARTIAL). Grid shell code only; the frozen IPIN
frame protocol is untouched, and password recovery stays an
OPTIONAL Grid reference (default flow is zero-password).

What this connects (isolated-verified, NOT deployed):
- A ciphertext-only offsite backend interface. Two reference
  backends implement it: FileOffsiteBackend (an HQ file store or
  another device's mounted directory -- the backend only ever
  holds the sealed envelope, sealed manifests and ciphertext
  chunks, never the seed, password or plaintext) and
  MemoryOffsiteBackend (proves the interface is not file-coupled;
  a network HQ service would implement the same four hooks).
- Upload: envelope + versioned BackupStore bundle + a
  seed-HMAC-signed record binding short address, fingerprint,
  envelope epoch, head version/hash and per-version expiry.
  The backend refuses a different identity for the same short
  address, a lower version, a forked head and a lower envelope
  epoch (honest-backend monotonicity). Upload reads the bundle
  back and compares bytes before claiming backed_up.
- Recovery: short address + password only. The envelope is
  unsealed locally, the signed record is verified, the bundle
  file set must match the record exactly, and BackupStore
  restore verifies manifest MACs, the hash chain, chunk hashes
  and the 10-day expiry. Version selection is supported;
  wrong-password attempts are rate-limited by the backend
  (persisted lockout).
- 10-day rolling retention, really deleted: backend expire()
  deletes expired version manifests and their unreferenced
  chunks without needing the seed (per-version chunk lists are
  in the signed record; chunk ids are ciphertext hashes the
  backend already sees as file names). When the head version
  expires the whole bundle, envelope included, is deleted.
  Recovery also refuses expired versions even if no sweep ran.

Honesty labels / residuals (PARTIAL, do not overclaim):
- No production HQ service is deployed and no network transport
  exists yet: FileOffsiteBackend is a local/mounted directory,
  single-process (thread lock only). Short-address global
  registration: a backend constructed with
  registry=<ShortAddressRegistry> (or a pinned registry_id)
  refuses uploads unless the owner-signed record carries a
  registry binding for short->long_id, closing first-come
  squatting of someone else's short address (R5). A backend
  constructed WITHOUT a registry keeps first-come behaviour
  and must be labelled as such; HQ deployment must pass the
  registry (transport/deployment still PARTIAL).
- PAKE/OPAQUE is still not connected. Whoever holds a copy of
  the bundle can guess the password offline against scrypt;
  the backend lockout only slows guesses through an honest
  backend. Password strength is enforced at setup (ipin_grid).
- Rollback: tampering is always refused (MACs/signatures), and
  rollback below a caller-known head hash / minimum version /
  envelope epoch is refused. But a malicious backend that
  replays an entire older, internally consistent bundle to a
  client with NO remembered anchor (fresh device after wipe)
  cannot be detected without an external anchor (another
  device, transparency log). That paired-rollback case is a
  documented residual, tested as such, not claimed solved.
- The backend learns metadata: short address, fingerprint,
  version count, sizes, timestamps, expiry. It learns no
  plaintext, seed or password.
- Sealing/KDF limits are inherited from ipin_grid (stdlib
  scrypt, HMAC-CTR+encrypt-then-MAC, not an audited AEAD;
  manifest/record "signatures" are seed-derived HMACs).
"""
import copy
import hashlib
import hmac
import json
import os
import re
import shutil
import sys
import threading
import time

import ipin_grid as G

GridError = G.GridError
RETENTION_DAYS = G.BACKUP_RETENTION_DAYS  # 10, per-device policy
MAX_FAILURES = 5
LOCKOUT_SEC = 300
_BUNDLE_FILES = ("envelope.json", "record.json",
                 "backup/head.json", "backup/anchor.json")
_MANIFEST_RE = re.compile(r"backup/manifests/(\d{8})\.enc\Z")
_CHUNK_RE = re.compile(r"backup/chunks/([0-9a-f]{64})\Z")


def _canon(obj):
    return json.dumps(obj, sort_keys=True,
                      separators=(",", ":")).encode()


def _record_key(seed):
    return hmac.new(seed, b"ipin-offsite-record-key",
                    hashlib.sha256).digest()


def _sign_record(seed, record):
    # owner_sig (R5 A-H1) is not part of the seed-HMAC body: it is
    # added after this MAC and excluded on both sides.
    body = {k: v for k, v in record.items()
            if k not in ("sig", "owner_sig")}
    return hmac.new(_record_key(seed),
                    b"ipin-offsite-record\0" + _canon(body),
                    hashlib.sha256).hexdigest()


def _envelope_hash(envelope):
    return hashlib.sha256(_canon(envelope)).hexdigest()


# ------------------------------------------- ownership proof (R5 A-H1)
# The record's "sig" is a seed-derived HMAC: recoverers can check
# it (they unsealed the seed), but a backend cannot. So the backend
# had no proof at all that a put came from the identity that owns
# the short address / the envelope: anyone could overwrite a
# victim's backup or register a short address with a forged
# envelope. The record now also carries long_id (the Ed25519 wire
# identity, which the envelope's "address" binds under the
# password AAD) and owner_sig = Ed25519 signature over the whole
# record (minus sig/owner_sig). The backend checks the signature
# with the public key of long_id: only a holder of the seed whose
# Ed25519 identity equals envelope.address can produce it.
def _load_identity_cls():
    """Ed25519 identity class from the gateway module (same repo)."""
    try:
        import ipin_gateway
        return ipin_gateway.Identity
    except ImportError:
        gw = os.path.join(os.path.dirname(
            os.path.abspath(__file__)), "..", "gateway")
        sys.path.insert(0, os.path.normpath(gw))
        import ipin_gateway
        return ipin_gateway.Identity


def put_proof_msg(record):
    """Canonical bytes the owner Ed25519 key signs for one put."""
    body = {k: v for k, v in record.items()
            if k not in ("sig", "owner_sig")}
    return b"IPIN-OFFSITE-PUT-1\n" + _canon(body)


def _long_id_of(seed):
    return _load_identity_cls().from_seed(seed).id


def _canonical_identity(long_id):
    """True only for a canonical ipin1 long id (prime-order
    subgroup, not a small-order/zero key)."""
    try:
        from ipin_pake import canonical_long_id
    except Exception:  # pragma: no cover - pake unavailable
        canonical_long_id = None
    Identity = _load_identity_cls()
    pub = Identity.pub_from_id(long_id) if isinstance(long_id, str) else None
    if pub is None or Identity._id_encode(pub) != long_id:
        return False
    if canonical_long_id is not None:
        try:
            return canonical_long_id(long_id)
        except Exception:
            return False
    return True


def verify_put_proof(envelope, record, short):
    """Backend-side ownership check for a bundle. Returns long_id
    or raises GridError. Verifies: long id canonical, envelope
    address == long id, short address / fingerprint / envelope
    hash agree, and owner_sig is a valid Ed25519 signature by that
    long id over the whole record (so version/head/expiry are all
    bound)."""
    if not isinstance(envelope, dict) or not isinstance(record, dict):
        raise GridError("offsite put refused: envelope/record malformed")
    long_id = record.get("long_id")
    if not isinstance(long_id, str) or not G.is_address(long_id) \
            or not _canonical_identity(long_id):
        raise GridError(
            "offsite put refused: ownership proof required "
            "(canonical long identity id missing/invalid)")
    if envelope.get("address") != long_id:
        raise GridError(
            "offsite put refused: proven identity is not the "
            "envelope's address")
    if G.normalize_short_address(envelope.get("short_address", "")) \
            != short \
            or G.normalize_short_address(
                record.get("short_address", "")) != short:
        raise GridError(
            "offsite put refused: envelope/record short address "
            "mismatch")
    if record.get("fingerprint") != envelope.get("fingerprint"):
        raise GridError(
            "offsite put refused: record fingerprint is not the "
            "envelope's")
    if _envelope_hash(envelope) != record.get("envelope_hash"):
        raise GridError("offsite put refused: envelope hash mismatch")
    sig_hex = record.get("owner_sig")
    if not isinstance(sig_hex, str) or not re.fullmatch(
            r"[0-9a-f]{128}", sig_hex):
        raise GridError("offsite put refused: owner signature missing")
    Identity = _load_identity_cls()
    pub = Identity.pub_from_id(long_id)
    if not Identity.verify(pub, put_proof_msg(record),
                           bytes.fromhex(sig_hex)):
        raise GridError(
            "offsite put refused: owner signature invalid (proof "
            "does not come from this identity)")
    return long_id


def _write_private(path, data):
    """Atomic 0600 write; never follow a symlink at the target."""
    if os.path.islink(path):
        raise GridError("refusing to write through symlink: %s" % path)
    d = os.path.dirname(path)
    os.makedirs(d, exist_ok=True)
    if os.path.islink(d):
        raise GridError("refusing symlinked directory: %s" % d)
    tmp = path + ".tmp-%d" % os.getpid()
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.remove(tmp)
        except OSError:
            pass
        raise


# ------------------------------------------------------------ backends
class OffsiteBackend:
    """Ciphertext bundle store keyed by short address.

    Storage hooks (_load/_save/_delete/_list_shorts) are the only
    backend-specific part; monotonicity, expiry and attempt
    lockout semantics live here so every backend behaves alike.
    A bundle is {relative_path: bytes} with the whitelist shape
    envelope.json / record.json / backup/{head,anchor}.json /
    backup/manifests/NNNNNNNN.enc / backup/chunks/<sha256>.
    meta is the backend-visible copy of the signed record fields
    (no sig); attempts is the lockout state. Neither contains
    plaintext, seed or password.
    """

    def __init__(self, max_failures=MAX_FAILURES,
                 lockout_sec=LOCKOUT_SEC, registry=None,
                 registry_id=None):
        # registry: shared ShortAddressRegistry (binding_for
        # check, catches revocation). registry_id: pinned HQ
        # registry ID (binding in record verified against it;
        # revocation not visible in this mode). Neither:
        # legacy first-come, labelled PARTIAL.
        self.registry = registry
        self.registry_id = registry_id or \
            getattr(registry, "registry_id", None)
        for v, n in ((max_failures, "max_failures"),
                     (lockout_sec, "lockout_sec")):
            if not isinstance(v, int) or isinstance(v, bool) or v < 1:
                raise GridError("%s out of range" % n)
        self.max_failures = max_failures
        self.lockout_sec = lockout_sec
        self._lock = threading.RLock()

    # storage hooks -------------------------------------------------
    def _load(self, short_raw):
        raise NotImplementedError

    def _save(self, short_raw, bundle, meta, attempts):
        raise NotImplementedError

    def _delete(self, short_raw):
        raise NotImplementedError

    def _list_shorts(self):
        raise NotImplementedError

    # validation ----------------------------------------------------
    @staticmethod
    def _check_bundle(bundle, meta):
        if not isinstance(bundle, dict) or not isinstance(meta, dict):
            raise GridError("offsite bundle/meta malformed")
        for rel, data in bundle.items():
            if not isinstance(data, (bytes, bytearray)):
                raise GridError("offsite bundle values must be bytes")
            if rel in _BUNDLE_FILES or _MANIFEST_RE.match(rel) \
                    or _CHUNK_RE.match(rel):
                continue
            raise GridError("offsite bundle path not allowed: %r" % rel)
        for rel in ("envelope.json", "record.json", "backup/head.json"):
            if rel not in bundle:
                raise GridError("offsite bundle missing %s" % rel)
        for k in ("short_address", "fingerprint", "long_id", "env_epoch",
                  "version", "head_hash", "expires_at",
                  "retention_days", "envelope_hash", "versions"):
            if k not in meta:
                raise GridError("offsite meta missing %s" % k)
        if not isinstance(meta["versions"], list) or not meta["versions"]:
            raise GridError("offsite meta versions malformed")
        seen = set()
        for v in meta["versions"]:
            if not isinstance(v, dict) or \
                    not isinstance(v.get("version"), int) or \
                    isinstance(v.get("version"), bool) or \
                    not isinstance(v.get("expires_at"), int) or \
                    not isinstance(v.get("chunks"), list) or \
                    any(not re.fullmatch(r"[0-9a-f]{64}", str(c))
                        for c in v["chunks"]):
                raise GridError("offsite meta version entry malformed")
            if v["version"] in seen:
                raise GridError("offsite meta duplicate version")
            seen.add(v["version"])
        if meta["version"] not in seen:
            raise GridError("offsite meta head version not in versions")

    # public API ----------------------------------------------------
    def put(self, short_address, bundle, meta):
        """Store a bundle, enforcing honest-backend monotonicity:
        same short address = same identity, version/epoch never
        go backwards, same version must name the same head."""
        short = G.normalize_short_address(short_address)
        bundle = {k: bytes(v) for k, v in bundle.items()}
        meta = copy.deepcopy(meta)
        self._check_bundle(bundle, meta)
        if G.normalize_short_address(meta["short_address"]) != short:
            raise GridError("offsite meta short address mismatch")
        # R5 A-H1: an ownership proof is REQUIRED before anything
        # is stored. Parse the carried envelope/record, verify the
        # record's Ed25519 owner signature against the identity id
        # the envelope binds, and require meta to be exactly the
        # record's signed head fields (meta drives the monotonicity
        # checks below, so it must not differ from what was signed).
        try:
            envelope = json.loads(bundle["envelope.json"].decode("utf-8"))
            record = json.loads(bundle["record.json"].decode("utf-8"))
        except (KeyError, ValueError, UnicodeDecodeError):
            raise GridError("offsite put refused: envelope/record "
                            "unreadable")
        long_id = verify_put_proof(envelope, record, short)
        if self.registry is not None or self.registry_id is not None:
            import ipin_registry as _reg
            binding = record.get("binding")
            if not _reg.verify_binding(binding, self.registry_id) \
                    or G.normalize_short_address(
                        binding["short_address"]) != short \
                    or binding.get("long_id") != long_id:
                raise GridError(
                    "offsite put refused: short address is not "
                    "registry-bound to the proven long ID")
            if self.registry is not None:
                bound = self.registry.binding_for(short)
                if bound is None or bound.get("long_id") != long_id:
                    raise GridError(
                        "offsite put refused: short address "
                        "binding unknown/revoked in registry")
        for k in ("short_address", "fingerprint", "long_id", "env_epoch",
                  "version", "head_hash", "expires_at",
                  "retention_days", "envelope_hash", "versions",
                  "binding"):
            if meta.get(k) != record.get(k):
                raise GridError(
                    "offsite put refused: meta does not match the "
                    "signed record on %s" % k)
        with self._lock:
            old = self._load(short)
            attempts = {"failures": 0, "locked_until": 0}
            if old is not None:
                _ob, om, attempts = old
                # R5 A-H1: the short address is bound to the proven
                # long identity id on first put; a different proven
                # identity can never take it over (a legacy record
                # without long_id upgrades only when its fingerprint
                # already matches, which is the same identity rule).
                if om.get("long_id") not in (None, long_id):
                    raise GridError(
                        "short address already registered to another "
                        "identity on this backend; refusing")
                if om.get("fingerprint") != meta["fingerprint"]:
                    raise GridError(
                        "short address already registered to another "
                        "identity on this backend; refusing")
                if meta["env_epoch"] < om.get("env_epoch", 0):
                    raise GridError(
                        "envelope epoch rollback refused (%d < %d)"
                        % (meta["env_epoch"], om.get("env_epoch", 0)))
                if meta["version"] < om.get("version", 0):
                    raise GridError(
                        "backup version rollback refused (%d < %d)"
                        % (meta["version"], om.get("version", 0)))
                if meta["version"] == om.get("version") and \
                        meta["head_hash"] != om.get("head_hash"):
                    raise GridError(
                        "same backup version, different head "
                        "(fork); refusing")
                if meta["env_epoch"] == om.get("env_epoch") and \
                        meta["envelope_hash"] != om.get("envelope_hash"):
                    raise GridError(
                        "same envelope epoch, different envelope "
                        "(fork/rollback); refusing")
            self._save(short, bundle, meta, attempts)
            return copy.deepcopy(meta)

    def get(self, short_address):
        short = G.normalize_short_address(short_address)
        with self._lock:
            got = self._load(short)
            if got is None:
                return None
            bundle, meta, _attempts = got
            return ({k: bytes(v) for k, v in bundle.items()},
                    copy.deepcopy(meta))

    def status(self, short_address, now=None):
        now = int(time.time()) if now is None else now
        got = self.get(short_address)
        if got is None:
            return {"present": False,
                    "retention_days": RETENTION_DAYS,
                    "note": "no offsite backup for this short "
                            "address (never uploaded, or expired "
                            "and really deleted)"}
        _bundle, meta = got
        return {"present": True,
                "short_address": meta["short_address"],
                "version": meta["version"],
                "versions": [v["version"] for v in meta["versions"]],
                "expires_at": meta["expires_at"],
                "expired": now > meta["expires_at"],
                "retention_days": meta["retention_days"],
                "retention_note": "backup kept %d days rolling, "
                                  "then really deleted"
                                  % meta["retention_days"]}

    def expire(self, now=None):
        """Really delete expired data. Head expired -> whole
        bundle (envelope included) deleted. Otherwise expired
        older versions' manifests and unreferenced chunks go.
        Needs no seed. Returns a measured report."""
        now = int(time.time()) if now is None else now
        report = {"deleted_shorts": [], "pruned_versions": {}}
        with self._lock:
            for short in self._list_shorts():
                try:
                    got = self._load(short)
                except Exception:
                    # One corrupt bundle must not stop the sweep
                    # (expired data elsewhere still really goes);
                    # it is reported, never silently kept as ok.
                    report.setdefault("corrupt_shorts", []).append(
                        G.format_short_address(short))
                    continue
                if got is None:
                    continue
                bundle, meta, attempts = got
                if not isinstance(meta, dict) or \
                        not isinstance(meta.get("expires_at"), int) or \
                        not isinstance(meta.get("versions"), list):
                    report.setdefault("corrupt_shorts", []).append(
                        G.format_short_address(short))
                    continue
                if now > meta["expires_at"]:
                    self._delete(short)
                    report["deleted_shorts"].append(
                        G.format_short_address(short))
                    continue
                keep = [v for v in meta["versions"]
                        if now <= v["expires_at"]]
                gone = [v for v in meta["versions"]
                        if now > v["expires_at"]]
                if not gone:
                    continue
                if not keep:  # head alive but all versions expired
                    self._delete(short)  # inconsistent meta: fail safe
                    report["deleted_shorts"].append(
                        G.format_short_address(short))
                    continue
                referenced = set()
                for v in keep:
                    referenced.update(v["chunks"])
                for v in gone:
                    bundle.pop("backup/manifests/%08d.enc"
                               % v["version"], None)
                for rel in list(bundle):
                    m = _CHUNK_RE.match(rel)
                    if m and m.group(1) not in referenced:
                        del bundle[rel]
                meta = dict(meta, versions=keep)
                self._save(short, bundle, meta, attempts)
                report["pruned_versions"][
                    G.format_short_address(short)] = \
                    [v["version"] for v in gone]
        return report

    # attempt lockout (honest-backend rate limit) -------------------
    def locked_remaining(self, short_address, now=None):
        now = int(time.time()) if now is None else now
        short = G.normalize_short_address(short_address)
        with self._lock:
            got = self._load(short)
            if got is None:
                return 0
            return max(0, got[2].get("locked_until", 0) - now)

    def note_failure(self, short_address, now=None):
        now = int(time.time()) if now is None else now
        short = G.normalize_short_address(short_address)
        with self._lock:
            got = self._load(short)
            if got is None:
                return  # unknown short: store nothing (anti-fill)
            bundle, meta, attempts = got
            attempts = dict(attempts)
            attempts["failures"] = attempts.get("failures", 0) + 1
            if attempts["failures"] >= self.max_failures:
                attempts["locked_until"] = now + self.lockout_sec
            self._save(short, bundle, meta, attempts)

    def note_success(self, short_address):
        short = G.normalize_short_address(short_address)
        with self._lock:
            got = self._load(short)
            if got is None:
                return
            bundle, meta, _a = got
            self._save(short, bundle, meta,
                       {"failures": 0, "locked_until": 0})


class MemoryOffsiteBackend(OffsiteBackend):
    """In-process reference backend (another device / service
    abstraction proof). Not durable; label says so."""

    durable = False

    def __init__(self, **kw):
        super().__init__(**kw)
        self._store = {}

    def _load(self, short_raw):
        got = self._store.get(short_raw)
        return copy.deepcopy(got) if got is not None else None

    def _save(self, short_raw, bundle, meta, attempts):
        self._store[short_raw] = copy.deepcopy((bundle, meta, attempts))

    def _delete(self, short_raw):
        self._store.pop(short_raw, None)

    def _list_shorts(self):
        return sorted(self._store)


class FileOffsiteBackend(OffsiteBackend):
    """HQ file backend / another device's directory.

    Layout: <root>/<SHORT>/meta.json, attempts.json,
    bundle/{envelope,record}.json, bundle/backup/...
    Single-process (thread lock); a multi-process HQ service
    must add its own locking -- not deployed, PARTIAL.
    Symlinks are refused at every level so a planted link can
    never redirect reads/writes/deletes outside the root.
    """

    durable = True

    def __init__(self, root, **kw):
        super().__init__(**kw)
        if os.path.islink(root):
            raise GridError("offsite root is a symlink; refusing")
        os.makedirs(root, exist_ok=True)
        if os.path.islink(root) or not os.path.isdir(root):
            raise GridError("offsite root is not a real directory")
        self.root = os.path.abspath(root)

    def _dir(self, short_raw):
        return os.path.join(self.root, short_raw)

    def _check_dir(self, path):
        if os.path.islink(path):
            raise GridError("offsite path is a symlink; refusing: %s"
                            % path)
        if os.path.lexists(path) and not os.path.isdir(path):
            raise GridError("offsite path is not a directory: %s" % path)

    def _load(self, short_raw):
        d = self._dir(short_raw)
        if not os.path.lexists(d):
            return None
        self._check_dir(d)
        meta_p = os.path.join(d, "meta.json")
        if os.path.islink(meta_p) or not os.path.isfile(meta_p):
            raise GridError("offsite meta missing/corrupt for %s"
                            % G.format_short_address(short_raw))
        try:
            with open(meta_p, "rb") as f:
                meta = json.loads(f.read().decode())
        except (OSError, ValueError, UnicodeDecodeError):
            raise GridError("offsite meta corrupt for %s"
                            % G.format_short_address(short_raw))
        if not isinstance(meta, dict):
            raise GridError("offsite meta corrupt for %s"
                            % G.format_short_address(short_raw))
        attempts = {"failures": 0, "locked_until": 0}
        att_p = os.path.join(d, "attempts.json")
        if os.path.isfile(att_p) and not os.path.islink(att_p):
            try:
                with open(att_p, "rb") as f:
                    saved = json.loads(f.read().decode())
                if isinstance(saved, dict):
                    attempts = {
                        "failures": int(saved.get("failures", 0)),
                        "locked_until": int(saved.get("locked_until", 0))}
            except (ValueError, TypeError):
                pass  # corrupt attempts never unlock by crashing
        bundle = {}
        base = os.path.join(d, "bundle")
        self._check_dir(base)
        for dirpath, dirnames, filenames in os.walk(base):
            for dn in dirnames:
                if os.path.islink(os.path.join(dirpath, dn)):
                    raise GridError("offsite bundle dir is a symlink; "
                                    "refusing")
            for fn in filenames:
                fp = os.path.join(dirpath, fn)
                if os.path.islink(fp) or not os.path.isfile(fp):
                    raise GridError("offsite bundle entry is not a "
                                    "regular file; refusing")
                rel = os.path.relpath(fp, base).replace(os.sep, "/")
                with open(fp, "rb") as f:
                    bundle[rel] = f.read()
        return bundle, meta, attempts

    def _save(self, short_raw, bundle, meta, attempts):
        d = self._dir(short_raw)
        self._check_dir(d)
        os.makedirs(d, exist_ok=True)
        self._check_dir(d)
        base = os.path.join(d, "bundle")
        self._check_dir(base)
        # write bundle files, then remove stale ones, meta last
        # (meta present + bundle complete = committed state)
        for rel, data in sorted(bundle.items()):
            _write_private(os.path.join(base, *rel.split("/")), data)
        if os.path.isdir(base):
            for dirpath, _dn, filenames in os.walk(base):
                for fn in filenames:
                    fp = os.path.join(dirpath, fn)
                    rel = os.path.relpath(fp, base).replace(os.sep, "/")
                    if rel not in bundle and not os.path.islink(fp):
                        os.remove(fp)
        _write_private(os.path.join(d, "attempts.json"),
                       _canon(attempts))
        _write_private(os.path.join(d, "meta.json"), _canon(meta))

    def _delete(self, short_raw):
        d = self._dir(short_raw)
        if not os.path.lexists(d):
            return
        self._check_dir(d)
        shutil.rmtree(d)
        if os.path.lexists(d):
            raise GridError("offsite delete incomplete for %s"
                            % G.format_short_address(short_raw))

    def _list_shorts(self):
        out = []
        for fn in sorted(os.listdir(self.root)):
            if os.path.isdir(os.path.join(self.root, fn)) and \
                    not os.path.islink(os.path.join(self.root, fn)):
                try:
                    out.append(G.normalize_short_address(fn))
                except GridError:
                    continue
        return out


# ------------------------------------------------------------ client
def _collect_bundle(envelope, record, backup_store):
    bundle = {"envelope.json": _canon(envelope),
              "record.json": _canon(record)}
    root = backup_store.root
    for rel in ("head.json", "anchor.json"):
        p = os.path.join(root, rel)
        if os.path.isfile(p) and not os.path.islink(p):
            with open(p, "rb") as f:
                bundle["backup/" + rel] = f.read()
    if "backup/head.json" not in bundle:
        raise GridError("no backup head; nothing to upload")
    for v in backup_store.versions():
        p = os.path.join(root, "manifests", "%08d.enc" % v)
        if os.path.islink(p) or not os.path.isfile(p):
            raise GridError("backup manifest %d missing/symlink" % v)
        with open(p, "rb") as f:
            bundle["backup/manifests/%08d.enc" % v] = f.read()
    chunks_dir = os.path.join(root, "chunks")
    for fn in sorted(os.listdir(chunks_dir)):
        if not re.fullmatch(r"[0-9a-f]{64}", fn):
            continue
        p = os.path.join(chunks_dir, fn)
        if os.path.islink(p) or not os.path.isfile(p):
            raise GridError("backup chunk is not a regular file")
        with open(p, "rb") as f:
            data = f.read()
        if hashlib.sha256(data).hexdigest() != fn:
            raise GridError("backup chunk corrupt (hash != id)")
        bundle["backup/chunks/" + fn] = data
    return bundle


def upload_backup(backend, short_address, envelope, backup_store,
                  seed, env_epoch=1, now=None, binding=None):
    """Upload envelope + ciphertext backup bundle offsite.

    Verifies locally first (envelope bound to this seed/short,
    backup actually restores), then read-back compares the
    stored bundle byte for byte before claiming backed_up."""
    now = int(time.time()) if now is None else now
    if not isinstance(env_epoch, int) or isinstance(env_epoch, bool) \
            or env_epoch < 1:
        raise GridError("env_epoch must be a positive int")
    short = G.normalize_short_address(short_address)
    if not G.envelope_shape_ok(envelope):
        raise GridError("malformed envelope; not uploading")
    if G.normalize_short_address(envelope.get("short_address", "")) \
            != short:
        raise GridError("envelope is not for this short address")
    if envelope.get("fingerprint") != G.identity_fingerprint(seed):
        raise GridError("envelope does not belong to this seed")
    # R5 A-H1: the record must carry the owner's Ed25519 identity
    # (long id) and signature so the backend can verify ownership
    # without the seed. The envelope's address must BE that id
    # (the id is inside the password AAD, so it cannot be swapped).
    owner_identity = _load_identity_cls().from_seed(seed)
    long_id = owner_identity.id
    if binding is not None:
        import ipin_registry as _reg
        if not _reg.verify_binding(binding) or \
                G.normalize_short_address(
                    binding["short_address"]) != short or \
                binding.get("long_id") != long_id:
            raise GridError(
                "short-address binding does not verify for "
                "this seed/short; not uploading")
    if envelope.get("address", "") != long_id:
        raise GridError(
            "envelope address is not this seed's identity long id; "
            "offsite upload needs a bound long id for the ownership "
            "proof")
    backup_store.restore(now=now)  # source must really restore
    head = backup_store._head()
    if head is None:
        raise GridError("no backup version yet; nothing to upload")
    versions = []
    for v in backup_store.versions():
        m = backup_store._load_manifest(v)
        chunks = sorted({c["chunk"] for cs in m["files"].values()
                         for c in cs})
        versions.append({
            "version": v, "created": m["created"],
            "expires_at": m["created"]
            + backup_store.retention_days * 86400,
            "chunks": chunks})
    head_meta = [v for v in versions if v["version"] == head["version"]]
    if not head_meta:
        raise GridError("backup head version not retained")
    record = {
        "short_address": G.format_short_address(short),
        "fingerprint": envelope["fingerprint"],
        "long_id": long_id,
        "env_epoch": env_epoch,
        "version": head["version"],
        "head_hash": head["hash"],
        "expires_at": head_meta[0]["expires_at"],
        "retention_days": backup_store.retention_days,
        "envelope_hash": _envelope_hash(envelope),
        "versions": versions,
        "uploaded_at": now,
    }
    if binding is not None:
        # Inside both signatures (seed HMAC + owner Ed25519):
        # the backend registry check reads it from the record.
        record["binding"] = binding
    record["sig"] = _sign_record(seed, record)
    # R5 A-H1: publicly verifiable ownership proof over the whole
    # record (backend checks it with long_id's public key).
    record["owner_sig"] = owner_identity.sign(
        put_proof_msg(record)).hex()
    bundle = _collect_bundle(envelope, record, backup_store)
    meta = {k: record[k] for k in record
            if k not in ("sig", "owner_sig")}
    backend.put(short, bundle, meta)
    back = backend.get(short)
    if back is None or back[0] != bundle or \
            back[1].get("head_hash") != head["hash"]:
        raise GridError("offsite read-back mismatch; "
                        "not claiming backed_up")
    return {"state": "backed_up_offsite",
            "short_address": record["short_address"],
            "version": head["version"],
            "versions": [v["version"] for v in versions],
            "expires_at": record["expires_at"],
            "retention_days": record["retention_days"],
            "retention_note": "backup kept %d days rolling, then "
                              "really deleted; recover with short "
                              "address + password before expiry"
                              % record["retention_days"],
            "head_hash": head["hash"], "env_epoch": env_epoch}


def _fetch_verified(backend, short, password, now,
                    known_head_hash="", min_version=0,
                    known_env_epoch=0, expected_registry_id=None):
    """Fetch + unseal + verify record/meta/bundle shape.
    Returns (seed, envelope, record, bundle). Rate-limited."""
    locked = backend.locked_remaining(short, now=now)
    if locked > 0:
        raise GridError("too many wrong passwords; locked for "
                        "%d more seconds" % locked)
    got = backend.get(short)
    if got is None:
        raise GridError(
            "no offsite backup for this short address (never "
            "uploaded, expired after %d days and really deleted, "
            "or wrong address)" % RETENTION_DAYS)
    bundle, meta = got
    try:
        envelope = json.loads(bundle["envelope.json"].decode())
        record = json.loads(bundle["record.json"].decode())
    except (KeyError, ValueError, UnicodeDecodeError):
        raise GridError("offsite bundle corrupt (envelope/record)")
    if not isinstance(record, dict) or \
            not G.envelope_shape_ok(envelope):
        raise GridError("offsite bundle corrupt (envelope/record)")
    # meta (backend copy) must agree with the signed record on
    # every head field; meta versions may only be a pruned subset
    for k in ("short_address", "fingerprint", "long_id", "env_epoch",
              "version", "head_hash", "expires_at",
              "retention_days", "envelope_hash", "binding"):
        if meta.get(k) != record.get(k):
            raise GridError("offsite meta/record mismatch on %s "
                            "(tamper?)" % k)
    if G.normalize_short_address(record.get("short_address", "")) \
            != short:
        raise GridError("offsite record is for another short address")
    if expected_registry_id is not None:
        import ipin_registry as _reg
        binding = record.get("binding")
        if not _reg.verify_binding(binding,
                                   expected_registry_id) or \
                G.normalize_short_address(
                    binding["short_address"]) != short or \
                binding.get("long_id") != record.get("long_id"):
            raise GridError(
                "offsite record binding does not verify "
                "against the pinned registry (squat/tamper?)")
    if _envelope_hash(envelope) != record.get("envelope_hash"):
        raise GridError("offsite envelope hash mismatch (tamper?)")
    rec_versions = {v["version"]: v for v in record.get("versions", [])
                    if isinstance(v, dict)}
    meta_versions = [v["version"] for v in meta.get("versions", [])]
    if not meta_versions or \
            any(v not in rec_versions for v in meta_versions) or \
            any(rec_versions[v] != mv for v, mv in
                zip(meta_versions, meta["versions"])):
        raise GridError("offsite version list mismatch (tamper?)")
    if record["env_epoch"] < known_env_epoch:
        raise GridError("envelope epoch rollback refused (%d < "
                        "known %d)" % (record["env_epoch"],
                                       known_env_epoch))
    if record["version"] < min_version:
        raise GridError("backup rollback refused: head version "
                        "%d < known %d"
                        % (record["version"], min_version))
    if known_head_hash and not hmac.compare_digest(
            str(record["head_hash"]), known_head_hash):
        raise GridError("backup head changed (rollback or tamper)")
    # bundle file set must match meta exactly (extra/missing
    # manifests or chunks = tamper/rollback attempt)
    expect = {"envelope.json", "record.json", "backup/head.json"}
    referenced = set()
    for v in meta["versions"]:
        expect.add("backup/manifests/%08d.enc" % v["version"])
        referenced.update(v["chunks"])
    expect.update("backup/chunks/" + c for c in referenced)
    actual = set(bundle) - {"backup/anchor.json"}
    if actual != expect:
        raise GridError("offsite bundle file set mismatch "
                        "(tamper/rollback?): extra=%s missing=%s"
                        % (sorted(actual - expect),
                           sorted(expect - actual)))
    try:
        seed = G.recover_seed(envelope, short, password)
    except GridError:
        backend.note_failure(short, now=now)
        raise GridError("recovery refused: wrong short address "
                        "or password")
    if G.identity_fingerprint(seed) != record.get("fingerprint"):
        raise GridError("recovered seed does not match record "
                        "fingerprint (tamper?)")
    if not hmac.compare_digest(str(record.get("sig", "")),
                               _sign_record(seed, record)):
        raise GridError("offsite record signature mismatch "
                        "(tampered)")
    if "owner_sig" in record:
        # R5 A-H1: when the publicly verifiable owner proof is
        # present it must check out too (same rule the backend
        # applied at put time).
        verify_put_proof(envelope, record, short)
    backend.note_success(short)
    return seed, envelope, record, bundle, meta


def list_versions(backend, short_address, password, now=None,
                  expected_registry_id=None):
    """Versions available for recovery (password-gated, so the
    list is not public metadata for anyone who knows the short
    address). Expired versions are swept first."""
    now = int(time.time()) if now is None else now
    short = G.normalize_short_address(short_address)
    backend.expire(now=now)
    _seed, _env, record, _bundle, meta = _fetch_verified(
        backend, short, password, now,
        expected_registry_id=expected_registry_id)
    return {"short_address": record["short_address"],
            "head_version": record["version"],
            "retention_days": record["retention_days"],
            "versions": [{"version": v["version"],
                          "created": v["created"],
                          "expires_at": v["expires_at"],
                          "expired": now > v["expires_at"]}
                         for v in meta["versions"]]}


def recover_backup(backend, short_address, password, dest_root,
                   version=None, now=None, known_head_hash="",
                   min_version=0, known_env_epoch=0,
                   expected_registry_id=None):
    """Short address + password -> seed + restored files.

    dest_root receives the materialized ciphertext backup store
    (must not exist yet, or be an empty real directory); on any
    failure a dest we created is removed again. The returned
    seed is sensitive: callers must never log or display it.
    known_head_hash/min_version/known_env_epoch are the client's
    remembered anchor (e.g. from another device); without any
    anchor a paired rollback by a malicious backend is
    undetectable -- see module docstring (PARTIAL residual)."""
    now = int(time.time()) if now is None else now
    short = G.normalize_short_address(short_address)
    swept = backend.expire(now=now)
    seed, envelope, record, bundle, meta = _fetch_verified(
        backend, short, password, now,
        known_head_hash=known_head_hash, min_version=min_version,
        known_env_epoch=known_env_epoch,
        expected_registry_id=expected_registry_id)
    available = [v["version"] for v in meta["versions"]]
    selected = record["version"] if version is None else version
    if selected not in available:
        raise GridError("backup version %r not retained (available "
                        "%s; expired versions are really deleted)"
                        % (version, available))
    sel_meta = [v for v in meta["versions"]
                if v["version"] == selected][0]
    if now > sel_meta["expires_at"]:
        raise GridError("backup version %d expired (retention %d "
                        "days); not restorable"
                        % (selected, record["retention_days"]))
    if os.path.islink(dest_root):
        raise GridError("recovery destination is a symlink; refusing")
    created_dest = False
    if os.path.lexists(dest_root):
        if not os.path.isdir(dest_root) or os.listdir(dest_root):
            raise GridError("recovery destination exists and is "
                            "not empty; refusing to overwrite")
    else:
        os.makedirs(dest_root)
        created_dest = True
    try:
        for rel, data in sorted(bundle.items()):
            if rel.startswith("backup/"):
                _write_private(
                    os.path.join(dest_root, *rel.split("/")[1:]), data)
        store = G.BackupStore(dest_root, seed,
                              retention_days=record["retention_days"])
        head = store._head()
        if head is None or head["version"] != record["version"] or \
                not hmac.compare_digest(head["hash"],
                                        record["head_hash"]):
            raise GridError("materialized backup head does not "
                            "match signed record (rollback/tamper)")
        files = store.restore(
            version=None if selected == record["version"] else selected,
            known_head_hash=record["head_hash"]
            if selected == record["version"] else None,
            min_version=record["version"], now=now)
    except BaseException:
        if created_dest:
            shutil.rmtree(dest_root, ignore_errors=True)
        raise
    return {"recovered": True,
            "short_address": record["short_address"],
            "fingerprint": record["fingerprint"],
            "seed": seed,  # sensitive: never log/display
            "envelope": envelope,
            "files": files,
            "version": selected,
            "head_version": record["version"],
            "versions_available": available,
            "expires_at": sel_meta["expires_at"],
            "retention_days": record["retention_days"],
            "dest_root": dest_root,
            "swept": swept,
            "note": "recovered from offsite ciphertext with short "
                    "address + password; backup kept %d days "
                    "rolling then really deleted"
                    % record["retention_days"]}
