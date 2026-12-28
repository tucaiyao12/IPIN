#!/usr/bin/env python3
"""IPIN by Tu Caiyao Ciallo~(∠・ω< )

HQ short-address registry for IPIN Grid (2026-12-27, PARTIAL).

Ordinary users remember only a short IPIN address
(XXXXX-XXXXX-C: 10 Crockford-base32 data chars = 50 bits + 1
check char) plus their optional password. This module is the
registry service logic (local/HQ interface): allocation,
lookup, revocation, binding verification, optional JSON-file
persistence. It is NOT deployed to HQ and no network transport
is connected yet (PARTIAL); until then a locally generated
candidate must be labelled unregistered, never passed off as
a registered address.

Anti-squatting / anti-impersonation design:
- Short addresses are RANDOMLY allocated by the registry.
  The API has no "desired address" input; passing one is
  refused, so vanity squatting is impossible by construction.
- Allocation requires a fresh registry challenge signed by
  the long-ID (Ed25519) key: nobody can register a short
  address bound to someone else's long ID, and a captured
  signature cannot be replayed (challenge is one-time and
  expires).
- One active short address per long ID (re-allocation returns
  the existing binding), so one identity cannot hoard the
  namespace. The 50-bit space itself is not a scale limit:
  record count is unbounded here; shard/federate registries
  to scale (per-process safety caps apply only to transient
  challenge/lookup tables).
- The binding record carries the owner's allocation proof
  and the registry's Ed25519 signature over
  short+long+nonce+time. Verifiers MUST pin the expected HQ
  registry ID: a binding signed by some other "registry" is
  only self-consistent, not trustworthy, and verify_binding
  with a pinned ID rejects it.
- Revoked short addresses are tombstoned and never reissued,
  so a revoked address cannot be recycled to impersonate its
  former owner.
- Lookup is rate-limited per caller so the registry cannot
  be used as a fast enumeration oracle (50-bit space + check
  char already make guessing a specific address infeasible;
  login itself is PAKE + rate-limited, see ipin_pake.py).

Persistence: optional single JSON file, written atomically
with 0600 via the grid helper; loading re-verifies every
binding and fails closed on corruption or duplicates.
Multi-process/HQ deployment needs a real database with atomic
compare-and-insert; the in-process lock here only serializes
one process (PARTIAL).
"""
import json
import os
import secrets
import sys
import threading
import time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_grid as G
from ipin_pake import _load_identity_cls, canonical_long_id

GridError = G.GridError
VERSION = "grid-registry-0.1-partial"
_CHALLENGE_TTL = 300
_MAX_CHALLENGES = 4096


def allocate_msg(long_id, nonce):
    return ("IPIN-SHORT-ALLOCATE-1\n%s\n%s"
            % (long_id, nonce)).encode()


def revoke_msg(short_canonical, long_id):
    return ("IPIN-SHORT-REVOKE-1\n%s\n%s"
            % (short_canonical, long_id)).encode()


def binding_msg(binding):
    body = {k: v for k, v in binding.items()
            if k != "registry_sig"}
    return b"IPIN-SHORT-BINDING-1\n" + json.dumps(
        body, sort_keys=True, separators=(",", ":")).encode()


def _canonical_long_id(long_id):
    # Includes prime-order subgroup check: small-order keys
    # (ipin1aaa... zero key) are refused, their verify
    # equations are forgeable.
    return canonical_long_id(long_id)


def verify_binding(binding, expected_registry_id=None):
    """True only if: short format+check char valid, long ID
    canonical, owner proof signs the allocation challenge for
    that long ID, registry signature covers the whole binding,
    and (when pinned) the registry ID is the expected HQ one.
    Never raises on malformed input."""
    try:
        if not isinstance(binding, dict) or \
                binding.get("kind") != "ipin-short-binding" or \
                type(binding.get("v")) is not int or \
                binding.get("v") != 1:
            return False
        short = G.normalize_short_address(binding["short_address"])
        if binding["short_address"] != G.format_short_address(short):
            return False
        long_id = binding["long_id"]
        registry_id = binding["registry_id"]
        if not _canonical_long_id(long_id) or \
                not _canonical_long_id(registry_id):
            return False
        if expected_registry_id is not None and \
                registry_id != expected_registry_id:
            return False
        if not isinstance(binding.get("created"), int) or \
                isinstance(binding.get("created"), bool) or \
                not isinstance(binding.get("nonce"), str) or \
                not (16 <= len(binding["nonce"]) <= 128):
            return False
        Identity = _load_identity_cls()
        owner_pub = Identity.pub_from_id(long_id)
        owner_sig = bytes.fromhex(binding["owner_proof"])
        if not Identity.verify(
                owner_pub,
                allocate_msg(long_id, binding["nonce"]), owner_sig):
            return False
        registry_pub = Identity.pub_from_id(registry_id)
        registry_sig = bytes.fromhex(binding["registry_sig"])
        return Identity.verify(registry_pub, binding_msg(binding),
                               registry_sig)
    except Exception:
        return False


class ShortAddressRegistry:
    def __init__(self, registry_seed, path=None,
                 lookup_max=60, lookup_window=60):
        Identity = _load_identity_cls()
        if not isinstance(registry_seed, (bytes, bytearray)) or \
                len(registry_seed) != 32:
            raise GridError("registry seed must be 32 bytes")
        self._identity = Identity.from_seed(bytes(registry_seed))
        self.registry_id = self._identity.id
        self.path = path
        self.lookup_max = lookup_max
        self.lookup_window = lookup_window
        self._lock = threading.RLock()
        self.bindings = {}    # short canonical -> binding
        self._by_long = {}    # long_id -> short canonical
        self.tombstones = set()
        self._challenges = {}  # nonce -> (long_id, expires)
        self._lookups = {}     # caller -> [window_start, count]
        if path and os.path.lexists(path):
            self._load()

    # -- persistence
    def _load(self):
        if os.path.islink(self.path) or \
                not os.path.isfile(self.path):
            raise GridError("registry file corrupt; refusing")
        try:
            with open(self.path, encoding="utf-8") as f:
                data = json.load(f)
            bindings = data["bindings"]
            tombstones = data["tombstones"]
            if not isinstance(bindings, list) or \
                    not isinstance(tombstones, list):
                raise GridError("registry file corrupt; refusing")
        except GridError:
            raise
        except Exception:
            raise GridError("registry file corrupt; refusing")
        for binding in bindings:
            if not verify_binding(binding, self.registry_id):
                raise GridError(
                    "registry binding fails verification; refusing")
            short = G.normalize_short_address(
                binding["short_address"])
            if short in self.bindings or \
                    binding["long_id"] in self._by_long or \
                    short in tombstones:
                raise GridError(
                    "registry duplicate binding; refusing")
            self.bindings[short] = binding
            self._by_long[binding["long_id"]] = short
        for short in tombstones:
            self.tombstones.add(G.normalize_short_address(short))

    def _save(self):
        if not self.path:
            return
        data = {"v": 1, "registry_id": self.registry_id,
                "bindings": [self.bindings[k]
                             for k in sorted(self.bindings)],
                "tombstones": sorted(self.tombstones)}
        G._write_private(self.path,
                         json.dumps(data, sort_keys=True).encode())

    # -- allocation
    def challenge(self, long_id, now=None):
        now = int(time.time()) if now is None else now
        with self._lock:
            if not _canonical_long_id(long_id):
                raise GridError("bad long ID")
            self._challenges = {
                n: v for n, v in self._challenges.items()
                if now < v[1]}
            if len(self._challenges) >= _MAX_CHALLENGES:
                raise GridError("too many pending challenges")
            nonce = secrets.token_hex(16)
            self._challenges[nonce] = (long_id, now + _CHALLENGE_TTL)
            return {"nonce": nonce, "long_id": long_id,
                    "expires": now + _CHALLENGE_TTL,
                    "registry_id": self.registry_id}

    def allocate(self, long_id, nonce, owner_sig_hex, now=None,
                 desired=None):
        """Random allocation only. Returns the signed binding.
        Re-allocation by the same long ID returns its existing
        binding (one active short per identity)."""
        now = int(time.time()) if now is None else now
        with self._lock:
            if desired is not None:
                raise GridError(
                    "short addresses are randomly allocated; "
                    "choosing one is not supported")
            if not _canonical_long_id(long_id) or \
                    not isinstance(nonce, str):
                raise GridError("bad allocation request")
            pending = self._challenges.pop(nonce, None)
            if pending is None or pending[0] != long_id or \
                    now >= pending[1]:
                raise GridError("challenge expired or unknown")
            Identity = _load_identity_cls()
            try:
                owner_sig = bytes.fromhex(owner_sig_hex)
            except (ValueError, TypeError):
                raise GridError("bad owner proof")
            if not Identity.verify(
                    Identity.pub_from_id(long_id),
                    allocate_msg(long_id, nonce), owner_sig):
                raise GridError(
                    "allocation not signed by long-ID owner")
            existing = self._by_long.get(long_id)
            if existing is not None:
                return dict(self.bindings[existing])
            for _ in range(100):
                candidate = G.new_short_address()
                short = G.normalize_short_address(candidate)
                if short not in self.bindings and \
                        short not in self.tombstones:
                    break
            else:
                raise GridError("could not allocate a free "
                                "short address; retry")
            binding = {
                "v": 1, "kind": "ipin-short-binding",
                "short_address": G.format_short_address(short),
                "long_id": long_id,
                "registry_id": self.registry_id,
                "nonce": nonce,
                "owner_proof": owner_sig.hex(),
                "created": now,
            }
            binding["registry_sig"] = self._identity.sign(
                binding_msg(binding)).hex()
            self.bindings[short] = binding
            self._by_long[long_id] = short
            try:
                self._save()
            except Exception:
                # R5: a failed persist must not report success
                # (a restart would drop an allocation that was
                # reported as done).
                self.bindings.pop(short, None)
                self._by_long.pop(long_id, None)
                raise
            return dict(binding)

    def binding_for(self, short_address):
        """HQ-side binding check for sibling services (offsite
        backend, PAKE server) sharing this registry object.
        Not rate-limited: it is an internal authorization check,
        not a public lookup oracle. Returns the binding dict or
        None (unknown/revoked)."""
        with self._lock:
            short = G.normalize_short_address(short_address)
            binding = self.bindings.get(short)
            return dict(binding) if binding is not None else None

    # -- lookup / revoke
    def lookup(self, short_address, caller="anon", now=None):
        now = int(time.time()) if now is None else now
        with self._lock:
            if not isinstance(caller, str) or \
                    not (1 <= len(caller) <= 128):
                raise GridError("bad caller")
            row = self._lookups.get(caller)
            if row is None or now - row[0] >= self.lookup_window:
                if len(self._lookups) >= 10000:
                    self._lookups = {
                        k: v for k, v in self._lookups.items()
                        if now - v[0] < self.lookup_window}
                row = self._lookups[caller] = [now, 0]
            row[1] += 1
            if row[1] > self.lookup_max:
                raise GridError("lookup rate limit; try later")
            short = G.normalize_short_address(short_address)
            binding = self.bindings.get(short)
            return dict(binding) if binding is not None else None

    def revoke(self, short_address, owner_sig_hex, now=None):
        with self._lock:
            short = G.normalize_short_address(short_address)
            binding = self.bindings.get(short)
            if binding is None:
                return False
            Identity = _load_identity_cls()
            try:
                sig = bytes.fromhex(owner_sig_hex)
            except (ValueError, TypeError):
                raise GridError("bad owner proof")
            if not Identity.verify(
                    Identity.pub_from_id(binding["long_id"]),
                    revoke_msg(short, binding["long_id"]), sig):
                raise GridError(
                    "revoke not signed by long-ID owner")
            del self.bindings[short]
            self._by_long.pop(binding["long_id"], None)
            self.tombstones.add(short)  # never reissued
            try:
                self._save()
            except Exception:
                # R5: a revoke whose tombstone was not persisted
                # would come back alive after a restart. Roll the
                # in-memory revoke back and report the failure.
                self.bindings[short] = binding
                self._by_long[binding["long_id"]] = short
                self.tombstones.discard(short)
                raise
            return True

    def status(self):
        with self._lock:
            return {"registry_id": self.registry_id,
                    "bindings": len(self.bindings),
                    "tombstones": len(self.tombstones),
                    "deployed": False,
                    "note": "isolated registry logic; HQ transport "
                            "not connected (PARTIAL)"}
