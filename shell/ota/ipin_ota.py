#!/usr/bin/env python3
"""IPIN OTA delta update: make / apply / verify / rollback a binary patch.

Why: nodes on metered links should not re-download a whole binary for a
small version bump. A patch carries copy-from-old + literal ops, zlib
compressed, with SHA-256 of both versions and an Ed25519 signature by the
publisher identity (same ipin1 id scheme as the core). Apply refuses a
wrong base, a corrupt patch, or a bad signature, reconstructs to a temp
file, verifies the target hash, then atomically replaces the binary and
keeps the previous version for rollback.

Patch format IPINOTA1:
  magic "IPINOTA1\\n" | header_len u32 BE | header JSON | sig(64) | body
  header: {from_sha256, to_sha256, from_size, to_size, body_sha256,
           publisher (ipin1 id), version_from, version_to}
  signature covers header JSON bytes; body hash is inside the header,
  so the signature transitively covers the body.
  body: zlib stream of ops: 'C' varint(offset) varint(length) |
        'L' varint(length) literal bytes.

Diff: index the old file every 8 bytes by 32-byte window hash, scan the
new file for matches, extend each match both ways, emit copy/literal.
Good for same-codebase version bumps; a fully rewritten binary degrades
to ~zlib(full) size, never much worse. Pure Python: fine for MB-scale
binaries, not tuned for hundreds of MB.

Commands:
  make-patch OLD NEW --out PATCH --seed publisher.seed
             [--version-from V] [--version-to V]
  info PATCH
  apply PATCH --target FILE --publisher-id ipin1...
        [--allow-unsigned]   (explicit escape hatch, prints a warning)
  rollback --target FILE
  id --seed publisher.seed   (print publisher ipin1 id)

Apply state beside the target: FILE.bak (previous binary) and
FILE.ota.json (hashes/versions of last apply). Rollback swaps target
and .bak after verifying .bak matches the recorded previous hash, so
rollback itself is reversible.

Status: PARTIAL. Verified locally on real IPIN binaries (see
shell/evidence-bridges-2026-12-26.log). Not verified: interrupted-apply
power loss on real devices, A/B partition integration, patch delivery
over IPIN frames (patch files are larger than one frame; chunking is
future work), publisher key distribution/rotation.
"""
import argparse
import hashlib
import json
import os
import struct
import sys
import zlib

# ------------------------------------------------- Ed25519 (pure stdlib, RFC 8032)
# Compact double-and-add version: OTA signing happens once per release,
# apply once per update, so the gateway's window-table speed is unneeded.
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


def _ed_mul(P, e):
    Q = _IDENT
    for bit in bin(e)[2:]:
        Q = _ed_add(Q, Q)
        if bit == "1":
            Q = _ed_add(Q, P)
    return Q


def _ed_encode(P):
    x, y, z, _t = P
    zi = pow(z, _Q - 2, _Q)
    x, y = x * zi % _Q, y * zi % _Q
    return (y | ((x & 1) << 255)).to_bytes(32, "little")


def _ed_decode(s):
    if len(s) != 32:
        return None
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    if y >= _Q:
        return None
    x = _xrecover(y)
    if x & 1 != (s[31] >> 7):
        x = _Q - x
    return (x, y, 1, x * y % _Q)


B32 = "abcdefghijklmnopqrstuvwxyz234567"


def id_encode(pub):
    bits = val = 0
    out = ["ipin1"]
    for byte in pub:
        val = (val << 8) | byte
        bits += 8
        while bits >= 5:
            bits -= 5
            out.append(B32[(val >> bits) & 31])
    if bits:
        out.append(B32[(val << (5 - bits)) & 31])
    return "".join(out)


def pub_from_id(id_str):
    if not id_str.startswith("ipin1") or len(id_str) != 57:
        return None
    bits = val = 0
    out = bytearray()
    for ch in id_str[5:]:
        idx = B32.find(ch)
        if idx < 0:
            return None
        val = (val << 5) | idx
        bits += 5
        if bits >= 8:
            bits -= 8
            if len(out) < 32:
                out.append((val >> bits) & 255)
    return bytes(out) if len(out) == 32 else None


class Publisher:
    def __init__(self, seed_path):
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
        self._h = hashlib.sha512(seed).digest()
        self._a = 2 ** 254 + sum(
            2 ** i * ((self._h[i // 8] >> (i % 8)) & 1)
            for i in range(3, 254))
        self.pub = _ed_encode(_ed_mul(_B, self._a))
        self.id = id_encode(self.pub)

    def sign(self, msg):
        r = int.from_bytes(
            hashlib.sha512(self._h[32:] + msg).digest(), "little") % _L
        R = _ed_encode(_ed_mul(_B, r))
        k = int.from_bytes(
            hashlib.sha512(R + self.pub + msg).digest(), "little")
        S = (r + k * self._a) % _L
        return R + S.to_bytes(32, "little")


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
    return _ed_encode(_ed_mul(_B, S)) == _ed_encode(
        _ed_add(Rp, _ed_mul(A, k)))


# ------------------------------------------------- delta diff
WINDOW = 32
STRIDE = 8
MIN_MATCH = 32


def _varint(n):
    out = bytearray()
    while True:
        b = n & 0x7F
        n >>= 7
        if n:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def _read_varint(buf, pos):
    val = shift = 0
    while True:
        b = buf[pos]
        pos += 1
        val |= (b & 0x7F) << shift
        if not (b & 0x80):
            return val, pos
        shift += 7


def make_ops(old, new):
    index = {}
    for off in range(0, max(0, len(old) - WINDOW + 1), STRIDE):
        index.setdefault(old[off:off + WINDOW], []).append(off)
    ops = bytearray()
    stats = {"copy_ops": 0, "copy_bytes": 0,
             "literal_ops": 0, "literal_bytes": 0}
    pos, lit_start = 0, 0

    def flush_literal(end):
        if end > lit_start:
            chunk = new[lit_start:end]
            ops.extend(b"L")
            ops.extend(_varint(len(chunk)))
            ops.extend(chunk)
            stats["literal_ops"] += 1
            stats["literal_bytes"] += len(chunk)

    while pos + WINDOW <= len(new):
        candidates = index.get(new[pos:pos + WINDOW])
        best_off, best_len, best_back = None, 0, 0
        if candidates:
            for off in candidates[:8]:
                length = WINDOW
                while (pos + length < len(new) and off + length < len(old)
                       and new[pos + length] == old[off + length]):
                    length += 1
                back = 0
                while (pos - back - 1 >= lit_start and off - back - 1 >= 0
                       and new[pos - back - 1] == old[off - back - 1]):
                    back += 1
                if length + back > best_len + best_back:
                    best_off, best_len, best_back = off, length, back
        if best_off is not None and best_len + best_back >= MIN_MATCH:
            flush_literal(pos - best_back)
            ops.extend(b"C")
            ops.extend(_varint(best_off - best_back))
            ops.extend(_varint(best_len + best_back))
            stats["copy_ops"] += 1
            stats["copy_bytes"] += best_len + best_back
            pos += best_len
            lit_start = pos
        else:
            pos += 1
    flush_literal(len(new))
    return bytes(ops), stats


def apply_ops(old, ops):
    out = bytearray()
    pos = 0
    while pos < len(ops):
        tag = ops[pos:pos + 1]
        pos += 1
        if tag == b"C":
            off, pos = _read_varint(ops, pos)
            length, pos = _read_varint(ops, pos)
            if off + length > len(old):
                raise ValueError("copy op out of range")
            out += old[off:off + length]
        elif tag == b"L":
            length, pos = _read_varint(ops, pos)
            if pos + length > len(ops):
                raise ValueError("literal op out of range")
            out += ops[pos:pos + length]
            pos += length
        else:
            raise ValueError("bad op tag %r" % tag)
    return bytes(out)


# ------------------------------------------------- patch container
MAGIC = b"IPINOTA1\n"


def sha256_hex(data):
    return hashlib.sha256(data).hexdigest()


def build_patch(old, new, publisher, version_from="", version_to=""):
    ops, stats = make_ops(old, new)
    body = zlib.compress(ops, 9)
    header = {
        "format": 1,
        "from_sha256": sha256_hex(old),
        "to_sha256": sha256_hex(new),
        "from_size": len(old),
        "to_size": len(new),
        "body_sha256": sha256_hex(body),
        "publisher": publisher.id,
        "version_from": version_from,
        "version_to": version_to,
    }
    header_bytes = json.dumps(header, sort_keys=True,
                              separators=(",", ":")).encode()
    patch = (MAGIC + struct.pack(">I", len(header_bytes)) + header_bytes
             + publisher.sign(header_bytes) + body)
    return patch, header, stats


def parse_patch(data):
    if not data.startswith(MAGIC):
        raise ValueError("not an IPINOTA1 patch")
    pos = len(MAGIC)
    hlen = struct.unpack(">I", data[pos:pos + 4])[0]
    pos += 4
    header_bytes = data[pos:pos + hlen]
    pos += hlen
    sig = data[pos:pos + 64]
    body = data[pos + 64:]
    if len(header_bytes) != hlen or len(sig) != 64:
        raise ValueError("truncated patch")
    header = json.loads(header_bytes.decode())
    return header, header_bytes, sig, body


def check_patch(header, header_bytes, sig, body, publisher_id,
                allow_unsigned=False):
    if sha256_hex(body) != header["body_sha256"]:
        raise ValueError("patch body hash mismatch (corrupt patch)")
    if publisher_id:
        if header.get("publisher") != publisher_id:
            raise ValueError("publisher mismatch: patch=%s expected=%s" % (
                header.get("publisher"), publisher_id))
        pub = pub_from_id(publisher_id)
        if pub is None or not verify(pub, header_bytes, sig):
            raise ValueError("patch signature invalid")
    elif not allow_unsigned:
        raise ValueError("refusing to apply without --publisher-id "
                         "(or explicit --allow-unsigned)")
    else:
        print("WARNING applying without publisher verification")


# ------------------------------------------------- commands
def cmd_id(args):
    print(Publisher(args.seed).id)
    return 0


def cmd_make(args):
    with open(args.old, "rb") as f:
        old = f.read()
    with open(args.new, "rb") as f:
        new = f.read()
    publisher = Publisher(args.seed)
    patch, header, stats = build_patch(
        old, new, publisher, args.version_from, args.version_to)
    with open(args.out, "wb") as f:
        f.write(patch)
    full_zlib = len(zlib.compress(new, 9))
    saving = 100.0 * (1 - len(patch) / len(new)) if new else 0
    saving_z = 100.0 * (1 - len(patch) / full_zlib) if full_zlib else 0
    print("patch %s bytes=%d old=%d new=%d publisher=%s" % (
        args.out, len(patch), len(old), len(new), publisher.id))
    print("ops copy=%d (%d bytes) literal=%d (%d bytes)" % (
        stats["copy_ops"], stats["copy_bytes"],
        stats["literal_ops"], stats["literal_bytes"]))
    print("traffic patch=%d full=%d saving=%.1f%% | vs zlib(full)=%d "
          "saving=%.1f%%" % (len(patch), len(new), saving,
                             full_zlib, saving_z))
    return 0


def cmd_info(args):
    with open(args.patch, "rb") as f:
        data = f.read()
    header, _, _, body = parse_patch(data)
    print(json.dumps(header, indent=2, sort_keys=True))
    print("patch_bytes=%d body_bytes=%d body_hash_ok=%s" % (
        len(data), len(body),
        sha256_hex(body) == header["body_sha256"]))
    return 0


def _atomic_replace(target, data):
    tmp = target + ".ota-tmp"
    with open(tmp, "wb") as f:
        f.write(data)
        f.flush()
        os.fsync(f.fileno())
    try:
        os.chmod(tmp, os.stat(target).st_mode & 0o777)
    except OSError:
        pass
    os.replace(tmp, target)


def cmd_apply(args):
    with open(args.patch, "rb") as f:
        data = f.read()
    header, header_bytes, sig, body = parse_patch(data)
    check_patch(header, header_bytes, sig, body, args.publisher_id,
                args.allow_unsigned)
    with open(args.target, "rb") as f:
        current = f.read()
    if sha256_hex(current) != header["from_sha256"]:
        print("error wrong base: target sha256=%s patch expects %s; "
              "target untouched" % (sha256_hex(current),
                                    header["from_sha256"]))
        return 2
    try:
        rebuilt = apply_ops(current, zlib.decompress(body))
    except (ValueError, zlib.error) as e:
        print("error patch does not apply: %s; target untouched" % e)
        return 2
    if len(rebuilt) != header["to_size"] or \
            sha256_hex(rebuilt) != header["to_sha256"]:
        print("error rebuilt hash mismatch; target untouched")
        return 2
    with open(args.target + ".bak", "wb") as f:
        f.write(current)
    _atomic_replace(args.target, rebuilt)
    meta = {"from_sha256": header["from_sha256"],
            "to_sha256": header["to_sha256"],
            "version_from": header.get("version_from", ""),
            "version_to": header.get("version_to", ""),
            "publisher": header.get("publisher", "")}
    with open(args.target + ".ota.json", "w") as f:
        json.dump(meta, f, indent=2)
    print("applied %s -> %s bytes %d->%d sha256=%s backup=%s.bak" % (
        header.get("version_from") or "?", header.get("version_to") or "?",
        len(current), len(rebuilt), header["to_sha256"][:16],
        args.target))
    return 0


def cmd_rollback(args):
    bak = args.target + ".bak"
    if not os.path.exists(bak):
        print("error no backup %s" % bak)
        return 2
    with open(bak, "rb") as f:
        previous = f.read()
    meta_path = args.target + ".ota.json"
    if os.path.exists(meta_path):
        with open(meta_path) as f:
            meta = json.load(f)
        if sha256_hex(previous) != meta["from_sha256"]:
            print("error backup hash does not match recorded previous "
                  "version; refusing rollback")
            return 2
    with open(args.target, "rb") as f:
        current = f.read()
    _atomic_replace(args.target, previous)
    with open(bak, "wb") as f:  # swap: rollback is itself reversible
        f.write(current)
    if os.path.exists(meta_path):
        meta["from_sha256"], meta["to_sha256"] = (
            meta["to_sha256"], meta["from_sha256"])
        meta["version_from"], meta["version_to"] = (
            meta.get("version_to", ""), meta.get("version_from", ""))
        with open(meta_path, "w") as f:
            json.dump(meta, f, indent=2)
    print("rolled back %s bytes=%d sha256=%s" % (
        args.target, len(previous), sha256_hex(previous)[:16]))
    return 0


def main(argv=None):
    p = argparse.ArgumentParser(prog="ipin-ota", description=__doc__)
    sub = p.add_subparsers(dest="cmd", required=True)

    sp = sub.add_parser("id")
    sp.add_argument("--seed", required=True)
    sp.set_defaults(fn=cmd_id)

    sp = sub.add_parser("make-patch")
    sp.add_argument("old")
    sp.add_argument("new")
    sp.add_argument("--out", required=True)
    sp.add_argument("--seed", required=True)
    sp.add_argument("--version-from", default="")
    sp.add_argument("--version-to", default="")
    sp.set_defaults(fn=cmd_make)

    sp = sub.add_parser("info")
    sp.add_argument("patch")
    sp.set_defaults(fn=cmd_info)

    sp = sub.add_parser("apply")
    sp.add_argument("patch")
    sp.add_argument("--target", required=True)
    sp.add_argument("--publisher-id", default=None)
    sp.add_argument("--allow-unsigned", action="store_true")
    sp.set_defaults(fn=cmd_apply)

    sp = sub.add_parser("rollback")
    sp.add_argument("--target", required=True)
    sp.set_defaults(fn=cmd_rollback)

    args = p.parse_args(argv)
    try:
        return args.fn(args)
    except (ValueError, OSError) as e:
        print("error %s" % e)
        return 2


if __name__ == "__main__":
    sys.exit(main())
