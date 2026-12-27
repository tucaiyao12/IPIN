# IPIN OTA delta update — PARTIAL

Signed binary delta patches so nodes on metered links do not re-download
a whole binary for a small version bump. Stdlib-only Python, English CLI.

```
ipin_ota.py id         --seed publisher.seed
ipin_ota.py make-patch OLD NEW --out PATCH --seed publisher.seed
                       [--version-from V] [--version-to V]
ipin_ota.py info       PATCH
ipin_ota.py apply      PATCH --target FILE --publisher-id ipin1...
                       [--allow-unsigned]  # explicit, warns
ipin_ota.py rollback   --target FILE
```

Patch `IPINOTA1`: header JSON (SHA-256 + size of both versions, body
hash, publisher ipin1 id, versions) signed with the publisher Ed25519
identity; body is zlib-compressed copy-from-old / literal ops.
`apply` refuses a wrong base, corrupt body, wrong publisher, or bad
signature — in every refusal the target is untouched. It reconstructs to
a temp file, verifies the target hash, fsyncs, atomically replaces, and
keeps `FILE.bak` + `FILE.ota.json`. `rollback` verifies the backup hash
against the recorded previous version and swaps, so rollback is itself
reversible.

Measured 2026-12-26 on real IPIN binaries (see
`../evidence-bridges-2026-12-26.log`): patch vs full download saved
58.9–86.0% depending on how much the builds differ; vs zlib(full) saved
11.2–76.2% (the low end is dynamic→static relink, 112768→1030488 bytes,
mostly new literal content). A fully rewritten binary degrades to about
zlib(full) size.

Not verified: power loss mid-apply on real devices, A/B partition
integration, delivering patches over IPIN frames (patch files exceed one
frame; chunking is future work), publisher key distribution/rotation.
Diff is pure Python: fine for MB-scale binaries, not tuned for hundreds
of MB.
