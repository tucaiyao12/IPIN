# IPIN third-party minimal implementation (PARTIAL)

Independent Python implementation written from
`notes/spec-final-2026-12-26.md`. Imports nothing from the IPIN
project (stdlib only; Ed25519 is a plain RFC 8032 implementation
in `ipin_thirdparty.py`).

## Honest spec-gap note (2026-12-26)

The final spec as originally written was **not sufficient** to
implement interop from alone. Missing: the full type-number
table, REGISTER/REPORT/QUERY/JOIN payload formats, transport
(TCP framing / reply behaviour), and the base32 alphabet +
padding rule. Those wire details were recorded into the spec as
§19 (wire-format appendix) as part of this exercise; this code
follows the spec including §19. A truly external implementer
(not the project author) re-doing this from §19 alone is still
**unverified**.

## Scope

Identity (`ipin1` id), signed v1 frames, REGISTER(1) /
REPORT(2) / HEARTBEAT(3) / QUERY(4) / RESULT(5) /
JOIN_REQUEST(30) / JOIN_DECISION(31) against a native HQ.

Not implemented: encryption envelopes (6/25/32/33),
capabilities, mesh, midlayer labels, gateway HTTP/MCP.
Pure-Python Ed25519 is slow and not constant-time: interop
proof only, do not use for production keys.

## Test (isolated, production untouched)

```
python3 test_thirdparty.py                 # uses ../linux/ipin
IPIN_BIN=/path/to/ipin python3 test_thirdparty.py
```

2026-12-26 result: 27/27 against both a freshly rebuilt HQ
(current core) and the existing `shell/linux/ipin` binary:
RFC 8032 vectors, register-pending, level-1 denial before
approval, stranger/self approve denied, approver approve,
approve replay denied, register/report/dedup/query
(`hits=1`, `index=mid`), heartbeat, tampered frame dropped
with HQ staying alive, unknown type 99 and type 32 ignored.
Evidence: `../evidence-fs-thirdparty-2026-12-26.log`.
Status: PARTIAL, not deployed to production.
