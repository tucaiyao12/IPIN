# IPIN — Information Processing Interconnection Network

> **Status: PARTIAL / early.** This is a draft README for a future release. It has not been published. Ordinary-person validation and a 24-hour phone survival run are still pending. Numbers below are measured, dated, and labeled; anything not measured is marked unverified.

**IPIN by Tu Caiyao Ciallo~(∠・ω< )**

Author: **Tu Caiyao (涂财铫)**, Independent Researcher.
Implementation developed with Muse AI assistance; the concept, standard, and design decisions are the author's. AI assistance is disclosed here and in the accompanying paper draft.

## One sentence

Every device becomes a server. Data is reported in one unified format, stays on the device, and AI can query it — and call device capabilities — through one interface, under the owner's permission.

Vision: *let the world's data interconnect and be callable, so the world becomes an AI knowledge base.* That is the vision, not the current state. Current state: PARTIAL, real-device validated on the author's own devices, no public users yet.

**Quickstart:** [QUICKSTART.md](QUICKSTART.md) <!-- link slot: file not yet written, do not publish until it exists and is tested by an ordinary person -->

## Measured comparison: same task, with and without IPIN (2026-12-26, PARTIAL)

Task: from zero, make one device's data item AI-queryable under owner permission, and query it back. Same machine, loopback only, n=5 per route, scripted end to end (`shell/compare-2026-12-26.py`, log `shell/evidence-compare-2026-12-26.log`; re-run 2026-12-26 reproduced the table).

**Step-counting method:** 1 step = 1 operator action as coded in the script (one command, one server start, or writing one custom program — code size is counted separately as LOC, not as steps). Wall time is script time including fixed startup waits; it is **not** human setup time and not a performance claim.

| Route | Result | Operator steps | Custom code you must write | AI-facing interfaces: 1 device → 2 devices | Median script wall time |
|---|---|---:|---:|---|---:|
| **IPIN native** | 5/5 | 8 | **0 LOC** | **1 → 1** (one search hits both; measured 2026-12-26: one query hit computer + server) | 0.53 s |
| Manual HTTP + token (no IPIN) | 5/5 | 3 | 11 LOC server | 1 endpoint → 2 endpoints (new port + token + process per device, 2 queries; counted by construction, not timed) | 0.40 s |
| MQTT broker + hand-written subscriber | 5/5 if topic convention matches; **failed** when publisher/subscriber topic conventions differed | 3 | 19 LOC subscriber (MQTT itself has no query API) | 1 topic convention → new convention entry + subscriber code change (counted, not timed) | 1.10 s |
| Hand-rolled MCP server, one device | 5/5 | 5 | 18 LOC server | 1 server/tool → 2 servers/tools + client config entry (counted, not timed) | 0.03 s |
| Home Assistant | **Not measured** — not installed on the test machine; documented route needs install + account + integration/device-support check | — | — | — | — |

**Honest reading:** for a single device on loopback, IPIN is *not* fewer steps (8 vs 3) and not the fastest — the manual routes win that narrow task. What the extra IPIN steps buy, and the manual routes' step counts exclude: permanent device identity, join approval (unapproved node stays level-1), permission levels, and zero custom code. The interface count is where it diverges: manual routes add an endpoint / topic convention / MCP server per device; IPIN stays at one query interface as devices are added.

**Not measured here:** reaching a home device from the public internet. Without IPIN that typically adds router port mapping, DDNS (or a public IP), and a TLS certificate per exposed service; IPIN's public route runs through an HQ/gateway with its own certificate (measured separately: public 443 gateway, see `measured-numbers.md`). Neither side's public-internet setup was timed in this loopback test, so no setup-time claim is made for either.

## Why

The internet solves connectivity: packets from A to B. It does not solve unified device identity, permission, reporting format, or AI-callable access. Every vendor has its own account, permission model, and data format, so AI must integrate dozens of silos.

IPIN is a data layer above the internet, not a replacement for it. It unifies the device-data segment: identity, permission, reporting, and query. Lower protocols (TCP/HTTPS/UDP/Bluetooth/…) become replaceable pipes.

## How it works

Three layers, one small native C core:

- **Bottom — nodes.** Every device runs the tiny native core, classifies its own data locally, and keeps the original data on the device. Low-end devices do not run retrieval.
- **Middle — navigation.** A retrieval layer stores only tags and a directory: which node has what. **Data does not pass through the middle layer; it is only tagged by it.** Originals are fetched from the node at query time and hash-verified.
- **High — AI brain.** A super-AI answers using middle-layer navigation, fetching only the originals it needs. Compute pressure sits with AI vendors, not with your phone.

Joining is approved layer by layer: a node joins a middle layer with approval, a middle layer joins a high layer with approval. A node may also join a high layer directly — simpler, but without middle-layer indexing (marked `index=none`). Middle and high layers run the same program; the role is chosen by whoever deploys it.

## Five blocks

1. **Core** — native C, as small and simple as possible: identity (permanent Ed25519 key ID, not an IP address), frozen frame protocol (additions only, types never reused), storage, local classification, and capability/permission judgment in the core itself.
2. **Connection** — multi-signal relay: internet → cellular → Wi-Fi Direct → Bluetooth → LoRa-class links. Slow is acceptable; disconnection is not. Offline outbox stores and resends. Node mesh: nodes announce identity/capability only (never data), discover each other, and relay ciphertext for nodes AI cannot reach directly; relays cannot read plaintext.
3. **Permission** — deployment capability declaration plus three calling levels: level 1 presence only, **level 2 read-only (default)**, level 3 modify/control with owner confirmation. Owner is above level 3. Each capability and each piece of code is graded separately by the owner. Public/private dual databases: everything is private by default; the owner copies selected items one-way into a physically separate public database (fixed level 2, passwordless read for AI); revocation deletes the copy. Data level 3 is never shared. Shared level-3 capabilities are off by default and enabled per item with parameter whitelist, rate limit, time window, revocation, and call records. Code execution, data deletion/modification, and permission changes are never shared.
4. **Security** — every frame signed; encrypted envelope (AEAD) with replay protection; three-layer keys; seed backup/recovery (forgot password with no seed = no backdoor, wipe and reinstall with a new identity); strict local database encapsulation; anti-delete except by the owner, who wipes through the tool after verification, like a factory reset. IPIN runs natively resident on the machine — it is not sandbox software. The tool offers a sandbox trial before installation; untrusted shared code runs only in a sandbox.
5. **Entry** — one integrated bilingual (Chinese/English) tool outside the core: sandbox trial, one-click install (built-in mini and common-device builds, auto-detect, install the matching build, verify report + database + query), cross-device installation, status, one-page permission switches, shared pool, identity backup/restore, dedicated wipe. Three parallel native forms of one interface: native frames for devices, MCP for AI tools, HTTP API + token for programmers. Same data, same permission rules.

## Measured so far (2026-12-26, author's devices)

See `measured-numbers.md` for the full table with dates and sources. Headlines:

- Meizu 20 phone node: 8-hour locked-screen survival completed, 958 heartbeats, max gap 41 s. A 24-hour run is in progress, not yet complete.
- Real devices reporting and being found across computer, phones, tablet, and two cloud servers; unique-marker report → stored → query `hits=1` verified per device.
- AI-as-caller test: search, capability listing, level-2 status/files, and owner-confirmed simulated light over HTTP and MCP; non-owner level-3 rejected with 403.
- Core attack tests 58/58, capability tests 54/54, join-approval tests 63/63.
- BLE GATT frame transport verified on Samsung→tablet and computer→tablet legs; Meizu-as-peripheral leg unverified.
- macOS run verified on a GitHub-hosted Mac runner; iOS Simulator harness passed. Real iPhone/iPad and a personally owned Mac are unverified.

## Honest limits (PARTIAL)

- No public users yet; ordinary-person validation pending.
- ESP32 real hardware unverified (compiled/simulated only; board not yet arrived at last check).
- Samsung OneUI freezes the APK on locked screen (known limitation, deprioritized).
- Symmetric-NAT direct connection unreliable; relay is the default fallback.
- No external security audit. Signatures prove who sent data, not that the content is true.
- Single-HQ native layer caps at 256 nodes / 4,096 entries; scale comes from middle/high-layer sharding (high-layer federation measured at 64 shards / 8,192 directory nodes, query/fetch/call all passed; native real processes at 128 shards / 32,768 directory nodes; computer+GitHub relay federation at 16 shards; 2026-12-26, PARTIAL, WAN federation scale unverified; node counts are directory nodes (registered/reported identities, not simultaneously live); the largest live-node test measured 1,024 live nodes (128-shard common call, all returned in 0.82-0.86 s, about 1,200 calls/s), and no larger live-node scale is claimed). Overflow now fails loudly (explicit STORE_FULL, deployed to production 2026-12-26) instead of silently.
- iOS form is client / intermittent node; no resident-background promise.

## Open source

Honest open source, no patent, fame first. Apache 2.0 with NOTICE attribution to Tu Caiyao. Code release is staged by the author after validation; this draft does not publish code.

## License

Apache License 2.0. See LICENSE and NOTICE.

---

*IPIN by Tu Caiyao Ciallo~(∠・ω< ) — PARTIAL draft, not yet published.*
