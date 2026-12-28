# IPIN Protocol + IPIN Grid（信互系统）— Information Processing Interconnection Network

> **IPIN protocol + IPIN Grid — every device becomes a server.**
> **IPIN 协议 + IPIN Grid 信互系统——每台设备都变成服务器。**
>
> Two parts: **IPIN** is the protocol (identity, frame format, permission tiers, tags, capability calls — machine-independent); **IPIN Grid** is the reference system that implements it (node/middle/high layers, tool, short address + password, backup/recovery). 两个部分：IPIN 是协议，IPIN Grid 是照协议做的信互系统。

> **Status: PARTIAL.** Protocol internal-standard audit rounds R1–R7 complete (known findings fixed, isolated tests pass); IPIN Grid audit R1–R5 fixes merged (2026-12-28), tool menu 1–11 (12–16 marked half-finished). Ordinary-person end-to-end validation, Windows real-device check, short-address/PAKE/offsite production backends, and system adaptation (Windows DPAPI / Android Keystore) are not done. Numbers below are measured and dated; anything not measured is marked unverified.

**IPIN by Tu Caiyao Ciallo~(∠・ω<)**

Author: **Tu Caiyao (涂财铫)**, Independent Researcher. Implementation developed with AI assistance; the concept, standard, and design decisions are the author's.

## What this is

Every device becomes a server. Data is reported in one unified format, stays on the device, and AI can query it — and call device capabilities — through one interface, under the owner's permission.

The internet solves connectivity: packets from A to B. It does not solve unified device identity, permission, reporting format, or AI-callable access. Every vendor has its own account, permission model, and data format, so AI must integrate dozens of silos.

IPIN is a data-management layer above existing transport (TCP/HTTPS/UDP/Bluetooth/… are replaceable pipes). It unifies identity, format, permission, reporting, capability declaration, and callable access. It is not a replacement for the internet.

Vision: *let the world's data interconnect and be callable, so the world becomes an AI knowledge base.* That is the goal, not the current state. Current state: PARTIAL, validated on the author's own devices, no public users yet.

## Goal

- One small protocol any device can implement: phone, computer, server, ESP32-class MCU.
- Data stays on the device. The middle layer only stores tags and a directory — **data does not pass through the middle layer; it is only tagged by it.** Originals are fetched from the node at query time.
- Owner-controlled permission: level 1 presence only, **level 2 read-only (default)**, level 3 modify/control with owner confirmation. Owner is above level 3.
- Ordinary people only remember a short IPIN address + a password they set. Seeds, confirmation codes, and backup locations are hidden.
- No scale limit is set by the protocol; scale comes from sharding. Per-shard/per-process limits are configurable safety parameters, not network-wide limits.

## How it works

Three layers, one small native C core:

- **Bottom — nodes.** Every device runs the tiny native core, classifies its own data locally, keeps originals on the device. Low-end devices do not run retrieval.
- **Middle — navigation.** Stores only tags/directory: which node has what. Approved joining, layer by layer.
- **High — AI brain.** Answers using middle-layer navigation, fetching only the originals it needs. Multiple high layers can federate.

Five blocks: **Core** (native C: Ed25519 identity, frozen frame protocol — additions only, types never reused — storage, local classification, permission judgment in-core), **Connection** (multi-signal relay, offline outbox, node mesh with ciphertext relay), **Permission** (capability declaration + three calling levels, public/private dual databases physically separated, level-3 data never shared), **Security** (every frame signed, AEAD envelope with replay protection, anti-delete except owner wipe), **Entry** (one bilingual tool outside the core; native frames / MCP / HTTP API+Token as three parallel forms of one interface).

IPIN Grid is the reference access/call system built on the protocol; the protocol itself does not adapt to machines — implementations and Grid shells adapt to Windows/Android/Linux/ESP32.

## Technical feasibility — measured evidence

| Claim | Measured result | Where |
|---|---|---|
| Low-end MCU can run it | Real STM32F103 (72 MHz, FIT IoT-LAB): keygen 84.7 ms, sign ~169.6 ms, verify 59.8 ms; register/report/declare, level-2 status, stranger/level-3 rejection, owner proof, replay rejection all passed; onboard LED really lit (2026-12-26) | `ACCEPTANCE.md` |
| Core is small | Core source ~491 KB C/H; compiled text ~96 KB (-Os), mini thumb ~32 KB (2026-12-27) | `core/` |
| Live-node scale | 1,000 live nodes (1 high + 256 middle shards, single-machine loopback, simulated lights): query 1000/1000, fetch-original 1000/1000, level-2 status 1000/1000, replay/stranger/level-3 rejections 1000/1000 (2026-12-27, PARTIAL — loopback, no WAN) | `notes/1000live-integrated-2026-12-26.md` |
| Phone service continuity | Meizu 20, 2026-12-26 11:03 → 2026-12-27 11:03: max heartbeat gap 50 s, no full outage; process restarted 16 times by Android, guardian recovered. Service continuity, not single-process stability | `ACCEPTANCE.md` |
| Middle layer holds tags only | Three-layer end-to-end test: middle-layer body/title leak scan = 0 (2026-12-26, PARTIAL) | `notes/acceptance-matrix-2026-12-26.md` |
| Security audit | Protocol R1–R7 and Grid R1–R5 internal standard audits with adversarial probes; known high/medium findings fixed | `notes/audit-ipin-*.md` |

Directory/registered nodes are never counted as live nodes. Simulated results are labeled simulated.

## Repository layout

- `core/` — native C protocol core (identity, frames, permission, storage, mini for MCUs)
- `shell/` — platform shells, middle/high layers, gateway, IPIN Grid, unified tool, tests and evidence logs
- `android/`, `proto/` — Android node and prototypes
- `STANDARD.md`, `notes/standard-v0.2.md`, `notes/spec-final-2026-12-26.md`, `core/FREEZE.md` — the standard and frozen protocol definition
- `ACCEPTANCE.md`, `notes/acceptance-matrix-2026-12-26.md` — acceptance records and measured evidence
- `notes/audit-*.md` — internal standard audit rounds and fixes

## Honest limits (PARTIAL)

- Ordinary-person one-click validation not yet passed end to end.
- System adaptation deferred: Windows DPAPI live-seed migration, Android Keystore, macOS Keychain unverified.
- PAKE remote login, HQ short-address registry, offsite 10-day backup recovery: implemented and isolation-tested, not deployed to production.
- Vendored Ed25519 not line-audited; constant-time not measured.
- Signatures prove who sent data, not that the content is true.
- ESP32 real hardware, Meizu BLE peripheral leg, LoRa radio unverified.

## License

Apache License 2.0. See LICENSE and NOTICE. Honest open source, no patent.

---

*IPIN by Tu Caiyao Ciallo~(∠・ω<) — PARTIAL.*
