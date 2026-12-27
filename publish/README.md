# IPIN — Information Processing Interconnection Network

**Every device becomes a server. The world's data interconnects, and AI can query it. The connection must not break.**

> Status note (PARTIAL, 2026-12-26): present-tense statements below describe the design/target unless a measured note says otherwise. Unverified: ordinary-person one-click validation, real ESP32/low-end-chip runs, LoRa/infrared-receive/Wi-Fi Direct real-radio legs, long-run survival completion, and external-user scale. Nothing unverified is claimed as done.

## Vision

> Let the world's data interconnect and be callable. Let the whole world become an AI knowledge base.
>
> — Tu Caiyao (涂财铫), 2026-12-25

IPIN is a device-data interconnection protocol plus a world knowledge-base system. It does four things:

1. **Server** — every device becomes a server.
2. **Interconnection** — nodes connect to each other and stay connected.
3. **Relay** — a middle layer navigates and relays; data does not pass through the middle layer, it is only tagged there, and the original is fetched from the node at query time.
4. **AI** — a top-layer AI brain uses the network directly, so the world becomes one knowledge base.

## The five blocks

1. **Core** — a native C core, as small and simple as possible: identity, protocol, storage, and classification. It recognizes device capabilities (sensors, Bluetooth, microphone, camera, GPS, battery, and more), declares them honestly, and reads data only within permission. Sensitive data is not read by default.
2. **Connection** — multi-signal relay: internet, cellular, Wi-Fi Direct / LAN, Bluetooth LE, infrared, LoRa, and other last-resort signals. Speed may be slow; the connection must not break. A heartbeat is the node's status: alive, battery, online time, and whether its data changed. In the **Node Mesh**, a node announces only its identity and capabilities, never its data; neighbours discover each other, and an unreachable node is reached hop by hop through other nodes. Relay nodes forward ciphertext only and cannot read the payload.
3. **Permission** — a deployment capability declaration plus three calling levels. Level 1 can only sense that a device exists. Level 2 is read-only and is the default. Level 3 may modify data (move, copy, delete). The owner is above level 3 and may downgrade or revoke at any time. Data is split into two physically separate stores: a **private store** under the owner's key with all three levels, and an optional **public store** with no private key and fixed level-2 read-only access, so AI can use owner-shared data and capabilities without a password each time. Everything starts private; the owner copies selected items one way into the public store and can withdraw the copy at any time. Tampering with the public store cannot reach the private store.
4. **Security** — signed frames, encryption, a strictly encapsulated local database, resistance to deletion by anyone except the owner, a dedicated owner-verified uninstall, and silent daily running that is never hidden from the owner.
5. **Entry** — one integrated tool outside the base system (sandbox test, one-click install, status, permission, public sharing, identity backup/restore, dedicated uninstall) and three native interfaces in parallel: the native frame protocol for devices, MCP for AI tools, and HTTP API + Token for programmers and websites. One interface definition, one data set, one permission rule set. The tool has no graphical interface; it uses a clear bilingual numbered menu. It bundles the mini edition and common system builds, detects the target system and architecture, and installs the matching build in one click. A computer or phone running the tool can also discover another device, push the matching build to it, and verify that it really reports, really creates its local store, and can really be queried.

## The three-layer system

- **Bottom layer — nodes.** Every device runs the base and becomes a node. Classification happens locally. Low-end devices do not run retrieval. Data stays on the device.
- **Middle layer — navigation and index.** Retrieval AI manages only the index and tag catalog: which node holds what, under which tags, at which permission level. Data does not pass through the middle layer; the middle layer only tags it. A query checks the catalog first, then fetches the original from the node.
- **Top layer — AI brain.** A large AI understands and answers from retrieval results. Compute belongs to AI providers; IPIN makes sure the brain can perceive real devices.

In short: IPIN is the senses and nervous system for a super AI, not the brain itself.

A reference system sample starts the registry, middle-layer tag index, gateway, and private/public stores with one command and generates MCP configuration for AI clients, defaulting to level-2 read-only. It is a working sample of the three layers, still partial and not yet validated by ordinary users.

## Universal mini edition

The base is not tied to one chip or operating system. A universal **mini** edition keeps identity, protocol, reporting, and permission in pure native C with no runtime, for low-end Bluetooth chips, ESP32-class boards, old devices, and other constrained hardware; ESP32 is only one example. Stronger devices run the fuller build. The same frozen protocol lets mini and full nodes announce, relay, and query each other. Real low-end-chip and ESP32 runs are not yet verified.

## Identity and core rule

- Fixed ID = Ed25519 public-key encoding (`ipin1` + 52 lowercase base32 characters, 57 characters total), generated at installation and permanent across network and IP changes.
- Three key layers: a fixed identity key issues time-rotating keys and one-time session keys. Copying an ID cannot impersonate a device; signatures prove possession of the private key.
- Humans use self-chosen names. The registry maps name to ID to current address. An IP address is only a temporary address, never identity.
- The bottom protocol is frozen and versioned. Type values are never reused; changes are additions only. Incompatible changes lose compatibility certification and network access, so all devices stay interconnected.
- One native C core, no GUI, command-line only, no runtime environment. Platform shells are thin; compatibility first, stability second, speed and lightness next.

## Deployment truth

A deployment counts as successful only when all three are real: real data is reported, the local database is actually created, and another device can actually query and find it. Missing any one means the status is partial, not done.

Ordinary users should be able to install and use IPIN in one click, on new and old devices alike. Programmers come first; ordinary users follow.

## Status

Early and partial. The idea, standard draft, and prototype are public here to fix the timestamp and attribution. Real-device long-run tests, ordinary-user validation, and several transports are still being verified; nothing unverified is claimed as done. Project code is released in stages by the author.

## Honest open source

IPIN is honestly open source under the Apache License 2.0. No patent is claimed. Reputation comes first: use it, build on it, and keep the attribution.

## Author and attribution

IPIN was created by **Tu Caiyao (涂财铫)** in 2026. If this work, its idea, or its protocol helps your project, please keep this attribution and the NOTICE file, as required by the Apache 2.0 license.
