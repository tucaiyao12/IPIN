# IPIN — Information Processing Interconnection Network Standard v0.2 (draft, 2026-12-26)

In one line: install a small node on any device and it becomes a server; information is reported, classified, and made callable in a unified way, so the world's data interconnects and AI can query it.

> Status note (PARTIAL, 2026-12-26): present-tense statements below describe the design/target unless a measured note says otherwise. Unverified: ordinary-person one-click validation, real ESP32/low-end-chip runs, LoRa/infrared-receive/Wi-Fi Direct real-radio legs, long-run survival completion, and external-user scale. Nothing unverified is claimed as done.

IPIN does four things: **server** (every device becomes a server), **interconnection** (nodes stay connected), **relay** (the middle layer navigates and tags; data does not pass through it), and **AI** (a top-layer brain uses the network as one knowledge base).

## The five blocks

### 1. Core
A native C core, as small and simple as possible: identity, protocol packing and unpacking, storage structures, classification, and index. The core does basic computation only and never touches the operating system directly; network, files, time, and randomness are fed by thin platform shells. No GUI, command-line only, compiled to machine code with no runtime environment. Compatibility with all machines first, stability second, speed and lightness next.

The base recognizes device capabilities — sensors, Bluetooth, microphone, camera, GPS, battery, and more — and declares their existence honestly (present, absent, or unknown; never report "absent" for "unreadable"). Reading and collecting happen only within permission; sensitive data is not read by default.

One core, three deployment layers, probed automatically at install time: firmware level on open chips, system level with administrator or root, application level for ordinary installs. Closed devices are never claimed as firmware level. The capability declaration states the real layer.

### 2. Connection
Multi-signal relay. If one signal fails, the next takes over: internet (TCP/UDP/HTTPS 443/WebSocket), cellular, Wi-Fi Direct / LAN discovery, Bluetooth LE, LoRa, and other last-resort signals. Speed may be slow; the connection must not break. Slow signals carry heartbeats, indexes, and distilled knowledge; fast signals carry bulk data. What cannot be delivered is stored locally and resent when a signal returns.

A heartbeat is the node's status: alive, battery, charging, online time, and whether its data changed. The middle layer uses heartbeats to know who is online and whose data is new.

Reachability order: LAN direct, hole-punch direct, relay fallback with offline queueing, backup registry takeover. Relay uses IPIN's own signals only; it never jams, cracks, or attacks other networks.

**Node Mesh.** After install, a node announces itself to the whole
area — identity and capability only, never data; the strong
signature and encryption mechanism is why announcing is safe.
Nodes discover the devices around them and form a clear network:
every device is a router. A node the AI or middle layer cannot
reach directly is reached by hop-by-hop relay through other
nodes; Bluetooth, infrared, or radio-only devices ride the same
relay through a neighbour that speaks IP. Relay forwards the
inner encrypted frame byte for byte, so relay nodes see
ciphertext only and tampering is rejected at the destination.
Permission is the existing three levels, no new tier: level 1
presence (announce/discover), level 2 read (default), level 3
modify. Relay work may be metered (count and bytes) for owner-visible
status only; there are no points and no settlement mechanism. Frame types ANNOUNCE=23 and MESH_RELAY=24 are
appended under the freeze rule. Measured 2026-12-26: five nodes,
two-hop encrypted fetch, three-level refusals, tamper rejection,
relay metering; real radio transport not yet verified (partial).

### 3. Permission
Two kinds:

**Deployment permission (capability declaration).** At deployment, a device declares what it can actually do: layer, storage, compute, networking, readable data range, online hours. Declare only what the system grants; never exaggerate. Little permission still deploys and is recognized; permission decides capability.

**Calling permission (three levels, default level 2).**

| Level | Meaning |
|---|---|
| 1 | Cannot read or view data; can only sense that the device exists and is online |
| 2 (default) | Read-only: view and query |
| 3 | Modify data: move, copy, delete |

The owner is above level 3, has full control of their own devices, and may downgrade or revoke at any time. Other people's devices follow the three levels; there is no unrestricted control over them. Tokens are bound to a level, and all three interfaces share the same permission checks.

**Private store and public store.** No new permission level is
added. Everything starts in the private store, controlled by the
owner's private key with all three calling levels; uninstall and
permission changes belong to the owner alone. The owner may copy
selected data or capability declarations one way into a physically
separate public store. The public store holds no private key, is
fixed at level 2 read-only, and lets AI use shared node data and
capabilities without entering a password each time. Withdrawing an
item deletes its public copy. Public access never opens the
private store, and tampering with public data or markers cannot
reach private data. There are no points.

### 4. Security
Locked inside, easy to connect outside, rules extremely simple:

- Fixed identity, every frame signed, three key layers, encrypted transport, seed backup and recovery to the same ID.
- The private local store is strictly encapsulated; only IPIN opens it, according to permission. The optional public store is a separate read-only copy with no private key, so a public-side compromise does not become a private-side compromise.
- A sandbox is integrated into the deployment tool: test in isolation, see what it does and sends, then convert to a formal deployment or delete it cleanly.
- Resistance to deletion applies to everyone except the owner. Uninstall is a dedicated owner-verified action that cleans all layers at once; generic uninstall is not allowed, or the protection would be pointless. An owner who cannot uninstall is forbidden by design.
- Silent daily running: no window, no popups, low background use, local logs only. Silent for daily use, never hidden from the owner, who can always see status and stop or uninstall it.

### 5. Entry
One integrated tool outside the base system: sandbox test, one-click install with layer probing, status, permission levels, interface switches, public sharing, identity backup/restore, and dedicated uninstall. It may be larger than the base. No graphical interface: a clear bilingual numbered menu, few words, one-sentence results. The base product surface remains English and command-line only.

The tool bundles the universal mini edition and common system builds, detects the target system and architecture, verifies the bundled build, and installs the matching one in one click. It can install on its own device or on another device: a computer or phone discovers a target, pushes the matching build, and then verifies the three deployment truths — real reporting, a real local store, and a real query from another device. Unknown systems fall back to the mini edition guidance instead of a forced wrong install.

One interface definition, three native forms in parallel, same data and same permission rules:

| Form | For | Use |
|---|---|---|
| Native frame protocol | Device to device | Tiny, resilient, from small chips to servers |
| MCP | AI tools | AI clients query device data directly |
| HTTP API + Token | Programmers and websites | Token-bound calling at a permission level |

Tiny devices may open only the native frame form; strong nodes open all three, per capability declaration.

## The three-layer system

- **Bottom layer — nodes.** Every device runs the base as a node, with local basic classification. Low-end devices do not run retrieval; retrieval needs performance they do not have. Data stays on the device and is not uploaded in bulk.
- **Middle layer — retrieval, navigation, and index.** Retrieval AI classifies and indexes all nodes and their data, but it cannot and must not process all the data itself; the performance and pressure would be enormous. So the middle layer holds only tags and the catalog — what each node has, where it is, whose it is, and at which permission level. **Data does not pass through the middle layer; the middle layer only tags it.** A query checks the catalog first, then fetches the original from the node at query time.
- **Top layer — AI brain.** A super AI understands and answers from retrieval results and fetched originals. Its pressure is large, but large-scale AI compute is exactly what AI providers are building; IPIN's job is accurate, complete, permission-checked navigation for that brain.

This differs from the web in three ways: data carries identity and permission, devices are alive and report current state, and originals stay on nodes instead of being copied into a central index.

**Reference system sample.** The three layers also ship as a reference sample: one command starts the registry, middle-layer tag index, gateway, and private/public stores, and generates MCP configuration for AI clients with level-2 read-only as the default. The sample proves the layers work together; it is partial, and ordinary-user validation is still pending.

**Universal mini edition.** The mini edition is for any constrained device, not one vendor or chip: pure native C, no runtime, identity, protocol, reporting, and permission kept, retrieval left to stronger nodes. Low-end Bluetooth chips, ESP32-class boards, and old devices are examples. Mini and full nodes speak the same frozen protocol and can announce, relay, and query across the Node Mesh. Real low-end-chip and ESP32 hardware runs remain unverified.

## Identity (frozen)

An IP address is only a temporary address, never identity. Fixed ID = Ed25519 public-key encoding, `ipin1` plus 52 lowercase base32 characters (57 total), generated at installation, permanent across networks. Three key layers: the fixed identity key issues time-rotating keys and one-time session keys. Humans use self-chosen names; the registry maps name to ID to current address. Challenge-response and signatures prevent impersonation.

## Protocol v1 (frozen bottom layer)

Frame: magic `IPIN`, version `1`, type, sender ID (57 bytes), payload length (4 bytes, big-endian), payload, signature (64 bytes) covering everything before it. Type values are never reused; the protocol grows by additions only. Incompatible changes lose compatibility certification and network access. The bottom protocol must not be changed arbitrarily, or the all-devices-interconnected intent is lost.

## Classification and retrieval

Every node carries a classification program, provided it does not make the base much larger. Strong nodes run retrieval AI through a pluggable ranker interface without changing the protocol. The middle layer combines inverted index, vector retrieval, and automatic tag graphs; tags are applied by machine, not by hand.

## Deployment truth and status

A deployment is successful only when real data is reported, the local database is actually created, and another device can actually query and find it. Anything missing is partial. Unverified items are labeled unverified, never claimed as passing.

Ordinary users install and use IPIN in one click; if they do not trust it, they test in the sandbox first. Sharing is optional. Programmers come first, ordinary users follow.

## Honest open source and attribution

IPIN is honestly open source under the Apache License 2.0. No patent is claimed; reputation comes first.

IPIN was created by **Tu Caiyao (涂财铫)** in 2026. If this work, its idea, or its protocol helps your project, please keep this attribution and the NOTICE file, as required by the Apache 2.0 license.
