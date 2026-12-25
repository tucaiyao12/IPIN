# IPIN — Information Processing Interconnection Network Standard v0.2 (draft, 2026-12-26)

In one line: install a small node on any device and it becomes a server; information is reported, classified, and made callable in a unified way, so the world's data interconnects and AI can query it.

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

### 4. Security
Locked inside, easy to connect outside, rules extremely simple:

- Fixed identity, every frame signed, three key layers, encrypted transport, seed backup and recovery to the same ID.
- The local database is strictly encapsulated and encrypted at rest; other programs see ciphertext. Only IPIN opens it, according to permission.
- A sandbox is integrated into the deployment tool: test in isolation, see what it does and sends, then convert to a formal deployment or delete it cleanly.
- Resistance to deletion applies to everyone except the owner. Uninstall is a dedicated owner-verified action that cleans all layers at once; generic uninstall is not allowed, or the protection would be pointless. An owner who cannot uninstall is forbidden by design.
- Silent daily running: no window, no popups, low background use, local logs only. Silent for daily use, never hidden from the owner, who can always see status and stop or uninstall it.

### 5. Entry
One integrated tool: sandbox test, one-click deployment with layer probing, status, permission levels, interface switches, identity backup/restore, and dedicated uninstall. Numbered menus, few words, one-sentence results, English only.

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

IPIN was created by **Tu Caiyao** in 2026. If this work, its idea, or its protocol helps your project, please keep this attribution and the NOTICE file, as required by the Apache 2.0 license.
