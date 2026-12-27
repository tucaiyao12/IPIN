# IPIN: A Tiny Native Core That Turns Every Device into a Server for Unified, Permissioned, AI-Queryable Data

**Tu Caiyao (涂财铫)**  
Independent Researcher

*Draft status: PARTIAL. Local draft only, not submitted. Measurements dated 2026-12-25 to 2026-12-26 (Asia/Shanghai) unless otherwise noted. Unverified items are stated explicitly.*

*AI-use disclosure: This work was developed with Muse AI assistance. The author conceived the system, set the requirements and acceptance criteria, and is responsible for all claims, data, and text.*

## Abstract

Devices already contain data that AI systems need, but each vendor exposes that data through a different identity, permission, format, and transport stack. A programmer who wants to query a phone, an old tablet, a PC, and a microcontroller must integrate four unrelated systems; an ordinary user cannot do it at all. We present IPIN (Information Processing Interconnection Network), a protocol-plus-reference-system whose goal is that installing one small node turns any device into a server: data are reported in one format, classified locally, indexed by tags in a middle layer that never stores the originals, and queried by AI through one interface definition exposed natively in three parallel forms---a tiny signed frame protocol for device-to-device traffic, the Model Context Protocol (MCP) for AI tools, and HTTP API with tokens for programmers. The core is pure native C with no operating-system calls, no GUI, and no runtime; platform shells feed it network, files, time, and randomness. Identity is a permanent Ed25519 public-key identifier, every frame is signed, calling permission has exactly three levels (presence, read-only by default, modify), and public sharing uses a physically separate read-only database with no private key. A node mesh announces identity and capability only, and relays ciphertext through neighbours when a device cannot reach the upper layers directly. Beyond querying data, nodes can declare callable capabilities; level-3 execution requires owner confirmation and allowlists. In measurements on 2026-12-26, complete single-file builds were on the order of 100--170 KB, an HQ process used about 3.2 MB RSS, loopback report/search process medians were 9.85/6.47 ms, and cross-border report/search from Japan to Hangzhou were 337.45/177.92 ms at 87.57 ms ping. A phone foreground-service node completed an 8-hour locked-screen run with 958 heartbeats and a maximum gap of 41 s. The system is explicitly partial: a 24-hour run had not completed at draft time, ordinary-person installation had not been validated, ESP32 hardware had not arrived, capability execution was tested with a simulated light rather than real hardware, one Samsung phone was frozen by its firmware, and no real iPhone was tested.

## 1. Introduction

The Internet solved connectivity. It did not solve unified device-data access. A modern AI assistant can crawl web pages, but the freshest facts---whether a device is online, what files it holds, what its sensors report, what its owner has chosen to share---live behind vendor accounts, vendor clouds, and vendor APIs. Integrating each one is a separate project with separate authentication, permission semantics, and failure modes. Old devices, which are often the most numerous devices a household owns, are usually excluded entirely because they cannot run a heavy agent.

IPIN starts from a deliberately simple claim: **every device can be a server**. Install a small node, and the device obtains a permanent identity, reports information in a unified format, classifies it locally, and becomes queryable under owner-controlled permission. The long-term vision is that world data become interconnectable and callable, so that the world can serve as a knowledge base for AI. We state this as a vision, not as an achieved scale: the present artifact is an early, partially validated system on a handful of real devices and servers.

Three design commitments distinguish IPIN from adjacent work. First, *compatibility before features*: one pure-C core, thin shells, single-file builds, and a universal tiny variant rather than a chip-specific edition, so that old and weak devices are first-class nodes. Second, *permission simplicity*: deployment capability is declared honestly, and calling permission has only three levels, defaulting to read-only, so that a knowledge base has data immediately after installation while the owner retains downgrade, revocation, and sole uninstall authority. Third, *AI-direct access*: one interface definition is exposed in three native forms in parallel, so AI tools and programmers do not adapt to dozens of vendor interfaces; they call one interface and reach all enrolled devices.

This paper describes the protocol and the reference system together, because either alone is insufficient: a protocol without a usable system is not adopted, and a system without a frozen protocol cannot interconnect. The protocol is versioned and frozen in the sense that frame type values are never reused and incompatible changes forfeit interoperability; the system around it may iterate.

Contributions:

1. A tiny native-C core design (identity, signed frames, storage, retrieval, classification) with OS independence and measured 100--170 KB complete builds.
2. A three-layer system in which data do not pass through the middle layer: the middle layer stores tags and navigation only, originals stay on nodes and are fetched at query time under permission.
3. A three-level calling-permission model with read-only default, plus physically separated private/public databases for passwordless AI use of owner-shared copies.
4. A node mesh with capability-only announcement and ciphertext relay, reusing the same three permission levels.
5. Capability calling: nodes declare actions, AI/programmers invoke them through the same interfaces, and execution is gated more strictly than reading.
6. Real-device measurements with explicit unverified items, rather than a claim of completion.

## 2. Design

### 2.1 Five blocks

IPIN is organized in five blocks. **Core**: native C; identity, protocol, storage, classification; as small and simple as possible. **Connection**: multi-signal relay; speed may be slow, connection must not break. **Permission**: deployment declaration plus three calling levels, default read-only, owner highest. **Security**: signatures, encryption, strict local-database encapsulation, anti-deletion except by the owner, dedicated uninstall, silent running. **Entry**: one integrated tool (sandbox, one-click install, cross-device install, status, permission, backup, uninstall) plus the three parallel interfaces.

### 2.2 Three-layer system

The system has three layers. The **bottom layer** is all devices running the base node. Nodes classify locally; low-end devices do not run retrieval; data remain on the device. The **middle layer** is retrieval/navigation: it maintains an index and classification directory and knows which node holds what. Crucially, *data do not pass through the middle layer; they are only tagged by it*. The middle layer stores tags, not copied originals, so its load does not grow with the full data volume, and the original fetched at query time is the current one. The **high layer** is a super-AI brain that understands and answers using middle-layer retrieval; compute pressure belongs mainly to AI vendors. This layering is also the answer to scale: today's AI cannot ingest the world's devices, and it does not need to---it queries by tag and fetches only what a question requires.

Compared with web search, IPIN data carry identity, owner, permission level, and signature; devices are live, so current state can be queried; and the directory points to the holder rather than copying the book.

### 2.3 Identity and protocol

An IP address is a temporary address, not an identity. A node's fixed ID is its Ed25519 public key encoded as `ipin1` plus 52 lowercase base32 characters (57 characters total), generated at installation and unchanged across networks. Humans use self-set names; a headquarters (HQ) registry maps name to ID to current address. Three key layers are used: the fixed identity key issues time-rotating keys and one-time session keys. Signing proves possession of the private key; copying an ID cannot impersonate a node. Seed backup export/import restores the same ID; ordinary-user recovery experience remains unvalidated.

Protocol v1 frames are: magic `IPIN`, version 1, type, sender ID (57 bytes), payload length (4 bytes, big-endian), payload, and a 64-byte signature covering everything before it; the header is 67 bytes. Original types are REGISTER, REPORT, HEARTBEAT, QUERY, and RESULT. Later additions only append new type values: encrypted envelopes, relay, hole-punching, sync, discovery, delete, offline report with event ID, heartbeat status, middle-layer tag/fetch types, mesh announce/relay, an AEAD envelope, and capability declare/call/result (types 26--28). Type values are never reused; unknown types are ignored after signature verification. The encrypted-envelope v2 uses standard XChaCha20-Poly1305 AEAD with sender/recipient binding, random nonce, and a 256-entry replay guard; it has not had an external security audit, the replay guard is not persistent, and there is no forward secrecy.

### 2.4 Permission: declaration, three levels, dual databases

Permission has two kinds. **Deployment permission** is a simple, honest capability declaration: deployment layer (firmware/system/application), storage, compute, networking, readable data scope, and device capability existence (battery, Wi-Fi, Bluetooth, GPS, microphone, camera, sensors as present/absent/unknown). Only existence is declared by default; sensitive content is not read. Unknown must be reported as unknown, not as absent. Permission-poor deployment that can at least be recognized counts as success; permission determines capability.

**Calling permission** has exactly three levels. Level 1: presence only---the caller can sense that the device exists/is online, but cannot read data. Level 2 (default): read-only query. Level 3: modify, including move, copy, and delete. The owner is above level 3, can downgrade or revoke, and is the only party who can uninstall or change permissions. Tokens are bound to levels, and all three interface forms share the same checks. Other people's devices never get complete control; this is both a safety and an adoption requirement.

Public sharing is separated physically. By default everything is private. The **private database** holds the owner key and all three levels. The **public database** is an independent `public.db` with no private key and fixed level-2 read-only access, so AI can use owner-shared copies without a password. The owner selects items; they are copied one-way from private to public; revocation deletes the public copy. Public entry points open only the public database (read-only at the SQLite layer) and never open the private database; marker files are ignored, so tampering with markers or the public copy provides no path into private data, and public writes/deletes are rejected. We chose two databases over one database with markers precisely because a marker bypass in a single database could leak everything. There are no points and no metering settlement.

### 2.5 Connection and node mesh

The connectivity principle is: speed may be slow, connection must not break. The intended relay chain is Internet (TCP/UDP/HTTPS 443/WebSocket), cellular, Wi-Fi Direct/LAN discovery, Bluetooth LE, LoRa, and other last-resort signals. Slow signals carry heartbeat, index, and distilled knowledge; fast signals carry bulk data. If delivery is impossible, reports are stored in a local outbox with stable event IDs and resent when a signal returns, with HQ-side persistent deduplication. Reachability order is LAN direct, hole-punch direct, relay fallback with offline queueing, then backup-HQ takeover. IPIN rides on existing transports; it does not replace TCP/HTTPS/Bluetooth, it unifies the data-management layer above them. Symmetric-NAT direct connection remains unreliable; relay is the default fallback.

The **node mesh** adds announcement and jumping. After installation a node announces itself broadly, but the announcement carries identity and capability only, never data. Nodes discover neighbours and form a clear network in which every device can act as a router. If AI or the middle layer cannot reach a node directly---for example a device reachable only by Bluetooth or infrared---traffic jumps through other nodes. Relay forwards ciphertext only; the relay cannot see plaintext, and tampering is rejected at the destination. No new permission tiers were defined for the mesh: discovery is level 1, reading level 2, modifying level 3.

### 2.6 Security, anti-deletion, silent running

Security goals are stated plainly: locked inside, easy to connect outside, extremely simple rules. Mechanisms include public-key identity, per-frame signatures, three-layer keys, encrypted envelopes so HQ/relays forward ciphertext, three-level permission, seed recovery, and strict local-database encapsulation (encrypted at rest, restrictive file permissions) so other programs see ciphertext. A sandbox in the deployment tool lets a distrustful user test in isolation---what it does, sends, and consumes---then convert to formal deployment or delete cleanly.

Anti-deletion applies to everyone except the owner: other software, malware, accidental deletion, or platform cleanup should not silently break the connection, but the owner can always cleanly uninstall through the dedicated method after verification. Deployment probes the deepest available layer automatically---firmware on open chips, system with administrator/root, application otherwise---and declares the actual layer; closed devices are never claimed as firmware. Daily running is silent (no window, no popups, low background use, local logs) but not hidden from the owner, who can inspect status and uninstall in the tool. Android foreground-service notification is minimized within system rules, not bypassed.

### 2.7 One interface, three native forms; capability calling

One interface definition is exposed in three native forms in parallel: (i) the native frame protocol for device-to-device traffic, tiny and resilient; (ii) MCP for AI tools; (iii) HTTP API plus token for programmers and websites. These are three doors into the same room: same data, same permission checks. Tiny devices may open only the native frame door; strong nodes open all three according to capability declaration. Public-pool search is also exposed through HTTP/WebSocket/MCP, limited to the public database.

The same interfaces carry **capability calling**. Nodes declare actions (frame type 26), callers invoke them (27), and results return (28); only new type values were added, and execution lives in shells so the core logic does not grow. In the current implementation, `status` and `files.list` (shared-directory filenames only; path parameters rejected) are level 2, while `light.sim` is level 3. Level-3 execution requires owner confirmation plus caller-ID allowlists checked at both HQ and node, owner token at the gateway, random call IDs with node-side replay protection, and no queueing or automatic retry of executing calls. The public pool refuses calls. There is no shell access and no arbitrary path access. Capability calling changes the value proposition from *AI can see the world's devices* to *AI can also act through them*, under stricter gating than reading.

![IPIN architecture](fig-architecture.png)

*Figure 1. IPIN architecture.*

![IPIN three layers](fig-three-layers.png)

*Figure 2. Three layers: data do not pass through the middle layer.*

## 3. Implementation

The core is pure native C with no OS calls: identity, frame pack/unpack, storage structures, indexing/retrieval, and classification. Network, files, time, and randomness are fed by thin platform shells (Linux, Windows, Android, macOS, universal mini). Compiled machine code runs directly without a runtime. Compatibility ranks first, stability second, speed/lightness next. There is no GUI in the base; operation is by command line with numbered, concise menus. The base/product surface is English-only. The separate deployment tool is outside the base, may be larger, and is bilingual (Chinese/English): it bundles the mini and common platform payloads with SHA-256 manifest checks, auto-detects OS/architecture, installs the matching build in one click, can push installation to other devices (announcement/ADB/SSH discovery), and verifies deployment by the acceptance rule below. Unknown systems receive a mini fallback explanation rather than a forced install.

Local classification uses 6 categories and 50 Chinese/English keywords (27 tests passed; measured size increase 1,833 bytes), so every node can tag without bloating the base. Strong nodes plug in a ranker (`ipin_ai_ranker`: rule/TF-IDF/ONNX/HTTP). On a small set of 10 rewritten queries measured 2026-12-26, rule ranking scored hit@1 0/10 while TF-IDF and a local `bge-small-zh` int8 embedding model (23.9 MB, run on a computer, not a phone) scored 10/10; the sample is too small to extrapolate, and HTTP embedding was not tested. The middle-layer sample combines SQLite FTS5, vector representation, and an automatic tag graph; directory records store tags only, with body-marker leakage measured at zero in database byte scans.

Deployment acceptance is defined operationally: a device counts as deployed only if (1) real data are reported, (2) its local/HQ database entry is actually created, and (3) another device can actually query and find it. Missing any one is PARTIAL. This rule is used throughout the evaluation.

## 4. Evaluation

All numbers below are real measurements with dates; methods are summarized so they can be recomputed. Latency/report/search measurements were taken 2026-12-26 01:19--01:24 CST (low-load period), each node using an independent probe identity: ping n=10, TCP connect n=10 median, report (`REGISTER+REPORT+HEARTBEAT`, whole process) n=5 median, search n=5 median with hits=1 each round. Whole-process timing includes startup. Single-period, small-n results should not be read as peak-load guarantees.

### 4.1 Size and resources

Complete single-file builds measured around 2026-12-26 were on the order of 100--170 KB (snapshot-dependent; e.g., Linux optimized 92,344 B in the optimization batch, Windows 153,600 B, Android arm64 about 152 KB, APK about 131--135 KB, macOS arm64/x86_64 cross-compiled builds in the same range). The universal mini core logic segment on Thumb was about 1,018 B, with Ed25519 mathematics dominating total size; no true low-end Bluetooth-chip run has been verified. Identity directories were about 50 B. The Alibaba Cloud HQ process used RSS 3,224 KB (systemd MemoryCurrent 3.69 MB) at measurement time; the gateway process RSS was 18,088 KB. A Windows resident node used about 5.2 MiB working set and 0.078 s cumulative CPU over about 24 minutes. Training/heavy work is never placed on the author's phone; phones serve as reporting/survival nodes only.

### 4.2 Latency, report, search

| Path | Ping avg (n=10) | TCP median | REPORT median (n=5) | Search median (n=5) |
|---|---:|---:|---:|---:|
| Loopback to HQ (Hangzhou ECS) | 0.053 ms | 0.68 ms | 9.85 ms | 6.47 ms |
| Kunshan PC to Hangzhou HQ | 19 ms | 19.69 ms | 94.58 ms | 53.29 ms |
| Azure Japan to Hangzhou HQ | 87.57 ms | 87.18 ms | 337.45 ms | 177.92 ms |

Report/search times are roughly integer multiples of RTT, consistent with sequential frame round trips, plus a 6--10 ms loopback process/local baseline. Public HTTPS/WebSocket access on port 443 was verified 2026-12-26 (health 200, no/bad token 401, owner token 200, WebSocket upgrade 101 over HTTP/1.1). A real MCP client (official SDK over stdio) connected and exercised device listing, search, write, and delete; the Claude host application itself was not tested. Gateway local benchmarks after optimization (2,000 entries/50 nodes, local bench, not production throughput) reached about 1,036 HQ query req/s and 110.8 HTTP search req/s; production throughput was not remeasured.

### 4.3 Survival, mesh, capability, security tests

A Meizu 20 APK foreground-service node completed an 8-hour locked-screen run on 2026-12-26 (01:09--09:09 CST) with 958 heartbeats, maximum gap 41 s, and self-recovery within about 10 s after two HQ disconnects, without duplicate entries. A subsequent 24-hour segment beginning 2026-12-26 11:03:46 CST had **not** completed at draft time. A rooted MatePad Air verified offline-outbox resend: four queued items flushed after hotspot reconnection, marker hits went 0 to 1, and restart deduplication did not increase entries. A Samsung SM-G9900 APK was repeatedly frozen after about 5--6 s by OneUI Freecess despite whitelist/appops/standby settings; locked-screen survival on that firmware is a known limitation, not solved.

Node-mesh tests on 2026-12-26 passed a five-node two-hop suite 17/17 (announcement discovery, level-1 presence without read, level-2 read, level-3 read/delete, tampered ciphertext rejected, relay metering recorded) and a four-hop local test. Real LAN UDP announcement worked both ways between PC and phone; BLE broadcast discovery worked both ways; BLE GATT frame transport succeeded on Samsung-to-tablet and PC-to-tablet legs (378-byte signed frame, 26 fragments, hash consistent). The phone-as-peripheral BLE leg, LoRa radio, dynamic routing, and NAT mesh remain unverified. Infrared mini-announce transmission from the phone succeeded repeatedly (24-byte, 38 kHz); reception was not verified.

Capability calling was tested 2026-12-26 on a Windows PC and the MatePad Air against an isolated HQ: status/files/light actions, refusal without confirmation, refusal for strangers, allowlisted confirmed on/off, unknown-capability refusal, gateway owner/non-owner and public-pool refusal (gateway tests 9/9), with core/gateway/dual-database regressions passing. The light is simulated; no real hardware actuator was driven, and capability calling was not deployed to production. Security work included a core attack suite (58/58), sanitizer runs over six test suites, and 200,000 malformed fuzz rounds without findings in that batch; this is not an external audit.

### 4.4 What is not verified

Explicitly unverified at draft time: 24-hour survival completion; ordinary-person installation by a non-developer (the highest-priority remaining validation); ESP32 real hardware (board had not shipped/arrived; only cross-compiled objects, a linked bare-metal ELF, and same-source harness results exist); real iPhone/iPad (iOS Simulator harness passed via a private CI Mac runner on 2026-12-26, and macOS smoke passed there; personally owned Mac and real iOS device untested); Samsung locked-screen survival; symmetric-NAT direct punching; LoRa/infrared reception; real Claude/Cursor client onboarding; public compatibility-report collection at scale; external security audit, persistent replay guard, and forward secrecy. Compatibility/deployment data from outside users do not yet exist; any future collection must be explicit opt-in, limited to deployment outcome/device/system/survival, never user content.

## 5. Limitations

IPIN's hard problem is adoption, not basic code. Without users the node network is empty, and vendors may not integrate; walled gardens are a business choice, not only a technical gap. Data accuracy is not guaranteed by provenance: signatures prove who reported, not that the report is true. User trust must be earned through honest permission defaults, sandboxing, owner-only uninstall, and open code. The middle layer reduces AI load but introduces directory freshness and tag-quality questions that small tests cannot settle. Capability calling is the most dangerous surface and is therefore the most gated; simulated-light success must not be read as safe control of real actuators. Finally, the evaluation is small: few devices, one low-load measurement window, simulated nodes for scale, and no ordinary-user study. Claims are accordingly PARTIAL.

## 6. Related Work

Mesh networking, Bluetooth Mesh, LoRa networks, and IPFS provide relay or content addressing, but not unified permissioned device-data reporting for AI. Tailscale/ZeroTier provide private connectivity, not a data layer. Home Assistant and Matter address smart-home control/interconnection for supported new devices, not old-device retrofit into an AI knowledge base. MQTT/CoAP are transports that IPIN can bridge, not unified identity/permission/query systems. EnvoyMesh is the closest adjacent system we found: device networking with Ed25519 identity and knowledge-base/RAG peer query, but desktop-heavy, without old-device one-click server conversion, unified reporting, a tiny native core, multi-signal non-disconnection, dual-database public sharing, or capability calling as specified here. Agent-addressing and multi-agent fleet projects interconnect agents or models rather than all devices' data. Large-vendor ecosystems interconnect their own devices inside closed gardens; IPIN's claimed difference is the whole combination---all devices including old ones, one-click becoming servers, unified reporting, default read-only three-level permission, tag-only middle layer, ciphertext mesh relay, dual databases, AI-direct parallel interfaces, and gated capability calling---which we did not find as an identical whole in searches through 2026-12-26. Absence of evidence is not proof that no unpublished equivalent exists. IoT-MCP [8] bridges LLMs to IoT through edge-deployed MCP servers and a benchmark; the Device Context Protocol [9] focuses on compact, safety-first LLM control frames for constrained devices. IPIN differs in scope: unified permissioned reporting and query across all enrolled devices (including old devices), tag-only middle-layer navigation, dual databases, ciphertext mesh relay, and three parallel interfaces, with capability calling gated at level 3. MCP capability exposure in manufacturing [10] and MCP server security measurement [11] are complementary.

## 7. Conclusion

IPIN treats the missing layer between connectivity and AI as a unified, permissioned device-data layer: tiny native core, honest capability declaration, three permission levels, tag-only navigation, ciphertext mesh relay, dual databases, three parallel AI/programmer interfaces, and gated capability calling. Real-device measurements show the mechanism runs on phones, a tablet, a PC, and two clouds at small size and acceptable latency, with an 8-hour phone survival result. The remaining work is validation scale---ordinary users, 24-hour survival, ESP32 hardware, real iOS, broader compatibility data---before stronger claims. The intended order is validate, open-source the code, promote, then submit papers with real measured data only.

## Acknowledgments

Developed with Muse AI assistance, as disclosed above. The author is responsible for the work.

## References

[1] D. J. Bernstein, N. Duif, T. Lange, P. Schwabe, and B.-Y. Yang, "High-speed high-security signatures," *Journal of Cryptographic Engineering*, vol. 2, no. 2, pp. 77-89, 2012. doi:10.1007/s13389-012-0027-1.

[2] S. Arciszewski, "XChaCha: eXtended-nonce ChaCha and AEAD_XChaCha20_Poly1305," Internet-Draft draft-irtf-cfrg-xchacha-03, IETF, Jan. 2020 (expired draft; construction as implemented in libsodium). https://datatracker.ietf.org/doc/draft-irtf-cfrg-xchacha/

[3] Y. Nir and A. Langley, "ChaCha20 and Poly1305 for IETF Protocols," RFC 8439, IETF, Jun. 2018. doi:10.17487/RFC8439.

[4] Anthropic / Model Context Protocol contributors, "Model Context Protocol Specification," revision 2025-11-25. https://modelcontextprotocol.io/ (accessed 26 Dec. 2026).

[5] A. Banks, E. Briggs, K. Borgendale, and R. Gupta (eds.), "MQTT Version 5.0," OASIS Standard, 7 Mar. 2019. https://docs.oasis-open.org/mqtt/mqtt/v5.0/mqtt-v5.0.html

[6] Z. Shelby, K. Hartke, and C. Bormann, "The Constrained Application Protocol (CoAP)," RFC 7252, IETF, Jun. 2014. doi:10.17487/RFC7252.

[7] SQLite Consortium, "SQLite FTS5 Extension," SQLite documentation. https://www.sqlite.org/fts5.html (accessed 26 Dec. 2026).

[8] N. Yang, G. Lyu, M. Ma, Y. Lu, Y. Li, Z. Gao, H. Ye, J. Zhang, T. Chen, and Y. Chen, "IoT-MCP: Bridging LLMs and IoT Systems Through Model Context Protocol," arXiv:2510.01260 [cs.DC], 2025. doi:10.48550/arXiv.2510.01260.

[9] D. Yang, "Device Context Protocol: A Compact, Safety-First Architecture for LLM-Driven Control of Constrained Devices," arXiv:2605.26159 [cs.NI], 2026. doi:10.48550/arXiv.2605.26159.

[10] L. M. Vieira da Silva, A. Köcher, and F. Gehlhoff, "Beyond Formal Semantics for Capabilities and Skills: Model Context Protocol in Manufacturing," arXiv:2506.11180 [cs.SE], 2025; IEEE ETFA 2025. doi:10.1109/ETFA65518.2025.11205601.

[11] M. M. Hasan, H. Li, E. Fallahzadeh, G. K. Rajbahadur, B. Adams, and A. E. Hassan, "Model Context Protocol (MCP) at First Glance: Studying the Security and Maintainability of MCP Servers," arXiv:2506.13538 [cs.SE], 2025. doi:10.48550/arXiv.2506.13538.

[12] J. Benet, "IPFS - Content Addressed, Versioned, P2P File System," arXiv:1407.3561 [cs.NI], 2014. doi:10.48550/arXiv.1407.3561.

[13] Connectivity Standards Alliance, "Matter" specification (1.0, Oct. 2022; later revisions), and Home Assistant, "Matter" documentation. https://rc.home-assistant.io/connectivity/matter/ (accessed 26 Dec. 2026).

[14] Tailscale Inc., "How Tailscale works," and ZeroTier Inc., "ZeroTier Protocol" documentation (accessed 26 Dec. 2026). Overlay connectivity systems; cited for layer distinction only.

[15] EnvoyMesh contributors, "EnvoyMesh: Secure P2P Agentic Mesh," GitHub repository. https://github.com/allenpeng0705/EnvoyMesh (accessed 26 Dec. 2026).
