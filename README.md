# IPIN — Information Processing Interconnection Network

信息处理互联网络（信互网）

**Every device becomes a server. Information is processed, interconnected, and managed as one network.**

## Vision
> 让世界数据互联调用，让世界全部成为 AI 知识库。
>
> Let the world's data interconnect and be callable. Let the whole world become an AI knowledge base.
>
> — Tu Caiyao, 2026-12-25

Devices become servers so data has a home. The protocol interconnects them so data can find and call each other. Unified management with retrieval AI turns the whole network into one knowledge base that AI can query.

## Idea
- Any device (old phone, laptop, PC) installs a small node and becomes a server.
- Devices report information in a unified format to a headquarters.
- Capable nodes run retrieval AI that recognizes, classifies, and indexes the information.
- All information is managed uniformly and queried through one entrance.
- Optional small AI on each device extracts relevant knowledge for large AI on the internet.

## Identity
- Fixed ID = Ed25519 public key encoding (256-bit space, permanent, survives network/IP changes).
- Three key layers: fixed identity key signs time-rotating keys and one-time session keys.
- Human-readable names are self-chosen; headquarters maps name -> ID -> current address.
- IP is only a temporary address, never identity.

## Core rule
The underlying protocol (identity / interconnection / reporting) is frozen and versioned.
Upper-layer applications are free to build. Modified protocols lose compatibility certification and network access, so all devices stay interconnected.

## Architecture
Native C core, no GUI, no runtime environment. The core does only basic computation (identity, protocol, storage, retrieval) and never touches the operating system. Windows / macOS / Android / Linux each get a thin shell that adapts the system and feeds the core; the core is one copy, unchanged. Compatibility first, stability second, speed and lightness next.

## Status
- 2026-12-25: headquarters + device nodes + keyword retrieval prototype loop verified locally.
- 2026-12-25: native C identity core verified — seed generates permanent `ipin1` ID, signing and verification pass, forged messages rejected.
- 2026-12-25: protocol v1 verified — signed frames for REGISTER / REPORT / HEARTBEAT / QUERY / RESULT; tampered payload and tampered type both rejected.
- Standard draft v0.1 in this repository. Real-device loop is next.

## Author
Tu Caiyao （涂财铫）, 2026-12-25.

## Attribution
IPIN was created by Tu Caiyao in 2026. If this work, its idea, or its protocol helps your project, please keep this attribution and the NOTICE file, as required by the Apache 2.0 license.
