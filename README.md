# IPIN — Information Processing Interconnection Network

信息处理互联网络（信互网）

**Every device becomes a server. Information is processed, interconnected, and managed as one network.**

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

## Status
Early prototype. Headquarters + device nodes + keyword retrieval loop verified locally on 2026-12-25.
Standard draft v0.1 in this repository.

## Author
Tu Caiyao （涂财铫）, 2026-12-25.

## Attribution
IPIN was created by Tu Caiyao in 2026. If this work, its idea, or its protocol helps your project, please keep this attribution and the NOTICE file, as required by the Apache 2.0 license.
