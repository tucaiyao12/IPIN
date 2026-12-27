# IPIN FAQ (draft, PARTIAL — not published)

Author: Tu Caiyao (涂财铫), Independent Researcher. Concept and standard by the author; implementation developed with Muse AI assistance, disclosed.
Mark: `IPIN by Tu Caiyao Ciallo~(∠・ω< )`
Status reminder for every answer: early / PARTIAL, author's devices only, no public users yet.

## How is this different from the internet? Are you replacing it?

No. The internet solves connectivity — packets from A to B. It does not solve unified device identity, permission, reporting format, or AI-callable access. IPIN is a data layer above the internet: it unifies the device-data segment (identity, permission, reporting, query, capability calling) and treats TCP/HTTPS/UDP/Bluetooth as replaceable pipes. Like the web was an application layer above the internet, IPIN aims to be the device-data layer above it.

## How is this different from search engines / AI web search?

Search engines copy pages into a central index and AI reads second-hand copies. In IPIN, originals stay on live devices with identity, owner, permission level, and signature. The middle layer stores only tags and a directory; AI fetches the current original from the node at query time. That gives provenance and live state — but it does not guarantee content truth, coverage, or retrieval quality. Signatures prove who sent data, not that it is true.

## Is my data uploaded to your server?

No central data lake by design. Originals stay on your devices. The middle layer holds tags/directory only. A headquarters/relay forwards ciphertext it cannot read. Public sharing is opt-in per item into a physically separate public database; revoking deletes the copy. Deployment-result collection (success/failure, device/system type, survival) is explained in the tool, can be turned off, and never collects content, accounts, or location. Current production collect store holds 2 real survival rows from the author's Android devices; they are not external-user data and must not be quoted as adoption.

## What are the three permission levels?

Level 1: presence only — others can sense the device exists / what capabilities exist, cannot read data. Level 2: read-only — query data, call read-only capabilities. **Level 2 is the default.** Level 3: modify/control — requires owner confirmation. The owner is above level 3 and can downgrade or revoke. Each capability and each piece of code is graded separately by the owner, and the judgment runs in the native C core, not just in a shell or gateway.

## What is the shared pool? Can strangers control my devices?

The shared pool is off by default. The owner puts items in one by one: selected data, read-only capabilities, or read-only code. Placement is pre-authorization, so AI can read/call those items without asking each time; revocation takes effect immediately. Shared level-3 capabilities are off by default and enabled per item with parameter whitelist, rate limit, time window, revocation, and call records. Data level 3 is never shared. Code execution, data modification/deletion, and permission changes are never shared. Untrusted shared code runs only in a sandbox.

Relay and sharing carry **no points, no settlement, and no earnings promise** — only records the owner can inspect.

## Who can join my network?

Joining is approved layer by layer: node → middle layer and middle → high layer both need approval. Unapproved strangers get level-1 presence only; private level-2 data is not readable. A node may join a high layer directly (simpler, no middle-layer index, marked as such).

## Does the gateway hold the owner seed?

In the author's production deployment, yes — honestly stated. The gateway reads the encrypted private store (`store.enc`) with the owner seed (0600 file; the seed is full identity material and enters gateway memory) because native frames have no whole-store dump for gateway search. A leaked gateway seed equals one approved node. Seed rotation is unverified. Self-hosters who do not accept this can run without the gateway search surface; do not copy the author's deployment blindly.

## Can it be deleted? What if I sell the device?

Anti-delete applies against everyone except the owner. The owner wipes through the tool after verification — identity keys, private database, shared pool, deployment layers, guardian — like a factory reset; reinstall creates a new identity. Forgot password with no seed backup: there is no backdoor; wipe and reinstall, old data is lost. Save your seed at install time. Honest layer note: application-layer guardian protection is what most devices get; true firmware embedding needs vendor signatures on closed devices. We state the actual deployment layer and do not claim firmware where it is not.

## Is IPIN sandbox software?

No. Formal deployment is native resident running on the machine, no runtime environment. The tool offers a sandbox trial before installation so you can inspect behavior first, then convert to formal deployment or delete cleanly.

## Why open source? Why no patent?

Honest open source, no patent, fame first — the author's decision. A protocol only matters if the world adopts it; adoption needs inspectable code and a frozen, versioned standard (frame types are additions only, never reused). Apache 2.0 with NOTICE attribution to Tu Caiyao. Code release is staged after validation.

## Was this made by AI?

The concept, standard, and design decisions are Tu Caiyao's. Implementation was developed with Muse AI assistance. That disclosure appears in the README, posts, and paper draft. The author does not claim to have hand-written everything.

## What devices does it run on?

Measured on the author's Windows computer, Android phones/tablet, and Linux cloud servers (x86_64 and aarch64). macOS execution verified on a GitHub-hosted Mac runner; iOS Simulator harness passed. Unverified: real iPhone/iPad, personally owned Mac, ESP32 real hardware (compiled/simulated only), LoRa real radio. iOS form is client / intermittent node — no resident-background promise. Known limitation: Samsung OneUI freezes the APK on locked screen.

## How big is it?

Native builds are in the ~100–200 KB class depending on platform/build (see `measured-numbers.md` for dated snapshots). The bilingual one-click tool with built-in payloads measured 1,463,942 B in the final 2026-12-26 build (APK v0.2.9 184,833 B; Linux 180,888 B; Windows 226,816 B; mesh 90,320 B). The core logic is small; signature mathematics dominates. Exact sizes change per build — quote the dated table, not a slogan.

## What is not done yet?

Ordinary-person validation, 24-hour phone survival completion, ESP32 real hardware, external security audit, public users, real hardware actuator (light is simulated), symmetric-NAT direct connection (relay fallback), production shared-pool enablement (off). PARTIAL means PARTIAL.

---

*IPIN by Tu Caiyao Ciallo~(∠・ω< ) — FAQ draft, not yet published.*

## Why not just port mapping / DDNS / vendor APIs?
Before IPIN, turning an old device into a server meant port mapping, DDNS, certificates, and each vendor's own API and permission system — many old devices cannot do this at all. IPIN: press 2 for one-click install, owner approves the join, and AI queries/calls the device through one interface. Internet, Bluetooth, and AI APIs are pipes; IPIN is the data-management layer above the pipes. (PARTIAL: ordinary-person validation and ESP32 real hardware still pending; do not overclaim.)
