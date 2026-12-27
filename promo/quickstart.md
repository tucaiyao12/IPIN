# IPIN 5-minute quickstart — old tablet / old computer (draft, PARTIAL — not published)

Author: Tu Caiyao (涂财铫), Independent Researcher. Concept and standard by the author; implementation developed with Muse AI assistance, disclosed.
Mark: `IPIN by Tu Caiyao Ciallo~(∠・ω< )`

> **Status first:** PARTIAL / early. Validated on the author's own devices only; no public users yet; ordinary-person validation is still pending. "5 minutes" is the design target for this walkthrough, **not** a measured ordinary-person result. If a step below does not match what you see, trust your screen and stop — do not force it.

**Goal of this page:** one closed loop on a spare old tablet or old computer —
install → owner approves → AI queries it → you revoke → you uninstall (wipe) → you restore.
You should finish knowing exactly how to undo everything you just did.

## Before you start (1 minute)

- Pick a device you own and can afford to wipe: an old Android tablet/phone, a Windows PC, or a Linux machine. Those are the real-device-verified platforms (author's devices, 2026-12-26).
  - Known exception: Samsung OneUI freezes the APK on locked screen after ~5–6 s — do not use a Samsung phone for a first locked-screen test.
  - Not verified: real iPhone/iPad (Simulator harness only; iOS form is client / intermittent node, no resident-background promise), personally owned Mac (GitHub-hosted Mac runner only), ESP32 real hardware (compiled/simulated only).
- Have the bilingual one-click tool ready (`ipin-tool.pyz`, 1,605,447 B in the current Batch E 2026-12-26 build; sizes change per build — see `measured-numbers.md`). The tool carries built-in payloads (e.g. Android APK v0.2.9, 188,929 B; Linux 187,288 B; Windows 244,736 B, same dated snapshot) and auto-detects the target.
- Optional but recommended: run the tool's **sandbox trial** first. IPIN formal deployment is native resident software, not sandbox software; the trial lets you inspect behavior before installing, then convert to formal deployment or delete cleanly.
- Decide where you will keep your **seed backup** (offline, only you). You will be asked to save it at install time. There is no backdoor: forgot password + no seed backup = wipe, reinstall, old data lost.

## Step 1 — Install (press `2`)

Do: open the tool, press `2` (one-click install). It auto-detects the device and installs the matching build. Save the seed backup when prompted.

Expected: the tool verifies three things, in order — **reported ✓, stored ✓, found ✓** (a unique marker is reported by the device, stored, then found by query, `hits=1` in the author's tests). All three = deployed. Missing one = not deployed; the tool should say so rather than claim success.

Stuck points:
- Auto-detect picks nothing / wrong target → stop, check the device is powered, unlocked for install, and on a reachable network; do not install a build meant for another platform.
- Report succeeds but "found" fails → the node may be awaiting approval (Step 2) or unreachable. Symmetric-NAT direct connection does not work; relay fallback is the default — a slow first connection can be normal, a silent success claim is not.
- You skipped the seed backup → go back and save it now, before putting anything you care about on the node.

## Step 2 — Owner approves the join

Do: as the owner, approve the new node joining your layer (joining is approved layer by layer: node → middle layer, middle → high layer; a node may also join a high layer directly, simpler but without middle-layer indexing).

Expected: before approval, an unapproved stranger gets level-1 presence only (can sense the device/capabilities exist, cannot read data); a stranger level-2 query is rejected with zero content returned (verified in production upgrade test, 2026-12-26). After your approval, the node is readable at the default level.

Stuck points:
- You do not recognize the joining node → do not approve. Approval is the security decision; there is no "approve now, check later" shortcut in this walkthrough.
- Node approved but still not found → check heartbeat: nodes heartbeat about every 30 s. Offline reports queue in an outbox and flush on reconnect (tablet test: 4 queued items flushed, dedup on restart), so give it a reconnect cycle before reinstalling.

## Step 3 — AI queries it (read-only by default)

Do: from your AI client / interface (native frames, MCP for AI tools, or HTTP API + token — same data, same permission rules), search for something that exists only on that old device, then list its capabilities and read its level-2 status.

Expected: the result names the old device as the source. The original stayed on the device; the middle layer held only tags/directory; the AI fetched the current original at query time. Level 2 (read-only) is the default. A level-3 action (modify/control) without owner confirmation is rejected — in the author's AI-as-caller test, non-owner level-3 returned 403, and the owner-confirmed action toggled a **simulated** light (`light.sim=on (simulated)`; real hardware actuator unverified). Real Claude/Cursor MCP client use is also unverified — the MCP test was stdio-level.

Stuck points:
- Search finds nothing → confirm the item is actually on the device and the node was approved (Step 2); check the device is awake/online (Samsung locked-screen freeze, above).
- AI can read but you expected it to control → that is the permission model working. Level 3 needs owner confirmation, per capability; do not "fix" it by sharing level 3 broadly.
- Latency feels high → dated low-load measurements exist (e.g. computer→HQ search 53.29 ms median, n=5, 2026-12-26), but your network is your network; do not treat those numbers as a promise.

## Step 4 — Revoke

Do: in the tool's permission switches, downgrade or revoke what you granted: remove the item from the shared pool if you added any (shared pool is **off by default**; you add items one by one), and/or downgrade the node's level. The owner sits above level 3 and can downgrade or revoke at any time.

Expected: revocation takes effect immediately. A public/shared copy is deleted on revoke (public sharing is a physically separate database you copy selected items into, one-way). Re-run the Step 3 query: the revoked data/capability should no longer be readable/callable by the revoked party.

Stuck points:
- Still readable after revoke → you may be querying as the owner (owner access is above the levels), or revoking a different item than the one shared. Re-check which identity is asking before assuming revocation failed.
- You shared a level-3 capability → it should have been off by default and enabled per item only, with parameter whitelist, rate limit, time window, revocation, and call records. Data level 3, code execution, data modification/deletion, and permission changes are never shared; if your build offers to share those, stop — that contradicts the standard.

## Step 5 — Uninstall (owner wipe)

Do: use the tool's dedicated wipe, after owner verification. Anti-delete applies against everyone **except** the owner; the owner wipe removes identity keys, private database, shared pool, deployment layers, and guardian — like a factory reset.

Expected: the node disappears as that identity; reinstalling creates a **new** identity. Honest layer note: most devices get application-layer guardian protection; true firmware embedding needs vendor signatures on closed devices — IPIN states the actual deployment layer and does not claim firmware where it is not.

Stuck points:
- Wipe asks for verification you no longer have (forgot password, no seed) → there is no backdoor and no recovery shortcut. The documented path is wipe-and-reinstall with a new identity; old data is lost. This is by design, and it is why Step 1 insists on the seed backup.
- Selling/giving away the device → wipe first, then hand it over; verify the node no longer appears under your layer.

## Step 6 — Restore

Do: reinstall with the tool and use identity backup/restore with your saved seed to bring back the same identity, then re-approve the join as owner (Step 2) and re-run one query (Step 3).

Expected: same identity, owner-approved again, query finds the device. What restore does **not** promise: resurrecting data you wiped in Step 5 without a backup. Seed = identity material; treat a leaked seed as a leaked identity (in the author's production deployment the gateway holds the owner seed in a 0600 file and in memory — a leaked gateway seed equals one approved node; seed rotation is unverified. See `security-privacy.md`.)

Stuck points:
- Restore rejects the seed → check you are using the seed from this identity, entered exactly; do not generate a new identity and expect old approvals/data to follow it.
- Restored but not found → same checks as Step 2: approval state, heartbeat (~30 s), outbox flush on reconnect.

## What "done" means — and what it does not

Done = you installed, approved, queried read-only, saw level 3 refused without you, revoked, wiped, and restored — on your own spare device, with your own seed in your own keeping.

Not proven by this walkthrough: ordinary-person ease (validation pending), 24-hour phone survival (8-hour locked-screen segment completed on the author's Meizu 20, 958 heartbeats, max gap 41 s, 2026-12-26; the 24-hour run was still in progress), real hardware actuation (light simulated), ESP32/LoRa real hardware, external security audit (none yet), public users (none yet). PARTIAL means PARTIAL.

---

*IPIN by Tu Caiyao Ciallo~(∠・ω< ) — quickstart draft, not yet published. Numbers: `measured-numbers.md` (2026-12-26 snapshot).*
