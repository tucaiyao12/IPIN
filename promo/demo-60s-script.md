# IPIN 60-second demo script (draft, PARTIAL — not filmed, not published)

Concept: an old phone becomes a server; AI finds its data through one interface.
Author: Tu Caiyao (涂财铫). Implementation developed with Muse AI assistance (disclose on screen / in description).
Mark on end card: `IPIN by Tu Caiyao Ciallo~(∠・ω< )`
Honesty rules: real devices, real screen capture, no staged numbers. If a step fails on camera, keep the failure or re-shoot honestly; do not fake a hit. Label the video "early / PARTIAL" in the description.

## Shot list (60 s)

**0–5 s — Hook.**
Old phone in a drawer, dusty. Hand picks it up.
Voiceover/text: "This old phone is about to become a server."

**5–15 s — One-click install.**
Open the IPIN tool, press `2` (one-click install). Tool auto-detects the device, installs the matching build.
Text overlay: "One tool. Auto-detect. No account setup marathon."
Show the real menu; do not speed-ramp past a failure.

**15–25 s — It reports.**
Tool shows: reported ✓, stored ✓, found ✓ (unique marker, `hits=1`).
Text: "Deployed means three things: real report, real database, real query. Missing one = not deployed."

**25–40 s — AI queries it.**
On the computer, ask the AI client (MCP) to search for something only on that phone (e.g. a note file placed there before filming; say so in the description).
AI returns the entry with the phone's name as source.
Text: "Data stayed on the phone. The middle layer only tagged it. AI fetched the original."

**40–50 s — Permission.**
Try a level-3 action without owner confirmation → rejected (show the real 403 / refusal).
Then owner confirms → simulated light toggles. Label on screen: "simulated light — real hardware actuator not yet verified."
Text: "Default read-only. Control needs the owner."

**50–60 s — Close.**
Phone back on the desk, heartbeat ticking. Other devices (computer, tablet, server) listed as nodes.
Text: "Every device a server. One interface for AI. IPIN — early, PARTIAL, open source coming."
End card: `IPIN by Tu Caiyao Ciallo~(∠・ω< )` + "Concept by Tu Caiyao; implementation developed with Muse AI assistance."

## Description template

IPIN (Information Processing Interconnection Network) turns devices — including old ones — into permissioned servers that AI can query through one interface (native frames / MCP / HTTP API).
Status: PARTIAL. Real-device validated on the author's devices; ordinary-person validation and 24-hour survival still pending; ESP32 real hardware unverified; no external security audit yet.
Concept and standard by Tu Caiyao (涂财铫), Independent Researcher. Implementation developed with Muse AI assistance.
The note file the AI finds was placed on the phone before filming. The light is simulated.

## Filming checklist

- [ ] Use the current tool build; verify version on camera if asked.
- [ ] Unique marker word generated fresh; show `hits=1`.
- [ ] Show one real rejection (level 3 without confirmation).
- [ ] No numbers on screen that are not in `measured-numbers.md`.
- [ ] End card carries PARTIAL + AI-assistance disclosure + mark.

## v1 draft note (2026-12-26)
Opening comparison: before = port mapping/DDNS/certificates/vendor APIs, many devices cannot; IPIN = press 2, owner approval, AI one-interface query/call. Pipes (internet/Bluetooth/AI API) vs IPIN data layer stated on screen. Draft files demo-v1-en.mp4 / demo-v1-zh.mp4, not published.

## v2 full-loop note (2026-12-26)
demo-v2-zh.mp4 / demo-v2-en.mp4 (65.0s, 1280x720, no audio): install (pending, not fake-success) -> owner approve -> search hits=1 -> share one item then revoke (titles [] ) -> backup, uninstall/wipe (identity_gone, root empty) -> restore check. Terminal lines are excerpts of a real isolated local run (demo-v2-capture.txt; owner code never shown). Real-device clip reused from v1 (MatePad Air) and labelled on screen. Missing shots stated on screen: ordinary person on a real phone end-to-end, phone push approval (not wired), other-device screen after revoke, real-phone uninstall. PARTIAL, not published.
