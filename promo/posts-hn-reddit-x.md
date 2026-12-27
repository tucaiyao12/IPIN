# IPIN launch post drafts — Hacker News / Reddit / X (PARTIAL, not published)

Rules for all versions: say early/PARTIAL up front, disclose AI-assisted implementation, credit Tu Caiyao, use only numbers from `measured-numbers.md`, do not claim to replace the internet, do not mention military use. Post only after validation + author's timing decision. Mark: `IPIN by Tu Caiyao Ciallo~(∠・ω< )`

---

## Hacker News — Show HN draft

**Title:** Show HN: IPIN – every device becomes a permissioned server AI can query (early)

**Body:**

Hi HN. I'm Tu Caiyao, an independent researcher. IPIN (Information Processing Interconnection Network) is my attempt at the layer I think AI is missing: unified device identity, permission, reporting, and query, so an AI can ask "which of my devices has X?" and fetch the original under the owner's rules, instead of integrating dozens of vendor silos.

Design in one paragraph: a tiny native C core (identity = permanent Ed25519 key ID, frozen frame protocol, additions only) runs on every device; data stays on the device; a middle layer stores only tags/directory ("data does not pass through the middle layer, it is only tagged by it"); a high-layer AI navigates and fetches originals at query time. Three permission levels, default read-only; each capability/code item graded separately; private/public dual databases (public copy is owner-selected, revocable, fixed read-only; data level 3 is never shared). Joining is approved layer by layer. One interface, three native forms: device frames, MCP, HTTP API + token. Multi-signal relay (internet/Bluetooth/…) with offline outbox: slow is fine, disconnection is not.

Honest status: PARTIAL. It runs on my own devices — computer, phones, tablet, two cloud servers. Measured 2026-12-26: 8-hour locked-screen phone survival (958 heartbeats, max gap 41 s; 24-hour run in progress), AI-as-caller over HTTP/MCP with non-owner level-3 rejected, core attack tests 58/58. Not yet: ordinary-person validation, ESP32 real hardware, external security audit, public users. Samsung OneUI freezes the APK on locked screen; symmetric-NAT direct is unreliable so relay is the fallback. Signatures prove who sent data, not that it's true.

Concept and standard are mine; implementation was developed with Muse AI assistance, disclosed here and in the repo. Apache 2.0, no patent. Code release is staged after validation; the public repo currently holds concept/standard docs for timestamp.

I'd especially like criticism on: the permission model, the middle-layer tag design, and whether the frozen-core approach can survive real-world adoption.

IPIN by Tu Caiyao Ciallo~(∠・ω< )

---

## Reddit draft (r/selfhosted / r/opensource tone — pick one subreddit, read its rules first)

**Title:** I turned my old devices into permissioned servers an AI can query — IPIN (early, PARTIAL)

**Body:**

Every vendor wants its own account, app, and data silo. I wanted the opposite: install one tiny thing on any device — including old phones — and it becomes a server with a permanent identity, owner-controlled permission (default read-only), and one interface AI tools can query (MCP / HTTP API / native frames).

How it works: data stays on the device. A middle layer only holds tags saying which node has what; AI fetches the original when asked. Nodes announce identity/capability (never data), relay ciphertext for unreachable nodes, and queue offline reports until a signal returns. Public sharing is a separate database the owner copies selected items into; revoke and the copy is deleted.

Status, honestly: PARTIAL, running on my own gear only. 8-hour phone survival measured, 24-hour in progress. No public users, no external audit yet, ESP32 hardware unverified. I'm Tu Caiyao; concept/standard mine, implementation developed with Muse AI assistance. Apache 2.0.

What would make you trust something like this on your devices — or never install it?

IPIN by Tu Caiyao Ciallo~(∠・ω< )

---

## X / Twitter thread draft

1/ Every device becomes a server. Data stays on the device. AI queries it through one interface, under the owner's permission. That's IPIN — Information Processing Interconnection Network. Early / PARTIAL, built and measured on my own devices. 🧵

2/ The internet moves packets. It doesn't give AI unified device identity, permission, or query. Every vendor silo is another integration. IPIN is a data layer above the internet, not a replacement for it.

3/ Three layers: nodes keep originals; the middle layer only tags ("data does not pass through the middle layer"); the AI brain navigates and fetches what it needs. Default read-only. Control needs the owner.

4/ Measured 2026-12-26: 8-hour locked-screen phone node, 958 heartbeats, max gap 41s. AI search + capability call over MCP/HTTP; non-owner control rejected. Attack tests 58/58. 24h run + ordinary-person validation still pending — PARTIAL means PARTIAL.

5/ Honest open source, no patent. Concept by me, Tu Caiyao; implementation developed with Muse AI assistance. Code staged after validation.
IPIN by Tu Caiyao Ciallo~(∠・ω< )

---

## Posting checklist

- [ ] Validation done + author says go (do not post early).
- [ ] Links point to the public repo; no private CI links.
- [ ] Numbers re-checked against `measured-numbers.md` on posting day.
- [ ] Reply to criticism with facts; draft replies for author approval where identity/money is involved.
- [ ] No military framing, no "replace the internet", no user-count claims.
