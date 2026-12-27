# IPIN Company Outreach — Drafts Only, Do Not Send

Status: PARTIAL. Prepared 2026-12-26. Nothing sent.
Send only after: ordinary-person validation, 24h survival, paper DOI, open-source code, Tu Caiyao approval.
Identity in all drafts: Tu Caiyao, Independent Researcher. No school, no location.
Mark: `IPIN by Tu Caiyao Ciallo~(∠・ω< )`

Placeholders to fill before sending:
- [DEMO_URL] 60-second demo video
- [DOI] Zenodo preprint DOI
- [REPO] open-source repository (currently concept-only: https://github.com/tucaiyao12/IPIN)

## Channels (public sources checked 2026-12-26)

| Company | Channel | Source | Verified |
|---|---|---|---|
| Anthropic / Claude | Developer portal claude.ai/directory/manage (MCP connector submission, paid plan); mcp-review@anthropic.com for submission questions | https://claude.com/docs/directory/publish ; https://claude.com/docs/directory/submission-status | Portal+email from official docs |
| OpenAI | No public dev-rel email found; sales contact form only per Help Center; community forum. sales@openai.com / partnerships@openai.com appear in old community posts | https://help.openai.com/en/articles/9047878-how-can-i-contact-sales?silentLogin=done ; https://community.openai.com/t/access-to-foundry-higher-limits/305779 | Form verified; emails UNVERIFIED (old community posts) |
| Meta / Muse | Muse Connector Platform form muse.ai/platform (MCP/API connector submission); dev.meta.ai contact-sales | https://stacktr.ee/blog/muse-connector-platform ; https://dev.meta.ai/contact-sales ; https://developers.meta.com/blog/meta-connect-recap/ | Platform reported by third parties + Meta blog; form itself not opened — UNVERIFIED firsthand |
| DeepSeek | service@deepseek.com (formal/business); api-service@deepseek.com (developer platform) | App Store / Google Play listings; https://deepwiki.com/deepseek-ai/deepseek-v3.2-exp/8.2-license-and-community | Emails from store listings; partnership routing UNVERIFIED |
| Arm | Contact page https://www.arm.com/company/contact-us ; info@armchina.com listed there; editorial@arm.com (press) | https://www.arm.com/company/contact-us ; https://newsroom.arm.com/blog/raspberry-pi-pico-2-arm-cortex-m33 | Contact page verified; right team UNVERIFIED |
| MCP ecosystem | Official MCP Registry via mcp-publisher CLI (server.json, GitHub namespace); Glama, Docker MCP Catalog, awesome-mcp-servers | https://trymy.app/blog/how-to-submit-an-mcp-server-to-directories ; http://specway.com/blog/mcp-directories | Third-party guides checked Dec 2026; recheck before submitting |

Note on the "Claude destroyed physical books for data" claim: not verified in this research. Do not put it in any email. Pitch on first-hand device data with provenance instead.

---

## 1. Anthropic / Claude (MCP directory + feedback)

To: mcp-review@anthropic.com (after portal submission) / portal listing text
Subject: IPIN — one MCP interface to query and call every device a user owns

Hello MCP team,

I built IPIN (Information Processing Interconnection Network), an open protocol and reference system that turns devices — old phones, tablets, PCs (ESP32-class boards: compiled only, real board not yet verified) — into a server AI can query and call through one interface. IPIN exposes MCP, HTTP API, and a native frame protocol in parallel, with three permission levels (default read-only), owner-approved joining, and a public sharing pool.

Status is honestly PARTIAL: real-device tested, paper preprint [DOI], demo [DEMO_URL], code [REPO]. I am submitting the MCP connector for the directory and would value feedback on the permission model.

Tu Caiyao, Independent Researcher
IPIN by Tu Caiyao Ciallo~(∠・ω< )

## 2. OpenAI (form / forum post text; email unverified)

Subject: IPIN — a device data layer for agents: one interface, every device

Hello OpenAI developer team,

Agents today integrate device data vendor by vendor. IPIN is an open protocol + reference system where each device runs a tiny native node, declares its data and capabilities, and AI queries or calls it through one MCP/HTTP interface under owner-set permission levels (default read-only, level-3 actions need owner confirmation).

PARTIAL and measured, not a concept slide: demo [DEMO_URL], preprint [DOI], code [REPO]. I would value feedback, and guidance on listing in your plugin/MCP directory.

Tu Caiyao, Independent Researcher
IPIN by Tu Caiyao Ciallo~(∠・ω< )

## 3. Meta / Muse (connector platform form text)

Product: IPIN — Information Processing Interconnection Network
One-liner: One connector that lets Muse query and call every device the user owns.

IPIN nodes run on old phones, tablets and PCs; ESP32-class builds compile only, real-board run not yet verified. Each node declares data and capabilities; Muse reaches them through one MCP interface with three permission levels, default read-only, owner-approved joining, and owner confirmation for control actions. Data stays on the device; a middle layer only tags and navigates.

Status PARTIAL, real-device tested. Demo [DEMO_URL], preprint [DOI], code [REPO].
— Tu Caiyao, Independent Researcher. IPIN by Tu Caiyao Ciallo~(∠・ω< )

## 4. DeepSeek

To: service@deepseek.com
Subject: IPIN — an open device data layer giving models first-hand device data

Hello DeepSeek team,

Models are hungry for data, but device data is locked in vendor silos. IPIN is an open protocol and reference system: every device becomes a server, declares data and capabilities, and AI queries first-hand data with provenance through one MCP/HTTP interface, under owner permission (default read-only).

PARTIAL, real-device tested. Demo [DEMO_URL], preprint [DOI], code [REPO]. Feedback welcome; happy to discuss how DeepSeek models could call IPIN nodes.

Tu Caiyao, Independent Researcher
IPIN by Tu Caiyao Ciallo~(∠・ω< )

## 5. Arm

Subject: IPIN — a tiny native-C device protocol for AI (ESP32-class builds compile, real board pending)

Hello Arm team,

IPIN is an open protocol + reference system turning every device into an AI-queryable server. The core is native C, small enough for low-end chips, with signed identity, three permission levels, and multi-signal relay (internet, LAN, Bluetooth) so connection does not break. A middle layer only tags and navigates; data stays on device.

PARTIAL, tested on real Android/PC/server devices; ESP32-class objects compile, real-board test pending. Demo [DEMO_URL], preprint [DOI], code [REPO]. I would value feedback from your IoT/developer team.

Tu Caiyao, Independent Researcher
IPIN by Tu Caiyao Ciallo~(∠・ω< )

## 6. MCP ecosystem (registry / Glama / awesome list description)

Name: IPIN
Description (≤100 chars): Query and call every device you own through one MCP interface. Old devices become servers.
Long: IPIN (Information Processing Interconnection Network) nodes run on phones, tablets and PCs (ESP32-class: compiled only, real board unverified), declare data/capabilities, and expose them to AI via MCP with three permission levels (default read-only), owner-approved joining and a public sharing pool. PARTIAL, real-device tested. Demo [DEMO_URL] · Preprint [DOI] · Code [REPO]
— Tu Caiyao, Independent Researcher. IPIN by Tu Caiyao Ciallo~(∠・ω< )

## Sending rules
- One company at a time, personalize first line, no mass send.
- Fill placeholders only with live links; recheck channel pages on send day.
- No school/location/age. No unverified claims about any company.
- Replies drafted for Tu Caiyao approval before answering.
