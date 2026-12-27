# IPIN Ecosystem Pack — PARTIAL

Not released, not pushed to the public repository. This pack helps an
ecosystem grow around the frozen IPIN core without changing it:
AI clients connect in one step, devices self-check compatibility,
developers copy working examples, and owners see the public pool work.

| Part | What | Entry |
|---|---|---|
| AI one-click connect | Generate MCP configs for Claude Desktop / Claude Code / Cursor / generic MCP hosts, plus HTTP API notes; `--check` spawns MCP from the generated config and searches | `ai/ai_connect.py`, `ai/README.md` |
| Compatibility self-check | OS/arch/Python, loopback TCP/UDP, writable data dir, disk, clock, gateway health, public pool; JSON report, upload only with explicit `--report-url` | `compat/ipin_compat.py`, `compat/README.md` |
| Developer examples | HTTP API in Python / Node / curl, MCP over stdio in Python | `dev/README.md`, `dev/examples/` |
| Public-pool demo | Owner copies one entry to the separate public database; AI reads it with no token; private entries never appear; revoke deletes the copy | `public-pool/public_pool_demo.py`, `public-pool/README.md` |

Runtime form: deployed IPIN runs natively and resident on the
machine, not in a sandbox; sandbox is only an optional tool trial
and safe execution of untrusted shared code, and the owner's own
code runs natively after level-3 confirmation.
Rules that do not change: three calling levels; no token = level 1
presence only (private level-2 read needs a reader token, unless
the operator explicitly opts into `--allow-anonymous-level2`);
level 2 is read-only with no repeated verification; every
capability/code item is
graded separately (code.list L1, status/files.list/code.read L2,
light.sim/code.run/code.write L3 owner-confirmed). The shared pool is
off by default; the owner opens data/capability/code items one by one
(opening needs owner confirmation, closing does not); a level-3
capability may be shared item by item with parameter whitelist, rate
limit and time window; level-3 data, code execution, data/code
modification and permission changes never enter the pool. Public store
is a separate copy with no private key, fixed level 2; no points;
owner token never goes into AI configs. Collection consent is on by
default and can be turned off in the tool (menu 14); only deployment
success/failure, device system and survival are collected, never
content. No ordinary uninstall: wipe in the tool (menu 10, owner
verification + second confirmation) erases identity/data like
reinstalling the system. Forgot password: seed backup restores the
identity; without the seed there is no backdoor, only wipe and
reinstall as a new identity. Save the seed backup at install time.

## Test

```sh
python3 shell/ecosystem/test_ecosystem.py
```

Loopback only, temp dirs. Evidence:
`shell/evidence-ecosystem-2026-12-26.log`.

## PARTIAL / unverified

- Specific AI hosts (Claude Desktop/Code, Cursor) not tested here;
  the generated config is the standard `mcpServers` stdio form and
  the MCP server is verified by spawning it from that config.
- Compatibility report upload is verified only against a local sink
  and stays explicit opt-in (`--report-url`); there is no public
  compatibility-report endpoint. That is separate from deployment-
  result collection: POST https://ipin.yaoyaoai.top/collect is live
  (menu-14 consent, default on, off stops it; strict whitelist,
  owner-only stats; 2026-12-26 public-443 tested, test row deleted).
- Layered join approval: node->mid and mid->high joins need approver
  approval; unapproved strangers are level-1 presence only (private
  level-2 unreadable; shared pool exposes only owner-shared items,
data copies read-only and a shared light.sim is control); direct-to-
  high without a mid index is labelled `index=none`; grandfather /
  pre-approval per spec-final section 16. Isolated 31/31, core 63/63.
- Production status (evidence logs only, 2026-12-26 CST, PARTIAL): 10:56-11:00 Aliyun HQ upgraded to the core-audit build with the dual-database gateway (shared/public pool off, public.db not created), Azure JP node upgraded, and Windows/tablet/Samsung/Meizu nodes upgraded (APK v0.2.6, identities preserved, unique markers hits=1); 11:25 the optimization batch was deployed to production HQ (160,560 B, sha256 71c1ff04...) and gateway (70,011 B, sha256 1ae92ff2...), nodes=18 entries=52, pool still off (evidence-upgrade-prod / evidence-upgrade-nodes / evidence-deploy-opt-2026-12-26.log). The collection endpoint is live standalone (ipin-collect 127.0.0.1:8444 behind POST https://ipin.yaoyaoai.top/collect; isolated 21/21, public-443 test row deleted, total back to 0; evidence-collect-2026-12-26.log). The layered-approval / final-specification build WAS deployed to production on 2026-12-26 14:49-14:55 CST (PARTIAL, not published, no GitHub push): Aliyun HQ 201,072 B (sha256 123d1dd5...) + gateway 102,478 B (sha256 22b16e5d...), grandfather migration of 18 nodes (approved=18, pending=0), nodes=18, entries 53->56; a stranger level-2 query was denied (err pending join approval level=1, zero content returned); the shared pool stays OFF (public_pool enabled=false, entries=0, no public.db); the collection endpoint was tested over public 443 and the test row deleted (total back to 0). Azure Japan node upgraded to 194,928 B (sha256 c3dcf922...) with real report/search hits=1; Windows exe 199,168 B (sha256 e00d92c7...) and tablet/Samsung APK v0.2.8 vc10 164,353 B (sha256 16f80f10...) upgraded with identities preserved and unique markers hits=1, menu-14 collection consent verified HTTP 200 on both devices; Meizu untouched (24h survival segment to 2026-12-27 11:03 CST). Unverified: ordinary-person approval/consent comprehension, device-triggered APK pending-approval prompt, Samsung lock-screen heartbeat still Freecess-frozen (reproduced on the new build), mid->high multi-instance approval consistency, long-run survival after the upgrade. Evidence: shell/evidence-prod-upgrade-2026-12-26.log, shell/evidence-device-upgrade-2026-12-26.log.
- Ordinary-user validation not done. Examples assume a gateway from
  `shell/gateway/` or the system sample in `shell/sample/`.
