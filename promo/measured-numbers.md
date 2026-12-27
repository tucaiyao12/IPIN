# IPIN measured numbers (promo source table, PARTIAL)

Rule: promo copy may only use numbers from this table, with date and context. Anything not here is unverified and must be labeled as such. Sources are evidence logs / ACCEPTANCE.md sections in `~/workspace/device-server/`. Snapshot date: 2026-12-26 (Asia/Shanghai) unless stated.

Author: Tu Caiyao (涂财铫). Implementation developed with Muse AI assistance.
Mark: `IPIN by Tu Caiyao Ciallo~(∠・ω< )`

## Survival / heartbeat

| Claim | Measured | Context / source |
|---|---|---|
| Phone node locked-screen survival | 8 h completed; **958 heartbeats**; max gap 41 s; no gap > 45 s in the completed segment | Meizu 20 APK foreground service, 2026-12-26 01:09:24–09:09:24 CST segment; ACCEPTANCE §20（魅族20 24h存活起跑，含8h段口径）/ survival log. Two HQ disconnects self-recovered in ~10 s, dedup prevented duplicates. Note: 1,127 heartbeats is the longer 01:09:24–10:33:43 run until the APK upgrade restart, **not** the 8 h segment — do not quote 1,127 for 8 h |
| 24-hour survival | **In progress, not complete** | Current segment due 2026-12-27 ~11:03 CST. Do not claim 24 h until it finishes |
| Heartbeat rhythm | ~30 s | Meizu/APK and server nodes, multiple logs |
| Tablet offline outbox | 4 queued items flushed on reconnect; marker hits 0→1; restart dedup, entries unchanged | MatePad Air, 2026-12-26; ACCEPTANCE §15（真机 outbox 断WiFi补发，01:50-02:07）/ §24（三星+平板亮屏复测） |
| Samsung locked-screen APK | **Fails**: OneUI Freecess freezes APK after ~5–6 s | Known limitation, deprioritized. Earlier ADB-process (non-APK) run: 61 min 33 s, 103 heartbeats, 2026-12-25 |

## Real-device deployment (report → stored → found)

| Claim | Measured | Context / source |
|---|---|---|
| Unique-marker verification | `hits=1` per device after upgrade, identity preserved | Windows PC, tablet, Samsung, Meizu (v0.2.6 batch, entries=48, nodes=16); later Azure/Windows/tablet/Samsung batches likewise |
| Production HQ scale at upgrade | nodes=18, entries 53→56; 18/18 grandfather-approved; stranger level-2 query rejected, zero content returned | Alibaba Cloud HQ, 2026-12-26 14:49–14:55 CST; ACCEPTANCE §33（分层批准生产升级，14:53；注意另有同号 §33 定版同步） |
| Public 443 gateway | `/health` 200; no/bad token 401; owner token 200; WebSocket 101 (HTTP/1.1) | `ipin.yaoyaoai.top`, Let's Encrypt cert valid to 2027-03-25; 页书 services unaffected |
| Collection endpoint | Isolated tests 21/21; public POST reached DB (total 0→1), test row deleted, back to 0; extra `location` field rejected 400; stats without token 401 | 2026-12-26; ACCEPTANCE §33（定版同步；注意另有同号 §33 分层批准生产升级）. No real user data yet |

## Latency / throughput (dated, low-load unless stated)

| Claim | Measured | Context / source |
|---|---|---|
| HQ loopback REPORT / search | 9.85 ms / 6.47 ms median (n=5, whole process) | Alibaba Cloud, 2026-12-26 01:19–01:24 CST; notes/paper-data-2026-12-26.md |
| Computer (Kunshan) → HQ ping / search | 19 ms avg (n=10) / 53.29 ms median (n=5) | Same session |
| Azure Japan → HQ ping / search | 87.6 ms avg (n=20, 0% loss) / ~184 ms median (n=5) | 2026-12-26 01:58 CST |
| Gateway local search (rule) | mean 1.33 ms; concurrent 110.8 req/s | Local bench, 2,000 entries / 50 nodes, optimization batch. Not production throughput |
| HQ RSS | ~3.2 MB | Alibaba Cloud HQ process, 2026-12-26 early session |
| Azure node RSS | ~200 KB | systemd node, 2026-12-26 |

## Same-task comparison, with vs without IPIN (loopback)

Task: from zero, one device data item AI-queryable under owner permission, query returns marker. Same machine loopback, n=5/route, 2026-12-26. Source: `shell/compare-2026-12-26.py` + `shell/evidence-compare-2026-12-26.log`; re-run 2026-12-26 reproduced (IPIN median 0.52 s on re-run vs 0.53 s logged). Step = 1 operator action as coded (command / server start / writing one custom program; LOC counted separately). Wall time includes fixed startup sleeps — not human setup time, not a performance claim. Public-internet setup (port mapping/DDNS/certificate vs IPIN HQ/gateway+certificate) **not measured** in this test; no setup-time claim either side. Home Assistant not installed, not measured.

| Route | Result | Steps | Custom LOC | Interfaces 1→2 devices | Median script time |
|---|---|---:|---:|---|---:|
| IPIN native | 5/5 | 8 | 0 | 1→1 (one query hit computer+server, AI-as-caller below) | 0.53 s |
| Manual HTTP+token | 5/5 | 3 | 11 | 1→2 endpoints/queries (counted by construction, not timed) | 0.40 s |
| MQTT + hand-written subscriber | 5/5 matched topic; topic-mismatch run failed (pub rc=0, subscriber never received) | 3 | 19 | 1 topic convention → new entry + code change (counted, not timed) | 1.10 s |
| Hand-rolled MCP, one device | 5/5 | 5 | 18 | 1→2 servers/tools + config (counted, not timed) | 0.03 s |

Honest scope: single-device loopback IPIN is more steps, not fewer; manual step counts exclude identity/join-approval/permission levels that IPIN's 8 include. Log's second-device enroll lines (steps=5, 0.02 s) have no corresponding code in the current script file — do not quote them until the generating script is restored.

## AI-as-caller

| Claim | Measured | Context / source |
|---|---|---|
| HTTP search / capabilities | Unique marker hit computer + server (2 entries), 1,083.6 ms; capability list 1,010.0 ms | Isolated HQ/gateway, 2026-12-26; latency includes Tailscale + proxy baseline ~500 ms — not pure protocol latency |
| Level-2 status/files | Passed on both devices | Same test |
| Level-3 light, no token / non-owner | 403 on both | Same test |
| Level-3 light, owner-confirmed | `light.sim=on (simulated)` on both | **Simulated** light; real hardware actuator unverified |
| MCP stdio | Search hit 2; capabilities listed; owner toggle passed; non-owner level-3 rejected | Same test; real Claude/Cursor client unverified |

## Security / correctness tests (local + isolated, not external audit)

| Suite | Result | Date |
|---|---|---|
| Core attack tests | 58/58 | 2026-12-26 |
| Capability grading tests (`test_cap`) | 54/54 final-specification batch (earlier capability-grading batch 35/35) | 2026-12-26; always quote with batch |
| Join-approval core / local E2E | 63/63 / 31/31 | 2026-12-26 |
| Dual-database isolation | 26/26 | 2026-12-26 |
| Gateway regression | 50/50 | 2026-12-26 |
| Independent Python implementation interop | 27/27 ×2 | Written from spec only, zero project imports, 2026-12-26 |
| Malformed fuzz | 200,000 rounds clean; ASan+UBSan six suites rc=0 | Core audit, 2026-12-26 |

## Connectivity legs

| Leg | Status |
|---|---|
| LAN UDP broadcast announce, computer ↔ Meizu | Verified both ways, 2026-12-26 |
| BLE broadcast discovery | Verified both ways (Android scan needs location on) |
| BLE GATT frame transport | Verified Samsung→tablet and computer→tablet: 378-byte signed frame, 26 fragments, hash consistent. **Meizu-as-peripheral leg unverified** |
| Infrared mini-announce | Meizu transmit verified (24-byte, 38 kHz); receive unverified; full frame does not fit IR |
| Node mesh multi-hop ciphertext relay | Local 4-hop passed; relay cannot read plaintext in tests |
| Public UDP rendezvous | Verified; symmetric-NAT direct **does not work**, relay fallback is default |
| LoRa real radio | **Unverified** |

## Platform verification

| Platform | Status |
|---|---|
| Windows / Linux / Android (author devices + cloud) | Real-device verified |
| macOS | Verified on GitHub-hosted Mac runner (private CI); personally owned Mac unverified |
| iOS | Simulator harness passed; real iPhone/iPad unverified; client/intermittent-node form |
| ESP32 | Compiled/simulated only; real hardware unverified, board not yet arrived at last check |

## Sizes (snapshots — always quote with date/build)

| Item | Size | Snapshot |
|---|---:|---|
| Linux `ipin` binary | 187,288 B | **Current Batch E build re-measured 2026-12-26** by `stat`/`sha256sum`: Windows 244,736 B, aarch64 static 228,792 B, mesh 90,320 B, WASM 62,465 B, APK v0.2.9 188,929 B. Earlier batch snapshots are historical only; do not quote 138,232/190,464/192,400 or 147,176/199,168/201,072 as current | **Layered-admission closeout batch**, 2026-12-26 `stat` (Windows 199,168 B, static musl 201,072 B, mesh 88,192 B in same batch). Earlier **optimization batch**: Linux 137,224 B / Windows 189,440 B / static musl 191,056 B. Historical **pre-grading** build (before per-capability grading): Linux 92,344 B — always label pre-grading, never as current size. A 138,232/190,464/192,400 B set in an earlier draft had no batch provenance and is withdrawn — do not use |
| Android APK v0.2.9 vc11 | 188,929 B, sha256 `0cd4c5fef99c…` | 2026-12-26 current file (Batch E payload); earlier 184,833 B build was installed on tablet + Samsung; Meizu untouched for the 24 h segment | 2026-12-26, rebuilt and installed on tablet + Samsung with identities preserved (production device upgrade); Meizu untouched for the 24 h segment |
| One-click tool `ipin-tool.pyz` | 1,605,447 B, sha256 `bc707e51d6bd…` (`--opt` 1,564,421 B `430b7a6803d3…`) | Current Batch E 2026-12-26 hidden-audit repack from current source incl. APK v0.2.9 (188,929 B) payload, stat/sha256sum verified; E-drive sync pending re-check | Earlier batches historical only: optimization 1,267,662 B, layered-admission closeout 1,304,074 B, Batch D 1,508,570 B |
| Capability policy core object text (`ipin_cap.c`) | 2,662 B capability-grading batch; 2,890 B optimization/final-specification batch | 2026-12-26; always quote with batch |

## Known defects / limits to state, not hide

- Single-HQ native cap: 256 nodes / 4,096 entries per shard. Load test found silent-drop overflow; the fix (explicit STORE_FULL, seen-set records only successes) was isolated-tested and **deployed to production 2026-12-26**. Scale via multiple middle-layer shards: high-layer federation measured at 64 shards / 8,192 directory nodes (query/fetch/call all passed), native real processes at 128 shards / 32,768 directory nodes, and computer+GitHub relay federation at 16 shards (2026-12-26, PARTIAL; WAN federation scale unverified; node counts are directory nodes (registered/reported identities, not simultaneously live); the largest live-node test measured 1,024 live nodes (128-shard common call, all returned in 0.82-0.86 s, about 1,200 calls/s), and no larger live-node scale is claimed).
- No external security audit; replay guard ring is finite (256) but now persistent across restart (isolated); forward secrecy (frame types 32/33) core 46/46 plus shell wiring isolated-tested and deployed to production 2026-12-26; production epoch rotation itself not separately measured.
- HQ private store file-layer encryption (`store.enc`) tested in isolation (34/34) and **migrated in production 2026-12-26** (plaintext store.txt removed, backup retained). Production gateway reads it with the owner seed (0600; seed = full identity material in gateway memory; leaked gateway seed = one approved node; rotation unverified).
- Collect store holds **2 real survival rows from the author's Android devices** (test rows deleted); not external-user data, never quote total/success-rate as adoption.
- Relay/sharing: **no points, no settlement, no earnings promise**, records only. DELETE then re-reporting identical title+text is deduplicated by persistent seen-set by design (no resurrection); change title/text to republish.
- Ordinary-person deployment self-reported 2026-12-27, three-item verification pending; no public users; compatibility data = author's devices only.

---

*PARTIAL. If a number is not in this table, do not put it in promo copy.*

- 2026-12-26 17:05 fullcheck merge prod deploy PARTIAL: HQ 248560B linux 182360B pyz 1513654B apk 188929B collect40/40 dual42/42 tool39/39 approved19 pool-off 443/collect/yeshu OK backup /opt/ipin/backup-20261226-170519-pre-fullcheck-merge

## 1000 live nodes / FIT / isolation (2026-12-27 archive, PARTIAL)

| Claim | Measured | Context / source |
|---|---|---|
| 1,000 live-node integrated net | 1 high + 256 middle shards + **1,000 live nodes**; 65,536 is directory nodes, never live count | Author PC loopback; evidence-pernode1000-v2-2026-12-27.log |
| Per-node full check v2 | Query/status/replay denial/level-3 denial/owner no-confirm denial/owner on-off/stranger structured denial/fetch all **1000/1000**; unique query p50 19.0 ms, common query p50 255 ms, status 0.64 s, fetch 0.85 s | Simulated light; no WAN |
| Capability use | Inventory fetch/status 1000/1000; 124 of 1,000 simulated lights form “IPIN”, pattern match 1000/1000; 8 shard-group waves all succeeded; all off | evidence-actions1000-2026-12-27.log |
| Status capability states | `status` returns generic `caps={...}` JSON; status-only pattern readback and all-off confirmation both 1000/1000 | evidence-status-caps1000-2026-12-27.log |
| Full-capability checklist | 109 items / 18 groups; 26 measured / 81 PARTIAL / 2 unverified in checklist accounting | notes/fullcap-checklist-2026-12-26.md; not a project PASS |
| Shared pool + dual DB / join approval | Computer isolation rerun **41/42** and **38/38** | Sole failure: Windows has no POSIX 0600 mode semantics; evidence-isolation-computer-2026-12-26.log |
| FIT IoT-LAB real M3 | Two real STM32F103 M3 boards passed mini checks and lit board LED; serial bridge into production HQ stored 2 reports, another party found hits=2, real-M3 status executed, no-proof level-3 denied | evidence-fit-m3-2026-12-26.log; 802.15.4 and production-path owner-proof level-3 unverified |
| Withdrawn scale claim | “100k scale” claim deleted; 114,688 etc. are directory-node history only, not live-node scale | evidence-100k-2026-12-26.log WITHDRAWN CLAIM header |
| Ordinary-person validation | Author deployed node “tutu” 2026-12-27; local identity/process up and join approved, but report had not reached HQ (entries stayed 62, marker hits=0) | Three items not yet met; rerun menu 2 and recheck; evidence-ordinary-validation-2026-12-27.log; seed/owner-code labelling unclear |
