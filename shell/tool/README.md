# IPIN unified tool / IPIN 统一工具 (PARTIAL, not released)

IPIN by Tu Caiyao Ciallo~(∠・ω< ).

Runtime form: after deployment IPIN runs natively and resident on
the machine - it is not a sandbox runtime. The sandbox is only an
optional tool trial, plus safe execution of untrusted shared code;
the owner's own code runs natively on the device after level-3 owner
confirmation. 部署后本机原生常驻运行，不是沙盒运行；沙盒仅工具试用
与不可信共享代码安全执行，物主代码三级确认后本机原生运行。
The tool lives OUTSIDE the base system and may grow; the native
base stays tiny and English-only. The tool is bilingual zh/en:
press L in the menu to switch (saved in config.json).
工具不在基底系统中，可以做大；基底极小全英文不变。工具中英
双语，菜单按 L 切换（存 config.json）。

- Single file: `ipin-tool.pyz` 1629005 bytes sha256 6cf4d08c...08b6
  (tool+deploy+gateway+collect+midlayer+payload builds, deterministic
  repack: identical content = identical hash; rebuild
  `python3 build_tool.py`; `--opt` 1579214 bytes sha256 f0732a56...e17).
  Rebuilt 2026-12-27 (public marking + short address batch,
  isolated tests only, not deployed; E-drive copy NOT synced).
  APK v0.2.9 in payload.
  Needs Python 3. No GUI. Payload bundles mini + common builds
  (Windows/Linux x86_64/aarch64/arm/riscv64/mac arm64+x86_64/
  Android arm64/APK/wasm/mini thumb/arm/riscv32 objects/mini-src)
  with sha256 manifest; menu 2 / CLI `install` auto-detects
  system/arch, installs the matching native build, deploys,
  reports a marker and search-verifies it (one click).
- Ordinary users: double-click `ipin-tool.bat` (Windows) or
  `./ipin-tool.sh` (Linux); no args opens the numbered menu.
  Every item has a one-sentence description; every result is
  one sentence first, details after.
  1 Sandbox trial 沙盒试用（可选） - optional isolated trial only;
    deployed IPIN runs natively/resident, formal data untouched
  2 One-click install 一键安装部署 - detect, install matching
    build, run natively and resident, report, search-verify
  3 Status 状态 - running? identity, level
  4 Permission & per-item levels 权限与逐项定级 - 1 presence 2
    read-only (default, no repeated verification) 3 modify; each
    capability/code graded separately (code.list L1,
    status/files.list/code.read L2, light.sim/code.run/code.write
    L3); changing a grade / opening level 3 needs owner confirmation
    (seed code in this tool; Android/iOS unlock/biometric is in the
    app shell and not wired here, Windows Hello/macOS Touch ID not
    wired here, push approval needs an online channel not present)
  5 Interfaces 接口开关 - native frame / MCP / HTTP API
  6 Backup 备份 - automatic encrypted backup, kept 10 days
  7 Node mesh 节点网 - announce/discover, encrypted relay hops
  8 Mid-layer labels 中层标签查询 - data stays on nodes,
    middle layer only labels (demo/query/stats)
  9 Device capability 设备能力 - sensors/bluetooth/battery,
    presence only, sensitive content never read by default
  10 Wipe 抹除（重装式） - no ordinary uninstall; owner verification
     + second confirmation (type WIPE) erases identity key/private
     DB/shared pool/all layers/guard, irreversible; reinstall is a
     new identity. Honest layer note: at the app layer the OS can
     always delete app+data, guard respawn only while its
     processes/files remain; system/firmware only where actually
     deployed with permission, closed devices never claimed firmware
  11 Public 公开 - mark public = anyone can read, unmarked =
     only you; one step, internal read-only copy isolates it.
     Legacy pool/shared CLI commands stay compatible, not the
     main entry. Level-3 data / code.run / code.write /
     permission changes can never be public.
  12 Cross-device install 跨设备安装 - scan (LAN shout/adb/ssh),
     push matching payload, verify report/store/search on target
  13 One-page switches 一页开关 - data/capability/code/pool/sharing
     levels 1-3 every item on one page, safe-off by default
  14 Collection consent 收集同意 - only deployment success/failure,
     device system and survival, no content/identity/account/location;
     on by default, can be turned off (off stops recording/upload and
     clears the local queue). Endpoint live: POST
     https://ipin.yaoyaoai.top/collect (strict field whitelist, extra
     fields 400, owner-only stats; isolated 21/21 + public-443 tested
     2026-12-26, test row deleted). Failed uploads queue locally.
     收集端点已上线，关同意停记录停上报并清队列
  15 Recovery help 恢复帮助 - short IPIN address + password
     recovery explained; internals are never shown
  16 Optional remote recovery 可选：远程恢复 - off by default,
     zero-password day to day; opt in to set a password only,
     remember short IPIN address (XXXXX-XXXXX-C) + password.
     Backup kept 10 days. Registry/PAKE transport PARTIAL.
  L language 中英切换, 0 exit
- Programmers: `python3 ipin-tool.pyz [--root DIR] [--lang zh|en]
  sandbox|install|detect|payload|deploy|status|perm|iface|backup|restore|uninstall|
  lang|caps|cap-levels [name level --code C]|switches|switch ITEM on|off [--code C]|switch-apply JSON|switch-log|telemetry [status|on|off|survival]|forgot [--backup F]|wipe --code C --confirm WIPE|mark public|unmark|list <title> [--code C]|unmark <title>|public [legacy pool actions]|mesh [status|demo]|mid [stats|demo|query Q]|serve|mcp`.
  Cross-device: `scan [--lan-sec N] [--ssh user@host[:port]]...`
  (LAN shout listen UDP 4799 type-23, sig-verified; adb devices+mdns;
  ssh uname probe, key auth only) and
  `remote-install --target adb:<serial>|ssh:[user@]host[:port]|esp32
  --name NAME` pushes the matching payload (sha256 checked), inits
  identity if absent (existing kept), reports a unique marker to HQ
  and search-verifies it ON the target: report ack + stored entry +
  search hit, all three reported. LAN shout/neighbours are presence
  only (no IPIN node = cannot answer/install); ESP32 = mini payload
  only, no board tested = unverified.
  Default root `~/.ipin-tool`, permission default level 2.
- Android APK menu uses the same numbering 1-11 + L (v0.2.7,
  menu 2 one-click install; rebuilt, not installed 2026-12-26
  to protect 24h survival).
  Phone boundary, stated in-app: native frame on phone,
  MCP/API and identity backup/restore in the computer tool;
  mesh relays via HQ, real BLE/IR radio unverified.
- Measured 2026-12-26 (evidence-tool-bilingual-2026-12-26.log):
  Linux menu zh+en walkthrough + CLI + deploy/backup/uninstall
  (wrong code refused)/restore + mesh demo 17/17 = 18/18 OK.
  APK v0.2.5 (135681B) installed on Meizu 20 secondary display,
  seed unchanged, menu rendered, Deploy restarted node
  (registered/reported dedup, alive), L switch verified,
  main screen untouched.
- Cross-device measured 2026-12-26
  (evidence-tool-remote-2026-12-26.log): computer scan found
  SM-G9900 + MatePad Air via adb/mdns, LAN shout heard+sig-verified
  on computer; computer -> tablet adb install android-arm64,
  marker reported/stored/searched (hits=1, entries 50), tablet APK
  node untouched; ssh -> Aliyun server install linux-x86_64,
  marker reported/stored/searched (hits=1, entries 52), prod HQ
  untouched (installer host for server was the agent VM - the
  Windows computer has no ssh key for the server).
- Layered join approval 分层批准: joining a mid/high layer needs
  approver approval; unapproved = level-1 presence only, private
  level-2 unreadable; shared pool exposes only owner-shared items
  (data copies read-only, shared light.sim is control, level-3
  items need explicit enable_level3); direct-to-high without a
  mid index is labelled `index=none`. Install check reports
  `installed=false` + `pending_approval` + next step
  (test_install, approval asserted). Isolated 31/31 + core 63/63;
  production HQ switch-over pending confirmation (no evidence log).
- Production status (evidence logs only, 2026-12-26 CST, PARTIAL): 10:56-11:00 Aliyun HQ upgraded to the core-audit build with the dual-database gateway (shared/public pool off, public.db not created), Azure JP node upgraded, and Windows/tablet/Samsung/Meizu nodes upgraded (APK v0.2.6, identities preserved, unique markers hits=1); 11:25 the optimization batch was deployed to production HQ (160,560 B, sha256 71c1ff04...) and gateway (70,011 B, sha256 1ae92ff2...), nodes=18 entries=52, pool still off (evidence-upgrade-prod / evidence-upgrade-nodes / evidence-deploy-opt-2026-12-26.log). The collection endpoint is live standalone (ipin-collect 127.0.0.1:8444 behind POST https://ipin.yaoyaoai.top/collect; isolated 21/21, public-443 test row deleted, total back to 0; evidence-collect-2026-12-26.log). The layered-approval / final-specification build WAS deployed to production on 2026-12-26 14:49-14:55 CST (PARTIAL, not published, no GitHub push): Aliyun HQ 201,072 B (sha256 123d1dd5...) + gateway 102,478 B (sha256 22b16e5d...), grandfather migration of 18 nodes (approved=18, pending=0), nodes=18, entries 53->56; a stranger level-2 query was denied (err pending join approval level=1, zero content returned); the shared pool stays OFF (public_pool enabled=false, entries=0, no public.db); the collection endpoint was tested over public 443 and the test row deleted (total back to 0). Azure Japan node upgraded to 194,928 B (sha256 c3dcf922...) with real report/search hits=1; Windows exe 199,168 B (sha256 e00d92c7...) and tablet/Samsung APK v0.2.8 vc10 164,353 B (sha256 16f80f10...) upgraded with identities preserved and unique markers hits=1, menu-14 collection consent verified HTTP 200 on both devices; Meizu untouched (24h survival segment to 2026-12-27 11:03 CST). Unverified: ordinary-person approval/consent comprehension, device-triggered APK pending-approval prompt, Samsung lock-screen heartbeat still Freecess-frozen (reproduced on the new build), mid->high multi-instance approval consistency, long-run survival after the upgrade. Evidence: shell/evidence-prod-upgrade-2026-12-26.log, shell/evidence-device-upgrade-2026-12-26.log.
- Not verified (PARTIAL): ordinary-user trial, macOS, firmware
  layer, real mesh radio, ESP32 flash (no board), Samsung install
  (frozen, scan only), Windows ssh target.
