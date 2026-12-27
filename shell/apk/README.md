# IPIN Android APK

`ipin.apk` v0.2.9 (versionCode 11, 188,929 bytes, sha256
`0cd4c5fef99c0a98939101e48c35be65b3f795a39ca2302b9d15226fa3f4be1c`,
rebuilt 2026-12-26 with merged native core; not installed on a
device in this batch): foreground service (specialUse) keep-alive +
minimal English menu + one-tap start reporting to HQ
`hq.example.com:8093` placeholder (set prefs `hq` to your own HQ; no author HQ is baked in). PARTIAL, no PASS claim, not published.
Evidence `../evidence-android-2026-12-26.log`, 8h survival record
`../survival-8h-20261226.log` (restarted 2026-12-26 01:09:24 CST
after the v0.2.1 upgrade interrupted the first run).

- UI is all English, one page: title `IPIN`, one status line
  (`Running / formal / level 2`), numbered buttons
  `1 Start 2 Stop 3 Permission (level N) 4 Sandbox 5 Status
  6 Uninstall`, one small setup line. Results are one sentence
  (toast + result line). Chinese characters in `src/`,
  `AndroidManifest.xml`, `build-apk.sh` and `classes.dex`: 0
  (checked 2026-12-26; classification keyword data in the native
  core is data, not UI).
- Native core is not rewritten: `../android/ipin-android-s`
  (arm64 static, 143,056 bytes, lightweight keyword `classify`,
  no embedding model, no heavy work on the phone) ships as
  `lib/arm64-v8a/libipin.so`; the foreground service execs it for
  `init` + `node`, 30s heartbeat, restart 10s after exit, log
  only in app `files/ipin.log`, never sent anywhere.
- Setup: notifications + battery exemption are requested inside
  Start when missing; autostart has no public API, so the small
  setup line opens notifications / battery / app details
  (Samsung: Battery > Unrestricted + "Never sleeping apps";
  other brands: autostart / background-run switches).
- `1 Start` = formal init (name = brand-model-apk) + report +
  heartbeat. Mode switches stop the service first, then start.
- Call permission 3 levels (default 2): 1 presence only /
  2 read-only (default) / 3 modify. `3 Permission` tap cycles
  1/2/3; persisted in prefs + `files/permission-level.txt`,
  declared in the report note as `call_level=N` and env
  `IPIN_CALL_LEVEL`. Honest limit: frame-level enforcement on
  inbound QUERY is not in the native node yet (the gateway
  enforces the same levels); the APK records and declares.
- `4 Sandbox`: dialog `1 Start 2 Promote 3 Delete`. Isolated
  identity `files/sandbox-home` + `sandbox-share` + marker
  `.ipin-sandbox`, behaviour log `files/sandbox-behavior.log`
  (local only). Promote refuses when a formal identity exists;
  delete removes only the sandbox (marker required).
- Silent running: channel `ipin-silent`, code requests
  IMPORTANCE_MIN, no sound/vibration/badge, lockscreen secret,
  static text updated only on state change. Android does not
  allow fully hiding a foreground-service notification; not
  bypassed. Observed on Meizu 2026-12-26 after upgrade:
  `mImportance=2 mOriginalImp=1`, sound/vibration/badge off,
  visibility SECRET.
- `6 Uninstall`: owner-verified, the only IPIN uninstall entry.
  The dialog shows the owner code (first 8 hex of
  HMAC-SHA256(seed, "ipin-uninstall-v1"), `XXXX-XXXX`, same
  derivation as the deploy tool); typing it stops the node,
  wipes IPIN local data, opens system uninstall. Wrong code is
  refused. Honest limit: system-settings uninstall cannot be
  blocked by a normal app.
- Class index: rebuilt automatically on service start and on
  `5 Status`, via native `classify` over share files into
  `files/class-index.txt`. Real AI search/models run on a
  computer or strong node, not on the phone.
- Boot autostart: BootReceiver tries to start the service;
  Android 12+ may block specialUse from the boot broadcast,
  then one manual Start is needed (unverified, test phone is
  not rebooted).
- Build: `build-apk.sh`, manual chain
  javac -> d8 -> aapt2 -> zipalign -> apksigner, no Gradle.
  Toolchain in `~/workspace/tools` (JDK17 + SDK34); native
  rebuild `../android/build.sh` needs zig (`ZIG` env var).
  `debuggable=true` for now (run-as log access), remove before
  store release. Self-signed debug key `ipin-debug.keystore`,
  cert SHA-256
  `cf21678802c7c8df3b7d6d766d8a22576eafe89549413761b16bab10ffbffd43`,
  same signature as v0.2.0, complete-package upgrade keeps data.
  Pre-minimal backup in `backup-20261226-pre-minimal/`.

## 2026-12-26 test (Meizu 20, virtual secondary display, main screen untouched)

- v0.2.0 -> v0.2.1 complete-package same-signature upgrade
  (`adb install -r`, system reported Incremental Install),
  identity/log/level data intact, same ID re-registered.
- Minimal menu screenshot `ui-meizu-vdisp-minimal.png`:
  `Running / formal / level 2`, buttons 1-6, setup line,
  status detail (identity, notifications on, battery exempt,
  class index `health=1`, last alive line).
- `1 Start` tapped on secondary display 9: registered /
  reported / alive at 01:09:24 CST. `3 Permission` taps cycled
  level 2 -> 3 -> 1 -> 2 (file checked each tap, default
  restored). `5 Status` rebuilt class index and showed detail.
  `4 Sandbox` dialog opened (window dump), closed with Back,
  no sandbox action taken this round.
- Upgrade interrupted the 8h survival run: last alive before
  01:07:14, install 01:07:39-01:07:43, first alive after
  01:09:24 (130s gap). New 8h start 01:09:24, expected end
  09:09:24 CST; see survival log. The first run (from
  01:00:18) does not count as continuous.

## Unverified / blockers

- Samsung SM-G9900: unreachable (computer hotspot LAN ping/adb
  timeout, computer SSH down, mDNS empty, cloud direct connect
  blocked); not installed/tested, never-sleeping not set. OneUI
  never-sleeping list has no known adb API; set manually, then
  verify by locked-screen heartbeat. Commands in
  `../survival-8h-20261226.log`.
- 8h survival restarted, not completed; Samsung not started.
- Boot autostart, ordinary-user install, Play specialUse
  review, frame-level permission enforcement, correct-code
  uninstall full flow, lockscreen notification scene.
