# IPIN 安卓 APK

`ipin.apk` v0.2.0（versionCode 2，123,393 字节，sha256
`acbe06d3c98e5c4634306c804dd919c90c694c671765681e357ee509e6ac034c`，
2026-12-26 构建）：前台服务（specialUse）保活 + 授权向导三步 +
一键启动 node 上报阿里云 HQ `hq.example.com:8093`。PARTIAL，不写 PASS，
不发布。证据 `../evidence-android-2026-12-26.log`，8 小时存活记录
`../survival-8h-20261226.log`（起点 2026-12-26 01:00:18 CST）。

- 原生核心不重写：`../android/ipin-android-s`（arm64 静态，143,056 字节，
  含轻量关键词分类 `classify`，无嵌入模型、不在手机跑重活）以
  `lib/arm64-v8a/libipin.so` 打进 APK，前台服务 exec 它跑
  `init` + `node`，心跳 30 秒，进程退出 10 秒自动重启，
  日志只写应用 files/ipin.log 本地，不外发。
- 向导三步：1 通知权限 2 电池优化白名单（系统对话框）
  3 自启动/后台运行引导（跳应用详情页；厂商开关无公开 API，
  三星在电池里选不受限制+永不休眠名单，其他品牌开自启动/后台运行）。
- 一键启动：点按钮即 init（名字=品牌-型号-apk）+ 上报 + 心跳。
  正式/沙盒切换会先停服务再启（运行中切模式不生效的 bug 已修）。
- 调用权限三级（默认 2）：1 只能感受存在 / 2 只读（默认）/ 3 可修改。
  物主在应用内改，持久化到 prefs + files/permission-level.txt，
  随上报 note 声明 `call_level=N` 并传 env `IPIN_CALL_LEVEL`。
  诚实边界：原生 node 入站 QUERY 的帧级强制校验还没做（网关已做
  同一套三级校验），APK 侧是记录+声明。
- 沙盒：隔离身份 files/sandbox-home + sandbox-share + 标记
  .ipin-sandbox，行为日志 files/sandbox-behavior.log（发给谁/什么模式/
  等级，本地）。沙盒转正式在正式身份已存在时拒绝覆盖；删沙盒只删
  沙盒（需标记），不碰正式数据。
- 静默：前台通知最小化——渠道 `ipin-silent` IMPORTANCE_MIN、无声、
  无振动、无角标、锁屏 secret、静态文案只在状态变化时更新（不随
  心跳刷）。安卓不允许完全隐藏前台服务通知，不绕过系统；物主在
  应用内看全状态（模式/等级/身份/分类/日志）。
- 专门卸载（物主验证）：唯一 IPIN 卸载入口。物主确认码 =
  HMAC-SHA256(seed, "ipin-uninstall-v1") 前 8 位 hex，XXXX-XXXX
  （与部署工具同一派生）。输对：停节点、清 IPIN 本地数据、打开
  系统卸载；输错拒绝。诚实边界：系统设置里的卸载普通应用拦不住，
  不声称删不掉。
- 分类索引：本地轻量规则。服务启动/按钮重建时用原生 `classify`
  给 share 文件分类，写 files/class-index.txt（每文件一类+计数）。
  真 AI 检索/模型在电脑或强节点跑，不上手机。
- 开机自启：BootReceiver 尽力拉起前台服务；Android 12+ 可能拦截
  specialUse 从开机广播启动，失败需手动点一次（未验证，测试机不重启）。
- 构建：`build-apk.sh` 手工链 javac→d8→aapt2→zipalign→apksigner，
  不用 Gradle。工具链在 ~/workspace/tools（JDK17 + SDK34），
  原生重建 `../android/build.sh` 需 zig（ZIG 环境变量指路径）。
  当前包 debuggable=true（方便 run-as 看日志），上架前去掉。
  签名自签 debug 钥匙 ipin-debug.keystore，证书 SHA-256
  cf21678802c7c8df3b7d6d766d8a22576eafe89549413761b16bab10ffbffd43，
  与旧版同签名可完整包升级保数据。升级前备份在
  backup-20261226-pre-v2/。

## 2026-12-26 实测（魅族20，副屏操作，主屏未动）
- 完整包同签名升级 versionCode 0→2，身份/日志数据保留，同一 ID
  重新 registered/reported/alive。
- 三级权限 UI 点按 3→1→2，permission-level.txt 随之变，已恢复默认 2。
- 沙盒启动生成隔离身份并上报，行为日志有记录；转正式被拒
  （正式已存在）；删沙盒后沙盒目录/标记消失、正式完好。
- 分类索引 health=1（note.txt），按钮重建 toast 验证。
- 专门卸载输错码 toast「物主确认码不对，拒绝卸载」，数据完好；
  输对码路径未在魅族实测（会清数据），只代码审查。
- 静默渠道 dumpsys 验证 importance=1、无声、无角标、无振动，
  旧渠道已删。锁屏可见性渠道字段显示 -1000（未指定），未验证锁屏实景。
- 电池：deviceidle 白名单含 org.ipin.node，appops 后台 allow，
  standby bucket=5。

## 未验证 / 卡点
- 三星 SM-G9900：连不上（电脑热点网段 ping/adb 超时、电脑 SSH 断、
  mDNS 空、云机直连被禁），未装测、永不休眠未设。OneUI 永不休眠
  名单无已知 adb API，需手动设置后靠锁屏心跳验。命令清单见
  ../survival-8h-20261226.log。
- 8 小时存活已起（魅族），未跑满；三星未起。
- 开机自启、普通人真人试装、Play specialUse 审核、帧级权限强制、
  物主码输对卸载全流程。
