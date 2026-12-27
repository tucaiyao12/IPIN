# IPIN 无真机测试包（macOS / iOS / ESP32，2026-12-26，PARTIAL）

费用零原则：不买云 Mac、不推公开仓代码、不注册付费云设备。
真机未验项如实标 PARTIAL，不冒充 PASS。

## 已实测（本机 Linux + zig 0.14.1，2026-12-26）
- macOS 双架构交叉编译当前 core：arm64 Mach-O 187,616B、x86_64 Mach-O
  164,509B，file 验格式。未在 Mac 运行。
- macOS workflow 同源本地模拟：同一份 shell/linux/ipin.c+core 在 Linux
  musl 构建，init/id/HQ/node --once/search 标记 macsmoke20261226 hits=1。
  这是逻辑模拟，不是 macOS 运行。
- iOS 三目标 freestanding 编译：aarch64-ios、aarch64-ios-simulator、
  x86_64-ios-simulator，mini+core 13/13 对象，Mach-O 对象格式验过。
  无 Apple SDK 头文件时完整 POSIX 示例编不过（stdio/string 缺失），
  完整 App/模拟器运行必须在云 Mac 上用 Xcode SDK。
- ESP32-C3（riscv32）mini+core 13/13 对象编译，裸机链接 ELF
  634,724B（带调试信息未 strip）。classic ESP32 xtensa 本机 zig
  不支持（unknown target），需 ESP-IDF xtensa gcc。
- 同源 harness 本机运行：身份生成+签名帧 pack/unpack+篡改拒绝，
  result=42 exit 0（mini_harness.c）。

## 零费用云路径（查证 2026-12-26，未执行需账号动作）
1. GitHub Actions 私有仓 mac runner：首选。私有仓用计划内含 compute
   额度抵扣，macOS 标准 runner 按分钟计（官方 $0.062/min，2026 口径），
   Free 计划内含额度内零费用；超额会收费，所以 workflow 只手动触发、
   timeout 15 分钟。公开仓标准 runner 免费，但代码不推公开仓，禁用。
   本机 gh 未登录、无私有仓授权，本批未创建/未推送。需涂涂拍板建私有仓
   或给现有私有仓后，把 github-actions-macos-ios.yml 放到
   .github/workflows/ 手动跑一次：macOS 编译+冒烟+iOS 模拟器 harness。
2. Codemagic 个人免费层：公开资料 2026-12 口径 250 macOS M2 分钟/月
   （旧资料 500，已有下调记录，以注册时页面为准），可跑 iOS 模拟器。
   需注册并连私有仓，本批未注册。
3. 云真机免费额度：TestMu AI/LambdaTest 免费层含少量真机 session、
   TestingBot 100 分钟试用、BrowserStack/Sauce 只有试用。都需注册，
   且要先有可安装 iOS App 包（需云 Mac 构建+签名），顺序在 1 之后。
4. ESP32 QEMU：Espressif 官方 QEMU fork 免费，ESP32-C3 用
   qemu-system-riscv32 -machine esp32c3，ESP32/S3 用 xtensa 包。
   需装 ESP-IDF+QEMU（体积大，本机/涂涂电脑均未装）。工程骨架在
   esp32-qemu/，app_main 先跑身份/帧自检打印 IPIN_QEMU_SELFTEST。
   QEMU 不模拟 Wi-Fi/蓝牙，上报 HQ 在 QEMU 里验不了，真机到货补。
5. Wokwi 免费 Community：ESP32/C3 浏览器模拟+虚拟 Wi-Fi，可出网；
   但免费项目公开，代码不公开原则下不用它跑完整 IPIN 源码；
   只适合公开小片段验证。私有需付费，不采用。

## 未验证
macOS 真运行/Gatekeeper、iOS 模拟器运行、iOS 真机、ESP32 QEMU 实际
启动、ESP32 真机 Wi-Fi 上报、xtensa 构建。全部 PARTIAL。
