# BLE 适配设计 + iOS 客户端定版 — 未验证（设计稿，PARTIAL）

状态：**全部未实测**。本机 Linux 无 BLE 外设实测、无 iOS 设备；
本文只定设计与口径，真机验证前不写 PASS、不对外宣称可用。
Android 同理未在本任务实测（不碰魅族主屏、不碰三星关机重启）。

## BLE 适配设计（草案）

定位：信号链 `internet > cellular > wifi-direct > ble > lora` 中的
倒数第二档。BLE 只做近距离接力（节点↔节点、节点↔手机），速度可慢、
连接不断优先；大文件不走 BLE，只走 outbox 小消息与心跳/发现。

### 帧分片（MTU）

- IPIN 线缆帧不变（magic/ver/type/sender_id/payload_len/payload/sig，
  见 core/ipin_proto.h，底层冻结）；BLE 层只做分片搬运，不改帧格式。
- 协商 MTU 后有效载荷 = MTU-3（ATT 头）。默认 MTU 23 → 20 字节/片，
  必须请求大 MTU（目标 247 或 512）；协商失败则按 20 字节分片降级，
  慢但不断。
- 分片头（2026-12-26 落地修订，5 字节）：`msg_id u16 | seq u16 | flags u8`
  （flags bit0=末片）。seq 由草案 u8 改 u16：8 KiB 帧在 MTU 23 下约
  547 片，u8 会溢出。接收端按 msg_id 重组，超时（30s）丢弃并靠
  outbox 补发；重传只补 NACK 列出的缺片（模拟实测，见
  shell/bridges/ 与 evidence-bridges-2026-12-26.log），不整帧重发。
- 落地状态：广播包编码/分片/重组/NACK 已在 shell/bridges/ipin_bridges.py
  实现并经 UDP 回环模拟实测（MTU 23、20% 丢片、乱序重复，2 轮重组
  成功并转发 HQ）；本机无蓝牙适配器/BlueZ/AF_BLUETOOTH，真射频
  扫描/广播/GATT/MTU 协商全部未验证，PARTIAL。
- 单帧上限草案 8 KiB；超限走其他信号或拆成多条 REPORT。

### 服务 UUID 草案（未注册、未占用声明）

- 128-bit 私有 UUID 草案（随机生成，发布前需查重/定版）：
  - Service：`4950494e-0001-4000-8000-000000000000`（"IPIN" ASCII 前缀示意）
  - TX characteristic（notify）：`...-0002-...`
  - RX characteristic（write without response）：`...-0003-...`
- 广播包只放 service UUID + 能力位（层级/可接力），不放节点 ID 全量、
  不放用户信息；连接后才交换签名帧，身份靠帧内签名验，不靠 BLE 地址
  （地址会随机化，不作身份）。

### 各平台权限（设计口径）

| 平台 | 权限/条件 | 备注 |
|---|---|---|
| Android 12+ | BLUETOOTH_SCAN / BLUETOOTH_CONNECT（运行时授权）；扫描结果不得用于定位需声明 neverForLocation | 旧版需定位权限才能扫描，文案须说清 |
| Android 后台 | 前台服务+最小化通知（见 README），或 CompanionDeviceManager 关联后后台扫描 | 不能完全隐藏通知 |
| iOS | NSBluetoothAlwaysUsageDescription；后台模式 bluetooth-central/peripheral | 见下间歇口径 |
| Linux | BlueZ，普通用户走 D-Bus；系统级部署可加 CAP_NET_ADMIN | 本机未实测 |
| ESP32 | NimBLE/Bluedroid，固件级节点 | 无硬件未验证 |

## iOS 客户端定版

**定版：iOS 是间歇节点，不承诺常驻。** 这是平台事实，不是实现偷懒：

- iOS 不允许任意应用常驻后台联网；后台执行窗口由系统决定
  （BGTaskScheduler、静默推送、BLE 后台事件唤醒），随时可能被杀，
  且用户划掉应用后多数唤醒失效。
- 因此 iOS 节点口径：打开应用时在线上报/同步；后台靠 BLE 事件与
  系统调度**间歇**醒来补发 outbox；心跳间隔不承诺，HQ 侧按
  "最后在线时间"展示，不把 iOS 节点算作稳定中继/强节点。
- 能力声明里 iOS 层级固定 `app`、background=`intermittent`，
  永不声称系统级/固件级（封闭设备不吹）。
- 静默口径在 iOS 上：无弹窗靠系统通知权限最小化；物主在应用内/
  部署工具 status 看状态，静默不对物主隐藏（同 README）。
- 上架/签名/ TestFlight 流程未走，未验证；无开发者账号成本结论。

## 未验证清单

BLE 分片重组、MTU 协商、各平台权限弹窗与后台存活、iOS 间歇唤醒
实际间隔、ESP32 BLE、UUID 冲突查重——全部未验证，PARTIAL。
