# IPIN 部署工具（shell/deploy）— PARTIAL，未发布

零第三方依赖（Python 3 标准库）。本机 Linux 已实测（见
`../evidence-deploy-2026-12-26.log`）；Android / iOS / BLE / ESP32 **未验证**，
只给设计（`BLE-iOS.md`）。不推 GitHub、不发布，等物主拍板。

## 命令

```bash
python3 ipin_deploy.py probe                      # 三层探深 + 能力声明 JSON
python3 ipin_deploy.py sandbox init  --sandbox DIR --name NAME
python3 ipin_deploy.py sandbox test  --sandbox DIR   # 本地 HQ 上报实测（计数代理）
python3 ipin_deploy.py sandbox log   --sandbox DIR   # 行为日志：发了什么/多少字节
python3 ipin_deploy.py sandbox promote --sandbox DIR --to FORMAL_DIR
python3 ipin_deploy.py sandbox discard --sandbox DIR # 删干净（需沙盒标记）
python3 ipin_deploy.py store put/get/list --home DIR --key K [--value V]
python3 ipin_deploy.py guard start/status/stop --root DIR
python3 ipin_deploy.py owner-code --home DIR      # 物主确认码（种子派生）
python3 ipin_deploy.py uninstall --root DIR --code XXXX-XXXX
python3 ipin_deploy.py outbox enqueue/flush/depth --home DIR [--up ble,lora]
python3 ipin_deploy.py silent start/stop --home DIR
python3 ipin_deploy.py status --home DIR [--root DIR]
```

## 三层探深口径

固件级 / 系统级 / 应用级，能探多深探多深，但**不吹**：

- PC/虚拟机上即使 root，也只是系统级，**不是固件级**。
- 封闭设备（iOS、未解锁 Android 等）永不声称固件级。
- 固件级只认真实证据：MTD 分区、device-tree 型号、ESP32 类标记
  （标记为声明时标注 unverified，无硬件不算实测）。
- 能力声明 JSON（部署权限简单版）：层级 / 存储 / 算力 / 联网 / 可读范围。
  权限少先部署、能识别即成功，权限决定能力——探到什么报什么。

## 沙盒

隔离目录先跑：身份 init（有 C 核心二进制时用它生成真实 Ed25519 身份，
没有时只生成 32 字节种子+临时指纹并明确标注不是线缆 ID）→ 向本地 HQ
上报实测 → 行为日志展示发了什么、占多少字节 → 物主决定 promote 转正式
（移到正式目录，正式目录已有身份则拒绝覆盖）或 discard 删干净。
沙盒里没看清行为之前，不进正式目录、不碰系统目录。

## 本地库严封装

`store.enc`：身份种子派生密钥（HMAC 分域 enc/mac），密钥流 XOR +
encrypt-then-MAC，文件 0600、目录 0700。别的程序读到的是密文；
错钥/篡改 MAC 校验失败直接拒绝、不吐明文。
**标注：自研组合，非审计 AEAD，实验性质**；正式依赖前需换/审标准 AEAD
（与协议层加密信封同一口径，见 core/FREEZE.md）。

## 抗删除守护 + 专门卸载（口径定版）

- 守护：两个进程互保，普通 kill 掉一个，另一个自动拉起（已实测）。
  目的是防误删/误杀/崩溃，不是防物主。
- **通用卸载不许**：IPIN 不提供通用/一键无验证卸载入口；唯一支持的
  卸载路径是专门卸载命令，必须物主验证（输入种子派生确认码），
  一键清固件/系统/应用三层目录。无验证/错码直接拒绝、什么都不删（已实测）。
- 诚实边界：物主本人、root、操作系统自带的应用卸载，技术上谁也拦不住，
  IPIN 不声称"删不掉"，也不做绕过系统卸载的对抗。守护可由物主
  `guard stop` 停掉；专门卸载会先停守护再清三层。
- 只在测试目录实测过；真机系统层目录的清理未验证（PARTIAL）。

## 多信号接力队列（outbox）

信号链优先级：`internet > cellular > wifi-direct > ble > lora`。
断网时消息加密存本地 outbox（同一套封装），恢复后按 FIFO 补发；
选当前最高优先级可用信号。速度可慢、连接不断、不静默丢消息。
当前 flush 的传输是**本地 sink 模拟**（链接为模拟切换，速率表为估算
非实测）；真实蜂窝/BLE/LoRa 发送未验证。

## 静默运行（定版）

- 无窗口、无弹窗、不打扰：后台脱离终端运行，日志只写本地文件，
  低占用（nice 降优先级、心跳间隔可调，默认 30s）。
- **静默对日常，不对物主隐藏**：物主在部署工具里随时能看见状态——
  `status` 显示运行中/层级/权限/最近心跳（及守护状态）。
- Android：前台服务按系统要求必须有通知，**只能最小化、不能完全隐藏**
  （低重要性通知渠道、文案最小化）；声称安卓可完全无通知是假的，不做。
  安卓侧本任务未实测，标 PARTIAL。iOS 见 `BLE-iOS.md`（间歇节点）。
