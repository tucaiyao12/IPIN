# IPIN 通用极小核心（mini）

同一极小核心适配所有设备，不是 ESP32 专用。ESP32 只是其中一个目标。

- 裁剪范围：身份（种子→ipin1 ID/签名/验证）+ 协议（帧拼装/验签）+ 上报
  （register/report/heartbeat）+ **能力服务**（2026-12-26：CAP_DECLARE
  声明、收 HQ 转发的 CAP_CALL、core 权限判级、平台回调执行、回
  CAP_RESULT）。不含 HQ 侧的 store/index/keys。
- 源码：`ipin_mini.h/.c`（无 OS 调用、无 malloc、固定缓冲，
  `sizeof(ipin_mini)=5192B`）+ `../../core/` 的
  ipin_core/ipin_proto/ipin_cap 及 ed25519 部件。
- 平台回调：种子存取、随机数、TCP 收发、sleep/log；能力服务另需
  `cap_exec`（执行）、`now_unix`（三级 proof 过期校验，无时钟三级
  关闭失败）、可选 `wait_readable`（心跳间即时接调用，无则下个
  心跳回复时处理）、可选 `caller_approved`（mini 自己拒陌生人；
  不给则靠 HQ join 门拒）。
- 权限：二级读默认、三级须 owner 名单 + owner proof + 物主本地
  逐项开启（`ipin_mini_set_l3_enabled`，默认关）；共享池 mini
  不开，confirm=2 无效；call_id 重放环 8 个（RAM，重启重开）。
  能力名须在 core 注册表内（status/files.list/code.*/light.sim），
  未知名字 HQ 拒声明，传感器/执行器先映射 status/light.sim。
- 示例：`example_posix.c`（Linux/macOS/路由器/旧手机，声明
  status 二级 + light.sim 三级模拟灯，环境变量配 owner/批准
  名单/L3 开关）、`example_esp32.c`（ESP-IDF 胶水，未验证，
  light.sim 待映射真 GPIO）。

## 实测（2026-12-26，PARTIAL）
`test_mini_cap.py` 隔离真 HQ + 真 mini + 真 CLI 调用方 11/11：
声明成功、二级 search/status 通、陌生人拒（HQ 门）、HQ 批准但
不在 mini 名单被 mini 拒、三级非 owner proof 拒、owner 无确认
拒、owner 确认 light.sim=on（模拟）通、状态反映、重放拒、
共享池拒。证据 `../evidence-mini-cap-2026-12-26.log`。

## 多目标编译验证（2026-12-26，zig 0.14.1，`build-verify.sh`）
- hosted 链接通过：x86_64/aarch64/riscv64/armhf Linux musl、macOS arm64/x86_64
- compile-only 通过：x86_64-windows-gnu、riscv32-freestanding
  （ESP32-C3/S3/H2）、arm/thumb-freestanding（STM32 类）
- classic ESP32 xtensa：本机 zig 不支持 xtensa target，需 esp-idf 的
  xtensa gcc；未装 esp-idf、无硬件，均未验证。
- 裸机无 libc 时用 `freestanding/` 垫片（string 实作 +
  stdio/stdlib 声明，snprintf/strtol 由平台 libc 提供）；
  ESP-IDF/newlib 自带，不要用垫片。
- x86_64 musl 静态 stripped 148,032B（加能力前 127,584B，
  +20,448B/+16%，含 ipin_cap 策略+proof 验签）。

## 未验证
ESP32 真机、esp-idf 完整工程构建、xtensa 目标、Wi-Fi 断线重连、
远程 CAP_SWITCH 开关（mini 只支持物主本地开启）、真执行器、
重放环重启持久化、工具 pyz 内 mini 载荷重打包（待整合）。

## 低闪存版 IPIN_SMALL（2026-12-26，PARTIAL）
`-DIPIN_SMALL -Os -flto -ffunction-sections -fdata-sections
-Wl,--gc-sections`（`build-small.sh`）：core/ge.c 不带 ~30KB
precomp 表，基点运行时构造、常数时间 double-and-add-always
（慢，签名频率低的 MCU 可接受）；密钥/签名与普通版逐字节一致
（20 种子 keypair/sign/verify/key-exchange 全同，verify 20/20），
mini 能力测试 small 版 11/11，权限调用保留。
裸机链接 ELF text（flash，含能力服务，平台 snprintf/strtol 未计）：
thumb 65,170→31,612B，arm 78,772→44,716B，
riscv32 80,020→46,654B；bss 5,184B RAM。
x86_64 musl 静态 stripped 148,032（-O2 旧）→101,808（-Os/LTO）
→69,360B（+IPIN_SMALL）。256KB 闪存低端芯片可装，thumb 甚至
64KB 闪存量级（另加平台 libc/网络栈/启动代码，未实测真机）。
证据 `../evidence-mini-small-2026-12-26.log`。

## QEMU 裸机模拟（2026-12-26，PARTIAL）
`qemu/run-qemu.sh`：IPIN_SMALL 版真 ipin_mini+core 在 QEMU 跑
thumb/STM32F405 类（netduinoplus2 Cortex-M4）与 riscv32 virt，
片内回环假 HQ（验签转发 CAP_CALL）跑注册/上报/声明/心跳/
二级 status/陌生拒/三级无 proof 拒/物主 proof 模拟灯/重放拒，
两架构均 RESULT ALL PASS。含 harness+假 HQ 的镜像：
thumb text 40,544B bss 15,168B 栈高水位 8,796B；
riscv32 text 53,832B bss 15,148B 栈 9,456B（mini 本体
31,612/46,654B 见上，sizeof(ipin_mini)=5,184B）。
模拟计数器（icount，非周期精确）：thumb 签名均 796,516、
验签 281,314；riscv32 签名 9,671,329、验签 3,283,796。
未验证：真机、真实网络/GPIO、ESP32 外设、真实时钟耗时。
证据 `../evidence-mini-qemu-2026-12-26.log`。
