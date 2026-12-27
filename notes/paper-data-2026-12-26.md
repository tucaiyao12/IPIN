# IPIN 论文数据（服务器与电脑三节点）

> **时点标注（F3 对账）**：本文件是 2026-12-26 凌晨时点快照，行内「未跑满/进行中/旧体积」是当时状态，已被同日后续批次取代，不得作现行口径引用。现行口径：魅族 8h 锁屏段 01:09:24–09:09:24 CST 已完成、**958 次心跳**、最大间隔 41s（1,127 次是延长到 10:33:43 的整段，不是 8h 段）；分层批准构建已于 14:49–14:55 CST 部署生产、APK v0.2.8 vc10（164,353 B）已装平板/三星；加固批次未部署生产；工具包快照实际 `ipin-tool.pyz` 1,327,226 B（sha256 553d7596…6284）。体积引用须标批次（优化批/分层批准收尾批/定级前历史 92,344 B）。PARTIAL。

- 测量日期：2026-12-26 01:19–01:24 CST（凌晨，低负载时段）
- 原始数据：`shell/evidence-paperdata-2026-12-26.log`（全部原始输出，含失败重试记录）
- 结论口径：PARTIAL（单时段、每项 n=5–10，未做长时/高峰/并发复测；Azure 无常驻节点，见下）

## 环境

| 节点 | 硬件/系统 | IPIN 角色 | 二进制 |
|---|---|---|---|
| 阿里云 HQ | ECS 杭州 2核/1872MB，Ubuntu（内核5.4）x86_64，系统 uptime 106天 | HQ systemd `ipin-hq` 0.0.0.0:8093（自2026-12-25 22:14 CST）+ 网关 `ipin-gateway` 127.0.0.1:8443（自00:52） | /opt/ipin/ipin 162,192 B |
| Azure 日本 | Standard_B2pts_v2 Arm 2核/944MB，Ubuntu 24.04 aarch64，uptime 8天1时 | **无常驻 IPIN**（测前查 ps、~/ipin*、/opt/ipin、~/.ipin 均无）；临时探针节点，测完退出 | aarch64 静态 142,896 B（zig cc 交叉编译，同 shell/linux/ipin.c+core 源码） |
| 涂涂电脑 | Ryzen 7 4800H 8核/16GB，Windows 11（10.0.26300），开机自2026-12-23 13:06 | 常驻节点 TUCAIYAO-pc（pid 29768，自00:59，E:\yaoyao-work\projects\IPIN\deploy\ipin.exe） | deploy 版 303,616 B（注：仓库 shell/windows/ipin.exe 为 138,240 B，不同构建） |

## 方法（可复算）

每节点用独立探针身份（paper-probe-\<节点\>，独立 IPIN_HOME，不动常驻节点数据）：
1. 延迟：节点→HQ `ping -c 10`；TCP connect 到 HQ:8093 ×10 计时取中位（阿里云为回环 127.0.0.1，另测阿里云→Azure 公网）。
2. 上报：写含唯一词 `paperprobe20261226<节点><轮次>` 的文件，`ipin node <HQ> <dir> --once`（REGISTER+REPORT+HEARTBEAT 三帧）整进程计时 ×5 取中位。
3. 查询：`ipin search <HQ> <唯一词>` 整进程计时 ×5 取中位，每轮均 hits=1。
4. 资源：ps RSS/%CPU（生命周期平均）、systemd MemoryCurrent、文件体积、du。
计时含进程启动开销；Linux 用 Python monotonic，Windows 用 Stopwatch。

## 结果

### 存活/心跳

| 节点 | 状态 | 证据 |
|---|---|---|
| 阿里云 HQ | active，进程已运行 3时07分 | systemctl active×2；hq.log 持续 heartbeat；网关 /health 200，nodes=12 entries=36（01:23，含本次3个探针身份+15条探针条目） |
| Azure 日本 | 机器在线，IPIN 非常驻 | SSH 通、uptime 8天；探针上报后 HQ 显示 paper-probe-azure online |
| 电脑 | 在线，心跳正常 | HQ 网关显示 TUCAIYAO-pc online，last_seen 距查询 9 秒（01:23）；本地 ipin-node.log 为 0 字节，无本地心跳日志可引 |

### 延迟（节点→HQ）

| 路径 | ping avg (n=10) | TCP connect 中位 (n=10) | 备注 |
|---|---:|---:|---|
| 阿里云回环→HQ | 0.053 ms | 0.68 ms | 本机处理下限参照 |
| Azure 日本→阿里云杭州 | 87.57 ms（min87.52/max87.67，0%丢包） | 87.18 ms | 跨境公网 |
| 电脑（昆山）→阿里云杭州 | 19 ms（min18/max23，0%丢包） | 19.69 ms | 国内公网 |
| 阿里云→Azure:443 | ICMP 100%丢包（Azure 不回 ICMP） | 88.66 ms | 反向验证一致 |
| 阿里云→Azure:22 | — | 前5次中位87.07 ms，后5次超时 | 疑似 ufw 限速/fail2ban，未深查 |

### 上报与查询耗时（整进程，中位，n=5）

| 节点 | REPORT (node --once) | search | REPORT/RTT | search/RTT |
|---|---:|---:|---:|---:|
| 阿里云回环 | 9.85 ms（8.24–13.54） | 6.47 ms（6.04–7.17） | — | — |
| Azure 日本 | 337.45 ms（335.65–342.62） | 177.92 ms（173.90–182.56） | ≈3.9× | ≈2.0× |
| 电脑 | 94.58 ms（90.49–99.75） | 53.29 ms（49.16–56.53） | ≈5.0× | ≈2.8× |

推论（标注为推论）：耗时 ≈ RTT 的整数倍，符合 REGISTER/REPORT/HEARTBEAT 顺序往返的帧交互；回环基线约 6–10 ms 为进程启动+本地处理。网关 /health 回环 5 次：2.09–9.81 ms（首次含连接建立，其余约2.1–2.3 ms）。

### 资源占用

| 节点 | CPU | 内存 | 磁盘 |
|---|---|---|---|
| 阿里云 HQ 进程 | %CPU 0.0（生命周期平均） | RSS 3,224 KB（systemd MemoryCurrent 3.69 MB） | /opt/ipin 共 393,992 B；store.txt 3,232 B/27行（测前）；hq.log 51,752 B |
| 阿里云网关进程 | %CPU 0.0 | RSS 18,088 KB（MemoryCurrent 9.61 MB） | 含在上 |
| Azure 探针 | 未测（--once 短命进程） | 未测常驻 RSS；init 0.7 ms | 身份目录 50 B（seed 32 B+name 18 B）；系统盘 29G 用6.2G |
| 电脑常驻节点 | 累计 CPU 0.078 秒/约24分钟 | WorkingSet 5,484,544 B（约5.2 MiB） | ipin-home 45 B，share 55 B；E盘空闲约91.96 GB |

## 卡点与未验证

- 本机（采集 VM）直连 HQ 失败：出口仅代理、ping 无权限，故无 VM→HQ 延迟数据，延迟均为节点→HQ 实测。
- Azure 无常驻 IPIN 节点：本次为临时探针，常驻存活/心跳/RSS 未验证；如需论文写常驻数据须先部署再测。
- 电脑探针首跑脚本在 ping 后中断、次跑因 $deploy 未定义上报无效，均已记录在原始日志并重跑成功；有效数据为 retry2。
- 单时段凌晨低负载；未测晚高峰、并发、大文件上报、长时存活（魅族 8h 存活按要求未动）。
- 探针在 HQ 留下 3 个 paper-probe-* 身份与 15 条条目（entries 18→36 中含同期其他节点上报），未清理。

## 补全（2026-12-26 02:00 CST 基础设施批，证据 shell/evidence-infra-2026-12-26.log）

口径不变：PARTIAL；数字带日期与来源；未测标未验证。仓内二进制多批并行重编中，
体积为 2026-12-26 02:00 CST 快照（stat 实测），引用时须带快照时间。

### 体积表（2026-12-26 02:00 CST 快照，字节）

| 形态 | 体积 | 备注/来源 |
|---|---:|---|
| Linux x86_64 ipin | 112,768 | shell/linux/ipin，快照时点（01:46 时曾 96,176，源码推进中） |
| Linux opt | 96,176 | shell/linux/ipin-opt |
| Windows ipin.exe | 153,600 | shell/windows/ipin.exe（01:21 构建 146,432，见 ACCEPTANCE §13（Windows挂住修复+优化测量）） |
| Android arm64 静态 | 152,624 | shell/android/ipin-android-s |
| Android APK | 131,585 | shell/apk/ipin.apk（v0.2.1 时 123,393） |
| macOS arm64 | 158,632 | 2026-12-26 02:00 zig 交叉编译 -O2 -s，运行未验证 |
| macOS x86_64 | 135,670 | 同上，运行未验证 |
| macOS opt arm64/x86_64 | 137,032 / 105,912 | 优化批变体，未替换原件 |
| Azure aarch64 静态（常驻） | 147,696 | zig musl -Oz gc-sections，sha256 c92c2b3f…，已部署运行 |
| 阿里云 HQ ipin | 162,192 | /opt/ipin/ipin，2026-12-25 22:14 构建（旧于 type14 ack） |
| 统一工具 ipin-tool.pyz | 23,237 | shell/tool/ |
| mini 极小版 | 102,976 | shell/mini/build/ipin-mini-s，ESP32 固件未验证 |

推论（标注推论）：全平台单文件均在 100–170KB 量级，身份目录约 50B（seed 32B+name），
常驻内存百 KB 级（见下），适合老旧/低配设备——低配真机长时数据仍缺，未验证。

### 速度表（补充）

| 路径/操作 | 数值 | 日期/来源 |
|---|---|---|
| Azure 日本→阿里云 HQ ping | avg 87.594ms（n=20，0% 丢包，mdev 0.059） | 2026-12-26 01:58 CST，evidence-infra |
| Azure→HQ TCP connect | 中位 86.24ms（n=10） | 同上 |
| Azure search 整进程 | 中位 184ms（n=5，hits=1）≈2.1×RTT | 同上 |
| 电脑（昆山）→HQ ping/search | 19ms / 中位 53.29ms（n=5） | 2026-12-26 01:19–01:24，本文上表 |
| 网关本机 /health（优化后） | mean 0.35ms / p50 0.28 / p95 0.91（2000 条/50 节点 n=60） | 2026-12-26 优化批，evidence-opt-speed |
| 网关 search rule（优化后） | mean 1.33ms / p95 1.83；并发 110.8 req/s | 同上 |
| 网关 search tfidf（优化后） | mean 8.01ms / p95 13.64 | 同上 |
| Linux classify/init/id 整进程 | 2.53 / 3.13 / 2.69ms 中位 | 2026-12-26，evidence-win-opt |
| Windows classify/init/id | 9.8 / 14.9 / 10.2ms 中位 | 同上 |
| 守护 kill 拉起 | Linux 中位 0.59s（n=3）；Azure systemd kill -9 后 5s（RestartSec）重注册 | evidence-win-opt；evidence-infra |
| 断连恢复/outbox 补发 | 20/20 丢失 0 平均 0.17s；50 条补发 50/50 顺序对 | 2026-12-26 优化批（本地模拟） |

未验证：晚高峰跨境延迟、并发多节点跨境、大文件上报吞吐、真实 NAT 打洞成功率。

### 存活矩阵

| 设备/节点 | 形态 | 已实测存活 | 来源/日期 |
|---|---|---|---|
| 阿里云 HQ | systemd ipin-hq | 2026-12-25 22:14 起连续运行（01:23 查 3h07m，02:00 仍 active） | 本文上表；evidence-infra |
| Azure 日本节点 | systemd ipin-node（2026-12-26 01:57 CST 部署） | 部署后心跳 30s 整点；kill -9 后 5s 自动拉起重注册、条目去重（entries 不增）；8h/24h/重启自启未验证 | evidence-infra |
| 魅族 20 | APK 前台服务 | 锁屏 1h 心跳 122 次（2026-12-25）；8h 测 2026-12-26 01:09 起、预计 09:09 满，未跑满 | ACCEPTANCE §12.2（安卓APK v0.2.1+三星+8h）；survival-8h log |
| 三星 SM-G9900 | adb 后台进程（非 APK） | 锁屏 61 分 33 秒心跳 103 次（2026-12-25）；APK 形态被 OneUI Freecess 约 6s 冻结，永不休眠名单未加，锁屏存活未过 | ACCEPTANCE §10.1/§13（三星+平板休眠，01:17-01:33） |
| 电脑 Windows | 常驻节点进程 | 2026-12-26 00:59 起在线，HQ last_seen 9s（01:23）；开机自启未验证 | 本文上表 |
| MatePad Air 平板 | root 后台进程 | 上报+搜到（2026-12-25）；adb 掉线后存活未验证 | ACCEPTANCE §10.2 |
| macOS / ESP32 / iOS | — | 未验证（无真机；mac 仅交叉编译+逻辑模拟） | evidence-infra [3] |

### 设备矩阵（角色×状态，2026-12-26 02:00 CST）

| 设备 | 系统/架构 | 角色 | 状态 |
|---|---|---|---|
| 阿里云杭州 ECS 2核/1.9GB | Ubuntu x86_64 | HQ + 网关 127.0.0.1:8443 | 常驻运行；公网 443 卡 DNS A 记录未加（自检 exit 2） |
| Azure 日本 B2pts_v2 2核/944MB | Ubuntu 24.04 aarch64 | 常驻节点 azure-jp | 2026-12-26 01:57 部署，systemd enabled；旧 HQ 无 type14 ack 时自动回退 REPORT 实测通 |
| 涂涂电脑 Ryzen7 4800H | Windows 11 x86_64 | 常驻节点 | 在线；新 exe 本机 HQ 实测通，连阿里云 HQ 未复测（ACCEPTANCE 13） |
| 魅族 20 | Flyme/Android 16 arm64 | APK 节点 | 上报/权限/沙盒实测；8h 存活进行中未满 |
| 三星 SM-G9900 | Android 16 arm64 | APK 节点 | Freecess 冻结未解；WiFi 断联记录在案 |
| MatePad Air | Android 12 root | native 节点 | 上报通；adb 通道掉线待唤醒 |
| macOS arm64/x86_64 | Mach-O | 客户端 | 交叉编译+格式验+同源逻辑模拟；运行/Gatekeeper 未验证；Actions workflow 已备未推（云 runner 非真机） |
| ESP32 | — | mini 核心 | 交叉编译对象文件级；固件/真机未验证 |

### 本批卡点（确切）
- DNS：ipin.yaoyaoai.top A 记录未加，需阿里云控制台浏览器任务（可能短信码）；自检脚本
  shell/deploy/check-public-443.sh 已备并装到阿里云 /opt/ipin/，DNS 通后 exit 0 再跑 enable 脚本。
- macOS：无真机，Mach-O 在 Linux 上 Exec format error；Actions 需推仓（公开仓禁推），等涂涂定私有仓。
- Azure：8h/24h 存活与重启自启未测（不重启：该机是手机/电脑日本出口）。
