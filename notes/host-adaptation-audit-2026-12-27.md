# IPIN 宿主适配审计与适配包清单（2026-12-27，PARTIAL）

起因：涂涂 2026-12-27 指出——IPIN 是协议不是系统，IPIN Grid 是访问调用系统、与 Windows 不同；若宿主系统能直接访问私人数据则不安全，若各系统/设备不适配 IPIN 则项目可能失败。规范全文见定版规格 §23、标准 v0.2 §21。本文件只审计现状与缺口，不夸大；未读任何真实种子，未干扰普通人验证/1000 活挂网/真实节点。

## 一、规范要点（§23 摘要）

- IPIN 协议定逻辑层：私人空间、共享池、种子、权限等级、调用规则；不规定各系统文件路径。
- IPIN Grid 是参考访问调用系统（中层标签+高层查询/调用+网关/桥），不是操作系统替代品。
- 各 OS 外壳负责：数据目录路径、系统密钥库/TPM/安全芯片保管种子、文件 ACL、开机常驻、能力执行落点。
- 私人空间只存密文；种子不落明文文件（目标态）；共享池是物理独立副本、无种子、固定二级只读；应用经 IPIN 接口访问，不直接读私人文件。
- 宿主边界明写：宿主管理员/root、已解锁状态下的恶意软件、被攻陷的内核不在协议防护范围内；IPIN 防网络陌生节点与 AI 越权，并靠密文+密钥库把本机风险降到最低。
- 设备信任等级：T3 安全芯片/TPM 内签名不可导出；T2 系统密钥库（DPAPI/Keychain/Android Keystore）加密保管；T1 应用沙盒目录+文件 ACL；T0 明文文件（仅测试/极小设备，须如实标注）。高层按等级决定数据放置与三级能力是否允许。

## 二、现状审计（代码实查，2026-12-27）

| 平台 | 种子位置/形态 | 私人库 | 共享池 | ACL/密钥库 | 与规范差距 |
|---|---|---|---|---|---|
| Windows（ipin_win.c 由 linux/ipin.c 生成，工具 ipin_tool.py） | `~/.ipin-tool/app/seed` 32 字节**明文文件** | store.enc 密文（种子派生密钥，SHA512 域分离）；legacy store.txt 明文模式仍存在 | public.db 独立副本、无种子、0600 尝试 | `chmod` 在 Windows 生成版被定义为空操作（gen_win.py `#define chmod(p,m) 0`），**无 ACL、无 DPAPI/TPM**；同账号/管理员可直接读种子→解私人库 | **最大缺口**：T0。种子明文+无 ACL |
| Linux（shell/linux/ipin.c） | `$IPIN_HOME/seed` 明文文件，chmod 0600 | store.enc 密文+0600 原子写；store.txt legacy 明文可迁移 | public.db 独立，网关侧 0600、拒符号链接、拒与私库同文件 | 0600 文件权限；无 Secret Service/TPM | T1。种子明文靠文件权限；root/同用户可读 |
| Android（shell/apk，Java） | 应用私有 filesDir 下 `seed` 明文文件（IpinConfig 直接读字节算确认码） | 手机端不打开私人库（网关/工具侧）；本地 class-index/log 明文 | public-sharing.txt 开关；池本体在网关侧 | 应用沙盒隔离；**未用 Android Keystore/StrongBox** | T1。沙盒挡其他应用，root/解锁提取可读种子 |
| mini/MCU（shell/mini） | 平台回调 load_seed/save_seed；ESP32 示例存 NVS 明文 blob；POSIX 示例明文文件（无 chmod）；FIT M3 种子持久化未验证 | 无本地私人库（上报+能力回调） | 不支持共享池 | 依赖平台；无安全元件示例 | T0–T1，取决于移植者；规范须要求移植方声明等级 |
| 网关（shell/gateway，生产阿里云） | 持 owner seed 文件 0600 解 store.enc；gateway.seed 0600 | store.enc 密文 | public.db 独立、默认关、生产未建 | 0600；种子进网关内存 | 已知边界（规格 §22）：网关种子泄漏=一个已批准节点；轮换修复已部署、生产未轮换 |
| macOS | 有构建（shell/macos，CI 跑过），种子同 POSIX 明文文件路径 | 同 Linux | 同 Linux | 未接 Keychain；真机未验 | T0–T1，未验证 |

密钥导出面：工具菜单 6 备份导出含种子的 ipin-backup.json（物主主动行为，界面已警告离线保管）；owner-code 命令可显示确认码（非种子）；无其他种子导出接口。备份文件本身明文含种子，是有意设计（恢复靠它），风险靠物主离线保管，规范须明写。

## 三、最省实现顺序（不花钱优先）

1. Windows ACL：生成版去掉 chmod 空操作，改 SetNamedSecurityInfo 只给当前用户（或 icacls 等价调用），种子/store.enc/public.db 目录级收紧——纯代码，零成本，先把 T0→T1。
2. Windows DPAPI：CryptProtectData 加密种子文件（绑定当前用户），工具与 exe 同步改读写；TPM/Hello 后续可选。T1→T2。
3. Android Keystore：种子用 Keystore 密钥包裹后存文件，StrongBox 有则用；APK 改 IpinConfig/NodeService 读种子路径。T1→T2。
4. Linux Secret Service（libsecret，可选依赖）或 systemd-creds；无桌面环境保持 0600 并标注 T1。
5. mini 移植指南写明：有安全元件/加密 flash 用之并声明 T2/T3，否则标注 T0，禁止冒充。
6. 信任等级进协议声明：节点注册/能力声明带 host_trust 字段（只增字段不改帧型），高层据此门控三级与数据放置；旧节点缺字段按 T0 处理。

## 四、适配包清单（现状与缺口）

| 适配件 | 现状 | 缺口 |
|---|---|---|
| Windows 参考外壳 | ipin.exe+工具 pyz+bat，真机在跑，普通人验证进行中 | ACL/DPAPI（上表 1–2）；安装包签名未做 |
| Android 参考外壳 | APK v0.2.9，真机多台在跑，24h 存活测进行中 | Keystore 包裹；三星锁屏冻结已知限制 |
| Linux 参考外壳 | 原生 ipin+systemd 生产 HQ/网关/中继在跑 | Secret Service 可选；发行版打包（deb/rpm）未做 |
| macOS 外壳 | CI 构建+模拟跑过 | 真机未验、Keychain 未接、公证未做 |
| MCU/mini | 31KB 级 thumb、QEMU、FIT 真 M3 LED、ESP32-C3 交叉编译 | 真 ESP32 未购（已定暂不买）；安全元件示例缺 |
| MCP 桥 | 网关 `ipin_gateway.py mcp` stdio JSON-RPC，官方 SDK 客户端测过，工具 ipin_devices/search/public_search/capabilities/call/write | 真实 Claude/Cursor 接入未验；远程 MCP（HTTP 传输）未做 |
| HTTP API 桥 | 网关 serve：/health /devices /search /capabilities /entries /call，token 分级，HTTPS/WSS 可选 | 浏览器 WS 客户端未验；OpenAPI 文档未出 |
| MQTT 桥 | bridges/ipin_bridges.py：MQTT 3.1.1 子集订阅转发+测试级 broker，QoS0/1，token+限速，桥身份背书明写 | 无 TLS/QoS2/持久化；桥接设备本身不被 IPIN 认证（共享密钥边界）；真 broker 长测未做 |
| CoAP/BLE 桥 | CoAP 子集（无 Block/Observe/DTLS）、BLE 广播/GATT 部分真机验 | DTLS、魅族 BLE 外设腿未验 |
| 第三方独立实现 | shell/thirdparty 纯 Python 互通证明（非常数时间，勿生产） | 真外部第三方按规格独立实现未发生 |

## 五、结论

机制层（双库隔离、共享池独立、密文私人库、接口访问）已落地；宿主层最大缺口是**种子明文落盘**（Windows 甚至无 ACL）。按上面顺序 1–3 做完，主流平台到 T2，规范与实现基本对齐；T3 依赖硬件厂商适配，属生态阶段。整体 PARTIAL，不写 PASS。
