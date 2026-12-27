# IPIN 验收清单（涂涂依次看，2026-12-25）

理念：让世界数据互联调用，让世界全部成为 AI 知识库。
状态口径：PARTIAL 不写 PASS；没实测写未验证。

> **章节号消歧（2026-12-26 F3 对账，只加说明、不改历史标题与正文）**：本文件多批并行追加，存在重复章节号。引用时必须带标题/时间消歧，不得只写裸号。重复号对照：§8＝「普通人安装自测清单」与「互联组（2026-12-25 晚）」；§12＝「统一工具集成」与「2026-12-26 能做的全部做批」（其子节 12.1–12.7 属后者）；§13＝「Windows挂住修复+classify重复+优化测量」与「三星+平板休眠（01:17-01:33）」；§15＝「WASM 沙盒零安装版」「IPIN 桥与 OTA 差分」「基础设施批」「真机 outbox 断WiFi补发 + 三星 v0.2.3（01:50-02:07）」；§16＝「中层系统样板：导航索引」与「设备能力识别」；§17＝「工具英文化 + HQ type14 升级 + 中层标签帧（02:09-02:20）」与「三星永不休眠 UI 自动化尝试（02:09-02:32）」；§24＝「三星+平板亮屏复测（10:34-10:50）」与「优化批生产部署（11:25 CST）」；§26＝「工具一键安装」与「新core全面升级」；§33＝「定版同步」与「分层批准生产升级（14:53 CST）」。后续新节自 §37 起顺延，不再复用旧号。

## 依次看的顺序

### 1. 核心存储块 `core/ipin_store.h/.c`
- 登记表：名字 → ID → 地址 → 能力，含最后心跳时间
- 信息追加存储；核心只做序列化/反序列化，文件读写在壳里
- 怎么验：看 HQ 目录下 `store.txt`，N 开头是节点、E 开头是信息

### 2. 核心检索块 `core/ipin_index.h/.c`
- 关键词索引，中英子串匹配，标题命中权重 3 倍，按分排序
- 检索 AI 接口预留：`ipin_ai_ranker`，强节点以后插真 AI，不改协议
- 怎么验：`ipin search <hq> 英语` / `ipin search <hq> English`

### 3. Linux 单文件程序 `shell/linux/ipin`（103,896 字节）
命令：`init <名字>` / `hq [端口]` / `node <hq:端口> <目录> [--once]` / `search <hq:端口> <词>` / `id`
- 无 GUI、无第三方依赖，gcc 一条命令编译（`shell/linux/build.sh`）
- TCP 传协议帧，每帧签名验真，冒充/篡改拒绝
- 怎么验：照下面实测命令自己跑一遍

## 实测证据（2026-12-25 本机，完整日志 shell/linux/evidence-2026-12-25.log）

```
init tutu-pc  -> ipin1ucxucn2hzpervqxetl5gdwl72tag5n75qkw5krnf4vnvulyslmxa
init meizu20  -> ipin1ynce47soebkbxeutsnjqoujvgqsepfpqirzhgnhd4ctloe4sz3da
node pc       -> hq: ok registered / ok reported / ok alive
node phone    -> hq: ok registered / ok reported / ok alive
search English -> hits=1 nodes=2 entries=5
  [tutu-pc] english-plan.txt: English study plan... (score 4)
search 英语    -> hits=1 nodes=2 entries=5
  [meizu20] notes.txt: 数学笔记 高数极限与导数 英语单词也要背 (score 1)
伪造帧         -> HQ 日志 REJECT forged/tampered frame
HQ 重启        -> listening nodes=2 entries=5（store.txt 恢复，查询仍命中）
```

## 未验证（PARTIAL）
- 真机跨设备：电脑/魅族20/三星/root平板/阿里云/Azure 之间互联未测
- Windows/macOS/Android 封装未做
- 打洞/中转/接管未做（现在是直连 IP:端口）
- 锁屏存活、普通人安装完成率未测
- 三层密钥未做；种子丢失恢复未定
- 检索 AI 未接真模型，只有接口
- 大文件/大量条目上限（节点 256、条目 4096、单条文本 512 字节截断）未压测
- HQ 单连接顺序处理，多节点同时连未测

## 文件
- core/ipin_store.h/.c、core/ipin_index.h/.c
- shell/linux/ipin.c、build.sh、ipin（二进制）、evidence-2026-12-25.log
- 备份：E:\yaoyao-work\projects\IPIN\device-server\

## 晚间推进（2026-12-25，涂涂依次看 4-7）

### 4. 安卓原生二进制 `shell/android/ipin-android-s`（133,384 字节）
- zig 交叉编译 arm64 静态，无 root，推三星 /data/local/tmp 直接跑
- 三星 init samsung-s21 生成 ipin1 ID；node 上报电脑 HQ 与阿里云 HQ 均 ok
- 怎么验：三星上 `IPIN_HOME=/data/local/tmp/ipin-home /data/local/tmp/ipin id`
- 未验证：APK 形态、前台服务、普通人安装

### 5. Windows 程序 `shell/windows/ipin.exe`（303,616 字节）
- 电脑 init tutu-pc、node 上报、search 命中三星+电脑内容
- HQ 已改多线程：三星长连接在线时 search 不阻塞
- 怎么验：E:\yaoyao-work\projects\IPIN\ipin.exe id（需设 IPIN_HOME 或在目录内跑，默认 .ipin 相对目录）

### 6. 阿里云总部 HQ（公网）
- /opt/ipin/ipin 静态版，systemd ipin-hq 常驻，端口 8093
- 电脑、三星经公网 node 上报 ok，search 命中
- 怎么验：`ipin search hq.example.com:8093 knowledge`
- 未验证：打洞/中转/接管、Azure 总部、加密传输（现明文+签名）

### 7. 三星锁屏存活初测 PARTIAL
- 20:49:51 锁屏至 21:10:26，共 20.5 分钟，心跳 35 次未断，进程存活，Dozing
- 未测满 1 小时/8 小时/24 小时；node 仍在三星后台运行可继续观察
- 注意：这是 adb shell 后台进程，不是 APK 前台服务，普通人形态存活未验证

证据：shell/evidence-2026-12-25-evening.log
已知问题：重复上报会产生重复条目（未去重）；HQ 明文传输只有签名无加密。

## 8. 普通人安装自测清单（涂涂自己当普通人，照着做，2026-12-25 验证组）

规矩：不许用电脑远程帮、不许敲命令帮忙（Linux 那项除外，它本来就要敲一行）。
哪一步卡住，就把那一步的画面截下来，记下「卡在第几步、画面上写了什么」，这项就算没过，不用硬凑。
全部做完的标准只有一个：在另一台设备上搜一个只有这台设备有的词，能搜到这台设备的名字和那句话。
总部地址是一串数字：`hq.example.com:8093`，要填的时候整串照抄，不要改。

### 8.1 Windows 电脑
现状：只有一个 `ipin.exe` 文件，还没有「双击就装好」的一键包。普通人形态未验证，下面是包做好后要过的关。
1. 双击安装包（或 `ipin.exe`）。预期：弹出一个窗口，写着设备名字和「已连上总部」之类的话，不是一闪就没。
2. 如果 Windows 弹蓝色警告「已保护你的电脑」：点「更多信息」→「仍要运行」。预期：能继续打开。点不到「仍要运行」就截图记卡点。
3. 在窗口里给这台电脑起个名字，点「启动」。预期：几秒内显示连上了，能看到一串以 `ipin1` 开头的编号。
4. 把窗口关掉（或最小化），等 1 分钟。预期：电脑右下角托盘里还有 IPIN 图标，或者窗口里写着还在运行；关掉窗口就彻底没了，算没过。
5. 拿手机或另一台电脑搜这台电脑独有的一个词。预期：搜到这台电脑的名字。
失败怎么办：窗口一闪就没、蓝色警告过不去、搜不到——截图+记步数，停在这里，不要自己改设置硬凑。

### 8.2 安卓手机/平板
现状：安装包 `shell/apk/ipin.apk`（107,009 字节）2026-12-25 晚刚做出来，验证组未实测装过，普通人形态未验证。
1. 把安装包发到手机上，点它安装。预期：手机问「允许安装未知应用吗」，点允许，再点安装，最后出现「IPIN Node」图标。
   如果手机说「不安全应用已拦截」：找「仍要安装/更多详情」点进去；找不到就截图记卡点，不要关手机的安全功能。
2. 点开 IPIN Node。预期：看到标题、设备名字、总部地址，和三个「授权」按钮加一个「一键启动」按钮。
3. 依次点「授权 1/3：允许通知」→ 选允许；「授权 2/3：电池优化白名单」→ 选允许；「授权 3/3：自启动/后台运行」→ 在跳出的设置页里把自启动、后台运行、电池不受限制都打开，再返回。
   预期：回到应用后，上面两行写着「通知授权: 已开」「电池白名单: 已加入」。哪行没变，记下是哪一行。
4. 点「一键启动：初始化 + 上报 HQ + 心跳保活」，等 10 秒，点「刷新状态/日志」。
   预期：日志里出现 `ok registered`、`ok reported`、`ok alive` 三行；通知栏有一条 IPIN 的常驻通知。
5. 锁屏放 1 小时（插着电），期间不要打开应用。1 小时后在另一台设备上搜这台手机独有的词。
   预期：能搜到。搜不到、或通知栏的常驻通知没了，算没过，截图记下来。
失败怎么办：装不上、授权按钮点了没反应、日志里没有那三行、锁屏后搜不到——截图+记步数，不要刷机、不要 root、不要关系统安全功能。

### 8.3 Linux 电脑/服务器
现状：单文件程序 `shell/linux/ipin` 已实测能跑（见上面第 3 项）；没有图形界面，普通人形态未验证，这一项目前只适合会敲命令的人。
1. 把 `ipin` 文件拷到这台机器上，在它所在文件夹打开终端，敲 `chmod +x ipin` 回车。预期：没有报错。
2. 敲 `./ipin init 我的名字`（名字自己起，英文或拼音）。预期：显示 `name:` 和一串以 `ipin1` 开头的编号。
3. 准备一个文件夹，里面放一个文本文件，随便写一句只有这台机器有的话。
4. 敲 `./ipin node hq.example.com:8093 文件夹名` 回车。预期：依次出现 `hq: ok registered`、`hq: ok reported`、`hq: ok alive`，之后每 30 秒多一行 `ok alive`，窗口不要关。
5. 在另一台设备上搜那句独有的话里的词。预期：搜到这台机器的名字和那句话。
失败怎么办：敲命令报「权限不够」回第 1 步；报连不上，先看这台机器能不能上网；三行 `ok` 缺哪行记哪行，截图发回。

### 8.4 macOS 苹果电脑
现状：包还没做出来（`shell/macos/` 是空的），这一项未验证，现在不用试。下面是包做好后要过的关。
1. 双击安装包，把 IPIN 拖进「应用程序」文件夹。预期：拖得进去，不报错。
2. 从「应用程序」里打开 IPIN。预期：能打开，不弹「已损坏」或「无法验证开发者」；弹了就截图记卡点，不要自己去改系统安全设置。
3. 给这台电脑起名字，点启动。预期：显示连上了，能看到 `ipin1` 开头的编号。
4. 关掉窗口等 1 分钟，在另一台设备上搜这台电脑独有的词。预期：能搜到。
失败怎么办：打不开、弹警告过不去、搜不到——截图+记步数，停在这里。

### 8.5 ESP32 小板子
现状：还没做（没有 ESP32 的程序），这一项未验证，现在不用试。下面是做好后要过的关。
1. 把板子插上电（USB 或电源）。预期：板子上的小灯亮起来。
2. 用手机连板子发出的 WiFi（名字里带 IPIN），在弹出的页面里填家里 WiFi 的名字和密码，点保存。预期：页面提示已连上，板子的灯变个颜色或常亮。
3. 等 1 分钟，在电脑或手机上搜这块板子的名字。预期：能搜到它，说明它已经自己报到总部了。
4. 把板子断电再插上，等 1 分钟再搜一次。预期：不用重新填 WiFi，自己就能回来。还要重新填，算没过。
失败怎么办：灯不亮先换线换电源；连不上它发的 WiFi、填完连不上家里 WiFi、断电后回不来——记下卡在第几步、灯是什么状态。

### 8.6 每项记分（涂涂填）
| 平台 | 做没做 | 卡在第几步 | 画面上写了什么 | 锁屏/关窗口 1 小时后还搜得到吗 |
|---|---|---|---|---|
| Windows | 未验证（一键包未做） |  |  |  |
| 安卓 | 未验证（包刚出，未装测） |  |  |  |
| Linux | 命令行已实测，普通人形态未验证 |  |  |  |
| macOS | 未验证（包未做） |  |  |  |
| ESP32 | 未验证（未做） |  |  |  |

## 9. 四组验收顺序框架（汇总留位，2026-12-25 验证组）

顺序定死：核心 → 封装 → 互联 → 验证。前一组没过，后一组测了也不算数（地基没好，上面白测）。
每组只认实测证据：命令输出、日志、截图、搜得到的结果。没实测写未验证，PARTIAL 不写 PASS。

### 第一组：核心（地基）
- 验什么：身份编号、签名真假、登记表、信息存储、按词检索（中英文都能搜、标题命中排前面）。
- 怎么算过：同一台机器重启后编号不变；假消息被拒（日志有 REJECT）；搜词能命中且排序对。
- 证据放哪：`core/` 测试输出、`shell/linux/evidence-*.log`。
- 状态留位：____（核心组填：已实测项 / PARTIAL 项 / 未验证项）

### 第二组：封装（每个平台一个壳）
- 验什么：Linux 单文件、Windows exe、安卓安装包、macOS 包、ESP32 程序，各自能启动、能起名、能上报、关窗口/锁屏后还活着。
- 怎么算过：每个平台在真机上从零装一遍，上报三行 `ok` 齐全，1 小时后还搜得到。
- 证据放哪：`shell/<平台>/` 下的日志和包大小、真机截图。
- 状态留位：____（封装组填：每个平台 已实测 / PARTIAL / 未验证）

### 第三组：互联（设备之间通）
- 验什么：多台设备连同一个总部互搜；同网直连、打洞直连、中转兜底；一台掉线另一台接管；总部重启后数据还在。
- 怎么算过：任意一台搜得到其他每台的独有词；断网/关机一台，剩下的照常搜；掉线有记录、回来自动恢复。
- 证据放哪：`shell/evidence-*.log`、总部日志、打洞/中转成功率记录。
- 状态留位：____（互联组填：直连 / 打洞 / 中转 / 接管 各自状态）

### 第四组：验证（普通人能不能用、能不能活）
- 验什么：普通人安装自测（上面第 8 项）、锁屏存活 1/8/24 小时、耗电、真人试装完成率和卡点。
- 怎么算过：涂涂以普通人身份每平台走完第 8 项且 1 小时后搜得到；锁屏满 1 小时心跳不断（8/24 小时另测）；试装卡点有清单。
- 证据放哪：`shell/evidence-verify-*.log`、第 8.6 记分表。
- 状态留位：验证组 2026-12-25 结果见下面第 10 项。

## 10. 验证组实测结果（2026-12-25 晚，证据 shell/evidence-verify-2026-12-25.log）

### 10.1 三星锁屏存活延长测：满 1 小时未断（PARTIAL）
- 三星 SM-G9900 现有 node（进程 29977，连电脑总部 192.168.137.1:4711），20:49:51 锁屏，21:51:24 检查：共 61 分 33 秒，进程没换、没死，全程 Dozing（深度休眠）。
- 心跳累计 103 次，最近一次 21:50:53；平均约 36 秒一次（标称 30 秒，锁屏省电拉长了）。连接没断过。
- 注意：这是 adb 后台进程，不是安装包形态；单次心跳最大间隔没时间戳、未验证；8 小时/24 小时未测；耗电未测。
- 期间三星上还跑着封装组新装的 IPIN Node 安装包（进程 4780），验证组未测它的存活。

### 10.2 平板 MatePad Air root 节点：上报+搜到（PARTIAL）
- 二进制推到平板，root 身份 init 成 matepad-air（编号 ipin1fmmnxszy27vovtua3r7nii3xczjqak3xnk73bqjl3kyhfewf6afa，身份文件属主 root）。
- node 上报阿里云总部 hq.example.com:8093，三行 ok 齐全；平板自己搜、电脑搜独有词 padnote20261225，都命中 [matepad-air] padnote.txt。
- root 常驻进程已起（进程 4632）；但约 21:22 平板 adb 通道掉线重连不上，常驻进程之后还活没活未验证。前台和音乐没碰。

### 10.3 魅族 20（Flyme）节点：上报+搜到，存活计时中（PARTIAL）
- 21:51 二进制推到魅族 20，init 成 meizu20-flyme，上报阿里云总部三行 ok，搜独有词 meizunote20261225 命中。
- 后台常驻进程 31366 已起（只走 shell，没碰主屏，没清数据没改语言账号）；起的时候手机是亮屏使用中，Flyme 锁屏能活多久未验证，要等自然锁屏后复查，和三星对比。

### 8. 互联组（2026-12-25 晚，PARTIAL，证据 shell/evidence-net-2026-12-25.log）
- 局域网发现：UDP 广播/组播/定向广播，HQ 签名回复，primary 优先 standby 兜底；
  电脑+三星 `discover`/`node auto`/`search auto` 不填 IP 实测通（三星 id ipin1dgen6be5ruoogfjnbuingcjgnma4et65hnaho5xvzglloqd2fjma）。
  前提：Windows 防火墙放行 ipin 程序入站（已加规则 IPIN net test）。
- UDP 打洞：经 HQ 登记观测地址后双方同时发签名 HELLO 直连；电脑↔三星同热点局域网直连实测通
  （DIRECT verified=1）。公网打洞卡在阿里云安全组 UDP 8095 未放行（HQ 没收到登记），NAT 本身未验证；
  STUN 显示同 socket 映射一致（类锥形）但公网 IP 两次运行不同（CGNAT/双出口）。
- 中转兜底：HQ 原样转发签名帧，电脑→三星实测收到且验真（verified=1）；目标离线排队、上线投递（内存队列）。
- 节点接管：主 HQ `--backup` 同步全量快照到备用 HQ（`--standby`）；杀主 HQ 后三星自动发现备用
  192.168.137.1:4715，search hits=1 nodes=2 entries=4 与主 HQ 一致，node auto 正常。
- 未验证：公网 NAT 打洞、快照 >60000 字节、备用 HQ 身份白名单、主 HQ 回归合并、其他品牌/网络发现。

## 11. 2026-12-26 凌晨定版批（PARTIAL，涂涂依次看）
标准：notes/standard-v0.2.md 冻今晚定版（权限两类三级默认2、多信号不断连、安全锁死、沙盒、三接口并行、本地库严封装、抗删除唯物主专门卸载、三层自适应、静默运行）。
证据：shell/evidence-core-2026-12-26.log、evidence-gateway-2026-12-26.log、evidence-deploy-2026-12-26.log。

### 11.1 节点分类索引 + 强节点检索（core/ipin_classify.*）
- 6类（其他/学习/健康/钱/设备/文件）50中英关键词，标题权重x3，可扩展规则，本地分类索引+分类加权ranker接 ipin_ai_ranker；HQ查询走分类ranker。
- test_classify 27项全过。体积实测：分类text+rodata 1892B，真增量1833B（预期1-2KB内，基底不变大）；linux strip基线92208→最终104496（加密接入拉入key_exchange +5459B，页对齐跳变）。
- 未验证：真AI模型未接（接口+规则ranker），误判可能，大store性能未测。

### 11.2 加密帧接入shell
- ipin enc-send/enc-listen，type6经RELAY携带，HQ只转发密文。离线排队+在线均解密成功，篡改拒绝exit2，明文在HQ/发送方日志出现0次。
- 未验证：真机、长文分片、元数据隐藏、自组AEAD审计。

### 11.3 三接口并行网关（shell/gateway/）
- 原生帧/MCP(stdio JSON-RPC三工具)/HTTP API+Token 并行，WS同端口、HTTPS/WSS自签实测。权限三级同一套：1只感受存在、2只读默认无token、3写删、物主最高，无效token401。实测50/50 OK。
- 卡点：网关写store.txt可能被运行中HQ内存副本覆盖，根治需HQ原生帧写入路径，未做。公网443真证书/真MCP客户端未验证。

### 11.4 部署工具（shell/deploy/ipin_deploy.py）实测16项OK
- 三层探深：本机root判system，固件feasible=false不吹；能力声明JSON。
- 沙盒：隔离init真ID→上报HQ行为日志（发505B收425B）→promote转正式/discard删干净/覆盖身份拒绝。
- 本地库严封装：store.enc加密0600，明文不可见，错钥MAC拒绝。非审计AEAD实验。
- 抗删除守护双进程互保kill自动拉起；专门卸载无码/错码拒绝，物主码一键清三层。通用卸载不许口径已写；物主/root/OS卸载拦不住诚实标注。
- 多信号outbox：断网加密存、恢复按 internet>ble>lora 补发（传输模拟，真信号未验证）。
- 静默运行：后台无窗口nice=10日志只本地，status物主可见运行/层级/权限/心跳；安卓前台通知最小化只写口径未实测。
- BLE/iOS：shell/deploy/BLE-iOS.md 设计定版（iOS间歇节点不承诺常驻），真机未验证。

### 11.5 未验证汇总
真机新版（安卓/mac/Win仓内二进制过期）、普通人验证、BLE/iOS真机、ESP32固件、真蜂窝/LoRa、公网443、8/24h存活、公网打洞UDP8094-8095、加密审计、商标认证。未发布未推GitHub。

## 12. 统一工具集成（2026-12-26，PARTIAL，证据 shell/evidence-tool-2026-12-26.log）
- shell/tool/ipin-tool.pyz 单文件 27035 字节（tool+deploy+gateway），
  菜单/子命令双形态：1沙盒 2部署(三层探深) 3状态(静默物主可见)
  4权限1/2/3默认2 5接口原生/MCP/API开关 6身份备份/恢复 7专门卸载。
- Linux 实测 19/19 OK（沙盒真HQ上报、部署、静默、守护kill拉起、
  错码拒卸/物主卸、备份恢复、菜单管道）；原生二进制不可用自动
  降级标注 python-seed，不冒充 wire id。
- Windows 电脑 E:\yaoyao-work\projects\IPIN\tool\ 实测：deploy app层、
  菜单、perm/iface、silent+guard 跨SSH会话存活、物主卸载清三层。
  原生 ipin.exe 挂住 WinError32 未修（PARTIAL，工具降级运行）。
- 安卓 APK 菜单1-7对齐重打包 123393 字节 apksigner OK，未装真机 PARTIAL；
  沙盒/身份导出/通用卸载拦截安卓端仅说明+prefs，未实测。
- 未发布未推 GitHub。

## 12. 2026-12-26 能做的全部做批（PARTIAL）
证据：shell/evidence-gateway2-2026-12-26.log、evidence-android-2026-12-26.log、evidence-esync-2026-12-26.log、evidence-443-2026-12-26.log、evidence-english-2026-12-26.log、survival-8h-20261226.log。
形态定版：基底和壳无图形界面命令行，少字大白话编号选结果一句话；产品面全英文（分类中文关键词/测试语料为数据保留）；模型重活不跑手机，电脑/强节点跑。

### 12.1 网关写覆盖根治 + 真AI检索 + 真MCP客户端
- 网关原生节点帧写入（--hq，REPORT/DELETE type13只删自己条目），并发40写+10重复+5上报：成功50/50、丢失0、0.57s；扛3轮保存、HQ重启、自动重连。旧回归50/50，新测16/16。
- ranker可插拔：rule/tfidf/onnx(bge-small-zh int8 23.9MB本机)/http(无密钥回退标注)。10改写查询：rule hit@1 0/10，tfidf 10/10，onnx 10/10，auto选onnx。非大模型，小集不外推。
- 官方mcp SDK 2.4.1 stdio客户端连通：三工具devices/search/write实测，delete removed=1。Claude宿主未测。
- 未验证：Win/安卓/mac HQ的DELETE、http嵌入、网关种子轮换。

### 12.2 安卓APK v0.2.1极简全英文 + 三星 + 8h
- ipin.apk 123393字节 v0.2.1 versionCode3 sha256 00ef815c…同签名。一页编号菜单1 Start/2 Stop/3 Permission/4 Sandbox/5 Status/6 Uninstall，界面中文grep=0。权限三级默认2、沙盒、静默、专门卸载物主码、分类索引轻量规则。
- 魅族20副屏完整包升级实测：启动同身份上报、权限2→3→1→2、Status分类health=1、沙盒弹窗。主屏未动未清数据。
- 三星SM-G9900连不上（热点ping/adb超时、SSH reset），永不休眠未设；OneUI名单无adb API需手动设置>电池>后台使用限制>永不休眠。未关机重启。
- 8h存活：第一轮01:00:18被升级打断（间隔130s）；新起点2026-12-26 01:09:24 CST，预计09:09:24满8h，魅族心跳~30s只心跳。三星未起。未跑满PARTIAL。

### 12.3 E盘同步
- 本地230文件/20,875,485B，E:\yaoyao-work\projects\IPIN\device-server\ 243文件/21,158,327B，SHA256同哈希230、不同0、仅本地0、仅E盘13旧遗留保留不删。未碰E:\2。

### 12.4 公网443
- 阿里云网关systemd ipin-gateway常驻127.0.0.1:8443，本机/health nodes=8 entries=14、owner devices 200、坏token401、WS101；nginx独立块+真证书本机校验通、token门禁、页书零影响后已撤下启用。
- 卡点：无可用公网域名（ipin.yaoyaoai.top NXDOMAIN、证书无ipin SAN、sslip外部拦截）。解卡：DNS加ipin A记录→acme签证书→启用备好配置。公网启用必须保留token门禁（默认2级可读）。

### 12.5 产品面全英文
- gateway README/publish README+STANDARD/hq.py UI/APK界面全英文，产品面汉字grep=0；分类关键词与测试语料中文为数据保留标注。gateway测50/50、test_classify全过。
- 未验证：Windows shell classify重复输出study study待删。

### 12.6 未验证汇总
三星全部、8h跑满、公网443域名、普通人试装、BLE/iOS/ESP32/mac真机、公网打洞UDP8094-8095、Claude MCP宿主、开机自启。未发布未推GitHub未宣发。

### 12.7 公网443 DNS解卡尝试（2026-12-26 01:17，PARTIAL，证据 shell/evidence-443dns-2026-12-26.log）
- 现有解析（DoH）：NS=dns25/26.hichina.com（阿里云万网）；@、www、agent、web、exchange A=hq.example.com（服务器公网IP已核实），jp A=40.115.140.10；ipin 仍 NXDOMAIN。
- 配置途径：历史上靠阿里云控制台浏览器（安全存储登录+短信码，2026-12-18/24两次）；安全存储有 aliyun.com 可用登录（仅查元数据）。无API途径：服务器无aliyun CLI/~/.aliyun/Ali_Key，workspace无阿里云DNS凭据/连接器。本子agent不能开活浏览器，加A记录卡在浏览器通道，非缺凭据。
- 未改现网：sites-enabled仍只有yaoyaoai（sha256 9ea4d74f…不变），nginx -t ok，ipin-gateway/nginx/ipin-hq active，网关/health nodes=9 entries=17；页书公网 apex 200/14434、web 200/2654 零影响。未签证书（无DNS时http-01必失败，不浪费LE配额），未启用ipin块。
- 已备收尾：服务器 /opt/ipin/enable-public-443.sh（0700，语法OK，守卫实测DNS未通ABORT exit2无改动）：DNS==hq.example.com才继续→acme http-01签证→备份/etc/nginx→启用备好块（token门禁）→nginx -t失败自动撤→reload→health/无token401/坏token401/owner200→页书回归。
- 解卡动作：父agent派浏览器任务登录阿里云控制台加 A记录 ipin→hq.example.com TTL600（备短信码），再跑上述脚本并公网curl复测。未发布。

## 13. Windows挂住修复+classify重复+优化测量（2026-12-26，PARTIAL，证据 shell/evidence-win-opt-2026-12-26.log）
- classify重复根因：英文定版后 `ipin_class_name_zh` 改为返回英文的别名，linux源码已改单输出，但Windows生成文件 `ipin_win.c` 没重新生成、仍打印 name+name_zh（study study），且linux二进制过期仍带中文。修复：gen_win.py重新生成（顺带带入DELETE处理）、linux/win/android/mac全重编。实测两端 `classify study english exam` 均 `class=study scores=0,3,0,0,0,0`；test_classify 27项全过。旧win exe根本没有classify命令。
- WinError32根因：不是代码挂住/中文用户名。电脑上孤儿 sftp-server.exe（pid14880，00:50:56起、父进程已死）独占锁死 `tool\ipin.exe`（上传完成未关文件，哈希与旧本地exe一致），exe无法运行、工具才降级python-seed。只杀该孤儿进程解锁，旧exe已备份 `win-opt-test\ipin-old-138240.exe`。另发现约50个12-25晚 `[Console]::In.ReadToEnd()` 挂死cmd/powershell未动（不锁ipin.exe，待清理）；部署node pid29768与魅族8h未动。
- 防阻塞读：`connect_to` 加10秒收发超时（Win/POSIX双写），静默服务器实测linux 10171ms/win 10032ms exit=1，不再无限挂。中文路径IPIN_HOME init/id实测通。
- 新exe 146432字节 sha256 8cf82a8c…已部署电脑 tool\ 与 win-opt-test\，真机init/node --once/search/id/classify全通（本机HQ 14711），工具sandbox恢复原生 `C core binary` 不再python-seed。
- 测量（中位数，含进程启动）：体积 linux 104496不变、win 138240→146432（+8192 classify+DELETE+超时）、android-s 143056→142976、mac arm 148752→167664/x86 121879→136591（旧包刷新，运行未验证）、apk 123393/tool 27035未重编。延迟 linux classify2.53/init3.13/id2.69/node-once3.23/search2.23ms；win classify9.8/init14.9/id10.2/node-once37.6/search15.9ms。心跳30秒；空闲CPU linux node65s 0.000%/RSS2072576B、hq 0%/5140480B，win node35s 0%/WS5394432B、hq 0%/9572352B。守护kill拉起0.50/0.63/0.59s中位0.59s（linux）。
- 未验证：mac运行、APK classify、新win exe连阿里云HQ（只测本机HQ）、真实耗电mAh、Windows守护拉起、普通人安装。未推GitHub未宣发。

## 14. 优化批（2026-12-26，PARTIAL）
证据 shell/evidence-opt-volume-2026-12-26.log、evidence-opt-speed-2026-12-26.log、evidence-opt-power-stability-2026-12-26.log。未发布未推GitHub，原件未替换（opt变体待主agent定）。
- 体积：Linux 104496→92344(-11.6%)、Android 143056→137600(-3.8%)、mac arm64 148752→136792(-8.0%)、mac x86_64 121879→101680(-16.6%)、tool pyz 27035→23237(-14.0%)、APK 123393→119297(-3.3%，签名验OK未上真机）；Windows exe无体积收益不建议为体积替换；static同源码-0.6%。
- 基底缩减：产品源码净-721B，合并index/classify重复函数、删_zh别名与未用代码；classify移壳等大改标注未擅改。core测试全过，opt HQ+node+search闭环通。
- 速度（本机2000条/50节点 n=60 mean/p50/p95 ms）：health 168.2/112/394.9→0.35/0.28/0.91，search rule 120.5/105/197.1→1.33/1.22/1.83，search tfidf 181/190.1/260.4→8.01/7.09/13.64，REPORT 55.3/53.5/64→8.24/5.97/34.3；并发search rule 14.1→110.8 req/s。回归50/50、16/16、MCP OK。阿里云延迟本VM出口代理拦截测不了，未编造。
- 耗电：自适应心跳15/30/60/120/300s五档迟滞防抖模拟全对；典型日心跳2880→1464次(-49.2%，估算非真机)。NAT超时风险：locked 300s可按nat_timeout_s压到96s，真实值未测。
- 稳定：断连恢复20/20丢失0平均0.17s；守护kill拉起5/5平均0.73s（修僵尸进程判活bug）；outbox 50条补发50/50顺序对重复0丢失0。
- 未验证：真机耗电/APK-opt上机、阿里云延迟、真实NAT、mac运行、普通人试装。

## 13. 三星+平板休眠（2026-12-26 01:17-01:33，PARTIAL，证据 shell/evidence-samsung-tablet-2026-12-26.log）
- 三星 SM-G9900（192.168.137.61:5555，Android16）：备份数据（E:\yaoyao-work\ipin-samsung-backup-20261226.tar 7168B）后 install -r v0.2.1（123393B sha256 00ef815c…，E盘旧包 c2c6026a…非新版已避开），数据/身份 ipin1xs4h…bazaq 保留。adb 全设：deviceidle whitelist+except-idle、appops RUN_IN_BACKGROUND/RUN_ANY_IN_BACKGROUND/WAKE_LOCK/START_FOREGROUND allow、standby bucket=5 exempted（高于 active 未降）、bg-restriction unrestricted、adaptive_battery=0、app_standby=0、low_power 1→0、wifi_sleep_policy=2、wifi_scan_always=1、wifi_on=1、通知授权、power set-mode 0/adaptive saver off。
- 三星心跳：锁屏 autostart 01:20:23 registered/reported/alive，之后无第2次心跳；logcat 实证 FreecessController 启动约6秒冻结 APK 并禁用 wakelock，tempwhitelist/unrestricted 均无效。settings/service/cmd 查无 freecess/永不休眠 adb 途径，OneUI 永不休眠名单需手动加（未验证）。约01:31 WiFi 断联（adb offline/ping超时/mdns空），断点记录，未关机重启。锁屏存活未过，PARTIAL。
- 平板 MatePad Air（192.168.137.75）：ping 通（1-176ms）但 adb 5555/42275 均拒绝、mdns 无，adbd 未监听或端口变；电脑端口扫描多次断 SSH 已停、全扫未完成。装 APK/root 防休眠/WiFi常开/HQ上报/存活本轮全未做，需涂涂唤醒平板开无线调试给端口或 USB。
- 断网补发/守护：APK/native 无 outbox（代码审计），share 文件落盘、重启重报（会重复）；本地 Linux 模拟 HQ 断/恢复重报搜到 v1+v2，真机 WiFi 断网实验未做。NodeService 10秒拉起+START_STICKY 仅代码审查，真机 kill 拉起未验证。魅族 8h 未动。

## 15. WASM 沙盒零安装版（2026-12-26，PARTIAL，证据 shell/evidence-wasm-2026-12-26.log）
- shell/wasm/：真核心（identity/proto/store/index/classify）clang --target=wasm32 -nostdlib 编 ipin.wasm 61561 字节（gzip 40845），单页 index.html 6225 字节，合计 67786 字节；无 Emscripten。产品面全英文（汉字 grep=0）。
- 沙盒四步：浏览器内生成身份（种子不出页面）/ 签名帧打包验真+篡改1字节拒绝 / 本地分类 / 模拟 HQ 注册-上报-心跳-搜索（含去重、分类统计）。全内存，不碰真文件、不联网、不进真网络，页面明示。
- 实测：node test.mjs 14 项全 ok（身份确定性、帧153B验真、签名/载荷篡改均拒绝、classify study、模拟上报去重、搜索命中）；本地 python http 服务 GET index/wasm 200（application/wasm），页面脚本 DOM stub 下经真实 HTTP fetch wasm 点完四步全 ok。
- 未验证：真浏览器渲染/点击（本机无 headless 浏览器）、手机浏览器、公网托管；file:// 打开不行（浏览器拦 wasm fetch），需静态服务器。未发布未推 GitHub。

## 16. 中层系统样板：导航索引（2026-12-26，PARTIAL，证据 shell/evidence-midlayer-2026-12-26.log）
- shell/midlayer/ipin_midlayer.py（全英文命令行、强节点跑、手机不跑重活）：SQLite 目录只存标签（分类/关键词/主人/节点/权限+内容哈希），不存标题正文；FTS5（标签文本，中文预切bigram）+向量（现有gateway tfidf思路落库，稀疏TF+查询时IDF增量维护df；本机无sqlite-vec/onnxruntime，运行时如实报tfidf-sparse未冒充）+自动标签图谱（cat/kw/owner/node/perm标签、分类与关键词共现边）。查询先查目录（FTS5 BM25+向量余弦+图谱加成，权限SQL过滤，只回标签与分数拆分），fetch按eid回节点源（HQ store.txt）现取原文并验哈希，改过标stale。增量同步按eid+哈希只报added/changed/removed，未变不抽标签不重索引。权限三级同网关：1只感受存在（stats只有节点数，query/fetch/图谱拒）、2只读默认（min_level<=2）、3/物主全看且才能sync；条目min_level由节点标签包声明，旧store无权限字段靠default2+perm-map。数字token（代码/编号）永不做关键词标签。
- 实测35/35 OK：标注30条分类准确30/30、期望关键词入标签30/30，混合查询hit@1 9/10（miss:sleep heart doctor）；目录DB字节扫描正文标记0泄漏、私密代码不在库；权限拦截：L1 query/fetch/图谱拒、L2看不见也取不了L3条目、L3/owner可、L2 sync拒；增量：重同步0变化、改1条只报changed=1、删1条只报removed=1；真HQ节点上报3条→中层sync→query命中→fetch原文，网关/search(tfidf)正文与fetch一致；标签包ingest（包内无正文无标题）可查。规模2000条/50节点：sync 0.77s、query p50 2.28ms p95 3.59ms（n=60 hit@1 60/60）、fetch p50 3.10ms、增量改1/2000 sync 24.5ms、目录DB 5,832,704字节（约2.9KB/条，关键词在标签/FTS/向量三处）。
- 未验证：节点→中层标签协议帧未做（JSONL标签包+store同步模拟，冻结核心协议未动）；fetch源是HQ store.txt非真节点往返，节点离线/NAT现取未测；sqlite-vec/onnx向量未装未测；关键词标签本身泄漏主题词（导航索引固有，靠权限标签 gate 可见性，无标签加密）；多物主目录、标签签名、目录复制、普通人验证未做。流程树空间本子agent无编辑工具未加节点，待父agent补「中层导航索引 已实测PARTIAL」。未发布未推GitHub。

## 15. IPIN 桥与 OTA 差分（2026-12-26，PARTIAL，证据 shell/evidence-bridges-2026-12-26.log）
形态：shell/bridges/ipin_bridges.py（CoAP/MQTT/BLE，44986 字节）+ shell/ota/ipin_ota.py（17518 字节），纯标准库 Python，全英文命令行无 GUI。集成测试 test_bridges.py 34 项 OK、FAILURES=0（本机回环 + 真原生 HQ，搜索验证落库）。
信任边界：桥以自身身份签名转发极小节点上报，条目标题 coap:/mqtt:/ble:<device> 与原生节点数据分开；设备本身不被 IPIN 认证，靠 --token 共享密钥和/或可信局域网，文档已明写。

### 15.1 CoAP 桥（RFC 7252 子集）
- coap-serve：POST/PUT /r/<device>（JSON 或纯文本）转签名 REPORT 帧；GET /.well-known/core；CON piggyback ACK、MID 去重 60s、NON；错 token 回 4.01 且不落库，超 1024 字节回 4.13。
- 实测：3 条上报 HQ 搜 hits=3，RTT 7.2–12.6ms；错 token 搜 hits=0；重复 CON 只存 1 条；burst 20 条顺序 CON 0.23s（88.1 msg/s，含进程启动）；stats received=25 forwarded=24 rejected=1 duplicates=1。
- 本机沙箱只许 connected UDP：回复走 connect+AF_UNSPEC disconnect（ctypes libc），早期 SO_REUSEPORT 回复 socket 会偷走下一包致 1s 重传，已修并复测 RTT 正常。
- 未验证：第三方 CoAP 栈/真传感器、Block-wise、Observe、DTLS（均未实现）。

### 15.2 MQTT 桥（MQTT 3.1.1 子集）
- mqtt-bridge 订阅 ipin/report/+ QoS1 转发后 PUBACK，retained 状态 ipin/bridge/status，断线重连；自带测试级 mqtt-broker（CONNECT/PUBLISH QoS0-1/SUBSCRIBE、+/＃ 通配、retained、PING；无 TLS/无鉴权/QoS2/持久化，只供本地测）。
- 实测：QoS1 3 条 HQ 搜 hits=3；错 token 搜 hits=0；retained 状态可读；burst 50 条发布 0.08s（604.9 msg/s）全部转发 hits=50；bridge stats received=54 forwarded=53 rejected=1，broker connects=5 publishes=55 delivered=55。
- 未验证：mosquitto 等外部 broker（本机未装）、TLS、真传感器。

### 15.3 BLE 设计落地（模拟）+ 真硬件卡点
- 落地：广播包编码/解码（服务 UUID 草案 4950494e-0001-4000-8000-000000000000 + caps 字节，不带节点 ID）、真签名帧分片/重组、NACK 只补缺片；分片头修订为 msg_id u16|seq u16|flags u8（5 字节，草案 seq u8 在 MTU23 下 8KiB 帧约 547 片会溢出），shell/deploy/BLE-iOS.md 已同步。
- 模拟实测（UDP 回环注入丢片/重复/乱序）：MTU 23 帧 196 字节 14 片，丢 6 片重复 1 片，2 轮重组成功、签名验真、转发 HQ；MTU 247 单片直达。HQ 搜 ble-sim hits=2。
- 卡点（ble-scan 实测 exit 3）：本机无 /sys/class/bluetooth、无 bluetoothctl/hcitool/hciconfig、AF_BLUETOOTH 不支持（Errno 97）。真射频扫描/广播/GATT/MTU 协商/系统权限全部未验证，需带蓝牙的机器或真机。

### 15.4 OTA 差分更新
- ipin_ota.py make-patch/info/apply/rollback/id：补丁 IPINOTA1 头 JSON（双版本 SHA-256/大小、body 哈希、发布者 ipin1 ID）Ed25519 签名，body 为 zlib 压缩 copy/literal ops；apply 拒错基底/损坏/错发布者/无签名（--allow-unsigned 显式才放行），重建验哈希后原子替换，留 .bak+.ota.json，rollback 验备份哈希后交换（可逆）。所有拒绝情形目标文件未动（实测哈希不变）。
- 实测三对真二进制（补丁/全量/省流量；对比 zlib 全量省）：
  - android ipin-android→ipin-android-opt：51133/142208，省 64.0%（vs zlib 省 47.7%）
  - windows ipin.exe→ipin-opt.exe：21093/150528，省 86.0%（vs zlib 省 76.2%）
  - linux ipin→ipin-static（动态→静态重链接，最坏情形）：423820/1030488，省 58.9%（vs zlib 省 11.2%）
  - 三对 apply 后哈希与新版一致、rollback 后与旧版一致；重建的 linux 二进制可运行；损坏补丁/错发布者/无签名/错基底四种拒绝全实测。
- 未验证：真机断电中断 apply、A/B 分区、补丁经 IPIN 帧分片下发（补丁大于单帧，待做）、发布者密钥分发/轮换；diff 纯 Python 只适合 MB 级。
- 未发布未推 GitHub。

## 15. 基础设施批（2026-12-26，PARTIAL，证据 shell/evidence-infra-2026-12-26.log）
- Azure 日本常驻节点：aarch64 静态 147,696B（sha256 c92c2b3f…）装 /opt/ipin/ipin，systemd ipin-node enabled+active（01:57 CST 起，Restart=always），身份 azure-jp ipin12bilw…yb2kya，上报阿里云 HQ 三行 ok、search hits=1（nodes=13 entries=41）。旧 HQ 无 type14 ack 时新节点自动回退 REPORT 实测通。延迟 ping avg 87.594ms（n=20，0%丢包）、TCP 中位 86.24ms、search 中位 184ms（n=5）；RSS ~200KB、MemoryCurrent 143–283KB、CPU 0.0%、心跳 30s 整点。kill -9 后 5s 自动拉起重注册、条目去重不增。未验证：8h/24h 存活、重启自启（不重启，该机是日本出口）、Azure 当 HQ（需开 ufw/NSG 未做）。
- 阿里云 443/DNS：ipin.yaoyaoai.top 仍无 A 记录，卡点不变（控制台浏览器任务+可能短信码，无 DNS API 凭据），不硬改。新增只读自检 shell/deploy/check-public-443.sh（全英文，已装阿里云 /opt/ipin/check-public-443.sh 同哈希 ec234293…），阿里云实跑 exit 2（仅 DNS 卡点）：网关 health ok、token 门禁在备好块内、块未启用、nginx -t ok、无证书（等 DNS）。DNS 通后自检 exit 0 → 跑已有 enable-public-443.sh。页书零改动。
- macOS：无真机，Mach-O 在 Linux Exec format error（确切卡点）。新鲜交叉编译 arm64 158,632B / x86_64 135,670B（zig -O2 -s，Mach-O PIE，只链 libSystem），已回仓替换旧包；Apple 代码路径（os=macos、电量/ WiFi 未知、_DARWIN_C_SOURCE）仅编译验证。同源逻辑在 Linux 模拟 workflow 步骤全通（init/hq/node/search/classify）。GitHub Actions workflow 已备 shell/macos/github-actions-macos.yml（macos-14/13 矩阵，YAML 验过），未推仓（公开仓禁推，等定私有仓）；云 runner 非真机须标注。未验证：mac 运行、Gatekeeper、签名公证、launchd。
- 论文数据 notes/paper-data-2026-12-26.md 补全体积表（02:00 CST 快照，构建并行推进中须带时点引用）/速度表/存活矩阵/设备矩阵，数字带日期来源，未测标未验证。
- 未发布未推 GitHub未宣发。

## 16. 设备能力识别（2026-12-26，PARTIAL，证据 shell/evidence-caps-2026-12-26.log）
- 声明格式：REGISTER caps 尾部 `;dev2:os/arch/bat/wifi/bt/gps/mic/cam/sens`（1有 0无 ?未知，只声明存在性，敏感默认不读：不读GPS坐标/不录音/不拍照）；动态状态走新帧 HEARTBEAT_STATUS=15 `st2:bat=87,chg=1,wifi=1,bt=0`（HEARTBEAT=3 语义不动守冻结，旧HQ不ack节点3秒探测回退type3）；store N行尾加status字段（冻结1.6尾字段规则）；部署声明 probe capability.device + status device_status；网关 devices 带 caps+status。`ipin caps` 命令全英文。FREEZE.md 表未改（协议文档变更等涂涂拍板，type15 按 7-14 先例记 ipin_proto.h）。
- 实测每设备：本机VM linux bat=0 wifi=0 其余?/0如实；阿里云 /tmp 静态版 caps+备选端口HQ/node全通（生产HQ未动）；Windows电脑 bat=1 wifi=1 bt=1 cam=1、状态 bat=100 chg=1 wifi=1 进心跳+store、search命中（caps-test目录，运行中node未动）；魅族20只读adb：电量20充电中、wifi关 bt开 定位关，features 证蓝牙/相机/GPS/麦克风/WiFi/加速度陀螺磁力光线距离计步全有，原生二进制一次运行 wifi=1 mic=1 cam=1、电池蓝牙传感器因SELinux读不到报?（首测误报0已修：安卓无正证据不报0），wrapper env/status文件真机验通，8h进程pid27935前后未变、主屏未碰未清数据；三星/平板 adb offline+ping超时连不上记卡点（未关机重启）。
- APK v0.2.4 vc6 131585B：Java侧 PackageManager/SensorManager 存在性+电池粘性广播+wifi/bt开关，env+status文件喂原生，30秒刷新；apksigner OK，未装真机（护8h）未验证。linux/win/android/mac 全重编（mac仅编译），tool pyz 32224B 重打，test_classify全过、网关50/50、新旧HQ互通三组实测。
- 未验证：APK真机caps、三星/平板caps、mac运行、Win麦克风/GPS/传感器存在性、生产HQ升新版收status（旧版节点自动回退）、普通人验证。未发布未推GitHub。

## 15. 真机 outbox 断WiFi补发 + 三星 v0.2.3（2026-12-26 01:50-02:07，PARTIAL，证据 shell/evidence-outbox-device-2026-12-26.log）
- 前置核实：平板 MatePad Air 已装 v0.2.3 versionCode5（123393B sha256 f5371fc7…，身份 matepad-air ipin1fmmn…），WiFi 开、outbox 空、/data/local/tmp/wifi-test.log 不存在（旧断网脚本未跑过），HQ 搜 tabletfix hits=1 entries=39、新标记 wifioff20261226t0153k7 hits=0。HQ 旧版无 type14，靠 legacy REPORT 回退（01:48 平板 flush 4 条 pending 0、心跳 30s）。
- 断WiFi补发已执行未证完：root setsid 脚本 01:52:30 启动（130s 独立看门狗+trap 强制开 WiFi、断 WiFi→写标记 share/wifioff.txt→kill native 触发 NodeService 10s 重启进 outbox→~80s 恢复 WiFi），平板 adb 随即离线证明断网生效；但恢复后平板未重连电脑热点 TUCAIYAO（热点 On、ClientCount=0、ping/mdns/adb 均无，至 02:07），HQ 搜标记仍 hits=0 entries=41。离线 outbox 内容、wifi-test.log、补发清空、重启不重复（entries 不增）全部未验证，不写 PASS。卡点：需涂涂唤醒平板亮屏重连热点，NodeService 重试环应自动补发，之后按证据文件 recovery 步骤复验。02:09-02:21 远程唤醒再试仍未重连（PARTIAL）：adb/mdns 空、热点 TUCAIYAO On 但 ClientCount=0、ping .75 全丢、热点段与宿舍网段 192.168.48.0/20 扫 5555 均无、轮询约 9 分钟、热点重启成功（02:15:58 关 02:16:04 开、配置保住、无客户端受影响）后仍 0 客户端、WoWLAN 魔术包无效；HQ 搜标记 hits=0（目标 1 未达）、entries 41→41（无补发、去重未测）、outbox 前后均未验证（设备不可达）。判断：平板 WiFi 仍关（看门狗恢复在休眠中未生效）或 WiFi 开但息屏不关联，远程分不清、无远程唤醒通道；魅族 8h 未动、三星未动。平板若自己醒来可能自动补发，手动前先重搜标记。
- 三星 SM-G9900：E:\yaoyao-work\ipin-opt.apk 哈希核对 f5371fc7… 后 install -r 成功升 v0.2.3 versionCode5，数据/身份 ipin1xs4h…bazaq 保住；01:53:02 启动上报 legacy flush 2 条 pending 0、alive 一次，之后 +30/+60/+90s 无心跳、Dozing，Freecess 冻结在新版照旧，永不休眠名单仍需手动加（未验证）；约 01:55 三星也掉出热点。未关机/重启/清数据，魅族 8h 未动，未发布未推 GitHub。

## 17. 工具英文化 + HQ type14 升级 + 中层标签帧（2026-12-26 02:09-02:20，PARTIAL）
证据：shell/evidence-tool-english2-2026-12-26.log、evidence-hq-type14-2026-12-26.log、evidence-midlayer-frame-2026-12-26.log。未发布未推GitHub。

### 17.1 工具菜单英文化
- shell/tool/ipin_tool.py 菜单/提示/权限含义/拒绝错误前缀 27 行中文→0，README 英文化；deploy/gateway 本就全英文，包内无分类中文数据，grep中文=0 无需数据例外。
- 重打包 ipin-tool.pyz 31950B sha256 8db527b4…、ipin-tool-opt.pyz 25061B f83c0f95…（任务时盘上 pyz 已是 caps 批 32224B、opt 23237B，均按现源码重打）。本地菜单（3/4/5/9/0、EOF）+子命令 perm/iface/status/sandbox init-log-discard/opt 包全英文实测，捕获输出中文=0。
- E盘 E:\yaoyao-work\projects\IPIN\tool\ 已同步 pyz×2+ipin_tool.py+README，Windows 哈希与本地一致，菜单+perm 英文实测通；ipin.exe 与运行中 node 未动，文件夹2未碰。
- 未验证：菜单2部署/已部署卸载错码本批未重跑（旧 19/19 见 evidence-tool）；未部署时 uninstall 错码报 seed 缺失 exit2（既有行为）。

### 17.2 阿里云 HQ 升 type14 + seen.txt 持久去重
- 新二进制 musl 静态（阿里云 glibc2.31 < 本地动态版所需2.34）：shell/linux/ipin-hq-static 152704B sha256 ccaf5c96…。本地测：新节点三连发只+2、旧二进制 type2 节点兼容且重复 dedup、HQ重启仍 dedup、删 store 条目留 seen 仍拒重加。
- 生产升级 02:12:37：旧版 162192B 备份 /opt/ipin/ipin.bak-20261226-pre-type14 + store/home 全备份（回滚 cp 回+restart，store 格式未变）；切后 nodes=13 entries=41 无丢失，网关 health ok，页书未动。
- 真机节点（未升级未碰）：azure-jp 重连 report dedup=1×2；魅族20重连 dedup=2、心跳继续，HQ 两次重启心跳间隔约10-40s 与 41s（<120s 调查线），8h 进程未打断未升级。
- 生产显式帧测：type14 三连发 +1/+0 dedup/+0 dedup，旧 type2 同条目跨类型 dedup、新条目+1 后 dup dedup；第二次 HQ 重启后全部仍 dedup（seen.txt 6行持久）；探针条目已 DELETE 清理回 entries=41，探针节点记录留存 nodes=15。
- 卡点：Windows 旧部署节点 TUCAIYAO-pc（pid29768）进程活着但 HQ 重启后不重连、last_seen 停在重启时刻，需重启其 runner（本 agent 未执行，见汇报）；DELETE 后重报相同内容会被 seen dedup（DELETE 不清 seen，未修）；seen 增长上限未测。

### 17.3 中层标签协议帧（新 type 16-22，只加不改）
- 16 LABEL_REPORT / 17 LABEL_ACK / 18 LABEL_QUERY / 19 LABEL_RESULT / 20 FETCH_REQUEST / 21 FETCH_RESULT / 22 LABEL_REMOVE，登记 core/ipin_proto.h（FREEZE.md 表未改，等拍板，同 7-15 先例）。shell/midlayer/ipin_midlayer.py 实现 MidServer/MidClient + CLI serve/node/query-frame/fetch-frame，签名复用网关 Ed25519。
- 规则：目录只存标签（包带 title/text/body 直接拒、DB 字节扫描正文标题 0 泄漏）；node_id 取验签 sender，他人 eid 不能改标/删标；权限三级服务端按 sender 映射（--levels 默认2、--owners），payload 声明只能压低不能抬高，L1 query/fetch 拒、L2 看不见取不了 L3、L3/物主可；query 只回标签分数，fetch 经 mid 转发到在线节点现取原文并验哈希 stale 标记，节点离线诚实报错。
- 实测：本地帧测 30/30（test_midlayer_frame.py，含伪造帧断连、旧 type 忽略不断连、离线 fetch、改内容 stale→重标 changed、删标）；旧中层测回归 35/35；CLI 三角色端到端通；阿里云真 HQ：type14 上报→标签帧 added/unchanged→L1 拒/L2 命中 study 0.801→fetch live-node 7.965ms 原文与 HQ 查询一致→清理回 entries=41。
- 修 bug：MidClient.close 不发 FIN 致离线节点仍注册、fetch 超时，改 shutdown 先行。
- 未验证：C 核心节点发 LABEL_REPORT（现 Python 节点）、NAT 节点连中层、中层常驻服务部署、标签加密、多物主复制、普通人验证。

## 17. 三星永不休眠 UI 自动化尝试（2026-12-26 02:09-02:32，PARTIAL，证据 shell/evidence-samsung-neversleep-2026-12-26.log）
- 连不上（卡点类型：连接失败，非 UI 找不到、非点了无效）：电脑 SSH 通，adb devices/mdns 空，ping/adb connect 192.168.137.61:5555 全部超时 10060；热点 TUCAIYAO On 但 ClientCount=0，重启热点 2 次（02:13/02:24，均 Success）+ 轮询 18 次（02:11-02:31，约 67 秒一次）三星仍未重连，ARP 137 网卡只剩广播/组播（旧 .61 条目已消失，证明未关联热点，不是端口/IP 变化）。YaoyaoAdbReconnect 每 5 分钟任务正常运行，三星重连后会自动 adb connect。
- UI 路径实际点到：一步没点（无 adb 无法 uiautomator dump，设置>电池>后台使用限制>永不休眠应用未到达）。永不休眠名单是否含 IPIN：未验证、本轮未添加（此前 v0.2.1/v0.2.3 均 Freecess 约 6 秒冻结，名单一直未加）。
- 心跳观察：本轮 0 分钟（设备不可达；最后已知 alive 01:53:05，约 01:55 掉热点）。未关机/重启/刷机/清数据，魅族 8h 未动，未发布未推 GitHub。
- 解卡：涂涂唤醒三星亮屏（只按电源键，勿重启）让其重连 TUCAIYAO、保持亮屏或插电，5 分钟内自动连上后重派本任务按证据文件 recovery 步骤执行 UI 添加+锁屏 10 分钟心跳观察；WiFi 不重连则 USB 线连电脑。PARTIAL 不写 PASS。

## 18. 节点网 Node Mesh（2026-12-26 涂涂拍板，PARTIAL，证据 shell/evidence-mesh-2026-12-26.log）
- 设计：节点装后全域喊麦（身份+能力，不喊数据）、互联发现周围设备、AI到不了的节点经其他节点密文中继跳转、蓝牙/红外/电磁波设备经邻居中继；权限直接套三级（1感受存在/2只读默认/3修改），不新定层级；中继计量记贡献。
- 实现：shell/mesh/ipin_mesh.c 原生C 92,680字节；新帧 ANNOUNCE=23、MESH_RELAY=24 登记 core/ipin_proto.h（只加不改，FREEZE.md表未改等拍板，同7-22先例）；中继原样转发内层加密帧type6，外层每跳重签，中继看不到明文；产品全英文。
- 实测 test_mesh.py 17/17：五节点 ai/owner/guest—relay—sensor(ble,ir)，调用方与sensor互不可闻、全程两跳；喊麦发现（relay发现sensor links=ble,ir，sensor只发现relay）；2级两跳读ok、1级读拒但能发现邻居（感受存在）、2级读不了3级条目且删拒、3级读+删ok删后gone；篡改密文目的地拒、调用方拿不到数据；喊麦/中继日志秘密标记0泄漏；中继计量 relay_count=15 relay_bytes=5012。
- 未验证：真蓝牙/红外/LoRa射频（邻接--adjacent模拟）、真局域网UDP广播喊麦（本机沙箱拒未连接UDP发送，广播代码在、单播兜底实测并日志明示）、两跳以上/动态路由/中继积分结算/NAT/普通人验证。未发布未推GitHub未宣发。

## 19. 工具双语做大（2026-12-26，PARTIAL）
- 涂涂定：工具不在基底系统、可做大、中英双语（基底全英文不变）、简单好懂、功能清晰展现、他自己要会用。
- 统一工具 tool-0.2：菜单 1沙盒 2部署 3状态 4权限三级 5接口 6身份备份恢复 7节点网 8中层标签查询 9设备能力 10专门卸载，L中英切换存config，每项一句话、结果一句话先行详情后。新增 caps/mesh/mid/lang 子命令，中层模块打包进 pyz（50816B，opt 39389B）。
- 实测 18/18（evidence-tool-bilingual-2026-12-26.log）：中英菜单走通、中层demo标签入目录查询命中、节点网demo 17/17、部署/备份/错码卸载拒绝/物主卸载/恢复。
- APK v0.2.5 versionCode7 135681B 同编号双语菜单，魅族20副屏覆盖升级（seed不变、主屏未碰），菜单渲染截图 ui-meizu-vdisp-bilingual.png，点部署节点重启 registered/reported dedup alive，L切换英文实测后切回中文。
- E盘同步哈希一致，Windows菜单9设备能力实测通（bat=1电量100充电）。未验证：普通人试用、真射频节点网、macOS。

## 20. 魅族20 24h存活起跑（2026-12-26 10:35:23 CST 起，PARTIAL，证据 shell/evidence-survival-24h-start-2026-12-26.log）
- 口径：01:09:24-10:33:43 整段（1127心跳、最大间隔41s、>45s为0；F3更正：其中 8h 满段为 01:09:24-09:09:24 CST、958心跳，1127 不是 8h 段数字）因并行任务APK v0.2.5覆盖升级重启结束（间隔100s），不延长冒充24h；24h以当前版本新段起跑 2026-12-26 10:35:23 CST（升级后首个 alive），到期验收 2026-12-27 10:35:23 CST。
- 起跑状态（只读adb，10:34-10:39核查，主屏未碰未清数据）：org.ipin.node pid=29392（约10:34:22起）、原生子进程 libipin.so pid=31008，身份 meizu-meizu-20-apk 不变；电量96%未充电（status=3放电、AC/USB/无线均false、4294mV、21.0℃）。
- 起跑后已见一次 HQ断连自动重启：10:36:33 lost→10:36:44 alive（间隔51s），后30秒节律正常（至10:38:44）。计数规则同8h：120s内自动恢复不重置时钟只记中断；APK升级/手动重启/进程被杀未自恢复/间隔>120s则24h重跑。
- 到期查法：phone_adb.sh 只读 pidof + dumpsys battery + run-as cat files/ipin.log，统计窗口[2026-12-26 10:35:23, 2026-12-27 10:35:23] alive数（预期约2880）、最大间隔、>45s/>120s次数、全部中断行、到期后仍活与电量；无>120s间隔、无升级/手动重启、到期后仍活才算过（待涂涂确认），否则PARTIAL写断点。不为测试打断日常使用（不要求亮屏/充电）。未发布。

## 21. 公用共享池（2026-12-26 涂涂拍板，PARTIAL，证据 shell/evidence-public-pool-2026-12-26.log）
- 设计：三级权限不加新级；物主标公用共享进池，AI 免密直接用节点数据/能力，公用=二级只读，默认关、随时撤回（下一次请求生效）；无积分、无计量结算（涂涂明确不要）。
- 实现：网关 PublicPool 读 public.json（缺文件=池关），HTTP `/public/search|entry|devices` 免 Token、WS op public_search、MCP 工具 ipin_public_search；工具菜单 11 公用共享双语 + CLI `public status/on/off/add/remove/caps-on/caps-off`，serve/mcp 自动带 --public；pyz 53469B/opt 41162B 重打。
- 实测 test_public.py 13/13：默认关查空/403；标公用后无 Token 搜到且只命中标的、条目可读、能力可见；未标条目 403 且搜不到；撤标后 403、重标可读、关池查空；公用路径 POST 写拒绝；MCP 免 Token 只回标的。网关回归 test_gateway.py 50/50。
- 未验证：生产网关部署公用池、APK 菜单 11、原生帧标记传播、普通人试用。未发布未推 GitHub。

## 22. 安全审计：type6 自组信封 -> type25 XChaCha20-Poly1305（2026-12-26，PARTIAL，报告 notes/security-audit-2026-12-26.md，证据 shell/evidence-security-2026-12-26.log）
- 审计实证漏洞（PoC 全复现）：type6 无重放保护（同帧连解 3 次，mesh delete 可重放执行）、发送者未绑定（换身份重包照常解密）、小阶点 shared=0（陌生人伪造信封/给小阶 id 发信可被任何人解密）、4 处调用 counter=time(0)（seed 重复同秒 two-time pad）、mesh 随机源失败静默用未初始化字节、零 seed 不拒、inner_type 接收不校验、长度溢出（32 位回绕代码级）、外层签名小阶公钥可伪造+S+L 延展。做对的：encrypt-then-MAC、验后解密、常数时间比较、域分离。
- 修复（只加不改，type6 语义不动）：新 type25 ENCRYPTED2 = eph_pub32|nonce24|ct|tag16，XChaCha20-Poly1305（实现在 core/ipin_proto.c 内，9 处 build 列表不变，gc-sections 下不用加密的节点零增量），key/AAD 绑 sender+recipient+eph+nonce，随机 nonce 取代 time counter；重放 guard ipin_enc_guard 256 条环（4KiB，认证后记录，mesh 目的地+enc-listen 接入）；type6 只解密兼容+发送弃用，shared=0/零 seed/inner_type/溢出/密钥擦除修复双信封生效；verify.c 加 S<L 与小阶公钥拒绝；mesh/seed.c 随机源 fail-closed；linux/windows/mesh 发送全切 type25（gen_win.py 同步，win shell 已重生成未编译验证）。
- 实测：AEAD 三方互核（Python 参考过 RFC8439 向量、与 libsodium 200 例零差异，C 与 libsodium 500 例零差异）；core/test_aead.c 43 项全过（篡改各区域/重放/重包/小阶/旧帧互通/溢出/签名伪造全拒）；core 五测试全 exit0，ASan 干净（UBSan 报 vendored fe.c:735 负数左移既有 UB）；E2E 新->新通、tamper 拒、旧 type6->新通、新->旧拒（旧方忽略未知 type 不误解，回退 type6 须先确认对方旧版、默认不回退，自动探活未实现）；mesh 回归 FAILURES=0（relay_bytes +240=15帧x16B）。
- 体积：同 harness -Oz strip 用 type25 79,920B vs type6 75,824B（+4,096B/+5.4%）；新代码只用 type6 入口同为 75,824B；线上开销 56->72B/帧（+16B）；guard RAM 4KiB。linux 116,864B、mesh 104,968B 已重编。
- 未验证/未修复：guard 内存环重启/环绕/被填满后重放窗口重开（未持久化）、无前向保密、身份密钥双用、元数据无填充、vendored Ed25519 未逐行审计+常数时间未测、KDF 非 HKDF 无形式化证明、DoS 未压测、Windows/Android/mac/mini/wasm 未重编验证、32 位溢出未实测、生产节点未升级验证、FREEZE.md 未改等拍板（type25 只记 ipin_proto.h+审计报告）。未发布未推 GitHub。

## 23. 双库隔离：私人库 / 公用库（2026-12-26 涂涂拍板，PARTIAL，证据 shell/evidence-dualdb-2026-12-26.log）
- 设计：默认全私人，私人库调用三级全有、物主最高，卸载/改权限只归物主；公用库物理独立 SQLite `public.db`，无私钥、固定二级只读，AI 免密。物主勾选条目/设备能力单向复制快照进公用库，撤回删副本，关池即查空。无积分、无计量结算，不加新权限级。
- 实现：网关 PublicDB 公用路径只以 SQLite mode=ro 打开 public.db，public search/entry/devices、WS public_search、MCP ipin_public_search 均不打开私人 store；旧 public.json 标记忽略（.json 路径改读同目录 public.db，标记不读）；public.db 与私人库同文件或符号链接指向私人库时 fail-closed；公用 HTTP POST/PUT/PATCH/DELETE 全 403 二级，WS public_* 写操作拒。工具菜单 11 双语（默认全私人/单向复制/撤回删副本），CLI `public add/remove/caps-on/caps-off --store <私人store.txt> [--node-id]`，serve/mcp 传 root/public.db；pyz 56483B/opt 43396B 重打。
- 实测 test_public.py 26/26：默认关查空/403；篡改旧标记指向私人条目仍查不到；物主复制后免密搜/读/能力可见且 level=2；未复制私人 403/搜不到；复制后改私人库不泄漏（快照）；删走私人库后公用仍只读副本；篡改 public.db 插入假行只得假副本、真私人文本 0 泄漏；符号链接/同文件拒绝且私人库完好；公用四种写删动词全拒且副本存活；撤回删副本后 403、caps 撤回后设备空、关池查空；MCP 免密只回副本。工具 CLI 复制/caps/开/撤回与中英菜单 11 实测通；网关回归 test_gateway.py 50/50。
- 未验证/缺口：生产阿里云 443 网关未部署双库版；APK 菜单 11 未同步双库文案/复制动作；原生帧公用复制传播未做；普通人试用未做。私人侧 HQ store.txt 本身仍是明文文件（本地 sealed store 是另一层，seed 派生封装），本批未把 HQ 私人库改成私钥加密落盘，不冒充已严封装到文件层。未发布未推 GitHub。

## 24. 三星+平板亮屏复测（2026-12-26 10:34-10:50，PARTIAL，证据 shell/evidence-samsung-tablet-wake-2026-12-26.log）
- 平板 MatePad Air 断网补发证完：wifi-test.log 离线 outbox=4（含标记 f654fd5b…），重连热点后 10:33:48 flush 4 条（标记 +1 total 41→42，其余 3 条 dedup），outbox 空（0 文件），HQ search wifioff20261226t0153k7 hits=1 entries=42；kill native 重启 10:40:08 四条全 dedup、entries 42→42 不增、outbox 再空。心跳 30s 持续至 10:50:09。
- 三星 SM-G9900：adb .61:5555 连上。此固件设置→电池→后台控制（无「后台使用限制/永不休眠应用」名单，等价项为每应用「后台运行」分类），IPIN 已是「不受限制」RadioButton checked=true（本轮点前已是，复点确认），更多设置只有自适应电池/睡眠待机优化（00:00-07:00 开）/高耗电限制。
- 三星锁屏观察 10:39:46-10:50:07（10分21秒）：锁后心跳仅 1 次（10:39:49），预期约 20 次；logcat 10:39:51 FreecessController FZ org.ipin.node + 禁 wakelock，无 UFZ。进程在（native D 态）、adb/ping 通，是冻结不是死。deviceidle 白名单/appops allow/standby bucket=5/UI 不受限制全齐仍冻，isFreezeExempt=false。三星锁屏存活仍未过，PARTIAL 不写 PASS。未关机/重启/刷机/清数据，临时息屏时长/stayon 已恢复。未发布未推 GitHub。

## 25. 核心基底安全检查（2026-12-26 涂涂派，PARTIAL，报告 notes/core-audit-2026-12-26.md，证据 shell/evidence-core-audit-2026-12-26.log）
- 实证漏洞（PoC 全复现）：ID 别名（末字符填充位翻转得另一 id 字符串、公钥相同签名验过，超长 id 也接受，绕字符串键注册表/权限/去重）；签名 type0 帧 unpack 接受；sign NULL 消息返回成功；session guard 不绑 issuer（任意 issuer 消费、同 subject+nonce 跨 issuer 误判重放）；备份头带尾巴/重复 seed 字段/内嵌 NUL 全接受、小缓冲导出留半截 seed；节点重名不同 id 双注册（find_name 只回第一个，按名中继可被劫持）；反序列化 Nevil 当 N 记录、last_seen 溢出垃圾值、300 节点静默截断 256 还报成功、负时间丢失；register NULL/空 id 成功、class_index nentries 超界 ASan OOB、guard 计数损坏 OOB；分类权重溢出、超长查询无上限；vendored fe/ge/sc 负数左移 UB 多处（UBSan 实证）。
- 修复（无线格式变更、冻结未破）：ID 只认规范形式（57 字符+重编码比对）；unpack 拒 type0、pack 查 id 长、memmove、NULL 消息拒、AEAD 长度上限、guard clamp；新增 cert_verify_msg_from/session_consume_from 钉 issuer（旧 API 保留注明任意 issuer），session 重放键 hash(issuer|subject|nonce) 条目仍 40B；备份严格解析+导出先算总长+秘密擦除；存储重名注册拒（调用方须查返回值）、计数 sanity、反序列化精确 N/E+溢出拒+超容量/冲突整载失败留空库、负时间往返；查询 ≥512B 返回 0、nentries clamp、权重/boost cap；负数左移改乘法。
- 实测：core/test_attack.c 58/58；六测试 ASan+UBSan 全 exit0 且 UBSan 零报告；20 万轮畸形 fuzz 干净；linux shell 新 core 编译通（未替换现网二进制）。体积同 harness 文件 96384->96384B，text 82748->83973B（+1225/+1.5%）。
- 未验证/风险：各 shell 二进制未重编部署、生产仍旧 core；旧 store 若含同名不同 id 节点新反序列化整载失败留空，升级 HQ 前须查现网 store.txt 重名；vendored 未逐行审计/常数时间未测、无前向保密（设计层）。未发布未推 GitHub。

## 26. 工具一键安装：内置 mini+常见版自动检测（2026-12-26 涂涂拍板，PARTIAL，证据 shell/evidence-tool-oneclick-2026-12-26.log）
- 不要图形界面。工具 pyz 1938933B 内置 payload：Windows/Linux x86_64/aarch64/arm/riscv64(mini)/mac双架构/安卓arm64/APK/wasm/mini thumb/arm/riscv32 freestanding 对象/mini 源码；manifest sha256 校验，错拒装。工具可做大，基底不变。
- 自动检测系统+架构（AMD64/arm64/armv7l 别名）选适配版；未知系统给 mini 兜底说明。菜单2 一键安装部署（双语编号保留），CLI install/detect/payload：一键=检测→装适配原生版→部署→上报唯一标记→搜索查到。
- 实测 Linux test_install.py 24/24（本地 HQ 上报查到 hits=1）；Windows 真机 E 盘一键装上报生产 HQ 标记 ipin-install-271947c9fc0c search hits=1。APK v0.2.7 菜单2 对齐重打包签名 OK，未装机护 24h。
- 未验证：mac/arm/riscv/安卓 payload 真跑、普通人试用、ESP32 烧录。未发布未推 GitHub。

## 26. 新core全面升级（2026-12-26，PARTIAL）
- 全shell重编：linux opt107024、windows159744、安卓152464、APK v0.2.6 139777菜单11双库、mac双架构、mesh104968、wasm62465、mini120000。签名不变身份双向互认，core六测试+attack58/58，E2E新旧互通。
- 生产：现网store 15节点42条重名0，备份后HQ新core+网关双库版部署，health200 owner200 坏token401 WS101，页书零影响；public.db未建默认关未擅自公开。Azure日本同步升上报dedup。
- 节点保身份：Windows/平板/三星/魅族全升v0.2.6，独有标记真上报真建库真查到hits=1（entries48 nodes16）。三星仍Freecess冻结锁屏未过，未关机重启。
- 魅族24h：旧段10:35:23被升级结束，新起跑2026-12-26 11:03:46 CST到期2026-12-27 11:03:46。盘上源码并行升v0.2.7未装机，再装需重记24h。
- 未验证：普通人安装、mac真机、生产公共池开启、长时存活。未发布未推GitHub。

## 24. 优化批生产部署（2026-12-26 11:25 CST，PARTIAL，证据 shell/evidence-deploy-opt-2026-12-26.log）
- 全链优化批（HQ查询21→1036req/s、store截断bug修等，evidence-fullchain）部署阿里云生产：HQ静态musl 160560B sha256 71c1ff04…、网关70011B sha256 1ae92ff2…，与本地构建一致；中层/mesh非生产服务未部署。
- 备份 /opt/ipin/backup-20261226-pre-opt-20261226-112508（0700，旧HQ/网关/tokens/store/seen/name），回滚 cp 回+restart 两服务；部署脚本健康失败自动回滚（未触发）。
- 部署后 nodes=18 entries=52 无丢失；公网443 health200、无/坏token401、owner devices200(18)/search命中、WS owner101/坏401；页书 apex200/14434 web200/2654 与基线一致、nginx块哈希不变未动。
- 心跳自动恢复：matepad/魅族/TUCAIYAO-pc/azure-jp 重注册去重、last_seen持续推进约30s节律、entries稳定52。新HQ心跳落盘节流30s，last_seen可滞后≤30s。
- 未验证：生产吞吐未在阿里云复测（1036为本地bench）、长时存活、普通人验证；公用池生产仍关。未发布未推GitHub。

## 27. macOS/iOS/ESP32无真机测试（2026-12-26，PARTIAL，证据 shell/evidence-no-device-2026-12-26.log，包 shell/no-device/）
- macOS双架构当前core交叉编译Mach-O格式验（arm64 187616B/x86_64 164509B），同源Linux模拟init/HQ/node/search标记hits=1；Mac真运行未验。
- iOS三目标（aarch64-ios/simulator、x86_64-simulator）mini+core freestanding 13/13对象Mach-O验；无Apple SDK完整示例编不过，模拟器运行未验，需云Mac。
- ESP32-C3 riscv32 13/13对象+裸机ELF链接634724B，同源harness本机result=42；xtensa zig不支持，QEMU实际启动未验（未装ESP-IDF/QEMU，QEMU不模拟WiFi/BLE）。
- 零费用路径查证：GitHub Actions私有仓mac runner内含额度（手动触发15分钟守卫，公开仓禁用防代码公开，本机gh未登录未推送）、Codemagic个人免费250分钟/月口径、云真机免费层需注册且先有签名App、Wokwi免费项目公开不用。需涂涂拍板私有仓后跑workflow一次得macOS+iOS模拟器实测。

## 28. 生态辅助包（2026-12-26，PARTIAL，证据 shell/evidence-ecosystem-2026-12-26.log，包 shell/ecosystem/）
- AI一键接入 ai/ai_connect.py：生成Claude Desktop/Code/Cursor/generic MCP配置+http-api.txt（0600，默认二级只读，owner token不进配置），--check按生成配置拉起MCP stdio实测ipin_search命中。
- 兼容性自检 compat/ipin_compat.py：OS/架构/Python/loopback TCP/UDP/数据目录/磁盘/时钟/网关health/公用池，JSON报告无主机名/用户名/IP/token/内容，默认不上传，--report-url显式opt-in（本地sink实测）。本VM UDP loopback被沙箱拒（Operation not permitted），如实报ok=false。
- 开发者示例 dev/examples/：HTTP Python/Node/curl + MCP Python，对本地网关实测；dev/README英文权限表。
- 公用池示范 public-pool/public_pool_demo.py：默认关→owner复制→免token查副本→私人拒→公用删除拒→撤销删副本，6/6。
- 全包13文件29622B，英文文档中文0。test_ecosystem.py 15 ok/0 fail/0 skip。
- 未验证：具体AI客户端（Claude/Cursor）真机、兼容性报告公网收集端点、普通人验证。未发布，未推公开仓代码。

## 29. 低调标识（2026-12-26，PARTIAL，未发布）
- core 自有 12 文件首行 `/* IPIN by Tu Caiyao (涂财铫) */`，vendored Ed25519 未动；`IPIN_VERSION "IPIN 0.2 by Tu Caiyao"` 宏未引用不进二进制。
- 工具 VERSION 与 README 署名；ipin-tool.pyz 未重打包。
- 回归六测试全 exit 0（attack 58/58）；Linux 基底 120984B 前后 sha256 一致，增长 0。

## 30. 标识更换 Ciallo（2026-12-26，PARTIAL，未发布）
- 标识改 `IPIN by Tu Caiyao Ciallo~(∠・ω< )`：core 自有 12 文件首行、`IPIN_VERSION "IPIN 0.2 by Tu Caiyao Ciallo~(∠・ω< )"`、工具 docstring/VERSION/README 署名同步；vendored Ed25519 未动。
- 回归六测试全 exit 0（attack 58/58）；同 harness Linux 基底前后 157936B、sha256 一致 cmp identical，增长 0。ipin-tool.pyz 未重打包，生产未动。

## 31. 调用能力（2026-12-26，PARTIAL，未发布/未部署生产）
- 新帧只增：26 CAP_DECLARE 声明注册、27 CAP_CALL 调用、28 CAP_RESULT 回传；帧头/ver 不变，旧端忽略。core 仅枚举+注释，执行在 shell，基底逻辑不增。
- 动作：status=2 查状态、files.list=2 仅共享目录文件名（路径参数拒）、light.sim=3 模拟灯 on/off/toggle。无 shell/任意路径。
- 权限：二级默认只读；三级须 owner_confirm=1 + 调用者 ID 在 HQ 与节点双白名单 IPIN_CAP_LEVEL3_IDS（或自身）；网关三级须 owner token，非 owner 三级拒；公用池拒调用；call_id 随机+节点防重放 128。
- 本地：HQ+节点+调用者全通（evidence-capability-local）；网关 HTTP/MCP test_capability.py 9/9（evidence-capability-gateway）。
- 真机：电脑 cap-pc（Windows）+ 平板 cap-tablet（MatePad Air）隔离 HQ 18471 声明真上报，原生调用 status/files/light 无确认拒/确认开/关全通（evidence-capability-devices）；网关经 Tailscale 转发调真机 capabilities/status/files/owner light 通、非 owner 拒（evidence-capability-gateway-devices）。
- 回归：core 六套 rc=0 attack 58/58；gateway 50/50；dualdb 26/26。
- 体积：Linux shell 129712B、Windows exe 173568B、Android arm64 170824B（shell 增约 11KB，core 不增）。
- 清理：测试 HQ/节点进程、计划任务、临时防火墙规则已删；电脑原生产节点与平板原 org.ipin.node 未动；测试文件留 E:\\yaoyao-work\\cap-test-20261226 与平板 /data/local/tmp/ipin-cap-test。
- 未验证：生产 HQ/节点升级、APK 内置调用、普通人验证、真实硬件动作（仅模拟灯）、iOS/mac 调用、外部安全审计。

## 32. 分层批准（2026-12-26 涂涂定版，PARTIAL；规格 notes/spec-final-2026-12-26.md §16、standard-v0.2 §17）
- 定版口径：节点加入中层须批准、中层加入高层须批准；节点可直连高层但未经中层索引如实标 `index=none`（直连不等于免批准读私人）；中层/高层能力相近，区别在部署角色/索引职责，同一程序可配置为中层或高层、部署者设计，改角色须新批准。
- 批准指令：approver 签名 + 确认 + 防重放（验签+approver 白名单+nonce 去重，过期/重放/伪造拒、fail-closed）；撤销签名+记录即时生效。
- 未批准陌生节点仅一级存在感、二级私人数据不可读（修 HQ 开放注册：自报注册不再自动得二级私人数据面）；共享池仍开放只读、数据三级不共享等既有规则不变。
- 迁移：既有节点/中层按原所在层祖父批准，不重新申请不丢登记索引；owner 可预批准设备 ID（签名清单、可过期可撤销，首次加入匹配即批准）。
- 实测（2026-12-26，PARTIAL）：core test_join 63/63；本地 shell/test_join_approval.py 31/31（未批准二级拒、批准放行、重放拒、撤销即拒、直连高层 index=none、中层→高层批准后查到、拒绝后仍拒、共享池只读通）；中层帧 30/30；阿里云隔离 high 层（18491）陌生拒→批准→上报→查到 index=none 通，生产 ipin-hq 未动。证据 shell/evidence-join-approval-2026-12-26.log。
- 未验证：生产 HQ 切批准制与祖父迁移实际执行、普通人批准/预批准理解度、跨中层/高层多实例批准一致性。未发布未推 GitHub。

- 分层批准收尾（2026-12-26，PARTIAL）：CAP_CALL 确认字段严格解析（args 内子串冒充共享模式拒）、网关共享池确认只认 JSON true、REGISTER/REPORT 防灌限速（默认 30/分钟/发送者、全局 300/分钟、REPORT 600 帧+2000 条目/分钟/发送者，被拒不改存储）；test_join_approval 31/31、core join 63/63/cap 54/54/attack 58/58、工具 install 29/29（pending_approval 断言）/spec-final 39/39；ipin-tool.pyz 1,304,074B sha256 390b6a46…f0e 已同步涂涂电脑 E:\yaoyao-work\projects\IPIN\tool\ 并核对哈希一致；祖父迁移隔离演练（生产节点清单只读 18，隔离 18/18 批准、陌生仍 pending，evidence-join-grandfather-rehearsal-2026-12-26.log）。生产未部署、生产共享池关。

## 33. 定版同步（2026-12-26，PARTIAL；工具/样板/生态/标准 v0.2 §18/定版规格 §17/论文中英同步）
- 分层批准：§32 口径不变（节点→中层、中层→高层须批准；直连高层无中层索引标 `index=none`；未批准仅一级存在感、二级私人不可读、共享池仍开放只读；祖父/预批准）。隔离实测 core 63/63、本地 31/31、中层帧 30/30、祖父演练 18/18、工具 `pending_approval`。生产已切换（2026-12-26 14:49-14:55 CST，PARTIAL，见下生产状态与 evidence-prod-upgrade / evidence-device-upgrade-2026-12-26.log）。
- 收集端点：`POST https://ipin.yaoyaoai.top/collect` 独立上线（ipin-collect 127.0.0.1:8444，白名单字段、多余 400、统计仅物主、隔离 21/21、公网 443 测试行已删归零、关同意不上报；evidence-collect-2026-12-26.log）。兼容报告仍 opt-in、无公网兼容端点。
- 生产状态（只按证据 log，2026-12-26 CST，PARTIAL）：10:56-11:00 阿里云 HQ 升 core-audit 版+网关双库版（共享/公用池关、public.db 未建），Azure 日本节点同步升，Windows/平板/三星/魅族节点升 APK v0.2.6 保身份、独有标记 hits=1；11:25 优化批部署生产 HQ（160,560 B，sha256 71c1ff04…）+网关（70,011 B，sha256 1ae92ff2…），nodes=18 entries=52，池仍关（evidence-upgrade-prod / evidence-upgrade-nodes / evidence-deploy-opt-2026-12-26.log）。收集端点独立上线（ipin-collect 127.0.0.1:8444，POST https://ipin.yaoyaoai.top/collect；隔离 21/21，公网 443 测试行已删、库归零；evidence-collect-2026-12-26.log）。分层批准/定版构建已于 2026-12-26 14:49-14:55 CST 部署生产（PARTIAL，未发布未推 GitHub）：阿里云 HQ 201,072 B（sha256 123d1dd5…）+ 网关 102,478 B（sha256 22b16e5d…），18 节点祖父迁移 approved=18、pending=0，nodes=18、entries 53→56；陌生节点二级查询被拒（err pending join approval level=1，零内容返回）；共享池仍关（public_pool enabled=false、entries=0、public.db 未建）；收集端点公网实测后测试行已删、total 归 0。Azure 日本节点升 194,928 B（sha256 c3dcf922…），真上报/真查询 hits=1；Windows exe 199,168 B（sha256 e00d92c7…）、平板/三星 APK v0.2.8 vc10 164,353 B（sha256 16f80f10…）保身份升级、独有标记 hits=1，菜单 14 收集同意两机实测 HTTP 200；魅族未动（24h 存活段至 2026-12-27 11:03 CST）。未验证：普通人批准/同意理解度、APK 待批准提示真机触发、三星锁屏心跳仍被 Freecess 冻结（新版复现）、mid→high 多实例批准一致性、升级后长时存活。证据 shell/evidence-prod-upgrade-2026-12-26.log、shell/evidence-device-upgrade-2026-12-26.log。
- 工具重打包（2026-12-26 收尾）：内嵌 APK payload 同步 v0.2.8 vc10（164,353 B，sha256 `16f80f102080e372d925adfc06faf5f7f6b1281c33baa91640fefaa332416205`）后重打包，`ipin-tool.pyz` 1,327,226 B sha256 `553d75964ac819f593844b1f365e89ef84d04e4ce5563132b8261d10d40f6284`，`ipin-tool-opt.pyz` 1,305,031 B sha256 `d60f29fb5cac8b40eb129c1d0c10ea2737df2ed79f9bffdc5d1ccc5233170d05`；已同步 E 盘 `E:\yaoyao-work\projects\IPIN\tool\`（含 ipin.apk/ipin_tool.py 等）并核哈希与本地一致，未碰 E:\2；E 盘 device-server 副本同步当前 core/gateway/collect/tool 源码供 Codex 复查（ipin_join.c `94bc078c…`、ipin_gateway.py `22b16e5d…`、ipin_collect.py `a2ff02bb…` 与本地一致）。
- 样板修复：pack 漏 `gateway/ipin_collect.py` 致解压 bundle 网关起不来，已补；重打包后 demo 29/29、test_sample 25/25。本轮复测：tool test_spec_final 39/39、test_install FAILURES 0、ecosystem 15/15。
- 基底英文、工具双语，标识 `IPIN by Tu Caiyao Ciallo~(∠・ω< )` 不变。未发布、未推 GitHub、生产共享池关，PARTIAL 不写 PASS。

## 33. 分层批准生产升级（2026-12-26 14:53 CST，PARTIAL，证据 shell/evidence-prod-upgrade-2026-12-26.log）
- 阿里云 HQ+网关升分层批准定版：备份 /opt/ipin/backup-20261226-145318-pre-join-approval（0700，可回滚，自动回滚未触发）；新 HQ 201072B sha256 123d1dd5…、网关 102478B 22b16e5d…，网关 unit 补 --collect 指向现有 collect.db 防双库，写路径仍 store-file-legacy（未加 --hq，避免新增第19节点身份）。
- 祖父迁移实测：join.state 18行 approved=18 grandfathered=18 pending=0（node->mid）；matepad/魅族/azure(旧版)/三星重启后免重新批准自动重注册+去重上报+心跳。魅族 APK/节点未动（24h段2026-12-27 11:03到期，HQ重启间隔秒级、自动恢复，时钟判定归主agent）。
- 陌生新节点生产二级拒：新身份搜生产 HQ 回 pending join approval level=1、零内容、hq.log gate DENY type=4，join.state仍18。共享池保持关（enabled=false、public.db不存在）。
- 443：health200、无/坏token401、owner devices200(18)、WS owner101/无token401；/collect 上报200→stats total0→1 success_rate1.0、额外字段400、无token stats401，测试行已删回0；页书 apex200/14434 web200/2654 零影响、nginx未动。
- Azure日本节点升新版 aarch64 194928B c3dcf922…（备份 ipin.bak-20261226-065451-pre-join-approval）：同身份祖父免批、真上报新标记 azurejoin20261226prod +1、Azure侧搜 hits=1 nodes=18 entries=56 index=mid join=approved，xray未动。
- 本地回归 join31/31、gateway50/50、collect21/21、dualdb26/26。未验证：普通人批准理解、APK join UI、mid->high生产多实例、网关原生帧写、长时存活/魅族24h结果、其余节点升join版。未发布未推GitHub。

## 34. 扣分修复A：HQ私人库加密落盘+防重放持久化（2026-12-26，PARTIAL，隔离实测，未部署/未改生产，证据 shell/evidence-store-enc-replay-2026-12-26.log）
- 私人库加密：`store.enc`（magic+nonce24+密文+tag16，core XChaCha20-Poly1305）；密钥由物主种子派生 SHA512("IPIN-STORE-ENC-KEY"||seed||owner_id)，文件不存密钥、AAD绑owner id、每次保存新随机nonce（随机失败保留旧文件）、原子写0600+fsync。`store.enc`存在即权威加密模式；只有`store.txt`为旧明文模式并大声警告；`IPIN_STORE_ENC=1`新HQ强制加密保存。错种子/篡改`store.enc`：HQ拒绝启动rc2、文件原样不动（不空库覆盖）。
- 迁移/回滚：`ipin store-migrate`（时间戳明文备份0600→封存→解密逐字节验→才删store.txt；重复迁移no-op）、`ipin store-rollback`（封存备份→还原store.txt→删store.enc）、`ipin store-status`。迁移须停HQ后物主手动跑，生产不自动切换。
- 防重放持久化：AEAD guard落盘`replay-enc.state`（shell/common/ipin_replay_state.h，哈希环256、原子写0600、损坏fail-closed拒跑、解密成功先落盘再交明文、落盘失败拒交）；enc-listen与mesh目的地（`--data-file`旁`.replay-enc.state`，无data-file仍内存并警告）共用。session guard加core导出/导入（core/ipin_keys.*，blob版本化、损坏拒绝），shell调用方须消费后落盘（现无shell调用方）。
- 隔离实测（shell/test_store_enc_replay.py，自构建loopback临时目录）：34/34。含明文基线→迁移（备份在、store.txt删、store.enc无明文标记无种子字节、0600）→HQ重启恢复搜到+新写入仍封存无store.txt重建→错种子status/HQ rc2且文件哈希不变→篡改rc2→回滚演练搜到→再迁移→捕获的签名AEAD relay帧首投解密、进程重启后同帧重放ENC REJECT rc2→replay状态损坏fail-closed rc2。
- 回归：core/attack58/58/cap54/54/join63/63/keys（48 ok，含session导出导入重启重放拒）/aead/proto/classify全rc0；mesh构建+test_mesh FAILURES=0。Windows ipin_win.c已gen_win.py同步生成，未编译未运行。
- 未验证/做不到项：生产未迁移未部署（网关/中层/tool仍直读明文store.txt，生产迁移前须先让其经HQ帧读或支持封存库，否则网关读不到私人库）；mesh目的地重启重放未单独实测（与enc-listen同头文件，enc-listen已实测）；session guard无shell调用方落盘未实测（core导出导入已测）；guard环256上限不变（环绕/被256新帧挤掉后旧帧仍可重放，只关重启窗口）；种子丢失=store.enc不可恢复（无托管恢复，靠物主备份种子）；迁移明文备份须物主验后自删；真机/Win/mac/Android加密库未验；大库（接近8MB上限）加密保存性能未压测。未发布未推GitHub，PARTIAL不写PASS。

## 35. 大规模压测 1万节点/10万条目（2026-12-26 14:58-15:06 CST，PARTIAL，隔离本地不碰生产，证据 shell/evidence-loadtest-2026-12-26.log，脚本 shell/loadtest-2026-12-26.py）
- 结论：单 HQ 原生层到不了 1万/10万，硬上限先封顶：节点 256（IPIN_MAX_NODES）、条目 4096（IPIN_MAX_ENTRIES）、JOIN 表 512、RATE 发送者表 512、ONLINE 256、SEEN 8192、store 缓冲 8MiB。网关/中层存储层无此上限，1万/10万可注入但查询秒级、内存大。扩容须先改核心上限/分片，未改。
- 原生 HQ（现源码自构建 229136B，loopback，真实签名帧预签，条目文本约180B）：默认限速注册 320 次=300 ok+20 rate limited（全局 300/分钟实证，其中 44 个 ok 实际超 256 未存）；限速 env 抬高（仅隔离）注册 256 次 518.6 req/s p50 12.80ms p95 106.95ms；溢出已批准 256 次全回 `ok registered` 但 nodes 仍 256（静默丢弃，register 返回值未查）；超 JOIN 表 88 次全 rate limited（RATE 表 512 满 fail-closed 在批准检查前）。上报 128 帧x32=4096 条 10504 条/s p50 45.76ms p95 70.46ms；溢出 320 条全回 `+0 dedup=32`（与真重复不可区分），且 seen.txt 4416 行含溢出 eid（seen_add 无条件，腾出空间后重报仍会被 seen 挡，代码+行数实证）。查询 20 连接x10：常用词 466 req/s p50 41.60 p95 45.35ms，稀有词 236 req/s p50 82.34 p95 162.14ms（STORE_LOCK 串行）。落盘 store.txt 1104572B（256/4096）、seen 145728B、join.state 48420B（512 行）；HQ RSS 空 5MiB、满 7MiB；干净重启恢复 111ms 到 listening、首查 397.5ms（分类索引重建），nodes/entries 不丢。
- 网关存储层（分批注入 store.txt 10 批x(1000节点+10000条目)，合成 id）：落盘 25407780B；Store 解析 1万/10万约 372-1028ms（两次实测，内存压力下波动）；网关启动到 health 493ms RSS 92MiB，首次 TF-IDF 搜索（建索引）9157ms RSS 586MiB，首次 rule 726ms RSS 615MiB；并发 10x5 搜索 TF-IDF 常用 p50 4420.76 p95 6889.75ms 2.1 req/s、rule 常用 p50 1291.56 p95 2996.13ms 6.2 req/s、TF-IDF 稀有 p50 1329.99 p95 3273.78ms、rule 稀有 p50 2198.04 p95 3866.59ms（每次搜索全量拷贝 10万 dict 是主成本）；/devices 1万节点 93ms 响应 1910064B；RSS 峰值 749MiB；重启到 health 930ms、首查 TF-IDF 稀有 16674ms；legacy write_entry 每写全文件重写 p50 418.09 p95 568.82ms（副本实测）。
- 中层 SQLite（同 1万/10万 store）：首次 sync_store 150.5s（664 条/s），catalog 100000、entry_tags 1600000、vectors 1200000 行，mid.db 304058368B（源文件约 12 倍），进程 RSS 峰值采样 288MiB；常用词查询进程内 p50 567.29 p95 1444.72ms（count=541 候选上限口径），稀有唯一词 count=0（数字词不做标签，中层只存标签，属设计口径）；新进程重开 1ms、首查常用 548ms；无变化重同步 1.9s。首次尝试因 /tmp 512M tmpfs 满失败（环境限制，已记录并改 workspace 磁盘重跑成功，非产品磁盘问题）。
- 超限 store 进原生 HQ（副本实测，最坏情况）：300节点/5000条目（1242280B）与 1万/10万（25407780B）两种 store.txt 启动后均 nodes=0 entries=0（反序列化整载失败留空+8MiB 截断），随后 1 次注册即把 store.txt 覆盖成 100B。网关/中层攒大的库不能直接喂回原生 HQ，会整库丢失；生产未做此事。
- 口径/未验证：共享 VM 内存可用 178MiB-3.6GiB 波动（balloon+并行任务），数字为本机当时值非干净环境；每阶段单次运行；仅 loopback，无 WAN/TLS/mesh/中继；文本固定约180B（512B 上限未压）；1万真实签名节点端到端未验证（现上限下不可能，只测到 600 次注册尝试）；生产阿里云规格未测；多 HQ/中高层分片扩容未验证；1万节点心跳风暴未验证；断电/崩溃耐久未验证（只测干净重启）；长时 soak 未验证。未发布未推 GitHub，PARTIAL 不写 PASS。做不到项：不改核心上限/分片设计，单 HQ 1万/10万做不到（已实证封顶与静默丢弃）；本轮只压测未修代码，修复（溢出明确报错、seen 只记成功、上限/分片、网关搜索免全量拷贝、TF-IDF 索引持久化）待涂涂拍板。

## 36. 压测缺陷修复（2026-12-26，PARTIAL，隔离实测，未部署生产，证据 shell/evidence-overflow-fix-2026-12-26.log）
- HQ 溢出：注册满 STORE_FULL/重名 NAME_CONFLICT/join 满 JOIN_TABLE_FULL，拒绝不落盘；REPORT 部分成功 rejected 计数、seen 只记成功/真重复；超限/损坏 store 拒绝启动文件不动；SYNC 无效保留活库。test_overflow_fs 60/60。
- native 压测复测：溢出注册 256/256 STORE_FULL，溢出上报 320 条 rejected，seen.txt 135168B（修复前 145728B，差 10560B=320×33）。
- 网关：只读视图免全量拷贝，TF-IDF 持久化索引重启命中，store.enc seed 真解密/无 seed 503，满写 409 store_full；41/41。合成 1 万条目重启命中 common 43ms RSS 30MiB；100k 未复测。
- 中层/tool：schema v2，合成 2 万条目 db -72%、sync 12.09→5.48s；store.enc seed/HQ 帧两路；36/36。pyz 待重打包（快照实际包仍为收尾批次 ipin-tool.pyz 1,327,226B sha256 553d7596…6284 / opt 1,305,031B d60f29fb…70d05，不含本批 tool 改动，F3 对账）。
- 前向保密外壳：fs.state epoch 持久化+自动轮换+announce 缓存/回滚拒+enc-send type33 优先；旧密文轮换后解不开。Windows/Android/生产未验。
- 单 HQ 上限 256/4096 靠多中层分片扩容，规格 §20；多片规模未实测。PARTIAL 不写 PASS。

## 37. 文档一致性对账 F3（2026-12-26，PARTIAL，只改文档、未动代码/生产）
- **分批口径（不得混写）**：已部署生产＝分层批准/定版构建（2026-12-26 14:49–14:55 CST，HQ 201,072B + 网关 102,478B、18 节点祖父批准、共享池关、APK v0.2.8 vc10 164,353B sha256 16f80f10…5205 装平板/三星保身份，见 §33（分层批准生产升级，14:53））；未部署生产＝加固批次（store.enc 迁移、防重放持久化、前向保密 type32/33 外壳接线、溢出 STORE_FULL/索引/schema 修复，隔离实测，见 §34–§36）。论文中英/TEX、规格 §11/§16.6/§17/§18、标准 v0.2 旧未验证节、capability 笔记的旧「未部署/APK 未重打」口径已标取代或改分批。
- **体积三套标批次**：优化批 Linux 137,224/Windows 189,440/静态 musl 191,056/mesh 88,192/tool 1,267,662；分层批准收尾批 Linux 147,176/Windows 199,168/静态 musl 201,072/mesh 88,192/tool 1,304,074；历史定级前 Linux 92,344（引用必须标「定级前」）。无出处 138,232/190,464/192,400 一套已从论文摘要/TEX 撤下并标注不得引用。
- **tool pyz 对账（快照实际文件 stat/sha256sum）**：ipin-tool.pyz 1,327,226B sha256 553d75964ac819f593844b1f365e89ef84d04e4ce5563132b8261d10d40f6284；ipin-tool-opt.pyz 1,305,031B sha256 d60f29fb5cac8b40eb129c1d0c10ea2737df2ed79f9bffdc5d1ccc5233170d05。内嵌 android-apk 164,353B 与 shell/apk/ipin.apk 一致；包内主程序/网关/中层不含加固批 store.enc 改动，待重打包。
- **8h 心跳**：01:09:24–09:09:24 CST 段 958 次、最大间隔 41s；1,127 次是延长到 10:33:43 的整段（见 §20），promo 表已改正。
- **cap 批次**：ipin_cap.c text 能力定级批 2,662B / 优化定版批 2,890B；test_cap 能力定级批 35/35 / 定版批 54/54（英文稿 §5.4 旧 50/50 已与中文对齐为 54/54）；英文稿 §6（EN161 行）静默丢弃旧口径已与中文对齐（明确报错+分片+100k 未复测）。
- **帧 type 登记**：论文 §3.2 与规格 §16.3 补 30 JOIN_REQUEST / 31 JOIN_DECISION；标准 v0.2 §3 补全追加登记至 33（含 25 ENCRYPTED2、29 CAP_SWITCH、30/31、32 SESSION_KEY/33 ENCRYPTED3）。
- **历史/模板**：standard-v0.1 标历史已被取代；arXiv 背书模板标题对齐论文现题并标 PARTIAL；论文中英/TEX 加标识 `IPIN by Tu Caiyao Ciallo~(∠・ω< )`；TEX 已同步 MD 的批次/生产/加固/收集端点/未验证口径。
- 未验证：普通人验证、24h 跑满、加固批生产部署与 100k 复测、真外部第三方、外部审计。PARTIAL 不写 PASS，未发布未推 GitHub。

## Codex 复查六项修复（2026-12-26，PARTIAL）
- 隔离：join 35/35、core cap 61/61、attack 64/64、join core 63/63、capability 无失败、collect 26/26、gateway 50/50、dualdb 26/26、tool 39/39、ecosystem 15/15、sample 29/29+25/25。
- 生产：备份 `/opt/ipin/backup-20261226-155619-pre-codex-fix`；HQ/gateway/collect 哈希与 staging 一致，服务 active，nodes=19 entries=60，池关，陌生 confirm=2 二级能力生产实测被拒，443 health 200/devices 无令牌 401，页书 200 不受影响，魅族未动。
- 未验证：普通人验证、外部审计、新 Win/Android 真机、E 盘工具同步、多身份洪泛规模。PARTIAL 不写 PASS。证据 `shell/evidence-codex-fix-2026-12-26.log`。

## 38. F1/F2/F3 快照合并入原件（2026-12-26，PARTIAL，未部署生产、未推 GitHub）
- 合并：快照 H1 SYNC 授权/H2 REGISTER 新鲜度/H3 proof、网关无 token 拒私库（level1 默认、匿名 L2 显式 opt-in）、共享池限流/日志界、collect 显式 trusted-proxy、bridges loopback、tool pending installed=false、文档一致性 F3，逐文件并入原件；原件 Codex 六条、占位 HQ（hq.example.com）、probe 运行时帧、APK v0.2.9 保留不回退。
- 冲突取更严：confirm=2 自报永不豁免 join 门，只有验签通过的 owner/HQ/pool proof 豁免、节点终判 pool/proof；共享三级须 enable_level3/l3_enabled 且 proof/白名单；collect X-Real-IP 仅显式 trusted-proxy（默认无，未来部署须先配 --trusted-proxy/IPIN_TRUSTED_PROXIES）；mutation 限流保留；SYNC 授权排除 CAP_OWNER_IDS（proof 签名者≠整库替换权，test_f1 实测抓出后修）。
- 实测（证据 shell/evidence-fullcheck-merge-2026-12-26.log）：core cap 81/81、join 67/67、fs 58/58、attack 73/73、其余 core 全 exit0；test_f1 24/24、join/overflow 61/61/collect 30/30/public 41/41/gateway 系/tool install+spec-final 39/39/thirdparty 27/27/mesh/bridges/midlayer/ecosystem 15/15/sample 29/29+25/25 全 exit0。本地重编 linux/mesh/win/mac/android/APK v0.2.9/tool pyz+opt（E 盘未同步）。
- 未验证：普通人验证、合并版生产行为、Win/Android/mac 真机、外部审计、多身份洪泛规模、论文 PDF 与 sample tarball/mini payload 仍旧批。PARTIAL 不写 PASS。

## 39. WAN跨地域实测 + 20问知识库答题评估（2026-12-26 17:10-17:12 CST，PARTIAL，证据 shell/evidence-wan-qa-2026-12-26.log，脚本 shell/wan-qa-eval-2026-12-26.py，结果 shell/wan-qa-results-2026-12-26.json）
- 生产只读：阿里云杭州 HQ/gateway/nginx active（HQ 17:05:19、gateway 17:05:21 起，为并行批重启非本脚本），8093/8443/443 监听，网关本机 /health 200 约1.3-2.0ms、无令牌 /search 403；页书 yaoyaoai.top 与 web.yaoyaoai.top 均200（阿里云本机约23-30ms）、ipin.yaoyaoai.top/health 200。魅族未碰（24h段不打扰），只看 HQ 侧：hq.log 两次快照间隔35s新增5条心跳，最近200条5个 distinct 节点ID（哈希计数44/45/44/44/23，其中一节点约半速，身份未定不猜）。
- Azure日本 vm-jp-arm ipin-node active（17:05:24 CST起，内存约0.43MB），日志心跳每30s ok alive；Azure→杭州 ping avg 87.7ms 0%丢包、TCP8093中位85.4ms、ipin search（QUERY只读）5次 hits=1 nodes=19 entries=60，中位约188ms（一次526ms离群）；杭州→Azure TCP22中位87.7ms，ICMP被挡100%丢包（TCP通，不算节点故障）。
- 电脑 tucaiyao ipin 节点运行中（pid33348，17:05:29起，WS约8.1MB）；电脑→杭州 ping avg 19ms、TCP8093约23-31ms（一次1027ms离群）、search 5次 hits=1 nodes=19 entries=60 约54-104ms。VM公网HTTPS约0.8-1.2s为出口代理路径，不作WAN延迟口径。
- 20问评估（语料=项目4文档580行快照哈希入日志，检索=网关TF-IDF ranker同代码，抽取式答+文件:行号原文复读校验；14直问+3改写+3无数据）：配置A行级/覆盖阈值0.35（跑前定）hit@1 10/17、hit@3 15/17、答对8/17、误拒6、无数据拒答3/3、溯源校验11/11、查询中位60ms；配置B三行窗口/阈值0.15（看A后同集校准，过拟合风险须留出集复测）hit@1 11/17、hit@3 14/17、答对11/17、误拒1、无数据拒答3/3、溯源16/16、中位132ms。改写问（Q16/Q17）两配置均未命中，TF-IDF词面检索语义改写弱，未验证ONNX/http嵌入与真LLM答题。
- 未验证：魅族24h跑满（2026-12-27 11:03:46到期）、半速心跳节点身份、长时WAN抖动/丢包、留出集答题、普通人验证。PARTIAL 不写 PASS，未发布未推GitHub。

## 40. 网关种子轮换断写修复（2026-12-26，PARTIAL，只修代码、生产不轮换未部署）
- 旧阻断（evidence-taskc-rotation-actions）：网关名写死 gateway 无选项、旧节点记录永久占名，新身份批准后 NAME_CONFLICT 断写；revoke 单向，重批新号 mismatch/旧号 replay 均 verdict=5，回滚不可能。
- 修复：core `ipin_store_remove_node`（只删节点记录释放名字，条目保留归旧 id）；HQ revoke/reject 同步移除节点记录+在线路由并落盘（回复 `node_removed=1`，落盘失败明确报错、换新号重发 revoke 可重试清理）；已批准后继者 REGISTER 时清理未批准占名者的陈旧记录（占名者仍批准则 NAME_CONFLICT 不变，防劫名）；撤销/拒绝后物主用新决定号可重批（旧 approve 重放仍拒、待批错号仍拒）；记录被清后 REPORT/心跳回 `NOT_REGISTERED`，网关自动重注册重试一次（预批准未注册旧上报路径保留）；网关 `serve|mcp --name/$IPIN_GW_NAME`（默认 gateway，校验长度/制表换行）。
- 隔离演练 `shell/test_gateway_rotation.py` 25/25：同名轮换（旧批准中后继同名拒→撤销旧释放名→后继同名写通、旧条目保留、旧身份写拒）、回滚（撤销后继→旧 approve 重放拒→新号重批→旧网关写通）、待批错号拒、改名 gateway2 并行写通。回归：core attack 82/82、join 67/67、join_approval 38/38、overflow+fs 61/61、gateway 52/52、gateway2 15/15。证据 `shell/evidence-gateway-rotation-2026-12-26.log`，操作法入 `shell/gateway/README.md`。
- 未验证：生产部署与生产种子轮换（明确未做）、Windows exe 重打/真机（ipin_win.c 已重新生成）、store-seed（HQ 物主种子）轮换仍无内置命令、普通人验证、外部审计。`IPIN_JOIN_APPROVED_IDS` 环境批准不受 revoke 影响，轮换前须先移出名单。PARTIAL 不写 PASS。
