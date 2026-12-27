# IPIN 免费多设备实验资源（2026-12-26 查）

状态：PARTIAL。网上核条件，未实际申请、未实测到账。涂涂条件：无教育邮箱，独立研究者署名，不想在论文披露学校；本人是在读大专生。费用默认 0 元。

## 结论先行

能立刻用的四类：GitHub Actions 矩阵、ns-3/Mininet 仿真、免费云额度、真机云免费试用。FIT IoT-LAB 值得试申请。CloudLab/Chameleon/Grid'5000 基本被机构/导师门槛挡住。GitHub 学生包无教育邮箱也能用带日期学生证证明，值得一试（申请只给 GitHub 看，不进论文）。

## 一、能用（无教育邮箱）

| 资源 | 拿到什么 | 条件/费用 | IPIN 用法 |
|---|---|---|---|
| GitHub Actions | 公开仓标准 runner 分钟不限量；矩阵单次最多 256 job、免费档同时 20 job、单 job 最长 6 小时；私有仓免费档约 $12/月≈2000 Linux 分钟 | GitHub 账号即可，无教育邮箱；公开仓才不限量，滥用会被限 | 开源后多架构构建、256 路并行节点压测、macOS/iOS 模拟器（已在私有仓跑通）；注意 job 间默认隔离，跨 job 组网要自建中继 |
| ns-3 | 离散事件网络仿真，GPL-2.0 免费开源，Linux/WSL/Docker 可跑 | 无账号无费用 | 节点网多跳、丢包/延迟/断链恢复千级节点仿真；论文写仿真，与真机数据分开 |
| Mininet | Linux 网络命名空间仿真，免费开源（本次未逐项核版本） | 无账号无费用 | 本机多节点拓扑、HQ/中层分片互联仿真 |
| Oracle Cloud Always Free | Arm 2 OCPU/12GB（2026-06 已减半）+2 台 AMD micro、200GB 存储，无固定到期；另 $300/30 天试用 | 需银行卡验证，无教育邮箱；闲置 7 天可能回收、容量常缺 | 多地域 HQ/中层分片、长时存活节点 |
| Google Cloud 免费层 | 1 台 e2-micro/月（美国区）+ $300/90 天试用 | 需银行卡 | 跨地域节点、延迟对照 |
| AWS Free Tier | 新账号 $100 + 最多再 $100，6 个月；多数新用户可不绑支付方式 | 无教育邮箱；到期账号暂停、数据保留 90 天 | 一次性大规模压测窗口，集中在 6 个月内做 |
| Azure 免费账号 | $200/30 天 + 部分服务 12 个月免费 | 需非预付卡 | 同上，注意转按量付费才保留 12 个月项，防扣费 |
| BrowserStack 试用 | App Live 30 分钟、App Automate 100 分钟等分产品额度，真机 | 注册即可，分钟制非天数 | APK 多机型兼容截图、iOS 真机短测；不能做存活 |
| Sauce Labs 试用 | 28 天、60 分钟、3 并行，无卡 | 注册即可 | 同上 |
| TestMu AI（原 LambdaTest）免费档 | 100 自动化分钟 + 每月 5 次×2 分钟真机 | 长期免费档 | 每月少量真机兼容回归 |
| TestingBot 免费 | 100 分钟全平台，无卡 | 注册即可 | 真机/浏览器兼容 |

真机云共同限制：会话分钟级，测不了锁屏存活、后台冻结、24 小时；只补机型兼容性这一格，论文如实标试用真机短测。

## 二、值得试申请（结果不保证）

| 资源 | 拿到什么 | 门槛 |
|---|---|---|
| FIT IoT-LAB | 法国 6 站 1500+ 无线传感器节点，免费，远程预约刷固件；论文须致谢+引用其参考论文 | 注册表要求学术或职业邮箱，填用户类别/机构/动机；官方称对学生、maker、研究者、厂商开放。涂涂用独立研究者身份+项目动机申请，个人邮箱可能被拒，未实测 |
| GitHub Student Developer Pack | Pro、Copilot Student、Azure $100（18+）、JetBrains 等 | 在读学位/文凭项目、13 岁以上；无学校邮箱可上传带日期学生证/在读证明/课表。涂涂符合在读条件，卡点是证明材料与审核；与此前 SheerID 卡住是两套系统 |

## 三、基本用不了（机构/导师门槛）

| 资源 | 原因 |
|---|---|
| CloudLab | 免费裸机集群，但项目负责人须教师/高级研究人员，学生只能加入导师项目；无导师带队进不去 |
| Chameleon Cloud | NSF 测试床，PI 限学术机构教师/研究人员、联邦机构、与美国合作的国际机构；本科生明确不能当 PI，要导师申请 |
| Grid'5000 | 法国约 1000 节点，Open-Access 项目已关闭，现需机构背景与用途论证 |
| Azure for Students（直申） | 要求全日制大学生+学校邮箱；走 GitHub 学生包是另一条路 |
| FABRIC | 本次未核实资格，按机构测试床处理，不列入计划 |

## 四、IPIN 实验组合（零成本）

1. 规模：Actions 公开仓 256 矩阵 + 本机/服务器模拟签名节点，补多分片与万级条目数据。
2. 网络：ns-3 千级节点多跳/丢包/恢复仿真，Mininet 分片拓扑。
3. 真机兼容：真机云试用轮换机型测 APK 安装/上报/查询，分钟级如实标。
4. 跨地域：Oracle/Google/AWS 免费节点做 HQ/中层异地延迟与存活。
5. 约束设备：FIT IoT-LAB 申请通过则刷 mini 固件测真实传感器节点；不过则等 ESP32 到货。
6. 长期：开源后用户兼容报告与收集端点数据，这是部署研究的主数据来源。

## 来源（2026-12-26 查，申请前复核官网）

- FIT IoT-LAB 账号与邮箱要求：https://devwww.iot-lab.info/docs/getting-started/user-account/
- FIT IoT-LAB 免费与引用要求：https://www.iot-lab.info/legacy/charter/index.html
- CloudLab 用户与负责人资格：https://docs.cloudlab.us/users.html
- Chameleon PI 资格：https://chameleoncloud.readthedocs.io/en/latest/user/pi_eligibility.html
- GitHub Actions 限额汇总（2026-12-22 读官方页）：https://superci.dev/blog/github-actions-limits
- 免费云额度汇总（2026-12 核厂商页）：https://easyhosting.app/articles/free-vps-credits-and-trials/
- 真机云试用分钟汇总（2026-12-08 核厂商页）：https://testingbot.com/browserstack-alternative
- ns-3 许可证与开源：https://eclipse.dev/mosaic/docs/simulators/network_simulator_ns3/
- GitHub 学生包无学生邮箱路径：https://blog.github.com/developer-skills/career-growth/how-to-get-the-github-student-developer-pack-without-a-student-id/
- Grid'5000 Open-Access 关闭：https://fshy.ajam.dev/p/grid5000/
