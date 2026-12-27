# 计算机系统论文标准格式与高录取写法（IPIN 适用版）

> 状态：PARTIAL。2026-12-26 查官方 CFP 与经典写作指南整理，只本地使用，未投稿。
> 原则：格式以目标会议当年 CFP 为准，年年变，投稿前必须复核；写法原则长期稳定。

## 1. 目标层级与格式硬约束（查证于 2026-12-26）

| 层级 | 代表 | 页数/格式 | 审稿特点 | IPIN 现实定位 |
|---|---|---|---|---|
| Workshop | ACM HotMobile | ≤6 页 US Letter 双栏 10pt，含参考文献图表；非匿名 | 明确偏好早期工作、新方向、能引发讨论者胜过「6 页会议论文」 | 现实首投：早期系统+真机数据+争议性主张正对口 |
| 中档会议 | ACM MobiSys | 正文 ≤12 页双栏 ACM 模板（含图表），参考文献/附录不限；摘要 <250 词（2024 官方投稿说明） | 真硬件实测、能耗/延迟/体积数字、两轮审稿 | 需几十至上百真实用户+兼容统计+对比实验后再冲 |
| 顶会 | USENIX NSDI | 正文 ≤12 页双栏 10pt（含脚注图表），参考文献/附录不限 | 设计原理+实现+实际评估；Intro 决定初筛 | 现在不现实：缺大规模部署与新理论 |

来源：
- HotMobile 2027 CFP：https://hotmobile.org/2027/?id=cfp （偏好早期工作；双栏 10pt；poster 1 页）
- HotMobile 2025 CFP：https://hotmobile.org/2025/index.php?id=cfp （≤6 页含参考文献，非匿名）
- MobiSys 2024 官方投稿说明：https://www.sigmobile.org/mobisys/2024/sub.html （≤12 页+参考文献不限，摘要 <250 词，ACM 双栏）
- NSDI'26 官方作者说明：https://www.usenix.org/conference/nsdi26/instructions-presenters （终稿 ≤12 页含脚注图表，参考文献/附录不限）

## 2. 标准结构（系统论文骨架）

```
Title            一句话说清系统名+核心主张，审稿人扫标题决定读不读
Abstract         150–250 词，5 句公式（见 §3），带具体数字
1 Introduction   问题→缺口→洞见→贡献（见 §4），约占正文 15%
2 Background & Motivation / Problem & Goals
                 术语、现状、设计目标与非目标、假设与威胁模型
3 Design         总览图先行；每模块：目标→机制→为什么不用替代方案
4 Implementation 语言/规模/平台/关键工程难点，短
5 Evaluation     按研究问题 RQ 组织（见 §5），正文最大块
6 Discussion & Limitations  诚实边界（见 §7）
7 Related Work   按方法分类定位（见 §6），放后面不抢 Intro
8 Conclusion     3 句：问题、解法、结果；不引入新信息
References       格式统一，每条可核实
```

页数预算（12 页版）：Abstract 0.25 / Intro 1.5–2 / Background 1 / Design 3–4 /
Implementation 0.5–1 / Evaluation 3–4 / Related 1 / Conclusion 0.5。
Workshop 6 页版等比压缩，砍细节不砍主张与证据链。

## 3. 摘要公式（5 句，<250 词）

1. 问题与重要性：谁的什么数据/能力拿不到，为什么现在重要。
2. 缺口：现有做法为什么不够（一句说清，不列清单）。
3. 洞见+系统：We present X, ... 核心机制一句话。
4. 证据：真机/实测 headline 数字（体积、延迟、存活），带日期口径。
5. 边界/意义：PARTIAL 状态明说，或可用性/开源计划。

忌：摘要写成目录；无数字的形容词（fast, scalable, novel 单独出现）；
引用文献；把愿景写成已实现。Levin & Redell：摘要是关键想法的简洁报告与
「广告」，不是目录。Peyton Jones 四句式：问题→为什么有趣→解法达成什么→
由此推出什么。

## 4. Introduction 写法（录取率最高的一页）

顺序固定：**问题 → 缺口 → 洞见 → 贡献**。

1. 问题：用一个具体例子开场（某人想查四台设备要接四套系统），不用
   「X 非常重要，很多人研究过」的空话（Peyton Jones: molehills not mountains）。
2. 缺口：编号 G1–G3，每条是现有方法可验证的短板，有证据或引用支撑，
   不是稻草人。Levin & Redell：必须说清问题为什么不能用现成办法解决。
3. 洞见：一句 thesis——本系统的可复用洞见是什么（one ping）。
   全文只卖一个核心想法，其余是支撑。
4. 贡献：3–5 条编号，每条**可反驳**（refutable）：写清做了什么、
   在哪一节给证据（§引用）、证据类型（实现/测量/测试）。
   忌：「我们描述了 X 系统，它很好用」。
5. 范围声明：PARTIAL/未验证项在 Intro 末尾就明说，不等审稿人发现。
   Workshop 偏好早期工作，诚实边界是加分不是减分。
6. 不写「本文其余部分组织如下」段落；用贡献条目里的 § 前向引用代替。

## 5. Evaluation 写法（按研究问题组织）

- 先列 RQ1–RQn，每个 RQ 对应 Intro 一条贡献/主张，审稿人能对账。
- 每节三段式：假设/问题 → 方法与结果（数字+日期+n+口径）→ 一句结论
  （takeaway）。结论在节首、节尾、图表标题三处一致出现。
- Setup 先行：硬件、网络、负载、测量方法、重复次数，让人可复算。
- 数字带口径：中位数/均值、n、时间窗、是否含进程启动；小样本明说
  不能外推。Levin & Redell：避免从小 N 外推。
- 有基线就对比；没基线就说清为什么没法比，不编造对比。
- 失败结果照报（某机型被冻结、对称 NAT 不通）：系统论文里真实失败
  与修复/边界是可信度来源，藏失败是拒稿理由。
- 未验证清单单独成节，与已验证分开，不混写。

## 6. Related Work 写法（定位，不是罗列）

- 按方法/层分类（传输层、连接层、智能家居、Agent 组网、MCP 桥接），
  每类 2–4 句：它们解决什么、差在哪一维。
- 最接近的工作单独段落，逐维对比（可用小表）：目标设备、部署门槛、
  权限模型、数据层、核心体积、AI 接口。
- 结论句只主张「整套组合未找到同款（检索截至某日）」，并明说
  「未找到不等于不存在未发表工作」。不贬低前人，不抢功。
- 放正文后部：先讲清自己的故事，审稿人带着问题读相关工作。
  （Peyton Jones: related work later。）

## 7. Limitations 诚实写法

- 分三类：规模（用户/设备数）、机制（安全审计、NAT、固件限制）、
  采纳（生态、厂商意愿、信任）。每类给最坏真实可能。
- 每条限制配「因此本文不主张什么」：把主张收缩到证据能支撑的范围。
- 给下一步验证路径（普通人验证、24h、真机补测），说明数据如何补。
- 忌：把限制写成变相夸耀（「唯一的缺点是太新」）；忌藏在脚注。

## 8. 通用纪律

- 一个 ping：全文一个核心洞见，标题/摘要/Intro/结论四处同句复现。
- 主张-证据对账：Intro 每条主张在正文有对应证据节；无证据的主张删。
- 术语先定义后使用；缩写首次展开；同名概念全程同词。
- 图表自包含：标题能独立读懂结论；图先于细节文字出现（总览图在 Design 开头）。
- 数字全带日期与口径；模拟/仿真与真机分开标注；估算标估算。
- AI 辅助披露：按目标会议当年政策写，作者对全部主张与数据负责；
  AI 不作作者。投稿前查该会议 AI 政策原文。
- 双盲/单盲按当年 CFP：HotMobile 非匿名；MobiSys/NSDI 年份不同政策不同，
  投稿前复核，不凭记忆。

## 9. 来源

- Roy Levin & David D. Redell, "How (and How Not) to Write a Good Systems
  Paper," ACM SIGOPS OSR 17(3), 1983. https://www.cs.cmu.edu/~18742/papers/levin83.pdf
- Simon Peyton Jones, "How to Write a Great Research Paper," Microsoft
  Research. https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/en-us-events-2013summerschool-simon-pj.pdf
- HotMobile / MobiSys / NSDI 官方 CFP 与作者说明（链接见 §1，2026-12-26 查）。
