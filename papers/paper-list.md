# 所有设备变服务器 — 论文清单（2026-12-25 检索）

说明：只收检索结果中可核实的条目；标「已下载」的 PDF 在本目录，其余只记链接。

## 一、个人服务器 / 自托管
1. **A Model of Factors Influencing Continuance Intention and Actual Usage of Self-Hosted Software Solutions**（2025，Sustainability 17, 10009，Hrgarek & Zlatolas）
   链接：https://doi.org/10.3390/su172210009 ｜ 已下载 self-hosted-continuance-2025.pdf
   结论：2158 名自托管用户调查，自主感与有用感驱动持续使用，技术能力决定意愿能否变实际使用。
   与我们的关系：普通人门槛是真问题，产品必须替用户做完技术步骤。
2. **Solid: A Platform for Decentralized Social Applications Based on Linked Data**（2016，MIT CSAIL，Sambra 等，含 Berners-Lee）
   链接：http://emansour.com/research/meccano/solid_protocols.pdf ｜ 已下载 solid-platform-2016.pdf
   结论：个人数据存于自己的 Pod，应用与数据分离，用户可换服务商。
   与我们的关系：数据住自己设备的标准先例，权限五件套可借鉴。

## 二、手机当服务器 / 闲置设备利用
3. **Towards Deploying Decommissioned Mobile Devices as Cheap Energy-Efficient Compute Nodes**（2017，USENIX HotCloud，Shahrad & Wentzlaff，普林斯顿）
   链接：https://engineering.princeton.edu/news/2017/10/24/old-phones-get-new-life-high-powered-computer-servers
   结论：旧手机组服务器可行且常比传统服务器便宜。
   与我们的关系：手机当服务器的开山论证。
4. **Renée: New Life for Old Phones**（2022，Switzer 等，UCSD）
   链接：https://kastner.ucsd.edu/wp-content/uploads/2022/05/admin/esl22-Renee.pdf ｜ 已下载 renee-old-phones.pdf
   结论：旧手机刷 Ubuntu Touch 组 FaaS 集群，本地响应可快于商业 FaaS，碳排降低。
   与我们的关系：证明旧手机集群能跑真服务，但靠刷系统，普通人做不到，正是我们要补的。
5. **Junkyard Computing: Repurposing Discarded Smartphones to Minimize Carbon**（2022，arXiv:2110.06870，Switzer 等）
   链接：https://arxiv.org/pdf/2110.06870 ｜ 已下载 junkyard-computing.pdf
   结论：十年旧手机算力够现代微服务，旧手机是碳效率最好的复用硬件。
   与我们的关系：闲置设备价值与绿色叙事的数据来源。
6. **Smartphones as Alternative Cloud Computing Engines: Benefits and Trade-offs**（2018，IEEE FiCloud，Schaffner 等）
   链接：http://brennanschaffner.com/wp-content/uploads/ficloud2018.pdf ｜ 已下载 smartphones-cloud-engines-2018.pdf
   结论：桌面快 10–30 倍，但能耗最高达最省手机的 2.26 倍。
   与我们的关系：手机服务器适合低负载常驻服务，不适合重计算。
7. **Low-cost edge computing using upcycled smartphones**（2024，UCLouvain 硕士论文，Libert）
   链接：https://thesis.dial.uclouvain.be/server/api/core/bitstreams/154bdd81-7b7e-4fc9-acec-f442093ebbbc/content
   结论：旧手机 K3s 集群跑图像分类可行，性能随节点扩展到介质上限。
   与我们的关系：旧手机集群工程细节参考。

## 三、边缘计算
8. **The Case for VM-based Cloudlets in Mobile Computing**（2009，Satyanarayanan 等，CMU）
   链接：https://www.cs.ucsb.edu/~rich/class/cs293b-cloud/papers/cloudlets.pdf ｜ 已下载 cloudlets-2009.pdf
   结论：附近的可信计算机（cloudlet）给移动设备提供低延迟云能力。
   与我们的关系：就近服务的学术源头，我们把 cloudlet 换成用户自己的设备。
9. **Fog Computing and Its Role in the Internet of Things**（2012，ACM MCC，Bonomi 等，思科）
   链接：https://doi.org/10.1145/2342509.2342513 ｜ 已下载 fog-computing-2012.pdf
   结论：云延伸到网络边缘，低延迟、广分布、异构。
   与我们的关系：边缘层定义，我们的设备网是雾的极端形态。
10. **An Open Ecosystem for Mobile-Cloud Convergence**（2015，IEEE Communications Magazine，Satyanarayanan 等）
    链接：http://www.vodafone-chair.org/pbls/legacy/gerhard-fettweis/An_Open_Ecosystem_for_Mobile-Cloud_Convergence.pdf ｜ 已下载 open-ecosystem-mobile-cloud-2015.pdf
    结论：cloudlet 应走开放生态与端到端原则，专有生态会碎片化。
    与我们的关系：标准要开放的直接论据。
11. **The Role of Edge Offload for Hardware-Accelerated Mobile Devices**（2021，HotMobile，Satyanarayanan 等）
    链接：http://www.cs.cmu.edu/~beckmann/publications/papers/2021.hotmobile.offload.pdf （下载失败，只记链接）
    结论：边缘卸载与本机加速互补。
    与我们的关系：AI 在设备网与云之间分工的参考。

## 四、NAT 打洞测量
12. **Challenging Tribal Knowledge — Large Scale Measurement Campaign on Decentralized NAT Traversal**（2025，arXiv:2510.27500，Trautwein 等）
    链接：https://arxiv.org/abs/2510.27500 ｜ 已下载 nat-traversal-measurement.pdf
    结论：440 万次尝试、167 国，打洞成功率约 70%，TCP 与 QUIC 无显著差异。
    与我们的关系：可达三级设计（直连/打洞/中转）的核心数据。

## 五、设备互联标准
13. **Matter: IoT Interoperability for Smart Homes**（2024，arXiv:2405.01618，Madadi-Barough 等）
    链接：https://arxiv.org/pdf/2405.01618 ｜ 已下载 matter-interoperability.pdf
    结论：Matter 是基于 IPv6 的统一应用层，解决智能家居碎片化。
    与我们的关系：标准如何做成与联盟打法的样板。
14. **Network Externalities, Competition, and Compatibility**（1985，American Economic Review 75(3)，Katz & Shapiro）
    链接：https://www.researchgate.net/publication/4723878_Network_Externalities_Competition_and_Compatibility （未下载）
    结论：网络效应下兼容与装机量决定标准胜负。
    与我们的关系：先产品后标准的理论根据。

## 六、闲置资源 / 志愿计算
15. **Volunteer-Assisted Fog/Edge Computing: A Taxonomy of Resource Management Strategies**（2025，Sharifpour & Khorsand）
    链接：https://sanad.iau.ir/fa/Journal/ait/DownloadFile/1247410 （未下载）
    结论：聚合消费者设备闲置资源是可扩展低成本的雾计算路线，电池与不打扰是硬约束。
    与我们的关系：闲置资源池延伸的综述入口。

## 七、安卓后台存活（非期刊，工程证据）
16. **Your Android App Is Dying in the Background and You Don't Know Why**（2026，预印本 DOI 10.5281/zenodo.24262951，dev.to 摘要）
    链接：https://dev.to/ghagsagar23/your-android-app-is-dying-in-the-background-and-you-dont-know-why-2g22
    结论：30 台设备 6 个月实测，应用死亡分 Doze、厂商杀、强停、重启、权限回收五类。
    与我们的关系：存活率论文的测量框架可直接借鉴。

## 最重要 5 篇
1. Renée（旧手机集群真跑服务）
2. Junkyard Computing（旧手机价值与碳数据）
3. NAT 打洞大规模测量（可达性 70% 基线）
4. 自托管持续使用研究（普通人门槛证据）
5. Matter 互操作（标准打法样板）
