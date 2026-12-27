# IPIN 数据完整归档清单（2026-12-27，PARTIAL）

口径：65,536/114,688 等为**目录节点**（注册/上报身份），不是活节点；完整逐节点集成口径为 **1,000 活节点**（历史共同调用最大 1,024）。整体 PARTIAL，不写 PASS。种子/私钥/token 不进归档包。

## 已存证据与结果

|数据|结果|位置|
|---|---|---|
|1000活 pernode v2|1高层+256中层+1000活，查询/status/重放拒/权限拒/owner开闭/陌生人结构化拒/fetch全部1000/1000；独有查询p50 19.0ms、共同查询255ms、status 0.64s、fetch 0.85s|`shell/evidence-pernode1000-v2-2026-12-27.log`；逐节点原始数据电脑`E:\yaoyao-work\ipin-commoncall128\pernode1000-v2.jsonl`（1000行，1,506,795B）+summary|
|能力使用|盘点fetch/status 1000/1000；124/1000模拟灯组成IPIN，图案1000/1000；8组分区波浪全成功；全关|`shell/evidence-actions1000-2026-12-27.log`；PNG电脑`E:\yaoyao-work\ipin-commoncall128\ipin-1000-lights.png`|
|status caps修复|status返回通用`caps={...}`；只用status读图案1000/1000、全关1000/1000；权限拒绝1000/1000|`shell/evidence-status-caps1000-2026-12-27.log`|
|全能力109项|109项/18组，已实测26/PARTIAL81/未验证2|`notes/fullcap-checklist-2026-12-26.md`、`notes/fullcap-1000live-result-2026-12-26.md`|
|共享池双库/加入批准|电脑隔离复跑41/42、38/38；唯一FAIL为Windows无POSIX 0600语义|`shell/evidence-isolation-computer-2026-12-26.log`；隔离套件，非1000活网内直测|
|FIT法国真M3|两台STM32F103 M3 RESULT ALL PASS、板载LED亮；串口桥进生产HQ，2条上报入库，另一方hits=2，status真机执行，无proof三级拒|`shell/evidence-fit-m3-2026-12-26.log`；802.15.4、生产路径owner-proof三级未验|
|十万宣称删除|十万级宣称已删，114,688等只作目录节点历史记录|`shell/evidence-100k-2026-12-26.log`头部WITHDRAWN CLAIM；论文/promo/记录已改口径|
|普通人验证|涂涂亲自菜单2部署tutu，本地身份/静默进程已起、join已批准；上报未达HQ，outbox 2条，HQ entries62未增，marker hits=0，本地无store数据库文件|`shell/evidence-ordinary-validation-2026-12-27.log`；三项未全过，待重跑菜单2复查；种子/确认码标注不清为发现项|

## 已同步记录
- 论文中英：`paper/ipin-paper-draft-zh.md`、`paper/ipin-paper-draft.md`（2026-12-27最新归档实测段）
- 验收：`notes/acceptance-matrix-2026-12-26.md`（2026-12-27数据归档更新）
- 压力/1000活/fullcap：`notes/pressure-limits-2026-12-26.md`、`notes/1000live-integrated-2026-12-26.md`、`notes/fullcap-1000live-result-2026-12-26.md`
- Promo数字：`promo/measured-numbers.md`

## SHA256（归档时）
```text
64133f271e00019dada4168a6ab930a52a3533b5986dad32caa3f76052d580af  shell/evidence-pernode1000-v2-2026-12-27.log
b20268f76f756ba40306cfb4eaa6fa732f33f8133b182343d922e4ebeaa11e8d  shell/evidence-actions1000-2026-12-27.log
0f8a12d613c97bfec2a2f8ee30970d946bc8408507b8a1f9c2d922d520d06bfb  shell/evidence-status-caps1000-2026-12-27.log
f387fb5b1942920f77d2d58824b04f29d1ea49a9d270dbe70dbb1721fad1c72d  shell/evidence-ordinary-validation-2026-12-27.log
87068c57b3b7323c8321a7ac9f1deea85c90f0d4eb8c0ac0e814863e2d36862e  shell/evidence-isolation-computer-2026-12-26.log
3734749bce245432adc1a478236699753d747d1a4c7c56fd7b963d1424445ee0  shell/evidence-fit-m3-2026-12-26.log
f2b348ef3a67285404a33e08dc0e80fbac54a6a7eb7ec2c158dfc3a0b0ab73ea  shell/evidence-100k-2026-12-26.log
9bb26feb03f91f8273ffd2f68b674dfc87e844d8511cecfaf90b9c5dd33d86c9  notes/fullcap-checklist-2026-12-26.md
c96d84f68584c50e15679733c14314a6ce94f37b3acfeca283379821a0e58146  notes/fullcap-1000live-result-2026-12-26.md
96ce91524b837660143f851e532b4313282a739ee17b9f96164b7a0f62013aa6  notes/1000live-integrated-2026-12-26.md
233e2c5c8a5e07a3758888439c86051a26cdd171e1c6e34c8c16a3b5e0c9ebc7  notes/pressure-limits-2026-12-26.md
ca40a66fb06d242938fdfe444b6d001983d75b74121a4276cd0ac63a4e6ffe63  notes/acceptance-matrix-2026-12-26.md
494376600b6c305f99a032af10bbd6b1f9c2d922d520d06bfb  paper/ipin-paper-draft-zh.md
cd5e232fa9d17b9b9ab5544a697df00b359aa36bf0a905748e650b018ca70aaf  paper/ipin-paper-draft.md
501555e4e48e89fcf66aa5cb5f0b9f604edcb4edc58a62e9ae661b7b7da4e0e2  promo/measured-numbers.md
```

## 还缺什么
- 普通人验证重跑菜单2后三项复查（本地库/HQ入库/另一身份查询）。
- 魅族24h存活跑满（2026-12-27 11:03:46到期）及心跳/最大间隔/电量。
- 公网多地集成、长时挂住稳定性、真实异构设备规模、外部审计、真实外部用户。
- FIT生产路径owner-proof三级、802.15.4无线路径。
- 论文HTML/PDF/TeX按最新口径重新生成与涂涂审中文稿（本次只更新中英Markdown稿）。

## 电脑备份（2026-12-27 已完成，PARTIAL）
- 同步目标：`E:\yaoyao-work\projects\IPIN`。关键证据/论文/promo/记录已同步，电脑端 SHA256 与本地一致（pernode v2、actions、status caps、ordinary validation、论文中英、measured-numbers 逐项核对）。
- 日期备份包：`E:\yaoyao-work\backup\IPIN-2026-12-27.zip`，39,402,512 B，SHA256 `6663c7074aba40ba1d9d5636792f3522f2b677fc8a571847cd734917cae232f7`；打包 staging 881 文件、66,559,958 B。旧包 `IPIN-2026-12-26.zip`（22,002,003 B）未覆盖。
- 排除：scratch、__pycache__、.venv、hqhome/pcnode-home 等运行目录，`*.seed`/`seed`/`id_ed25519*`/`*token*.txt`/`shard-secret.txt`；名字含 seed 的仅源码 `core/seed.c` 等。未碰 `E:\2`，未动真实节点与 1000 活挂网。
- 本地归档集口径：672 文件、44,750,187 B，清单哈希（sha256sum 列表再哈希）`b487a4d8369430135a6df7d3fac3ce2aca13d681faacadd8c88e16585d0220fd`。全量 tar 同步曾因中文文件名/SSH 断开中断，后以 scp 补齐关键文件；电脑 projects 目录另有历史文件，故 zip 文件数大于本地归档集。

## 2026-12-27 宿主适配增补（PARTIAL）
- 新增审计 `notes/host-adaptation-audit-2026-12-27.md`；标准 v0.2 §21、定版规格 §23、验收矩阵宿主适配节、论文中英 §6 宿主边界句已同步。结论：双库/密文私人库/共享池独立已落地，种子各平台明文落盘（Windows 无 ACL 为最大缺口），最省顺序 Windows ACL→DPAPI→Android Keystore。未干扰普通人验证/1000 活挂网/真实节点，未读种子；最终备份同步待普通人验证结果后一并做。
