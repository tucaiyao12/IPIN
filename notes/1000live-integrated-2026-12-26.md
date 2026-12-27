# 1000 活节点集成数据（2026-12-26，PARTIAL）
1高层+256中层+1000活节点，loopback。共同调用1000/1000 0.70s约1400/s；独有查询p50 17.6ms Bloom平均4.1片；共同查询256片p50 300ms；取原文488/488 0.42s；同时读+调1488操作1.14s零错；查询+调用3.07s。证据 shell/evidence-hold1000-live-2026-12-26.log 等三份。65,536目录节点不计活数。

## v2 逐节点复测（2026-12-27 00:29，PARTIAL）
三处已修并重建挂网：老512补fetch_handler；1000全声明status=2/light.sim=3；高层超限连接结构化busy拒绝（+上限1024）。逐节点：查询命中、二级status、重放拒、二级light三级权限拒（理由1000/1000为level-3判定）、owner无confirm拒、owner确认开/关模拟灯、陌生人status/light结构化拒、取原文（512+488）全部1000/1000；陌生人查询256主题零命中零扇出；独有查询p50 19.0ms、共同查询p50 255ms、status共同调用0.64s/1569次每秒、fetch 0.85s。测后dead=0、灯全关、继续挂着，空闲内存约4.6GB。数据电脑pernode1000-v2.jsonl（1000行）；证据shell/evidence-pernode1000-v2-2026-12-27.log。loopback、模拟灯，项目仍PARTIAL。

## 能力使用与 status caps（2026-12-27，PARTIAL）
- 分布式盘点：256主题查询命中1000/1000，取原文1000/1000（0.76s），status 1000/1000（0.62s）；分布232片×4活+24片×3活。
- 1000模拟灯40×25点阵：owner+confirm点亮124个组成IPIN，图案匹配1000/1000，设置0.64s；8组分区波浪每组开/关100%成功、每阶段0.07–0.09s；最后全关。PNG在电脑`E:\yaoyao-work\ipin-commoncall128\ipin-1000-lights.png`。证据`shell/evidence-actions1000-2026-12-27.log`。
- status通用能力状态已修：旧文本前缀+`caps={...}` JSON后缀。只用status读回IPIN图案1000/1000（124亮，0.77s），全关后status确认1000/1000 off（0.78s）；二级开灯、owner无confirm、陌生人status均1000/1000拒绝。证据`shell/evidence-status-caps1000-2026-12-27.log`。
- 普通人验证：涂涂2026-12-27 00:52亲自菜单2部署新节点tutu，本地身份/静默进程已起、join已物主批准；但上报未达HQ（outbox积压2条、HQ entries 62未增、marker查询hits=0、本地无store数据库文件），三项未全过，待重跑菜单2后复查。证据`shell/evidence-ordinary-validation-2026-12-27.log`。种子/确认码界面标注不清为发现项。
- 65,536始终为目录节点，不计活数；loopback、模拟灯，项目PARTIAL。
