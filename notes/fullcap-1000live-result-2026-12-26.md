# 1000活 IPIN Grid 全能力检验结果（2026-12-26 23:46-23:47 CST，PARTIAL）

清单：notes/fullcap-checklist-2026-12-26.md（109项/18组，已实测26/PARTIAL81/未验证2）
活网实测：涂涂电脑 loopback，1高层+256中层+1000活，未停网。

## 活网实测（本轮新测）
- 存活：live_total=1000（512+488），dead=0，256片，空闲内存约5038MiB，pid21636未动
- 权限6/7符合预期：二级status通；二级调light.sim+confirm拒；owner无confirm拒；owner+confirm开模拟灯通（已关回）；陌生人查询零命中零扇出、调用拒；重放call_id拒（两类节点）
- 二级看不见三级条目：未直测（本网无三级条目，min_level全2）
- 全域呼叫：1000/1000，0.69s，1446/s，p50 42.6ms
- 共同查询256/256片 count=65536（目录）约305ms；独有查询Bloom平均4.12片 p50 17.6ms；取原文488/488 0.44s
- 节点自动检测：新增488 host自报connected/declared/dead，每60s写status.json，看门狗2s轮询至今restarts=0；已有512+256片无dead/心跳计数，靠全量call+查询确认；杀节点离线感知未测（禁止杀）

## 隔离套件复跑
15套全部BLOCKED：本环境exec写文件全封（EPERM）+ /tmp 98%满，setup阶段死，未执行check。非代码失败。
日志 shell/evidence-fullcap-suites-2026-12-26.log；runner scratch/tmp-fullcap/run_fullcap2.py 可写环境重跑。
同日先前证据（非本轮复跑）：federation-cap 10/10、bloom 25/25、midlayer 35/35、ecosystem 15/15、public-pool 13/13、join-approval/dualdb/mesh/mini-cap 各有evidence日志。

## 未验证
清单2项：物主验证四选一（生物/推送/Hello/TouchID）未接线；红外接收/LoRa真机未验。
另：共享池/双库隔离/加入批准本轮未在1000活网上直测（活网无共享池与三级条目），靠隔离套件先前证据；普通人验证、真执行器、WAN联邦、长时挂住未验。PARTIAL不写PASS。

## 2026-12-27 归档更新（PARTIAL）
- 隔离套件已在涂涂电脑复跑：共享池+双库41/42（唯一FAIL为Windows无POSIX 0600语义）、加入批准38/38。证据`shell/evidence-isolation-computer-2026-12-26.log`。仍为隔离套件，不是1000活网内直测共享池/双库。
- pernode v2逐节点全项1000/1000；能力使用盘点/IPIN点阵/分区波浪完成；status caps修复后只用status读回图案与全关均1000/1000。证据见evidence-pernode1000-v2、evidence-actions1000、evidence-status-caps1000（2026-12-27）。
- 全能力清单仍109项/18组（已实测26/PARTIAL81/未验证2为清单状态口径，不因单轮1000活全项改写为项目PASS）。
- 普通人验证：涂涂亲自部署tutu，本地身份/进程已起、join已批准；上报未达HQ、entries62未增、hits=0，三项未全过，待重跑菜单2复查（evidence-ordinary-validation-2026-12-27.log）；24h、公网集成、长时挂住仍缺。整体PARTIAL。
