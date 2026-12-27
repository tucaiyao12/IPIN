# IPIN + IPIN Grid 全能力清单对账（2026-12-26，PARTIAL）

> 只读文档对账，未跑测试未改代码。来源：`notes/spec-final-2026-12-26.md`、`notes/acceptance-matrix-2026-12-26.md`、`基底功能清单.md`、`一页纸.md`、`notes/standard-v0.2.md`，及同日 `notes/capability-2026-12-26.md`、`notes/pressure-limits-2026-12-26.md`、`notes/1000live-integrated-2026-12-26.md`、`notes/limits-policy-2026-12-26.md`、`notes/hidden-issues-audit-2026-12-26.md` 补 Grid/规模口径。
> 口径诚实：**目录节点≠活节点**（目录=注册/上报身份非同时在线；活节点实测最大1,024）；**模拟灯 light.sim≠真执行器**（真M3板载LED除外且不等于外部执行器）；PARTIAL不写PASS；整包 **PARTIAL**，未发布未宣发。状态：已实测=有证据且范围如标注，PARTIAL=部分实测/隔离/模拟，未验证=无实测。

## 1 身份/加入批准（9项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 1.1 | 固定身份 ID | Ed25519 公钥编码 ipin1+52位base32共57字符，换网不变、ID内嵌公钥验签 | core/test_core.c；shell/evidence-core-audit-2026-12-26.log | 已实测 |
| 1.2 | 三层密钥 | 固定身份签发时间轮换密钥与一次性会话密钥，过期/伪造/重放拒 | core/test_keys.c；shell/evidence-core-2026-12-26.log | 已实测 |
| 1.3 | 协议帧冻结 | magic\|ver\|type\|sender57\|len大端\|payload\|sig64，type只加不改至33、未知验签后忽略/畸形回err | core/test_proto.c；shell/thirdparty/test_thirdparty.py 27/27；evidence-fs-thirdparty-2026-12-26.log | 已实测 |
| 1.4 | 节点→中层批准 | JOIN_REQUEST=30/JOIN_DECISION=31，approver签名+confirm+防重放才进私人索引面 | core/test_join.c 63/63→67/67；shell/test_join_approval.py；evidence-join-approval-2026-12-26.log | 已实测 |
| 1.5 | 中层→高层批准 | 中层加入高层须批准，未批准不纳入私人检索面 | shell/test_federation_e2e.py 29/29；evidence-federation-2026-12-26.log | PARTIAL（隔离；多高层一致性/WAN未验） |
| 1.6 | 节点直连高层 index=none | 可直连高层但未中层索引如实标 index=none，不冒充已索引 | shell/test_join_approval.py；evidence-join-approval-2026-12-26.log | PARTIAL（隔离） |
| 1.7 | 祖父迁移 | 定版前既有节点按原层祖父批准不重申请，生产18节点迁移 | evidence-prod-upgrade-2026-12-26.log；evidence-join-grandfather-rehearsal-2026-12-26.log | 已实测（生产） |
| 1.8 | 预批准设备ID | owner/approver签名预批准清单，首次以该ID加入免人工确认 | shell/test_join_approval.py；evidence-join-approval-2026-12-26.log | PARTIAL（普通人理解未验） |
| 1.9 | 同程序中/高角色配置 | 同一程序可配中层或高层，改角色须重新批准不自升 | spec-final §16.1；shell/test_federation_e2e.py | PARTIAL（隔离） |

## 2 权限三级+owner（8项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 2.1 | 调用三级默认二级 | 1看存在/列清单、2只读默认、3操控须物主确认，payload不能自报等级 | shell/gateway/test_gateway.py 50/50；evidence-gateway-2026-12-26.log | 已实测 |
| 2.2 | 每能力/代码单独定级 floor | code.list=1，status/files.list/code.read=2，light.sim/code.run/code.write=3，物主只能升不能降 | core/test_cap.c 61/61→89/89；evidence-capability-levels-2026-12-26.log | 已实测 |
| 2.3 | 参数白名单 | files仅文件名、light仅on/off/toggle/status、code无穿越/扩展名白名单、无shell任意路径 | core/test_cap.c；shell/gateway/test_capability.py；evidence-capability-levels-2026-12-26.log | 已实测 |
| 2.4 | 三级双闸 | 物主确认+HQ与节点双白名单（网关须owner token），非物主拒 | evidence-ai-call-2026-12-26.log；evidence-capability-levels-2026-12-26.log | PARTIAL（light.sim模拟灯≠真执行器） |
| 2.5 | 物主一页开关逐项 | 数据/能力/代码/池/共享三级五组逐项，默认安全关、一次确认批量签名生效 | shell/tool/test_spec_final.py 39/39；evidence-spec-final-tool-2026-12-26.log | PARTIAL（普通人理解未验） |
| 2.6 | 物主验证四选一 | 设备解锁/生物/种子码/推送批准按平台适配，日常二级不反复验证 | evidence-spec-final-code-2026-12-26.log（仅开关签名路径） | 未验证（生物/推送/Hello/TouchID未接线实测） |
| 2.7 | 开关指令签名+记录 | CAP_SWITCH=29物主密钥签名+防重放+记录，伪造/过期拒、关开关不设确认卡 | evidence-spec-final-code-2026-12-26.log；evidence-shellchain-2026-12-26.log | PARTIAL（隔离；记录查询面普通人未验） |
| 2.8 | 部署三层探深 | 固件/系统/应用三层自适应探深如实标，封闭设备不吹固件、权限少先部署 | evidence-deploy-2026-12-26.log；evidence-tool-oneclick-2026-12-26.log | PARTIAL（封闭固件做不到） |

## 3 共享池（6项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 3.1 | 共享池默认关逐项放 | 默认关，物主密钥开启逐条目/逐能力/逐代码放入，不整机开放，生产保持关 | evidence-capability-levels-2026-12-26.log；evidence-public-pool-2026-12-26.log；evidence-prod-upgrade-2026-12-26.log | 已实测 |
| 3.2 | 池内只读免逐次验证 | 池内1级列/2级读免逐次物主验证AI免密，mode2一级可读池内二级为公开池本意 | evidence-capability-levels-2026-12-26.log；spec-final §7/§21 | PARTIAL（隔离；真外部AI客户端未验） |
| 3.3 | 共享三级逐项开四重约束 | 三级默认关，逐项enable_level3+白名单+参数白名单+限速+时间窗+撤销 | evidence-capability-levels-2026-12-26.log；evidence-codex-fix-2026-12-26.log | PARTIAL（隔离；生产池未开启） |
| 3.4 | 永不进池清单 | code.run/code.write/data.*/perm*/entry写删改权限硬拒，篡改池库亦拒 | core/test_cap.c；core/test_property_fuzz.c 100k轮；evidence-property-fuzz-2026-12-26.log | 已实测 |
| 3.5 | 共享代码只读+沙盒执行 | 共享代码只列/读，不可信代码物主确认后沙盒跑，物主自有代码三级后原生跑 | evidence-spec-final-code-2026-12-26.log；evidence-capability-levels-2026-12-26.log | PARTIAL（Windows沙盒未提供；原生路径隔离） |
| 3.6 | 共享调用记录无积分 | 调用留记录物主可查可撤，全系统无积分无结算无收益承诺 | evidence-capability-levels-2026-12-26.log | PARTIAL（撤销记录查询面未完整实测） |

## 4 私有/公开双库隔离（6项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 4.1 | 默认全私人三级全有 | 私人库三级全有物主最高，卸载/改权限只归物主 | shell/gateway/test_public.py 26/26→42/42；evidence-dualdb-2026-12-26.log | 已实测 |
| 4.2 | 公用库物理独立固定二级 | public.db无私钥固定二级只读AI免密，公用入口永不打开私人库 | shell/gateway/test_public.py；evidence-dualdb-2026-12-26.log | 已实测 |
| 4.3 | 单向复制快照撤回删副本 | 物主勾选单向复制快照，撤回删副本关池查空，改私人不泄漏 | shell/gateway/test_public.py；shell/ecosystem/test_ecosystem.py；evidence-ecosystem-2026-12-26.log | 已实测 |
| 4.4 | 篡改公用进不了私人 | 篡改标记/公用库只得假副本，同文件/符号链接指向私人fail-closed，公用写删拒 | shell/gateway/test_public.py；evidence-dualdb-2026-12-26.log | 已实测 |
| 4.5 | 数据三级不共享 | 最低等级3条目勾选也不进公用库 | core/test_cap.c；evidence-dualdb-2026-12-26.log | 已实测 |
| 4.6 | HQ私人库store.enc | 加密落盘0600错钥/篡改拒启动不覆盖，生产已迁明文已删 | shell/test_store_enc_replay.py 34/34；evidence-store-enc-replay-2026-12-26.log；evidence-prod-overflow-fs-2026-12-26.log | PARTIAL（gateway持owner seed解库，seed轮换未验） |

## 5 调用权限（5项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 5.1 | 能力声明/调用/结果帧 | 帧26/27/28声明调用结果，旧端验签忽略，ipin call入口 | evidence-capability-local-2026-12-26.log；evidence-capability-devices-2026-12-26.log | 已实测 |
| 5.2 | 设备能力存在性声明 | 传感器/电量/蓝牙/WiFi/GPS/麦/摄只声明1/0/?，未知报?不报无，敏感默认不读 | evidence-caps-2026-12-26.log；evidence-capability-devices-2026-12-26.log | PARTIAL（各平台传感器全覆盖未测） |
| 5.3 | 真机能力调用 | 电脑+平板隔离HQ、网关经Tailscale调真机、AI经HTTP/MCP调电脑+服务器 | evidence-ai-call-2026-12-26.log；evidence-capability-gateway-devices-2026-12-26.log | PARTIAL（模拟灯≠真执行器） |
| 5.4 | mini能力服务 | mini声明status/light，二级读通三级物主proof才执行、陌生拒 | shell/mini/test_mini_cap.py 11/11；evidence-mini-cap-2026-12-26.log | PARTIAL（light.sim模拟；远程CAP_SWITCH未验） |
| 5.5 | 联邦能力调用 | 高层跨片调节点能力（共同调用见第6组） | shell/test_federation_cap.py；evidence-federation-cap-2026-12-26.log | PARTIAL（隔离/WAN未验） |

## 6 全域呼叫（共同调用）（5项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 6.1 | 共同调用1000活节点 | 1高层+256中层+1000活节点loopback共同调用1000/1000全回0.70s约1400/s | evidence-hold1000-live-2026-12-26.log；evidence-simul-read-call-2026-12-26.log；notes/1000live-integrated-2026-12-26.md | PARTIAL（loopback单机模拟status，长时挂住未测） |
| 6.2 | 共同调用1024活节点最大值 | 128片1024活节点并行status 0.82-0.86s全回约1200/s为活节点实测最大值 | evidence-common-call-128-2026-12-26.log；shell/test_common_call_128.py；notes/pressure-limits-2026-12-26.md | PARTIAL（隔离；更大活规模/WAN未验） |
| 6.3 | 256片共同调用/查询 | 256片65536目录节点+512活节点集成13/13，共同查询p50 300ms | evidence-256-common-2026-12-26.log；shell/test_256_common.py；evidence-256-allnodes-2026-12-26.log | PARTIAL（目录节点≠活节点） |
| 6.4 | 同时读+调并发 | 取原文+调用1488操作1.14s零错，查询+调用1256操作3.07s | evidence-simul-read-call-1000live-2026-12-26.log；evidence-high-feel-1000live-2026-12-26.log | PARTIAL（loopback） |
| 6.5 | 中继联邦共同路径 | 电脑+GitHub中继16片真跑查询/取原文/调用/陌生零内容 | evidence-relay-federation-2026-12-26.log；shell/test_relay_federation.py；evidence-relay-cap-wan-2026-12-26.log | PARTIAL（中继规模/WAN长时未验） |

## 7 查询/取原文/中层标签/Bloom（10项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 7.1 | 中层只标签数据不过中层 | 目录只存分类/关键词/主人/节点/权限+哈希不存正文，查询回标签分数 | shell/midlayer/test_midlayer.py 35/35；evidence-midlayer-2026-12-26.log | 已实测 |
| 7.2 | 取原文回节点验哈希 | 按eid回节点现取原文并验内容哈希，中层不持原文 | shell/midlayer/test_midlayer_frame.py 30/30；evidence-midlayer-frame-2026-12-26.log；evidence-three-layer-e2e-2026-12-26.log | 已实测 |
| 7.3 | 中层三级gate | 1级拒查/取原文/图谱，2级不见3级条目，3级/物主才同步 | shell/midlayer/test_midlayer.py；evidence-midlayer-2026-12-26.log | 已实测 |
| 7.4 | 标签帧16-22 | LABEL/FETCH上报查询现取删除帧，旧端忽略 | shell/midlayer/test_midlayer_frame.py 30/30；evidence-midlayer-frame-2026-12-26.log | PARTIAL（C节点发标签帧未验） |
| 7.5 | 数字token不做标签 | 代码/编号永不做关键词标签防泄漏，主题词靠权限gate | evidence-midlayer-2026-12-26.log | PARTIAL（标签加密未做） |
| 7.6 | Bloom选片 | 高层Bloom摘要选片，假阳性只多问不漏查、过期回退纳入、零命中重试 | shell/test_federation_bloom.py 25/25；evidence-bloom-2026-12-26.log | PARTIAL（隔离16片；40片/WAN未验） |
| 7.7 | 独有主题查询规模不敏感 | 16片平均问1.06片p50 19.3ms，1000活独有p50 17.6ms平均4.1片 | evidence-bloom-2026-12-26.log；evidence-high-feel-1000live-2026-12-26.log；evidence-common-query-opt-2026-12-26.log | PARTIAL（隔离/loopback） |
| 7.8 | 本地分类+关键词检索 | 6类50中英关键词分类，子串搜索标题加权，强节点ranker可插 | core/test_classify.c；evidence-core-2026-12-26.log | PARTIAL（ranker小样本10/10，真实规模质量未测） |
| 7.9 | 联邦跨片查询聚合 | 高层注册分片跨片查询聚合取原文，杀片部分结果重启恢复 | shell/test_federation_e2e.py 29/29；evidence-federation-2026-12-26.log | PARTIAL（隔离3片；生产未作服务） |
| 7.10 | 过期路由fetch | 标签/路由过期时fetch回退不误报无数据 | shell/midlayer/test_fetch_stale_route.py；evidence-fetch-stale-route-2026-12-26.log | PARTIAL（隔离） |

## 8 节点自动检测（发现/心跳/离线/死片）（7项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 8.1 | 局域网发现DISCOVER=12 | UDP广播发现HQ免输IP | evidence-udp-2026-12-26.log；evidence-mesh-2026-12-26.log | PARTIAL（真机局域网；动态路由未验） |
| 8.2 | 心跳=状态HEARTBEAT 3/15 | 30s心跳带电量充电WiFi蓝牙，旧HQ回退type3，8h958次最大间隔41s | evidence-survival-8h-result-2026-12-26.log；evidence-meizu-24h-2026-12-26.log | PARTIAL（24h未跑满） |
| 8.3 | 离线outbox补发去重 | 送不出本地outbox有信号补发，REPORT_EID=14内容哈希去重 | evidence-outbox-2026-12-26.log；evidence-outbox-device-2026-12-26.log；evidence-hq-type14-2026-12-26.log | PARTIAL（平板真机闭环；魅族/三星未单独验） |
| 8.4 | 死片检测熔断部分结果 | 杀/挂片具名failed、circuit open快失败、冷却恢复，其余片部分结果 | shell/test_federation_dead_shard.py 7/7；evidence-federation-dead-shard-2026-12-26.log；shell/test_dead_rootcause.py 14/14；evidence-dead-rootcause-2026-12-26.log | PARTIAL（隔离32片；WAN死片未验） |
| 8.5 | 备用HQ接管SYNC=11 | 快照同步主HQ杀掉备机自动发现接管 | 基底功能清单 type11；evidence-infra-2026-12-26.log | PARTIAL（历史测；生产双HQ长时未验） |
| 8.6 | 溢出明确报错 | 单片256目录节点/4096条目满回STORE_FULL，seen只记成功可重试 | shell/test_overflow_fs.py 60/60；evidence-overflow-fix-2026-12-26.log；evidence-node-overflow-fs-2026-12-26.log | PARTIAL（目录节点≠活节点；增量SYNC未实现） |
| 8.7 | 工具自动检测选版 | 内置mini+常见版自动检测系统架构选版，manifest sha256错拒装 | shell/tool/test_install.py；evidence-tool-oneclick-2026-12-26.log | PARTIAL（mac/arm/riscv payload真执行未验） |

## 9 撤销（4项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 9.1 | 共享撤销即时生效 | 撤回逐项删下一次请求即拒，关池查空 | evidence-capability-levels-2026-12-26.log；shell/gateway/test_public.py | 已实测 |
| 9.2 | 批准撤销降一级 | revoke签名+防重放即时降回一级存在感不设确认卡 | core/test_join.c；shell/test_join_approval.py；evidence-join-approval-2026-12-26.log | 已实测 |
| 9.3 | 开关关闭/降级撤销 | 关开关撤销共享降默认签名记录即时生效 | evidence-spec-final-code-2026-12-26.log；evidence-shellchain-2026-12-26.log | PARTIAL（隔离） |
| 9.4 | 条目删除DELETE=13 | 删自己条目，删后同title+text重报被seen去重防复活为明写设计 | evidence-gateway-2026-12-26.log；spec-final §19 | PARTIAL（网关路径；Win/安卓/mac HQ未验） |

## 10 重放防护（4项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 10.1 | AEAD重放守卫持久化 | type25 XChaCha20-Poly1305+256条重放守卫重启仍拒 | core/test_aead.c；shell/test_store_enc_replay.py 34/34；evidence-security-2026-12-26.log | PARTIAL（环256上限环绕后旧帧可重放） |
| 10.2 | 调用/开关/批准防重放 | call_id/nonce近128去重，过期伪造整条拒保持原态 | core/test_cap.c；core/test_join.c；evidence-property-fuzz-2026-12-26.log | PARTIAL（core环128后可重用边界） |
| 10.3 | 前向保密轮换防旧密文 | SESSION_KEY=32/ENCRYPTED3=33 epoch轮换擦旧钥旧密文解不开 | core/test_fs.c 46/46；evidence-overflow-fix-2026-12-26.log | PARTIAL（隔离；生产实际轮换未单独实测） |
| 10.4 | 加密信封v1/v2 | type6自组信封HQ只转密文，type25标准AEAD | evidence-security-2026-12-26.log；基底功能清单 | PARTIAL（外部审计未做） |

## 11 陌生人隔离（4项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 11.1 | 未批准仅一级存在感 | 陌生注册只感受存在，二级私人查询/取原文/能力全拒零内容，confirm=2不豁免 | evidence-codex-fix-2026-12-26.log（生产陌生同拒）；evidence-join-approval-2026-12-26.log | 已实测（生产） |
| 11.2 | 陌生读共享池不读私人 | 未批准可读池内副本，私人二级严格分开 | evidence-join-approval-2026-12-26.log；evidence-capability-levels-2026-12-26.log | PARTIAL（隔离；生产池关） |
| 11.3 | 属性模糊不变量 | 未批准永不读二级、三级永不无确认、池永不删改执行、撤销重放拒、随机帧永不验过 | core/test_property_fuzz.c 100000轮；evidence-property-fuzz-2026-12-26.log | PARTIAL（只测core判定，shell组合门不在覆盖） |
| 11.4 | 单发送者限速 | core存储变更600/分钟覆盖心跳删除同步中继能力加入会话钥 | core/test_attack.c 64/64→73/73；evidence-shellchain-2026-12-26.log | PARTIAL（多身份全局洪泛未解） |

## 12 mesh（7项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 12.1 | 全域喊麦ANNOUNCE=23 | 只喊身份能力不喊数据，节点互联发现周围设备 | shell/mesh/test_mesh.py；evidence-mesh-2026-12-26.log | PARTIAL（真机广播双向；动态路由未验） |
| 12.2 | 密文中继MESH_RELAY=24 | 内层加密帧原样多跳转发中继不见明文篡改目的地拒 | shell/mesh/test_mesh_multihop.py；evidence-mesh-2026-12-26.log | PARTIAL（两跳17/17四跳通；NAT mesh未验） |
| 12.3 | mesh套三级+计量 | 1感受2只读3操控目的地判定，中继只记次数/字节无积分 | shell/mesh/test_mesh.py；evidence-mesh-2026-12-26.log | PARTIAL（隔离/真广播） |
| 12.4 | BLE发现/GATT承载 | BLE广播发现+GATT分片承载邻居中继 | evidence-ble-gatt-2026-12-26.log；evidence-bridges-2026-12-26.log | PARTIAL（三腿通；魅族作外设腿未验） |
| 12.5 | 红外/LoRa/电磁波 | 红外迷你宣告、LoRa长距经邻居中继 | evidence-mesh-2026-12-26.log；evidence-bridges-2026-12-26.log | 未验证（红外只发送接收未验；LoRa无真机） |
| 12.6 | UDP打洞PUNCH 8/9/10 | 汇合登记查询直连问候，失败中继兜底 | evidence-udp-2026-12-26.log；evidence-punch-stale-2026-12-26.log | PARTIAL（局域网通；对称NAT直连不通，公网安全组待） |
| 12.7 | RELAY=7离线排队 | HQ转发原始签名帧离线排队补发 | 基底功能清单 type7；evidence-relay-federation-2026-12-26.log | PARTIAL（该测法内） |

## 13 mini低端节点（4项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 13.1 | mini极小核心 | 同一核心极小版目标蓝牙芯片级，thumb本体31612B固定5192B无malloc | evidence-mini-small-2026-12-26.log；evidence-mini-qemu-2026-12-26.log | PARTIAL（QEMU/编译；ESP32真板未验） |
| 13.2 | 真M3执行 | FIT IoT-LAB STM32F103真刷机签名169.6ms板载LED，注册上报能力陌生拒重放拒 | evidence-fit-m3-2026-12-26.log | PARTIAL（loopback假HQ段+串口桥段；802.15.4未验，板载LED≠外部真执行器） |
| 13.3 | M3经桥入生产HQ | A8串口桥转TCP生产HQ批准上报查询status真执行，陌生零内容 | evidence-fit-m3-2026-12-26.log | PARTIAL（串口桥非射频；生产L3 owner proof未验，实验结束存活未验） |
| 13.4 | mini多架构编译 | Thumb/RISC-V/ARM freestanding对象，hosted多架构链接 | evidence-mini-cap-2026-12-26.log；evidence-mini-qemu-2026-12-26.log | PARTIAL（xtensa不支持；真板多架构未验） |

## 14 网关/MCP/HTTP接口（6项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 14.1 | 一接口三形态 | 原生帧+MCP+HTTP API同数据同三级权限，WS同端口传输壳 | shell/gateway/test_gateway.py 50/50；evidence-gateway-2026-12-26.log；evidence-443-2026-12-26.log | PARTIAL（真Claude/Cursor宿主未验） |
| 14.2 | HTTP能力/公开接口 | GET /capabilities POST /call，/public/*只查公用库，owner管理/public-pool | shell/gateway/test_capability.py；shell/gateway/test_public.py；evidence-capability-gateway-2026-12-26.log | 已实测 |
| 14.3 | MCP工具 | ipin_capabilities/call/public_* MCP客户端直查调能力 | shell/gateway/test_mcp_client.py；evidence-gateway2-2026-12-26.log | PARTIAL（真MCP SDK历史；真实宿主未验） |
| 14.4 | 公网443 | ipin.yaoyaoai.top HTTPS/WS令牌门health200无令牌401 | evidence-443-2026-12-26.log；evidence-443dns-2026-12-26.log | 已实测（生产） |
| 14.5 | 网关索引/enc读 | TF-IDF索引持久化，store.enc seed解密错钥503，写满409 | shell/gateway/test_gateway_index_enc.py 41/41；evidence-gateway-index-enc-2026-12-26.log | PARTIAL（gateway持owner seed） |
| 14.6 | 网关种子轮换 | 网关身份种子轮换修复部署生产 | shell/test_gateway_rotation.py；evidence-gateway-rotation-2026-12-26.log；evidence-bloomrot-prod-deploy-2026-12-26.log | PARTIAL（生产网关种子本身未轮换） |

## 15 备份恢复（4项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 15.1 | 种子备份恢复同ID | 导出文本校验和导入验匹配恢复同一ID，格式冻结 | shell/common/ipin_backup.c；evidence-spec-final-tool-2026-12-26.log | PARTIAL（普通人UX未验） |
| 15.2 | 忘密码有种子恢复无种子无后门 | 有种子恢复重设密码，无种子只能抹除重装新身份无万能钥匙 | evidence-spec-final-tool-2026-12-26.log；spec-final §14 | PARTIAL（安装提醒普通人是否保存未验） |
| 15.3 | HQ重启恢复/去重 | 注册表序列化反序列化重启恢复，内容哈希去重并发零丢失 | evidence-gateway2-2026-12-26.log；evidence-persist-failure-2026-12-26.log；shell/test_persist_failure.py | PARTIAL（隔离） |
| 15.4 | 持久化失败明确报错 | fsync失败STORE_PERSIST_FAILED不假成功，超限损坏库拒启动不覆盖 | evidence-persist-failure-2026-12-26.log；evidence-overflow-fs-2026-12-26.log；shell/test_overflow_fs.py | PARTIAL（隔离+生产部署） |

## 16 删除/wipe（4项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 16.1 | 专门卸载工具抹除 | 菜单10物主验证+二次确认一键清密钥私有库池部署守护，身份失效数据不可恢复 | shell/tool/test_spec_final.py；evidence-spec-final-tool-2026-12-26.log；shell/tool/test_false_success.py 6/6 | PARTIAL（各平台普通卸载拦截/半抹恢复未实测） |
| 16.2 | 抗普通删除守护恢复 | 普通卸载/删文件守护恢复，唯物主工具抹除，平台强制清除如实标不绕 | evidence-deploy-2026-12-26.log；spec-final §13.3 | PARTIAL（防不住root/平台强制） |
| 16.3 | wipe逐项验证不假成功 | wiped仅身份消失且无remove/shred失败才True，链接不穿透 | shell/tool/test_false_success.py；notes/hidden-issues-audit-2026-12-26.md | PARTIAL（本地6/6；真机全平台未验） |
| 16.4 | 重装新身份 | 抹除后再装新密钥新ID空库池默认关不继承旧状态 | evidence-spec-final-tool-2026-12-26.log | PARTIAL（隔离） |

## 17 收集遥测（4项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 17.1 | 收集只收部署结果 | POST /collect白名单{event,ok,system,machine,ts}多余400，事件限deploy/install/remote/survival | shell/gateway/test_collect.py 26/26→40/40；evidence-collect-2026-12-26.log | 已实测（生产端点） |
| 17.2 | 默认同意可关关零上报 | 菜单14默认同意可关，关停记录停上报清队列，失败本地队列flush | evidence-collect-2026-12-26.log；evidence-tool-remote-2026-12-26.log | PARTIAL（普通人同意理解未验；真实外部用户数据尚无，库内2行作者设备） |
| 17.3 | 收集限速防伪造IP | 每客户端30/600s全局600/600s，X-Real-IP只信可信代理，IP不存库，stats仅物主 | shell/gateway/test_collect.py；evidence-codex-fix-2026-12-26.log | 已实测 |
| 17.4 | 兼容报告opt-in | 自检报告默认不上传显式opt-in才发，不带主机名用户名IP token内容 | spec-final §9；evidence-collect-2026-12-26.log | PARTIAL（普通人理解未验） |

## 18 其他（12项）

| # | 能力 | ①设计口径 | ②证据 | ③状态 |
|---|---|---|---|---|
| 18.1 | 统一工具双语菜单 | 工具不在基底中英L切换编号菜单，沙盒试用/部署/状态/权限/接口/身份/节点网/标签/能力/卸载/共享/收集 | shell/tool/test_spec_final.py 39/39；evidence-tool-bilingual-2026-12-26.log；evidence-tool-2026-12-26.log | PARTIAL（普通人试用未验） |
| 18.2 | 沙盒试用转原生 | 试用隔离看做什么发什么占多少，满意转原生常驻不满意删干净，IPIN本体非沙盒运行 | evidence-tool-2026-12-26.log；evidence-wasm-2026-12-26.log | PARTIAL（Windows沙盒未提供；真浏览器渲染未验） |
| 18.3 | 一键部署真生效 | 检测装适配版上报唯一标记搜索查到，真上报真建库真查到才算成 | shell/tool/test_install.py；shell/tool/test_remote.py；evidence-tool-remote-2026-12-26.log；evidence-tool-false-success-2026-12-26.log | PARTIAL（电脑/平板/服务器；普通人未验） |
| 18.4 | 多平台shell | Linux/Windows/Android APK/macOS/WASM同一核心薄shell原生常驻，iOS间歇不承诺常驻 | evidence-android-2026-12-26.log；evidence-win-tool-exe-2026-12-26.log；evidence-wasm-2026-12-26.log | PARTIAL（mac/iOS真机ESP32未验；Windows新二进制真机未验；三星冻结未解） |
| 18.5 | 长时存活 | 魅族8h958心跳，24h起跑，三星锁屏Freecess冻结 | evidence-survival-8h-result-2026-12-26.log；evidence-survival-24h-start-2026-12-26.log；evidence-samsung-neversleep-2026-12-26.log | PARTIAL（24h未跑满；三星未过） |
| 18.6 | 桥CoAP/MQTT/BLE分片 | CoAP/MQTT桥BLE分片模拟接传感器设备经节点中继 | shell/bridges/test_bridges.py；evidence-bridges-2026-12-26.log | PARTIAL（本地；真传感器未接） |
| 18.7 | OTA差分更新签名 | 差分更新签名校验部署守护专门卸载 | evidence-deploy-opt-2026-12-26.log；evidence-upgrade-prod-2026-12-26.log | PARTIAL（本地+Windows历史；全平台OTA未验） |
| 18.8 | 规模分片目录 | 单片256目录/4096条目多片扩，256片65536目录/1048576条目日志汇总 | evidence-scale128-2026-12-26.log；evidence-real-scale-2026-12-26.log；evidence-100k-2026-12-26.log | PARTIAL（目录节点≠活节点，日志汇总无联邦/WAN/真机） |
| 18.9 | 上限可配不写死规模 | 规模类env/编译期可配0无上限，安全类保留写死 | notes/limits-policy-2026-12-26.md | PARTIAL（未部署生产；DB套件沙箱未实跑） |
| 18.10 | 第三方独立实现 | 按线格式附录纯Python最小实现与原生HQ互通27/27 | shell/thirdparty/test_thirdparty.py；evidence-fs-thirdparty-2026-12-26.log | PARTIAL（本项目独立实现；真外部第三方未验） |
| 18.11 | 生态/样板 | 生态件与样板节点演示接入 | shell/ecosystem/test_ecosystem.py 15/15；shell/sample/test_sample.py 25/25；evidence-ecosystem-2026-12-26.log；evidence-sample-2026-12-26.log | PARTIAL（隔离） |
| 18.12 | 静默运行物主可见 | 日常无窗口低占用日志本地，物主工具可见状态可停可卸，安卓前台通知最小化 | evidence-android-2026-12-26.log；spec-final §1.4 | PARTIAL（各厂商通知未全测） |

## 汇总（PARTIAL）

- 清单总条数：**109** 项，18 组。
- 已实测：26 项；PARTIAL：81 项；未验证：2 项。
- 未验证项列表：
  - 【未验证】2.6 物主验证四选一：生物/推送/Windows Hello/Touch ID 未接线实测（仅开关签名路径隔离测）。
  - 【未验证】12.5 红外/LoRa/电磁波：红外只发送、接收未验；LoRa 无真机。
- PARTIAL 关键未验证面（没实测不写PASS）：普通人一键安装/批准/同意/种子保存理解度全未验；魅族24h未跑满、三星锁屏冻结未解；mac/iOS真机、ESP32真板、BLE魅族外设腿未验；公网UDP打洞/对称NAT直连不通（中继兜底）、WAN联邦规模/多高层一致性未验；真实硬件执行器未验（light.sim模拟，M3板载LED不算外部执行器）；外部安全审计/Ed25519常数时间/标签加密未做；生产FS实际轮换、gateway owner seed轮换未验；多身份全局洪泛未解；100k新版网关/中层未复测、目录新鲜度未测；真外部第三方独立实现、真Claude/Cursor宿主未验；真实外部用户收集数据尚无（库内2行作者设备）；活节点更大规模（>1,024）/长时挂住未验，目录节点数不得冒充活节点。
- 做不到不得宣称：单HQ 1万节点/10万条目、封闭设备固件级、应用级对抗平台强制清除、对称NAT直连、签名证明内容真假、世界知识库已完成。
