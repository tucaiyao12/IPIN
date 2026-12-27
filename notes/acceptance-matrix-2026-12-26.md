# IPIN 验收矩阵防遗漏（2026-12-26）

状态口径：**PARTIAL**。✅=有实测证据（注明出处）；⚠️=未验证；⛔=做不到/设计边界（不得宣称）。
来源：`notes/spec-final-2026-12-26.md` §1–§21 每条主张拆项；证据 `ACCEPTANCE.md` + `shell/evidence-*.log`。
本矩阵当日现跑复核（2026-12-26 16:0x CST，隔离本地，未碰生产）：
core/proto/keys/classify/aead 全过、attack 64/64、cap 61/61、join 63/63、fs 46/46；
gateway 50/50、capability FAILURES none、collect 26/26、public 双库 26/26、midlayer 35/35、midlayer_frame 30/30、mesh FAILURES=0、tool install FAILURES 0、tool spec_final 39/39、ecosystem 15/15、sample 25/25、thirdparty 27/27（首跑 25/27：REGISTER 回复格式已变、type32 已知类型回 signed err 而非忽略；测试已对齐现行契约后 27/27，规格 §18/§19 已同步现行 HQ 行为，见 O-1 已修）。

## A 协议/核心（§1.1 §18 §19）
|#|主张|状态|证据/缺口|
|---|---|---|---|
|A1|ID=ipin1+52 base32 共57，换网不变，签名防冒充|✅|test_core 当日过；evidence-core-audit|
|A2|帧格式冻结只增不改，至 type33|✅|test_proto 当日过；FREEZE 1.7–1.9。§19 已同步 REGISTER 回 `ok registered nodes=N/256 entries=M/4096`（O-1 已修）|
|A3|未知 type 验签后忽略不断连|✅|合法载荷未知 type 忽略无回复、畸形载荷回 signed `err malformed payload`、已知 type32 回 ok/err session_key；规格 §18/§19/FREEZE/论文已同步（O-1 已修），thirdparty 27/27|
|A4|三层密钥+种子恢复同ID|✅|test_keys 当日过；抹除/恢复 evidence-spec-final-tool|
|A5|type25 AEAD+防重放持久化（重启拒）|✅隔离|test_aead 当日过；evidence-store-enc-replay 34/34。⚠️guard 环256上限，环绕后旧帧可重放|
|A6|type32/33 前向保密轮换旧密文解不开|✅隔离|test_fs 46/46 当日过；外壳接线 evidence-overflow-fix。⚠️生产 FS 实际轮换未单独实测|
|A7|本地分类6类/关键词，基底不变大很多|✅|test_classify 当日过；+1,833B 历史测|
|A8|强节点检索AI ranker可插|✅部分|TF-IDF/ONNX 10查询历史测；⚠️HTTP embedding 未测、真实规模排名质量未测|
|A9|设备能力只声明存在性，未知报?不报无|✅部分|evidence-caps；⚠️各平台传感器全覆盖未测|
|A10|第三方按规格独立实现互通|✅本项目独立实现|thirdparty 27/27 当日过。⚠️真外部第三方未验；纯Python Ed25519非常数时间|
|A11|外部安全审计/Ed25519逐行/常数时间|⚠️未做|不可自修，开源后社区/专业审计|
|A12|多身份全局洪泛/验签CPU限速|⚠️未解|§21 明写；单发送者限速已测 attack 64/64|

## B 权限/定级（§1.3 §5 §6 §12）
|#|主张|状态|证据/缺口|
|---|---|---|---|
|B1|三级默认二级只读，payload不能自报等级|✅|gateway 50/50 当日过|
|B2|每能力/代码单独定级，只能升不低于floor|✅|test_cap 61/61 当日过|
|B3|参数白名单（files只文件名/light四值/code无穿越）|✅|cap 61/61+gateway capability 当日过|
|B4|三级双闸：物主确认+HQ/节点双白名单|✅隔离+真机历史|evidence-ai-call、capability-levels。⚠️真实硬件执行器未验（light.sim模拟）|
|B5|开关签名+防重放+记录，伪造拒|✅隔离|evidence-spec-final-code。⚠️物主查询记录面普通人理解未验|
|B6|日常二级不反复验证，危险一次确认|✅隔离|同上。⚠️生物/推送/Windows Hello/Touch ID 未接线未实测（§12.3）|
|B7|部署三层探深如实标，封闭设备不吹固件|✅部分|deploy 16项历史测。⛔封闭设备固件级做不到（厂商签名）|
|B8|抗删除唯物主工具抹除，普通卸载不生效|⚠️部分|守护恢复+工具抹除隔离测；⚠️各平台普通卸载拦截/半抹恢复未实测；⛔防不住root/平台强制清除，如实标|
|B9|忘密码有种子恢复，无种子无后门抹除重装|✅隔离|evidence-spec-final-tool。⚠️安装提醒普通人是否真保存未验|
|B10|静默原生常驻，物主可见可停可卸|✅部分|真机节点历史测。⚠️安卓通知最小化各厂商未全测|

## C 共享池/双库（§3 §7 §21）
|#|主张|状态|证据/缺口|
|---|---|---|---|
|C1|默认全私人，池默认关，生产池关|✅|evidence-prod-upgrade/codex-fix：enabled=false 无public.db|
|C2|公用库物理独立只读，永不打开私人库，同文件/符号链接fail-closed|✅|test_public 26/26 当日过|
|C3|单向复制快照，撤回删副本即时生效|✅|26/26+ecosystem public-pool 9/9 当日过|
|C4|数据三级不共享，执行/删改/改权限永不进池|✅|cap 61/61；篡改池库亦拒（历史测）|
|C5|共享三级默认关逐项开+白名单/限速/时间窗/撤销|✅隔离|evidence-capability-levels；§21 enable_level3 默认关。⚠️生产池未开启实测（按设计关）|
|C6|池内只读免逐次验证，AI免密|✅隔离|同上。⚠️真实外部AI客户端未验|
|C7|共享代码只读，不可信沙盒执行，物主代码原生|✅隔离|evidence-spec-final-code 原生 hi-*。⚠️Windows沙盒未提供|
|C8|无积分无结算，调用留记录|✅设计+隔离|⚠️撤销记录物主查询面未完整实测|

## D 分层批准（§16 §21）
|#|主张|状态|证据/缺口|
|---|---|---|---|
|D1|节点→中层/中层→高层须批准|✅|test_join 63/63 当日过；join_approval 35/35（§21）|
|D2|节点直连高层标index=none不冒充索引|✅隔离|evidence-join-approval|
|D3|未批准仅一级，二级私人不可读，confirm=2不豁免|✅生产|evidence-codex-fix 生产陌生同拒|
|D4|批准签名+确认+防重放，撤销即时|✅|join 63/63+31/31历史|
|D5|祖父迁移18/18，预批准ID|✅生产|evidence-prod-upgrade approved=18 pending=0。⚠️预批准普通人理解未验|
|D6|mid→high多实例一致性|✅隔离部分|3 中层分片注册同一高层联邦 29/29（evidence-federation）；⚠️多高层实例间一致性/WAN 未验|
|D8|高层联邦聚合服务端（注册/跨片查询聚合/取原文/权限陌生拒/撤销/杀片部分结果/重启恢复）+Bloom选片|✅隔离+代码已部署生产|test_federation_e2e 29/29，3片/12节点/121条，query p50 29.1ms fetch p50 26.0ms；Bloom test_federation_bloom 25/25，16片唯一主题平均问1.06片 p50 19.3ms vs 全扇出16片 p50 148.1ms，命中集一致，假阳性只多问不漏查、摘要过期回退纳入、零命中重试；2026-12-26 代码部署 /opt/ipin/highlayer+midlayer，生产Python临时身份冒烟启动 bloom=true，未作生产服务；⚠️WAN/NAT、40片规模、能力调用联邦未验|
|D7|APK待批准提示真机触发|⚠️未验证|代码在，两机已批准未触发|

## E 数据库/中层（§2 §20）
|#|主张|状态|证据/缺口|
|---|---|---|---|
|E1|数据留设备，中层只标签不过原文，取原文验哈希|✅|midlayer 35/35+frame 30/30 当日过；body泄漏0历史测|
|E2|中层三级：1级拒查/2级不见3级/3级才同步|✅|midlayer 历史35/35|
|E3|数字token不做标签|✅|泄漏修复历史测。⚠️标签加密未做，主题词靠权限gate|
|E4|HQ私人库store.enc加密落盘，错钥拒启动|✅生产已迁|evidence-prod-overflow-fs。⚠️gateway持owner seed解库，泄漏=已批准节点，store-seed(物主)轮换未验；网关身份种子轮换修复已部署生产（见证据 evidence-bloomrot-prod-deploy-2026-12-26.log），生产网关种子本身未轮换|
|E5|溢出明确STORE_FULL，seen只记成功，超限库拒启动不覆盖|✅隔离+生产部署|overflow 60/60；生产 evidence-prod-overflow-fs|
|E6|单HQ 256目录节点/4096条目，多中层分片扩容|⛔单HQ大目录做不到|设计边界；节点数均为目录节点（注册/上报身份，非同时在线），活节点实测最大1,024（128片共同调用0.82–0.86秒全回、约1,200次/秒）；本地8片真实进程2,048目录节点/32,768条目68/68；GitHub Actions scale-matrix #2成功8/8分片、aggregate成功30s（2026-12-26，私有仓，日志级汇总无联邦）；3片联邦已隔离实测（D8）；GitHub Actions scale-matrix #4成功256/256分片、65,536目录节点/1,048,576条目、6m6s（2026-12-26，私有仓，日志级汇总无联邦/WAN/真机，PARTIAL）；本地64片16,384目录节点515/516另见证据|
|E7|网关/中层10万条目查询性能|⚠️部分|1万/2万合成测（836ms建索引/中层-72%）；100k新版未复测|
|E8|去重/删除/重启恢复/并发零丢失|✅|gateway2 历史50写0丢；当日 gateway 50/50。DELETE后同内容重报被seen去重为明写设计语义（防复活，改 title/text 重发，O-4 已修）|
|E9|目录新鲜度/过期标签率规模下|⚠️未测|论文§6明写|

## F 连接（§1.2 §4）
|#|主张|状态|证据/缺口|
|---|---|---|---|
|F1|心跳30s状态上报，断线自恢复|✅真机|8h 958心跳最大间隔41s。⚠️24h未跑满（2026-12-27到期）|
|F2|离线outbox补发去重不丢|✅平板真机|evidence-outbox-device 4条补发。⚠️魅族/三星outbox未单独验|
|F3|局域网发现/UDP喊麦双向|✅真机|evidence-mesh/udp。⚠️动态路由选择未验|
|F4|节点网多跳密文转发，中继不见明文|✅本地+真广播|mesh 当日 FAILURES=0；4跳历史测。⚠️NAT mesh未验|
|F5|BLE广播发现+ GATT承载|⚠️部分腿|三星→平板/电脑→平板通；魅族作外设腿未验|
|F6|红外迷你宣告发送|✅发送|24B 38kHz多次。⚠️接收未验（手机无接收）|
|F7|公网443 HTTPS/WS+令牌门|✅生产|health200/无令牌401/WS101 多批证据|
|F8|UDP汇合+打洞直连|⚠️部分|汇合通；⛔对称NAT直连不通，中继兜底（已实测失效模式）|
|F9|LoRa真射频/手机信号直连/WiFi Direct|⚠️未验证|只有桥/模拟；LoRa无真机|
|F10|备用HQ接管|✅历史测|快照同步+自动发现。⚠️生产双HQ长时未验|
|F11|三星锁屏存活|⛔当前固件未过|Freecess冻结复现，永不休眠名单无入口；已知限制|
|F12|ESP32/iOS/mac真机|⚠️未验证|mac runner+iOS模拟器通（private CI）；ESP32未到货，iOS真机无|
|F13|中继积分结算|⛔无积分设计|只留转发记录，无积分/结算/收益承诺，口径已统一（O-6 已修）|

## G 工具/入口/收集（§1.5 §8 §9 §15）
|#|主张|状态|证据/缺口|
|---|---|---|---|
|G1|工具双语编号菜单，基底英文|✅|tool spec_final 39/39 当日过。⚠️普通人理解未验|
|G2|一键检测装适配版，真上报真建库真查到|✅电脑/平板/服务器|tool install 当日 FAILURES 0。⚠️mac/arm/riscv payload真执行未验|
|G3|跨设备推送安装验证|✅平板/服务器|evidence-tool-remote。⚠️ESP32推送未验|
|G4|一接口三形态同数据同权限|✅|gateway 50/50+真MCP SDK历史。⚠️真实Claude/Cursor宿主未验|
|G5|沙盒试用隔离，转正式原生/删干净|✅隔离|NET-BLOCKED历史测。⚠️Windows沙盒未提供，文件隔离best-effort|
|G6|收集只收部署结果白名单，默认同意可关，关零上报|✅生产端点|collect 26/26 当日过+公网实测。⚠️普通人同意文案理解未验；真实用户数据尚无（真实行2条存活）|
|G7|收集不提论文/不收内容账号位置|✅|多余字段400，26/26含X-Real-IP伪造拒|
|G8|标识IPIN by Tu Caiyao Ciallo~(∠・ω< )|✅|core首行/版本/工具。⚠️开源包staging复扫待发布日重做|
|G9|APK菜单同步定版（批准/收集）|✅v0.2.9平板三星|⚠️魅族未装（护24h）；APK待批准真机触发未验|
|G10|Windows新二进制真机运行|⚠️未验证|交叉编译+历史真机；/dev/urandom残留两处未修（evidence-prod-overflow-fs）|

## H 论文数字（paper 中英）
|#|主张|状态|证据/缺口|
|---|---|---|---|
|H1|中英数字一致（抽查比值集）|✅当日抽查|两稿 \d+/\d+ 集合一致（58/58、54/54为历史批次数字，61/61、64/64为新批次，均在稿内分批标注）|
|H2|体积数字|🟡批次E重测|2026-12-26 晚 stat/sha256 Batch E：tool 1,605,447B bc707e51…406d、Linux 187,288B、Windows 244,736B、APK 188,929B；已同步论文中英/promo/quickstart/README，历史批次标注保留；发布日再重打须再测，E盘同步待核|
|H3|生产状态描述|✅已清理|论文中英摘要/§5.4/§5.5/结论与规格§18/§20、promo 已改生产已迁已部署，只留真未验证（O-2 已修）|
|H4|8h存活958/41s、延迟9.85/6.47ms|✅历史实测|带日期语境。⚠️24h数据待补，普通人数据待补|
|H5|未验证清单诚实标注|✅|§5.5长清单。已与最新生产状态对齐（O-2 已修）|
|H6|AI协作披露/作者Tu Caiyao独立研究者|✅|稿内明写。⚠️Zenodo/ORCID未注册（等验证后涂涂账号）|

## 遗漏/不一致清单（本矩阵新发现或确认）
- **O-1（已修 2026-12-26）** 规格线格式措辞过期**：§19 REGISTER回复格式、未知type「无回复」、§18 type32「验签后忽略」与现行HQ行为（回signed err）不一致。第三方按旧措辞实现会误判。开源前必须同步规格+FREZE+论文。
- **O-2（已修 2026-12-26）** 论文/规格生产状态过期句**：store.enc生产已迁、溢出/FS/Codex六项已部署、APK已重打v0.2.9，但论文§5.4/5.5与规格§11/§18/§20仍有「未部署生产/生产未迁移/APK未重打」旧句。投稿/开源前逐句清理，只留真未验证。
- **O-3（已修 2026-12-26）** 体积数字过期**：论文与promo数字为旧批次快照，最终构建体积须重测（H2）。
- **O-4（已修 2026-12-26）** DELETE后同内容重报去重**：已知未修，规格未明写此语义，须修或明写为设计。
- **O-5（已修 2026-12-26）** gateway持owner seed**：生产已部署的真实代价，规格§20已注，论文/FAQ须同口径，种子轮换未验。
- **O-6（已修 2026-12-26）** 中继积分 vs 无积分**：§4与§3/§7并存口径，结算未做，宣发不得提收益。
- **O-7（已修 2026-12-26）** collect真实行**：库内2条真实survival行，统计口径发布日须注明非外部用户数据。

## 开源前门槛清单（未过不得发，或发时必须如实标）
必须过（硬门槛）：
1. ⏳ 涂涂普通人验证（工具菜单2一键装全程，卡点修完）——PARTIAL 进行中（2026-12-27 00:52 涂涂亲自菜单2部署新节点 tutu，join 已物主批准；00:59 重跑生成新 marker，01:06–01:09 复查本地身份/静默进程/状态心跳在跑，但 app 无 store 数据库文件、outbox 积压3条，HQ 无 tutu register/report、entries 62未增、新旧 marker 与 tutu 查询 hits=0。截图 uploaded=1/queued_local=0 只是遥测上传，不是节点上报入库。待修上报未达 HQ 后重跑复查三项。证据 shell/evidence-ordinary-validation-2026-12-27.log）
2. ⏳ 魅族24h跑满核结果（2026-12-27 11:03:46到期）——进行中
3. ✅ O-1–O-7 文档数字同步清理+staging秘密复扫（见本矩阵修复记录）；tool/APK 已按新源码重打，发布日附最终 SHA256
4. ⏳ 论文补24h+普通人数据，涂涂审中文稿，Zenodo DOI（涂涂账号）填README/PAPER
可带未验证标注开源（README/论文明写PARTIAL）：
ESP32/iOS/mac真机、LoRa、魅族BLE腿、对称NAT直连（中继兜底）、三星冻结、生物/推送确认、真实Claude/Cursor、外部审计、真实用户数据、8片以上多分片规模（Actions 8/8已测）、100k复测。
做不到不得宣称：
单HQ 1万节点/10万条目、封闭设备固件级、应用级对抗平台强制清除、对称NAT直连、签名证明内容真假、世界知识库已完成（愿景非现状）。

## O-1–O-7 修复记录（2026-12-26）
- O-1：规格 §18/§19、FREEZE 1.2/1.9/§2/§4、论文中英同步现行 HQ：REGISTER 带 nodes/entries 计数；合法未知 type 忽略无回复、畸形载荷 signed err malformed、已知 type32 回 ok/err session_key。
- O-2：论文中英摘要/§3/§5.4/§5.5/结论、规格 §18/§20、promo measured-numbers 清理「未部署/未迁移/APK未重打」旧句，改已部署已迁移 v0.2.9，只留生产轮换/种子轮换等真未验证。
- O-3：最终构建 stat/sha256 重测，论文批次 D 与 promo 数字表/FAQ 同步；旧批次保留但标历史。
- O-4：DELETE 后同内容重报去重明写为设计语义（规格 §19、FREEZE、论文中英、promo），seen 满上限明写。
- O-5：gateway 持 owner seed 口径进 FAQ 与论文/规格 §22，泄漏后果与轮换未验明写。
- O-6：中继/共享统一无积分无结算无收益承诺（规格 §4/§10/§11/§22、FAQ、论文、promo）。
- O-7：collect 2 条真实 author-device survival 行注明非外部用户数据（规格 §22、论文、FAQ、promo）。
- staging：docs/SPEC、docs/FAQ、docs/MEASURED-NUMBERS、core/FREEZE 同步后秘密复扫（结果见交付汇报）。

## 防遗漏补层（2026-12-26 属性模糊+独立审查分工）
### 属性/模糊测试（瑶瑶查功能）
- 新增 core/test_property_fuzz.c，确定性种子，ASan+UBSan，**100,000轮，allows=23,146，违规 I1-I5 全0，rc=0**。证据 shell/evidence-property-fuzz-2026-12-26.log。
- I1 未批准永不读二级私人数据（垃圾布尔2/-1/3/100 fail closed，join永不授三级）；I2 三级永不无确认（mode1+allowlist+l3开关，或共享预授权）；I3 共享池永不删改/执行/改权限（code.run/code.write/data.*/perm*/entry.* 永不eligible/pool-allow/pool-on）；I4 撤销下一次调用立即拒、撤销后重放旧批准拒；I5 随机帧12,500永不验过、篡改/截断帧全拒。
- 同旗回归：test_cap 61/61、test_join 63/63、test_attack 64/64。
- 边界PARTIAL：只测core判定函数；shell组合门（join AND cap）接线、网关/中层路径、真机不在此fuzz覆盖内。单确定性种子。
### 独立审查分工汇总去重
- 小弟查文档数字：发现11类不一致（摘要体积、核心行数、工具包体积/E盘状态、8h心跳958 vs 1127、生产/APK状态自相矛盾、store.enc口径、物主代码原生状态、测试计数新旧两套、生产18/56 vs 19/60、10k/100k表述、promo独立实现过强）。其中O-1–O-7已由矩阵修复批同步（见上修复记录），剩余须发布日按最终构建复核体积/计数，promo心跳行与独立实现限定语发布前再核。
- Codex查代码（medium，66,839 tokens成功轮，保密只读，未改文件）：2高危core实证+2高危推测（依赖调用方）+2中+1中推测+1低。核心：core判定只收裸布尔（approved/shared_pool/owner_signed/l3_enabled），真实性靠调用方；mode2共享只要求caller>=1不比req（L1读共享L2是否为规格本意须确认，共享池本就开放只读则降为设计确认）；gate过期边界now==expires放行、重放环128后可重用且无持久化接口；code.write空格后内容core不约束靠调用方解析；ipin_sign不查pub/priv/id一致。
- 去重结论：三方无重复新高危；最大未验证面一致指向**shell调用方传参链**（验签/授权/确认来源/replay登记持久化/池状态时效五布尔来源），下一轮审shell；文档数字发布日复核。整体PARTIAL。

## Shell 传参链审查修复（2026-12-26 16:20 CST）
- 五布尔来源逐路核表见 notes/shell-boolean-chain-audit-2026-12-26.md；修复 ipin_sign 一致性、code.write 内容约束、网关池过期边界、switch 先落日志、l3_off/pool_off 撤销 env 引导；规格 §7 明写 mode2 一级读池内二级为公开池本意。
- 隔离 cap 89/89 join 67/67 attack 73/73、网关 capability/双库41/41/join_approval37/37；生产 HQ+网关已部署备份可回滚，池关、页书200。证据 shell/evidence-shellchain-2026-12-26.log。PARTIAL。

- 2026-12-26 17:05 fullcheck merge prod deploy PARTIAL: HQ 248560B linux 182360B pyz 1513654B apk 188929B collect40/40 dual42/42 tool39/39 approved19 pool-off 443/collect/yeshu OK backup /opt/ipin/backup-20261226-170519-pre-fullcheck-merge

## 2026-12-27 数据归档更新（PARTIAL）
|项|最新实测|证据/边界|
|---|---|---|
|1000活逐节点v2|查询/status/重放拒/权限拒/owner开闭/陌生人拒/fetch全部1000/1000；独有查询p50 19.0ms，共同查询255ms|`shell/evidence-pernode1000-v2-2026-12-27.log`；65,536目录节点不计活；loopback模拟灯|
|能力使用|盘点1000/1000；124灯IPIN点阵匹配1000/1000；8组波浪全成功；全关|`shell/evidence-actions1000-2026-12-27.log`；PNG在电脑ipin-commoncall128|
|status caps|status带通用caps JSON；只用status读图案/全关均1000/1000|`shell/evidence-status-caps1000-2026-12-27.log`|
|全能力清单|109项/18组，已实测26/PARTIAL81/未验证2|`notes/fullcap-checklist-2026-12-26.md`；不写项目PASS|
|共享池双库/加入批准|电脑隔离复跑41/42、38/38|`shell/evidence-isolation-computer-2026-12-26.log`；0600为Windows平台FAIL；非1000活网内直测|
|FIT法国真M3|两台M3 RESULT ALL PASS、板载LED亮；串口桥进生产HQ，2条上报入库，另一方hits=2，status真机执行，无proof三级拒|`shell/evidence-fit-m3-2026-12-26.log`；802.15.4、生产路径owner-proof三级未验|
|十万口径|十万级宣称已删；114,688等只作目录节点历史记录，禁止称活规模|`shell/evidence-100k-2026-12-26.log`头部WITHDRAWN CLAIM|
|普通人验证|涂涂亲自部署tutu并于00:59重跑菜单2，本地身份/静默进程/心跳在跑、join已批准；outbox积压3条、HQ无register/report、entries62未增、新旧marker/tutu hits=0|三项未全过，待修上报未达HQ后重跑复查；`shell/evidence-ordinary-validation-2026-12-27.log`；种子/确认码标注不清为发现项|
|仍缺|魅族24h（2026-12-27 11:03:46到期）、公网集成、长时挂住、外部审计/真实用户|整体PARTIAL|

## 2026-12-27 宿主适配审计（PARTIAL）
|项|现状|证据/边界|
|---|---|---|
|规范|标准 v0.2 §21、定版规格 §23 新增宿主适配章：协议定逻辑空间/种子/权限，Grid 为参考访问调用系统，各 OS 外壳负责路径/密钥库/TPM/ACL；私人密文、种子不落明文目标态、共享池独立、接口访问、宿主管理员边界、T0–T3 信任等级|`notes/host-adaptation-audit-2026-12-27.md`|
|Windows|种子明文文件、生成版 chmod 空操作无 ACL、无 DPAPI/TPM（T0）；store.enc 密文、public.db 独立|代码实查 gen_win.py/ipin_win.c；最大缺口|
|Linux/Android/mini|Linux 种子明文 0600（T1）；Android 沙盒明文未用 Keystore（T1）；mini 回调移植、ESP32 示例 NVS 明文（T0–T1）|代码实查；macOS 未接 Keychain 真机未验|
|适配包|Win/Android/Linux/MCU 参考外壳在跑或已构建；MCP/HTTP 网关测过；MQTT/CoAP/BLE 桥 PARTIAL（无 TLS/DTLS、桥背书边界）|缺口清单见审计文件 §四；真 Claude/Cursor、真外部第三方未验|
|最省顺序|Windows ACL→DPAPI→Android Keystore→Linux Secret Service→mini 等级声明→信任等级进注册|未做完不宣称种子进密钥库；整体 PARTIAL|
