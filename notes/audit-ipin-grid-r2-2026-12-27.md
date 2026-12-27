# IPIN Grid R2 标准审计检查（2026-12-27）

IPIN by Tu Caiyao Ciallo~(∠・ω<)

结论：**PARTIAL，未通过 R2。** R1 高 16 项中 13 项修复大体属实、3 项系统适配延期标注正确；但新对抗探针实测出 3 条高严重度绕过（升三级不撤公开行、假 mid 取原文/调二级、三级 proof 跨节点错绑），须先修。只读审计，未改代码、未部署、未推 GitHub、未动挂网 1000 活/魅族/三星/真种子。证据：shell/evidence-audit-ipin-grid-r2-2026-12-27.log。

## 标准与清单

同 R1：定版规格 §23-25、标准 v0.2 §21-23、密码备份设计、宿主审计、IPIN 索引、OWASP ASVS V2/V3/V4/V5/V7、OWASP 密码存储、普通人可用性（默认零密码、只记短地址+密码、公开一键）。规模口径：涂涂未设全网限制，安全上限保留，规模须可配置/per-shard。

分三片复核：A grid+tool、B gateway+collect、C midlayer+规模/文档/延期。B 片新探针写入被中断，其新问题标疑似；A 片探针后段未跑完，相关项标疑似；C 片探针实测完成。

## 测试复跑（隔离）

grid 101/101、tool audit 27/27、false-success 6/6、spec-final 64/64、gateway audit 45/45、public 43/43、collect 40/40、gateway 52/52、capability 64/64（首跑固定端口启动竞态失败、复跑全过，测试脆弱性）、midlayer audit 38/38、frame 30/30、fetch_stale 10/10、midlayer_enc 36/36。

## 高 16 项逐项复核

| # | 项 | R2 判定 |
|---|---|---|
| 1 | 三级公开匿名操控 | gateway 硬拒属实；tool 有新绕过 G1（升三级不撤公开行） |
| 2 | 签名开关自签冒充 | 已修属实（绑物主 id）；附日志伪造/刷 seq 中问题 |
| 3 | 菜单10绕过确认/假抹除 | 已修属实；种子损坏时抹除崩溃（中） |
| 4 | 菜单16先到绑定 | 已修属实；外来 envelope 状态假成功（中） |
| 5 | 远程恢复假成功 | 已改口属实，remote_recovery_connected=false；备份口径残余 |
| 6 | public.db 篡改借 owner proof | 能力面已修属实；副本内容未签名残余；caps.key 同目录疑似中 |
| 7 | Midlayer 自报等级/confirm | 已修属实；但节点侧假 mid/proof 错绑新高 G2/G3 |
| 8 | Android debuggable/Keystore | 延期未验证，标注正确（Manifest:18 仍 true，Keystore 零命中） |
| 9 | Windows 活种子 DPAPI 迁移 | 延期未验证，标注正确（protect_seed_file 不可达，活种子 T0） |
| 10 | guardian 身份比对 | 已修属实（运行中换/损坏/删种子恢复同一身份）；停机换种子固有限制 |
| 11 | 宽松目录/tmp 符号链接 | C 侧已修属实；grid 侧子目录链接疑似中 |
| 12 | APK 卸载码同屏 | 延期未验证，标注正确（MainActivity:654-664 同屏显示） |
| 13 | Midlayer 二级读三级标签 | 已修属实；残余见中问题（revoke 后标签可查、一级写标签） |
| 14 | Gateway legacy token 跨节点 | 已修属实；HQ native 路径绑定口径疑似中低 |
| 15 | NativeHQ 钉回复身份 | 已修属实；未配 hq-id TOFU 残余；HQ 代签 CAP_RESULT 疑似中 |
| 16 | 撤回不即时 | 请求级已修属实；mid 在途副作用不止、revoke 后标签仍可查（中） |

## 新问题（按严重程度）

### 高（实测）

- **G1 升三级不撤公开行**（tool ipin_tool.py:721-747、1896-1900）：status 以二级标公开后物主升三级，public.db 旧行仍 live、pool 仍开。违反 §25.3、ASVS V4。修复：升三级同步撤公开行，load_public 按当前定级复检。
- **G2 MidClient 不钉 mid 身份，假 mid 取原文+调二级**（midlayer:3739-3810、3876-3967）：陌生假服务器发 FETCH_REQUEST 节点直接回原文，status 直接执行，无 sender 授权检查。违反认签名不认自称、§25 等级隔离。修复：钉预期 mid id，fetch/cap 验 sender。
- **G3 三级 proof 跨节点错绑执行**（midlayer:3876-3930）：给节点 A 签的 light.sim proof 转发 B，B 执行。_serve_cap 不校验 target=本机 id。违反 ASVS V4。修复：target 必须等于 self.identity.id。

### 中高/中（实测为主，疑似标注）

- owner proof 重放驱逐：节点重放窗内存 128、mid 无登记、有效期 600 秒，驱逐/重启后可重放（midlayer:3714、3892-3896）。
- join pending 无过期：512 个廉价身份填满 4096 上限永久堵 legit 加入（midlayer:2885、3169-3213）。
- 在途 cap revoke 只压结果不止副作用；revoke 后二级仍可查该节点标签（midlayer:2981-3008）。
- 一级批准者可写标签/声明能力；floor=1 的 code.list 一级调用反被拒，等级语义不一致（midlayer:3284、3499、3595）。
- 普通人默认 fail-open/死路：node CLI --min-level/--default-level 默认 2 与 make_label_packet 默认 3 不一致，分享目录默认二级可 fetch 原文；serve 默认 owners 空且无批准入口，默认组合卡 pending（midlayer:4157、4232、4128）。违反 §25 私人默认隔离/普通人可用。
- 标签 stale 假成功+owner 自报冒充：同签名改 keywords 返回 unchanged 旧词仍命中；packet owner/node_name 任意自报超长截断（midlayer:1645、2840-2841）。
- fake-ok 测试钩子可达真实路径：IPIN_DEBUG+IPIN_SYSTEM_CONFIRM=fake-ok 且 root 名含 test 即确认通过（tool:401-413，需环境注入）。
- 开关日志可伪造 denied/external 条目验签通过（tool:541-543）；denied 刷 seq 阻断合法签名指令（tool:438-450）。
- 种子损坏时菜单10抹除崩溃无恢复路径（tool:1015）。
- 非 Windows 零密码死锁：system_confirm 非 Windows 恒假、无 envelope 无路，Linux/macOS 菜单10/11/16 不可用（tool:414-418、2704-2727）。fail-closed 但违反 §25 普通人路径。
- 外来/过期 envelope 状态假成功：status 只看文件存在不验指纹，显示他人短地址且无菜单修复路（tool:2459、2477）。
- 改密码/密码确认无限速无日志（tool:2550-2568，实测连错仅 scrypt 耗时）。
- 10 天过期不自动真删：tool 无 expire() 调用，只在下次 put 时 prune，过期密文无限期留盘（grid:635-639）。restore 查过期属实。
- join_state 无完整性：文件写一行即获批准+二级；保存固定 tmp 无 fsync，revoke 可重启复活（midlayer:2934-2958）。
- 规模旋钮不协调：MAX_KEYWORDS 调大后自产包被自己拒；结果帧超 1MiB 断连无分块（midlayer:2682-2687、2763-2796）。
- 疑似中：caps.key 与 public.db 同目录，预埋/替换密钥可铸造签名行（gateway 约:1940-1985，需目录写）。
- 疑似中：HQ 签名 CAP_RESULT 被接受，HQ 可伪造节点结果（gateway 约:1838）。
- 疑似中：gateway HTTP/WS 无 socket 超时，慢速滴漏占线程（gateway make_handler 约:3495；collect 独立服务有 timeout=10）。
- 疑似中：grid 写入不查子目录符号链接，chunks/manifests 换链接疑似写删目标（grid:361-394、428-433）。
- 疑似中：KDF 弱信封下限 N=32768 可接受（默认 131072 合 OWASP），强度表仅 16 条（grid:62、182、197-224）。

### 中低/低（摘要）

collect 负 retention 删全表无校验（collect:132-142，疑似）；MCP 畸形输入崩进程（gateway 约:4017-4075，疑似）；switch_id 非 owner 预毒化（gateway 约:3145-3175，疑似）；在途撤回 gateway 面不复检（疑似）；备份口径易误读、status 只数 chunk 存在（tool:2570-2594，疑似）；RemoteLogin revoke 畸形 token 疑似崩溃、无过期清理（grid:1048-1053）；stats 一级泄三级节点总数；畸形 level claim 忽略 fail-open；join decision 不验 frm/to；断连不清 caps；fetch stale 仍 ok=true；连接无空闲超时、senders_seen 无界；collect 匿名投毒固有残余；wipe 跟随链接报成功；tmp 可预测名跟随链接；空 Bearer 降匿名；畸形签名 TypeError 崩溃（tool:511）。

## 规模口径

已落实：gateway MAX_NODES/MAX_ENTRIES/MAX_SEARCH_LIMIT/store.enc 上限 env 可调、0=不限、注释 per-shard 非全网限制；midlayer catalog/join/bloom 等 env 可调、注释 per-shard；grid keep_versions=10/10 天为 per-device 产品策略；帧长 1MiB 等安全上限保留。残余：C core 上限只能重编译调；gateway 注释明示抬 env 只抬 Python 预检易误读；规模旋钮与安全上限不协调（见上）；collect 负值口径不一致。未发现协议全网硬限制。

## 未覆盖

PAKE/HQ 短地址登记/异地 10 天找回未接通；Windows/Android/macOS 系统适配延期；普通人真人全程；外部渗透与加密审计；MCP SDK 真实客户端；B 片新探针与 A 片探针后段未动态完成（疑似项需补测）；长时稳定。

## 修复顺序建议

G1 升三级撤公开 → G2 钉 mid 身份 → G3 proof target 绑定 → proof 单次消费 → join pending TTL → revoke 下架标签/止副作用 → 一级写路径等级 → 默认 min_level=3 与批准入口 → fake-ok 钩子收紧 → envelope 指纹状态 → 非 Windows 确认路径 → 10 天真删触发点 → 疑似项补测后修。

## 修复状态（2026-12-27，PARTIAL）

三片并行修复完成，未部署、未推 GitHub、未动挂网 1000 活/魅族/三星/真种子。系统适配（Android/Windows/APK/非 Windows 确认）延期未验证。规模：涂涂未设全网限制，新增参数均为 env 可调 per-shard/per-process 安全参数。

### A片 tool+grid
- G1 高已修：升三级同步删 public.db 公开行，load_public 按当前定级复检，存量三级行删行禁用，降回不复活。
- fake-ok 钩子收紧（IPIN_DEBUG=1+fake-ok+IPIN_TEST_CONFIRM_ROOT 精确绑定+临时目录）；种子损坏菜单10恢复路径不崩；改密码/确认持久限速+签名日志；10天过期在 status/菜单启动/worker 触发 expire() 主+副本真删；外来/损坏 envelope 验指纹+reset-envelope 修复路；开关 denied 签名独立 audit_seq 不刷命令 seq；grid 子目录符号链接全查；KDF 下限 N=131072；RemoteLogin revoke 畸形不崩。
- 测试：grid 101/101、tool audit 27/27、false-success 6/6、spec-final 64/64、新增 test_r2_audit_a 43/43。
- 残余：只跑 gateway 直读 public.db 且 tool 不跑时存量三级行清理前仍在库；本地限速计数可被有磁盘写者删；旧弱信封须重置。

### B片 midlayer
- G2 高已修：MidClient 钉 expected_mid_id，fetch/cap 验 sender，未钉默认拒绝 serving，allow_unpinned_mid 显式 opt-in；回复验 sender。
- G3 高已修：proof target 必须属本机 served_ids，跨节点拒绝不执行不消费。
- proof 单次消费双登记满不驱逐、有效期330s、fsync 持久化重启不重放；join pending TTL 1h 可配；revoke 下架标签+断连清 caps；在途结果压制；一级等级语义一致；默认 min_level 全3私人隔离+serve 批准入口；stale 全签名比较；join_state 签名+fsync 原子；规模旋钮协调与 fetch 分块/query 裁剪标 truncated。
- 测试：新增 R2 对抗 66/66，audit 38/38、frame 30/30、fetch_stale 10/10、enc 36/36、midlayer 36/36，合计216全过。
- 残余/兼容：已执行 cap 副作用不可撤销；owner/node_name 自报标未验证；范围外 node 客户端须传 expected_mid_id；默认二级调用方须显式传2；旧未签名 join_state 须迁移；增量 resync 变慢（2000条约298ms）。

### C片 gateway+collect
- 9项疑似全部实测确认并已修：caps.key 属主/0600/预埋孤儿拒绝+IPIN_GW_CAPS_KEY 私有路径；HQ 签 CAP_RESULT ok 拒绝（error 仍接受）；HTTP/WS socket 超时 env 可调；collect 负 retention 构造校验拒绝；MCP 畸形回 JSON-RPC error 不崩；switch_id 只有成功执行才消费防预毒化；在途撤回复检抑制结果；畸形签名类型守卫；空/畸形 Bearer 401 不降匿名。
- 测试：新增 test_r2_gateway_collect 46/46、gateway audit 45/45、public 43/43、collect 40/0、capability 64、gateway 52/52、gateway2 15/15、index_enc 41/41；MCP SDK 缺失 SKIP 未验证。
- 残余：同 uid 目录写者同时替换 key+db 仍可铸造；HQ 可伪造 error；节点副作用不可撤销；Windows key 权限跳过（延期）。

### 仍未验证
PAKE/HQ 短地址登记/异地10天找回未接通；系统适配三项延期；普通人真人全程；外部渗透与加密审计；MCP SDK 真实客户端；集成/1000活未重跑（挂网未动）；长时稳定。整体 PARTIAL，不写 PASS。
