# IPIN Grid 系统层审计（2026-12-27）

IPIN by Tu Caiyao Ciallo~(∠・ω< )

结论：**PARTIAL，未通过审计。** 只读审计，未改代码、未部署、未动挂网/魅族/三星/真种子密码。证据：shell/evidence-audit-ipin-grid-2026-12-27.log。

## 审计标准与清单覆盖

| 标准 | 条目 | 检查方法 | 覆盖 |
|---|---|---|---|
| 定版规格 §23 | 宿主适配、T0-T3、种子不落明文、公开副本隔离、等级声明 | 读 deploy/linux/windows/apk/gateway 代码+隔离实测 | 已查 |
| 定版规格 §24/设计 | 密码可选参考、远程恢复、备份、强制卸载 | 读 grid/tool 代码 | 已查，PAKE/HQ登记未接通 |
| 定版规格 §25/25.7 | 核心四样、公开一键、默认零密码、只记短地址+密码、备份10天 | 读工具菜单/文案+测试 | 已查 |
| 标准 v0.2 §21-23 | 同上 | 文档对照 | 已查 |
| OWASP ASVS | V2认证 V3会话 V4访问控制 V5输入验证 V7错误/日志 | 代码检查+探针 | 已查，未做外部渗透 |
| OWASP 密码存储 | scrypt参数、盐、强度、限速 | 代码检查 | 已查 |
| 普通人可用性 | 默认不见种子/确认码/名字/密码设置 | 菜单与测试 | 已查，真人未验 |

测试复跑：grid 81/0、false-success 6/6、spec-final 60/0、gateway public 42/42、capability 无失败、collect 40/40、midlayer 36/36、midlayer_frame 30/30、midlayer_enc 36/36、fetch_stale 10/10。注：部分对抗探针写入被安全策略拒绝，未动态复现项标疑似。

## 高严重度问题

1. **三级能力仍可公开匿名操控**（gateway ipin_gateway.py:39-58,2147-2173,2676-2698；tool ipin_tool.py:82,1935-1956 light.sim 可标公开）。违反 §25.3 公开只放一级看/二级读。修复：公开面硬拒 level>=3，存量三级行禁用。
2. **签名开关命令可自签冒充物主**（疑似，tool:400-417,471-483）：验签用命令自带 sig.id 公钥，不校验等于本机物主 id。违反认签名不认自称、ASVS V4。修复：绑定本机物主 id，补自签回归。
3. **菜单10抹除绕过系统确认且失败报已抹除**（疑似，tool:2581-2589,901-907）。违反 §25.7/§24。修复：不得覆盖确认结果，按 wiped/失败如实报。
4. **菜单16设密码无物主确认**（疑似，tool:2261-2283,2775-2790）：先到者可绑恢复权；非原子创建。修复：系统解锁+O_EXCL+回读验指纹。
5. **远程恢复假成功**：信封只存本机、备份同盘、抹除删信封与备份、注册表未接通，界面仍称远程恢复已开/自动备份10天（tool:2279,2306-2325,2784-2790,281-282）。违反 §25.7。修复：未接通前改口不可找回。
6. **public.db 篡改借 owner proof 操控**（gateway:2192-2215,2667-2698）：公开行无签名，写 db 者可插入能力行获 owner-signed 调用；负 window 绕限速。修复：公开行签名验签或能力清单移出可写副本，字段钳制 fail-closed。
7. **Midlayer 能力自报等级/确认**（midlayer:2979-3048,3278-3293）：任意能力可声明2级，三级 confirm 自报不要求 owner proof。修复：共用核心能力表 floor/never/参数白名单，三级须 owner 签名 proof。
8. **Android debuggable=true+明文种子无 Keystore**（apk AndroidManifest.xml:18，IpinConfig.java:176-178）。run-as 可读私有 seed。修复：release debuggable=false，Keystore 包裹。
9. **Windows 活种子永不迁移、protect_seed_file 不可达**（deploy:100-116,759-806；linux/ipin.c:95）：已发 exe 无 DPAPI 仍 T0。修复：重建真机验后自动迁移+status 显示 custody。
10. **guardian 不验身份一致性**（实测，ipin.c:157）：有效种子被替换不恢复，重启静默换身份。修复：memcmp 与 MY_SEED。
11. **预存宽松目录不收紧+tmp 符号链接劫持**（实测，ipin.c:53-58,99-122；deploy write_private:45-52）。修复：校验属主权限，O_EXCL/O_NOFOLLOW 随机 tmp。
12. **APK 卸载验证码同屏显示**（MainActivity.java:663-664,317-325）：拿到解锁手机即可读码卸载，32-bit 码无限速。修复：系统锁屏确认后才显示或改自设密码。
13. **Midlayer 二级可读三级标签图谱/统计**（midlayer:2090-2141,1906-1978）：neighbors/stats/DF 未按等级隔离。修复：按等级分仓。
14. **Gateway legacy 三级 token 跨节点删改+静默截断**（gateway:2952-3032,837-882）。修复：绑定节点+owner，超长拒绝。
15. **NativeHQ 不钉回复者身份可假成功**（gateway:1530-1704）。修复：钉死 HQ id 严格解析。
16. **撤回不即时**（gateway WS/MCP token 不复检；mid join revoke 不清 route/caps；fetch 在途不复检，midlayer:2748-2967）。修复：每请求复检，撤回清 route/caps/pending。

## 中严重度（摘要）

- CLI owner-code/backup 明文种子无确认导出（tool:3054-3101）；非 Windows 默认零密码公开一键做不到（tool:328-331,2426-2443）；标公开不验归属/等级（tool:1966-2003）。
- RemoteLogin 限速按 device_id 可轮换绕过、账号枚举、session dict 可篡改、批准只认字符串（grid:746-866，疑似）。
- KDF 允许 n=1024 弱信封、盐下限8字节、密码强度弱、无泄露库校验、密码入口无限速日志（grid:62,166-184,270-277）。
- 短地址未登记当正式地址显示、不绑指纹、损坏静默换地址（tool:149-172），违反 §25.7 未登记明示。
- 10天备份过期不删 chunks、restore 不查过期、sync 不删目标旧版、复用 chunk 不验哈希、status 信持久化状态（grid:474-667）。
- 备份回滚防护依赖调用方 known_head_hash，默认可整体回滚（grid:542-577，疑似）。
- 输入验证/错误处理：base64 未 validate、异常未包装、内部异常回用户、fake-ok 确认钩子、当前目录 HQ 配置植入（grid:152-153,278-289；tool:325-327,1051-1078）。
- 日志审计缺失：grid 无日志，抹除删 switch-log，开关日志无锁可刷爆（tool:419-438,920-931）。
- 抹除不彻底：未知文件残留仍报 wiped、符号链接目标残留、ForceWipe 延迟可重置、硬链接连带（tool:916-942；grid:913-957）；CLI status JSON 含名字/长地址/seed 路径（tool:227-268）。
- host_trust 等级声明四处缺失（§23.3）；Windows 无 ACL、home 相对 cwd（gen_win.py:36-55）；原子写/fsync 不完整、seed_custody 只看 magic 误报 dpapi（deploy:45-129；ipin.c:98-125）。
- DPAPI 无 entropy 同账号可解须明示、ctypes 未设 argtypes、read_seed 无界读（deploy:54-90）。
- 卸载 wipe 深层残留报成功、junction 跟随、pidfile 杀进程不验真死（ipin.c:185-277；deploy:608-622；APK wipeAll:241-254）。
- APK 导出组件 autostart/BootReceiver 可拉起、WakeLock 无超时、cleartext（Manifest:6-30；MainActivity:102-103）。
- 明文残留：deploy delivered.log 明文正文、APK ipin.log 无界、classify argv 传全文（deploy:652-661；NodeService:315-359）。
- 私人面明文：gateway store.txt legacy、TF-IDF 明文索引、midlayer 标签库明文与 sync 读正文、种子权限/符号链接校验弱（gateway:713-822,1313-1329；midlayer:725-793,1654-1728）。
- HTTP/WS 无超时/限速/Host-Origin、WS token 进日志、异常断连、空 Bearer 降匿名（gateway:3051-3437）。
- Token 文件 level/owner 不钳制畸形即崩（gateway:898-949；collect:306-317）。
- switch 防重放超长 id 截断可重放、日志写失败仍成功、prune 淘汰防重放（gateway:2221-2309）。
- Collect 匿名投毒、回自增 id 推断总量、retention 负值删全表、RateLimiter key 不清理（collect:95-303）。
- Midlayer min_level 缺省2 fail-open、标签 stale 假成功、upsert 绕总上限、join pending 无上限、join_state 无完整性（midlayer:1432-1796,2398-2547）。
- 帧无 nonce/时间戳可重放、MidClient 不钉 mid 身份、share 目录符号链接/无上限（midlayer:2363-2395,3141-3293）。
- PublicDB TOCTOU、status 缓存不一致、篡改行异常、响应无上限（gateway:1724-2006）。
- 错误日志泄路径、MCP 畸形崩进程、gateway wipe 跟随链接只覆64KiB 全失败报成功（gateway:3460-3790）。

## 低/观察

deploy probe 环境变量可抬 chosen_layer=firmware（deploy:341-348）；guard_stop pid 复用误杀；APK 遥测默认开与 safe-off 文案不一致；debug keystore 在源码树明文口令；gen_win replace 不查次数；cmd_init name 写不查结果、损坏种子 id rc=0。

## 已确认合格

公开读只开 public.db 只读不打开私人 store、同文件/符号链接阻断；永不公开清单 add/call 双侧硬拒；token 只存哈希0600；store.enc 错种子/篡改 fail-closed；collect 白名单限速；mid 帧验签、fetch 只认 owning node；scrypt 默认 N=131072 盐16字节 AAD 绑定；短地址格式50bit+校验；默认菜单不见种子/确认码/名字/长ID；DPAPI magic 先行截断不冒充明文、current-user、UI_FORBIDDEN。

## 未覆盖

PAKE/HQ短地址登记/异地10天找回未接通；Windows真机DPAPI迁移/ACL；Android Keystore/run-as实读；macOS Keychain；普通人真人全程；外部渗透与加密审计；ranker 是否外发正文；性能与长时稳定。修复顺序：关三级公开与mid降级→开关验签绑物主/菜单10确认→菜单16确认与假成功改口→APK debuggable/Keystore→Windows迁移与guardian比对→限速/KDF/短地址登记→10天真删与状态实测。

## 硬规模限制单列（涂涂补充：规模没有设限制）

区分：安全上限（防 DoS/溢出，如帧长、body、限速、密码 KDF 参数上限）可保留；规模限制（节点数、条目数、目录数、搜索返回、备份版本数）不得写成协议全网限制，应可配置或靠中层分片/高层联邦扩展。

- Gateway MAX_NODES=256、MAX_ENTRIES=4096 已可 env 配置（ipin_gateway.py:227-228，0 表示不限的路径在 851/2986-2999），但注释仍称 core caps（:121-123,223-224,251），易被读成全网限制；单分片上限须明标 per-shard，扩容靠分片。
- MAX_SEARCH_LIMIT=500、store.enc 64MiB 上限可 env 配置（:232-236），属单机资源/安全上限，须标注可调，不得宣称协议上限。
- Midlayer catalog 上限与 upsert 绕过并存（见中严重度）：上限应可配置且一致执行，分片扩展路径须在文档明示。
- Grid 备份 keep_versions=10 与 10 天保留是产品策略（涂涂定），不是协议规模限制；chunk/版本数不得反过来限制节点数据规模。
- 结论：未发现把规模写死为协议全网限制的帧字段，但文档/注释口径须逐处改 per-shard/可配置；大分片全量 SYNC 受帧长限制、增量 SYNC 未做，属扩展缺陷单列。

## 修复状态（2026-12-27 同日修复轮，PARTIAL）

涂涂口径：规模没有设限制，规模上限改 per-shard/可配置注释，安全上限保留；Grid 先不管 Windows/Android/macOS 系统适配，以后再适配，系统适配项标延期未验证。本轮只修平台无关逻辑与安全。未部署生产、未推 GitHub、未动挂网1000活/魅族/三星/真种子密码。

### 高严重度逐项
1. 三级公开匿名操控：已修。gateway 有效等级≥3硬拒、存量三级行禁用；tool light.sim 进 NEVER_POOL 不得标公开。
2. 签名开关自签冒充：已修。绑本机物主 id 恒定时间比对，自签回归拒绝。
3. 菜单10绕过确认/失败报已抹：已修。删绕过参数，确认不过不删，残留 wiped=False 如实报。
4. 菜单16先到绑定：已修。物主/系统确认+O_EXCL原子创建+回读验指纹。
5. 远程恢复假成功：已改口。未接通明示不可远程找回、备份同盘、短地址未登记、remote_recovery_connected=false；PAKE/HQ登记/异地找回仍未接通。
6. public.db 篡改借 owner proof：已修能力面。能力行 HMAC 签名、密钥在副本外、字段钳制 fail-closed；公开副本 entries/devices 本身未签名，写 db 者仍可伪造/删除公开副本内容，不能借此调用能力。
7. Midlayer 自报等级/confirm：已修。共用 floor/never/参数白名单，三级须 owner 签名 proof，未配 owner_ids fail-closed。
8. Android debuggable/Keystore：延期未验证（系统适配以后再做），未改。
9. Windows 活种子迁移：延期未验证，未改；已发 exe 按 T0 明文口径。
10. guardian 身份比对：已修。换种子/损坏/缺失 memcmp 恢复同一身份，失败明报。
11. 宽松目录/tmp 符号链接：已修。目录收紧拒链接，随机 O_EXCL/O_NOFOLLOW tmp+fsync+rename。
12. APK 卸载码同屏：延期未验证，未改。
13. Midlayer 二级读三级标签：已修。neighbors/stats/DF/向量/FTS 只用可见切片。
14. Gateway legacy token 跨节点：已修。绑 node+owner，超长拒绝不截断。
15. NativeHQ 钉回复身份：已修。--hq-id 钉死，严格语法；未配时首连 TOFU 残余。
16. 撤回不即时：已修。HTTP/WS/MCP 每请求复检，mid revoke 清 route/caps/pending，在途 fetch/cap 复检不交付。

### 中低已修摘要
CLI 导出确认、标公开验归属等级、RemoteLogin 按账号限速/防枚举/session 防篡改、KDF 弱信封拒/盐16/强度、短地址未登记明示绑指纹、10天过期真删/restore 查过期/sync 删旧版/chunk 验哈希/status 实测、base64 validate、异常包装、HQ 配置防植入、抹除残留如实报、status JSON 不泄路径、token 字段钳制、switch 防重放、mid min_level fail-closed、join pending 可配置上限、规模注释 per-shard、deploy 日志无明文、pid 复用防护、host_trust 本地声明。

### 测试复跑（隔离）
grid 101/101、tool audit 27/27、spec-final 64/64、false-success 6/6、gateway audit 45/45、public 43/43、collect 40/40、gateway 52/52、capability 64、midlayer audit 38/38、frame 30/30、fetch_stale 10/10、midlayer_enc 36/36、deploy platform 26/26、linux test_f1 24/24。MCP SDK 缺失未验证（撤销已子进程实测）。

### 仍未修/延期
系统适配：Android debuggable/Keystore、Windows DPAPI 迁移/ACL、APK 卸载码、macOS Keychain。未接通：PAKE、HQ 短地址登记、异地10天找回、常驻自动备份。残余：public 副本内容未签名、NativeHQ 未配 id 时 TOFU、多进程限速 guard、存量无签名公开行需重新 mark、highlayer/federation 三级调用需转发 owner proof。整体 PARTIAL。
