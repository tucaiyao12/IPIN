# IPIN Grid R4 标准审计（2026-12-27）

IPIN by Tu Caiyao Ciallo~(∠・ω<)

结论：**PARTIAL，未通过 R4。** 只读审计，未改代码、未部署、未推 GitHub、未动挂网1000活/魅族/三星/真种子。R3 中高3条主体属实、enc兼容正常路径属实，但新对抗探针实测中高2条（A N1开关并行重放、B B1单删.hwm复活）、中多条。系统适配（Android Keystore/debuggable、Windows DPAPI/ACL、APK卸载码、macOS Keychain、非Windows解锁）延期未验证。规模：涂涂未设全网限制，未发现协议全网硬限制，上限均为 env 可调 per-shard/per-process/per-device 安全参数。证据：shell/evidence-audit-ipin-grid-r4-2026-12-27.log。

标准：定版规格§23-25、标准v0.2§21-23、密码设计、宿主审计、IPIN索引、OWASP ASVS V2/V3/V4/V5/V7、OWASP密码存储、普通人可用性。分 A tool/grid、B midlayer、C gateway/collect 三片。

## 测试复跑
- A：grid101/101、tool audit27/27、false-success6/6、spec-final64/64、r2_audit_a43/43、r3_audit_a47/47、remote/install FAILURES 0
- B：R3对抗58/58、R2对抗66/66、audit38/38、frame30/30、fetch_stale10/10、enc36/36、midlayer36/36、federation_cap10/10、join_approval38/38、multishard18/18、relay7/7（合计274+73）
- C：r3_gateway_collect90/90、gateway52/52、public44/44、collect40/40、audit45/45、r2 46/46、gateway2 15/15、index_enc41/41、capability exit0；MCP真实客户端 SKIP 未验证

## R3修复复核
- N1 eid绑定属实（他人relabel/remove拒、query/fetch只认绑定、batch原子）；残余协议缺口：受害者从未上报前抢注不可区分。
- N2 钉mid属实（federation expected_mid_id=shard.sid、runner同理、未钉默认拒）；残余 FedClient默认未钉high（B5）。
- N3 墓碑 hwm完好时属实（配置重启/旧快照/auto-approve不复活）；单删/损坏.hwm复活（B1），不能算完全修复。
- enc兼容正常路径属实（last_seen int/status尾字段，36/36）；边界不完整（B7）。
- A片升三级purge/fake-ok/wipe链接/限速/10天真删/envelope/KDF/RemoteLogin主体属实；残余 N2-N5。
- C片 C1定级复检/public.db签名/caps.key/switch claim/撤回generation/线程WS collect MCP主体属实；残余整文件回滚等。

## 新问题
### 中高（实测）
- A-N1 签名开关并行重放（tool:915-962,754-817无锁）：同一owner签名指令6线程并行2次执行、日志重复seq/nonce、verify_switch_log失败。修复：apply+record跨进程锁原子化。
- B-B1 单删/损坏.hwm复活已revoke配置身份（midlayer:3824,3942-3953 fail-open）；签名hwm revoked=123使初始化TypeError崩溃。修复：join_state加载失败剔除配置批准fail-closed。

### 中（实测为主）
- A-N2 菜单密码确认用旧信封，改密窗口旧密码仍授权（tool:3351-3385）。
- A-N3 recover/restore身份绑定缺失：假长地址写入state id；restore --force无确认换seed并恢复perm=3/hq/iface/telemetry config（tool do_grid/do_restore:1604-1640）。
- A-N4 purge失败后降级复活旧公开行未经重新mark（tool:1096-1150,2338-2386）。
- A-N5 manifest为目录时expire/status崩溃IsADirectoryError、过期chunk不删（grid:585-624,713-772,987-1059）。
- B-B2 join_state双实例无锁覆盖丢墓碑（midlayer:3956）。
- B-B3 JOIN_DECISION跨shard重放，载荷无目标shard绑定（midlayer:4356）。
- B-B4 revoke下架债务重启遗忘，标签仍可查（midlayer:4032）。
- B-B5 FedClient默认未钉high，假high伪造hits/decision（federation:1133,1240-1280）。
- B-B6 quota字典churn绕过，tags/terms/strings只增不减（midlayer:1581）。
- C-1 public.db整文件回滚复活已撤回状态/switch重放，无外部锚（gateway:2219,2457,2517,3253）。

### 中低/低
- A：N6 backup status假backed_up不验哈希；N7 iface/telemetry/owner-code无确认无日志；N8 RemoteLogin标识无界/枚举；N9 config畸形崩溃；sync_to失败改目标、expire链接残留、envelope v=True、purge_if_due疑似、并行改密疑似、telemetry/wipe链接疑似。
- B：B7 enc边界（\r转义/status截断/last_seen宽松/超大OverflowError/140字符status被128上限拒）；B8 quota多实例竞态；B9 revoke共享连接误伤；B10 join单连接洪泛；B11未批准空闲超时粘性；B12 proof注册表fd泄漏/权限/FIFO阻塞；B13 unchanged不补绑定；owner自报、decided挂起、sid非法抛错、未钉join_request假ok。
- C：重复能力声明last-wins与core/HQ不一致（gateway:3516,3700，HQ纵深拦）；节点名=他人id first-match冒充（:3700,3911）；public_caps扫描无上限（:2457）；caps.key FIFO挂起（:1986）；慢滴漏无总时限疑似；store缓存键无ctime疑似；public_call args类型混淆；collect sqlite异常疑似。

## 未覆盖
PAKE/HQ短地址登记/异地找回未接通；系统适配延期；普通人真人全程；外部渗透/加密审计；MCP真实客户端；1000活集成重跑；长时稳定。

修复顺序：A-N1开关锁+B-B1 fail-closed → B2/B3锁与决定绑定+C-1回滚锚 → A-N2/N3/N4/N5 → B4/B5/B6 → C重复声明/name-id歧义 → 其余中低。

## 修复状态（2026-12-27，PARTIAL 未部署）
- 中高2条已修：A-N1 签名开关跨进程+跨线程根锁原子化（6线程/4进程恰一执行、seq唯一链验过）；B-B1 .hwm单删/损坏/畸形 fail-closed 不复活 revoke、不崩溃。
- A片 A-N2~A-N9+中低已修（旧信封窗口、recover/restore身份绑定与typed确认+配置消毒、purge墓碑关池、manifest目录真删、backup实测哈希、iface/telemetry/owner-code确认日志、RemoteLogin有界、config畸形回落）。测试：R4对抗37/37、grid101/101、tool27/27、false-success6/6、spec64/64、r2 43/43、r3 47/47。
- B片 B-B2~B-B6+B7-B13已修（join_state锁合并、JOIN_DECISION目标绑定7字段、takedown债务持久、FedClient默认钉high、quota回收）。测试：R4对抗61/61、R3 58/58、R2 66/66、audit38/38、frame30/30、enc36/36、federation/multishard18/18/relay7/7。
- C片 C-1 public.db单调seq+签名锚fail-closed（单删/损坏/回滚全关读面，旧DB无锚须owner reset重标记，部署前须知会）、重复声明拒、name/id歧义fail-closed、扫描上限、FIFO不挂、args类型严、慢滴漏总时限、ctime缓存键、collect 503。测试：R4对抗62/62、r3 90/90、gateway52/52、public44/44、audit45/45、collect40/40（tool腿适配telemetry-on物主确认）。
- 残余：join_state+.hwm成对回滚、public.db+锚成对回滚需外部锚；eid首报抢注协议缺口；PAKE/短地址/异地找回未接通；系统适配延期；MCP真实客户端、普通人全程、外部渗透、1000活集成未验证。行为变更：telemetry/iface on 需--code、restore不恢复hq/telemetry且perm封顶2、JOIN_DECISION旧6字段拒、FedClient未钉拒发。
