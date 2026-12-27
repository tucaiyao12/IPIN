# IPIN Grid R3 标准审计（2026-12-27）

结论：**PARTIAL，未通过 R3。** 只读审计，未改代码、未部署、未推 GitHub、未动挂网 1000 活/魅族/三星/真种子。R2 修复主体属实，但新对抗探针实测出中高问题 3 条（midlayer）、中问题多条（midlayer/gateway）。A 片新对抗探针未能执行，该片只完成代码复核+现有测试复跑。

标准：定版规格§23-25、标准v0.2§21-23、密码设计、宿主审计、IPIN索引、OWASP ASVS、密码存储、普通人可用性。规模：涂涂未设全网限制，未发现协议全网硬限制；上限均为 env 可调 per-shard/per-process 安全参数。系统适配（Android Keystore/debuggable、Windows DPAPI/ACL、APK卸载码、macOS Keychain）延期标未验证。

## 测试复跑

- A tool/grid：grid 101/101、tool audit 27/27、false-success 6/6、spec-final 64/64、r2_audit_a 43/43、remote/install FAILURES 0
- B midlayer：216/216（R2对抗66、audit38、frame30、fetch_stale10、enc36、midlayer36）
- C gateway/collect：r2 46/46、audit45/45、public43/43、collect40/40、capability64、gateway52/52、gateway2 15/15、index_enc41/41；MCP SKIP 未验证

## R2 修复复核

- A：升三级撤公开行、fake-ok、种子损坏菜单10、改密码限速、10天真删、envelope指纹、开关日志、符号链接、KDF下限、RemoteLogin 代码属实、现有回归覆盖；新探针未执行。
- B：钉mid本体、proof target、proof单次消费（单进程）、join TTL、revoke下架正常路径、条目默认min_level=3、stale签名、join_state防伪造属实；残余见新问题。
- C：caps.key、HQ签CAP_RESULT、collect负retention、MCP畸形、switch_id单进程、Bearer、三级公开行级硬拒、legacy token、NativeHQ钉身份主体属实。

## 新问题

### 中高（B midlayer，实测）
- N1 eid抢注/内容冒充：已批准L2节点抢先上报受害者eid标签，本人被拒，fetch路由抢注者。packet不带title中层无法验派生，协议层缺口。
- N2 生产调用方未钉mid：federation存shard.sid却不传expected_mid_id，runner未钉；未钉caller接受假shard伪造hits。G2只修本体。
- N3 revoke可复活：配置身份重启恢复批准；join_state旧签名快照回滚复活。签名防伪造不防回滚。

### 中
- B N4 join队列刷新续命+bait-switch+name终端注入；N5 proof多进程双花+符号链接追加+文件无界；N6 无per-node catalog配额；N7 revoke下架失败仍报ok。
- C1 节点升三级后gateway仍转发旧公开行（public_call不复检当前定级），R2 G1 gateway面残余。

### 中低/低
- B：库API level默认仍2；join_state部分加载/跨role；规模旋钮0/负值陷阱；连接无空闲超时、proof bearer首用、非dict载荷崩、CLI revoke同秒冲突、decided无界。
- C：public.db entries/devices未签名可篡改服务；socket空闲超时+线程无上限慢滴漏；WS畸形崩连接；collect限速键表无界；switch_id跨实例竞态；在途撤回重加仍交付；caps.key空db绕过孤儿检查；collect校验/owner_ok畸形；MCP无效JSON静默。

## 未覆盖
A片新对抗探针；PAKE/HQ短地址登记/异地找回未接通；系统适配延期；普通人真人全程；外部渗透/加密审计；MCP真实客户端；1000活集成重跑；长时稳定。

修复顺序：N2仓内钉身份→N3 revoke复活→N1 eid绑定→C1 gateway定级复检→N4/N5/N7→N6配额→其余中低。

## 修复状态（2026-12-27 同日修复，PARTIAL）

未部署、未推 GitHub、未动挂网1000活/魅族/三星/真种子。系统适配延期；规模涂涂未设全网限制，上限 env 可调 per-shard/per-process 安全参数。

### B midlayer（N1-N7+中低）
- N2 生产调用方钉身份：federation `expected_mid_id=shard.sid`、runner `expected_mid_id=mid_ident.id`；MidClient 未钉默认拒绝 caller 调用与回复丢弃，`allow_unpinned_mid` 显式 opt-in；CLI 须 `--mid-id`。
- N3 revoke 复活：join_state v3 单调 seq+revoked 墓碑+签名 `.hwm` 锚，配置重启/auto-approve/旧快照回滚不复活；墓碑只能新 pending+owner approve 清除；部分加载/跨 role 整文件拒绝。
- N1 eid 绑定：首报绑定，他人不能 relabel/remove，query/fetch 只认绑定节点，remove/revoke 后绑定保留，`forget_eid_binding()` 运营恢复。协议缺口残余：packet 无 title 无法验派生，受害者从未上报前抢注与首报不可区分。
- N4 join 刷新不续命、bait-switch/name 注入拒绝；N5 proof 跨进程文件锁防双花、符号链接拒绝、文件有界、bearer 非中继拒绝；N7 revoke 下架失败报 not-ok；N6 per-node 配额 `IPIN_MID_MAX_CATALOG_PER_NODE` 默认100000、0=不限。
- 中低：库API level默认3、规模旋钮0/负值口径、未批准连接空闲超时、非dict载荷结构化错误、decided有界。
- 测试：新增 R3 对抗58/58，R2对抗66/66、audit38/38、frame30/30、fetch_stale10/10、midlayer36/36、federation cap10/10、join_approval38/38、multishard18/18。`test_midlayer_enc.py` 曾17项后 copy_devices 抛 bad device row；根因 midlayer parse_store_bytes 把 N 记录 last_seen 留字符串（gateway 为 int）且漏 status 尾字段，R3 严格类型校验暴露。已修：last_seen 转 int（非法/负数整库拒）、补 status 尾字段，enc 36/36 全过，R3 对抗58/58、frame30/30、fetch_stale10/10、midlayer36/36、gateway public44/44、r3_gateway_collect90/90 无回退。

### C gateway/collect（C1+中低）
- C1 public_call 转发前复检当前定级，升三级/能力删/节点消失/store不可读全拒不转发，public_capabilities 隐藏旧行，在途升三级抑制。
- public.db entries/devices HMAC 签名只认签名行；caps.key 空db孤儿不收养；switch_id 跨实例原子 claim；撤回重加 generation 抑制；线程上限+TLS握手超时；WS畸形干净关连接；collect限速表有界/校验fail-closed；MCP无效JSON回 -32700。
- 测试：新增 test_r3_gateway_collect 90/90，gateway52/52、public44/44、collect40/40、audit45/45、r2 46/46。MCP真实客户端 SKIP 未验证。Legacy无签名副本停服务须重新复制。

### A tool/grid（补探针+修复）
- 补对抗探针47项全过，实测修复：升三级purge失败不报成功、fake-ok环境注入、wipe符号链接、改密码限速竞态/物主码限速、10天损坏manifest/孤儿chunk真删、envelope mismatch与形状校验、开关日志链接/注入、public.db/备份/ForceWipe链接、KDF上限、RemoteLogin统一计数/旧标识清除/负delay。
- 测试：grid101/101、tool audit27/27、false-success6/6、spec-final64/64、r2_audit_a43/43。pyz未重建。

### 残余
N1协议缺口、state+.hwm成对回滚需外部锚、FedClient默认未钉、PAKE/HQ短地址登记/异地找回未接通、系统适配延期、普通人真人/外部渗透/1000活集成未验证。
