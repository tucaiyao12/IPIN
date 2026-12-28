# IPIN 协议冻结规则（FREEZE）

生效：2026-12-25。适用：core/ 全部对外格式（帧、证书、备份、store 序列化、ID）。
改动本文件任何一条 = 改协议，必须涂涂拍板；代码与本文件冲突时以本文件为准并报卡点。

状态注（2026-12-27）：**内部标准完成（2026-12-27 涂涂标注）**：R1–R6 内部标准审计已知问题清零，无高无中；Ed25519 逐行、常数时间、32 位真机、普通人验证未做，整体仍 PARTIAL，不写 PASS。

## 1. 已冻结的格式（v1）

### 1.1 身份 ID
- `ipin1` + Ed25519 公钥的 base32（小写字母表 `abcdefghijklmnopqrstuvwxyz234567`），
  总长 57 字符。同一种子永远同一 ID。ID 里嵌公钥，验签不需要查表。
- ID 前缀 `ipin1` 的 `1` 是格式版本位。换编码/换算法必须换前缀（如 `ipin2`），
  旧 ID 永久可解析、永久有效，不回收、不复用。

### 1.2 帧（协议 v1，`IPIN_PROTO_VER=1`）
```
magic "IPIN"(4) | ver(1) | type(1) | sender_id(57) | payload_len(4, 大端)
| payload | sig(64)
```
- sig = 发送方身份私钥对 sig 之前全部字节的 Ed25519 签名。
- 接收方先验 magic/ver/长度，再用 sender_id 内嵌公钥验签；任一不过整帧丢弃。
- type 已分配（永不复用、永不改义）：
  | type | 名称 | payload |
  |---|---|---|
  | 1 | REGISTER | `name\naddr\ncaps[\nts\nnonce_hex]`（尾字段见下） |
  | 2 | REPORT | 统一信息文本（`title\ttext` 每行一条） |
  | 3 | HEARTBEAT | 空或地址 |
  | 4 | QUERY | 查询词 |
  | 5 | RESULT | 结果文本 |
  | 6 | ENCRYPTED | 加密信封（2026-12-25 新增，见 1.5；已停发，只兼容解密） |
  | 7 | RELAY | `target_name_or_id\ntext`，HQ 转发原始签名帧 |
  | 8 | PUNCH_REG | UDP→HQ，payload 名字，HQ 记观测地址 |
  | 9 | PUNCH_QUERY | UDP→HQ，payload 对端名字，HQ 回观测地址 |
  | 10 | PUNCH_HELLO | UDP 节点直连 hello（签名） |
  | 11 | SYNC | store 快照，主 HQ→备份 HQ；仅授权 sender 可替换 |
  | 12 | DISCOVER | UDP 广播/组播，HQ 回签名 RESULT |
  | 13 | DELETE | `title[\ttext]`，只删 sender 自己的条目 |
  | 14 | REPORT_EID | `@eid <32hex>\ntitle\ttext`，eid 去重上报 |
  | 15 | HEARTBEAT_STATUS | `st2:bat=..,chg=..,wifi=..,bt=..` 动态状态 |
  | 16 | LABEL_REPORT | 节点→中层 JSON 标签包（无标题/正文） |
  | 17 | LABEL_ACK | 中层→节点 JSON 标签确认 |
  | 18 | LABEL_QUERY | 高层→中层 JSON 标签查询 |
  | 19 | LABEL_RESULT | 中层→高层 JSON 标签命中（无标题/正文） |
  | 20 | FETCH_REQUEST | JSON `{eid}` 取原文请求 |
  | 21 | FETCH_RESULT | JSON `{eid,title,text,content_hash,stale}` 或错误 |
  | 22 | LABEL_REMOVE | JSON `{eid}`，仅条目所属节点可删标签 |
  | 23 | ANNOUNCE | 节点网喊麦 `name\ncaps\nlinks\nport`，只身份+能力 |
  | 24 | MESH_RELAY | `dst_id(57)|src_id(57)|ttl(1)|msg_id(8)|内层加密帧` |
  | 25 | ENCRYPTED2 | 标准 AEAD 加密信封 v2（现行发送） |
  | 26 | CAP_DECLARE | 能力声明（见 1.7） |
  | 27 | CAP_CALL | 能力调用（见 1.7） |
  | 28 | CAP_RESULT | 能力调用结果（见 1.7） |
  | 29 | CAP_SWITCH | 物主开关指令（见 1.7） |
  | 30 | JOIN_REQUEST | 分层加入请求（见 1.8） |
  | 31 | JOIN_DECISION | 分层加入批准决定（见 1.8） |
  | 32 | SESSION_KEY | 前向保密会话密钥宣告（见 1.9） |
  | 33 | ENCRYPTED3 | 前向保密加密信封 v3（见 1.9） |
- 发送方只发已分配 type（当前 1–33，`IPIN_MSG_MAX`）；未分配 type
  发送端拒绝。接收方对签名有效的未知 type 仍按向前兼容忽略。
- 单帧 payload 安全上限 `IPIN_FRAME_PAYLOAD_MAX`（默认 1 MiB，
  与 Python 中层/网关现行上限一致）：这是**安全上限**，界定单个
  对端帧在验签前能迫使接收方花的内存/CPU，**不是规模限制**。
  IPIN 规模靠更多帧、更多节点、更多分片扩展，不靠放大单帧；
  大内容拆多帧。编译期可调，但同一部署所有接收方必须一起调。
- REGISTER 可选尾字段（只增登记，语义已实现）：`ts`（unix 秒）与
  `nonce_hex` 为防重放新鲜度尾行；无尾字段的旧三字段形式仍解析，
  但可被无限重放，旧形式不得覆盖已有在线路由。
- REGISTER 名字卫生（R5-1，发送方严格，与 store 登记同口径）：
  名字占 payload 首行，非空、无首尾空格/tab、无控制字节
  （<0x20/0x7f）；超长整拒不截断。mini init 同口径拒，拒在
  种子副作用之前。
- RESULT 信任边界（R5 疑似，文档化）：节点默认不钉 HQ id，
  HQ 连接本身即信任边界（host/port 由部署者配，能注入该连接
  者才能伪造 RESULT）。实现可加可选 HQ id 钉：钉了只认该 id
  签的 RESULT（mini `ipin_mini_set_hq_id`）；未钉不得宣称已
  验证 HQ 身份。
- RESULT 首词文法（R6-3）：payload 首词为 `ok`/`pending`/`err`，
  首词后须为串尾、空格、tab 或换行；`okay ...` 不是 ok，
  接收方不得只验前缀。现行 HQ 只发 `ok ...`/`pending ...`/
  `err ...`。
- 新 type 只能往后加（7、8、…）。已分配 type 的 payload 语义不改；
  要改语义 = 新 type。未知 type：签名有效且载荷合法（无内嵌 NUL、未超限）时验签后忽略、无回复、不断连接（向前兼容）；签名有效但载荷畸形（内嵌 NUL/超限）时现行 HQ 回签名 RESULT `err malformed payload`；签名不过整帧丢弃无回复。

### 1.3 三层密钥证书（2026-12-25 新增）
```
"IPIN-CERT-1"(11) | purpose(1) | issuer_id(57) | subject_pub(32)
| not_before u64大端 | not_after u64大端 | nonce(8) | sig(64)
```
- purpose：1=时间密钥，2=一次性会话密钥。已分配值不复用；新用途往后加。
- sig = 签发者（固定身份密钥）对 sig 之前全部字节的签名。
- 有效窗口 `[not_before, not_after)`，unix 秒，由外壳时钟喂入，核心不读系统时间。
  `not_before` 必须 >0，窗口长度上限 366 天（安全上限，与 FS 会话
  窗口一致；子密钥到期重签发，不是规模限制）。`now=0` 拒绝。
- 会话密钥一次性：接收方用 `ipin_session_guard` 记已用 (subject_pub, nonce)，
  重放拒绝；guard 满时 fail-closed（拒绝新会话，不放行）。
- 证书链（时间密钥再签会话密钥）未实现；当前两层子密钥都由固定身份直接签发。
  将来若做链式签发，必须新 purpose 或新证书版本串，不改本格式字段含义。

### 1.4 种子备份文件（2026-12-25 新增）
```
IPIN-BACKUP-1
name=<名字>
id=<ipin1...>
seed=<64 位小写 hex>
check=<8 位 hex = SHA512("IPIN-BACKUP-1"||seed) 前 4 字节>
```
- 导入必须同时验 check 和 id 与 seed 推导一致，任一不过拒绝。
- 备份文件 = 身份本身：离线保存、永不发送。格式升级换首行版本串，旧版导入永久保留。

### 1.5 加密信封（type 6 的 payload，2026-12-25 新增）
```
eph_pub(32) | counter u64大端 | ciphertext | tag(16)
明文 = inner_type(1) | inner_payload
```
- 密钥协商：每消息一把临时 Ed25519 密钥（种子由外壳随机喂入、禁止重用）
  与收件人身份公钥做 vendored `ed25519_key_exchange`
  （Ed25519→Montgomery 转换，等价 X25519 DH）。
- 密钥派生：`SHA512("IPIN-ENC-1"||shared||eph_pub||recipient_pub)` 与
  `"IPIN-MAC-1"` 域分离。加密：SHA512 计数器模式密钥流异或。
  tag = `SHA512(mac_key||eph_pub||counter||ciphertext)` 前 16 字节，
  先加密后 MAC，解密前先验 tag（常数时间比较）。
- **诚实标注**：这是用 vendored 原语自组的构造，不是审计过的 AEAD。
  公开依赖前应换 ChaCha20-Poly1305/libsodium 等标准 AEAD；
  更换时新 type 或新域字符串，旧信封格式不改义。
- 兼容：帧头/ver 不变，旧接收方验签后忽略 type 6；旧明文帧（type 1–5）照常工作。
  因此本次不升 v2。若将来帧头字段本身要变，才升 `ver=2`，且 v1 接收永久保留。

### 1.6 store 序列化
- 行格式：`N\tname\tid\taddr\tcaps\tlast_seen`、`E\tnode_id\ttitle\ttext`，
  字段内 `\t`/`\n`/`\r`/`\` 转义为 `\t`/`\n`/`\r`/`\\`
  （`\r` 转义 2026-12-27 R3-4 增：含 CR 字段须能往返；旧解析器
  遇 `\r` 转义整库拒绝，不静默丢字段）。已写出的字段顺序与含义不改；
  新字段只能加在行尾，旧解析器忽略多余尾字段（当前解析器取前 N 个字段）。
- 上报去重（2026-12-25）：条目按 `(node_id,title,text)` 的
  SHA512 前 16 字节去重，重复上报返回已有条目、不增条数；
  旧文件里已有的重复行在加载时自动合并。去重键是内部字段、不序列化。

### 1.7 调用能力（type 26/27/28，2026-12-26 新增，只增不改）
- 26 CAP_DECLARE：节点→HQ，payload 首行 `cap1`，其后每行
  `name:level:description`（level 2 只读动作 / 3 执行；description
  不得含 `:`/LF/CR/tab，发送方拒，R4-1）。HQ 校验后
  以 `;act1:name=level,...` 紧凑段记入节点 caps。
- 27 CAP_CALL：调用者→HQ→目标节点，payload
  `call_id\ntarget\ncapability\nowner_confirm(0|1|2)\nargs
  [\nproof1:<signer_id>:<expiry_unix>:<sig_hex128>]`。
  owner_confirm：0 普通、1 物主确认、2 共享池调用（自报 2 不授予
  任何权限，见下）。第 6 行 proof 为可选尾字段（只增登记）：物主/HQ
  对 `IPIN-CAP-PROOF-1\n<mode>\n<call_id>\n<target>\n<cap>\n
  <caller_id>\n<expiry>\n<args>` 的身份签名；三级与共享池三级调用
  proof 缺失/无效一律拒绝；共享池二级只读免逐次 proof，旧接收方忽略该行。
  调用者等级由 HQ 按验签 sender 推导（默认 2；3 仅目标自身或
  HQ 白名单 `IPIN_CAP_LEVEL3_IDS`），payload 不能自报等级。
  三级还须 owner_confirm=1；HQ 只转发在线目标，执行调用不排队。
- 28 CAP_RESULT：目标→HQ→调用者，payload `call_id\nok|error\nresult`。
  HQ 只路由 pending 的 call_id 且只认目标节点回传。
- 节点复验：三级须 owner_confirm=1 且调用者在节点白名单
  `IPIN_CAP_LEVEL3_IDS`（或自身）；call_id 防重放（近 128 个）。
  已声明动作：status=2、files.list=2（仅共享目录文件名、无路径参数）、
  light.sim=3（模拟灯状态文件）。无 shell、无任意路径。
- 旧接收方验签后忽略 26/27/28；帧头/ver 不变。
- 定级（2026-12-26 涂涂定版）：每能力/每代码单独定级，一级看、二级读、
  三级操控须物主确认+白名单；物主只能升不能降下限。三级能力默认关，
  物主逐项开（参数白名单+限速+时间窗+撤销+记录）；共享池默认关，
  物主密钥逐项放只读免逐次验证；三级数据不共享；执行代码/删改数据/
  改权限永不共享；共享代码只读。运行形态（2026-12-26 涂涂纠正）：
  IPIN 本机原生常驻运行，不是沙盒运行；沙盒仅工具试用选项与共享
  不可信代码安全执行，物主代码三级确认后本机原生运行。安全判定在基底 C
  `core/ipin_cap.c`，各 shell 只执行或镜像同一规则并注明。
- 29 CAP_SWITCH（2026-12-26 新增，只增不改）：payload
  `switch_id\ntarget\nkind\ncap\nvalue\nowner_confirm(0|1)`，kind 为
  l3-on/l3-off/pool-on/pool-off/set-level。物主密钥签名（sender 须为
  节点自身或节点 `IPIN_CAP_OWNER_IDS`）；开三级/开共享/改定级还须
  物主确认（设备解锁/生物/种子码/推送批准，平台适配，外壳确认后
  才置 1），日常二级不反复验证；关/撤销只需物主签名。switch_id
  防重放，节点记录每次尝试，结果走 28。共享池开关在网关物主令牌
  入口，同样须确认+switch_id 防重放+记录。

### 1.8 分层加入批准（type 30/31，2026-12-26 新增，只增不改）
- 角色（涂涂定版）：节点=1、中层=2、高层=3（`node|mid|high`）。
  中层与高层能力相近，角色由部署者配置、同一程序可当中层或高层，
  角色是配置数据不是不同程序。节点加入中层须批准，中层加入高层
  须批准；节点可直连高层（node→high），但无中层标签索引、必须
  如实标记未索引，不得冒充已索引。
- 合法加入仅五种：node→mid、node→high、mid→high、mid→mid、
  high→high。其余（node→node、任何→node、high→mid、非法角色值）
  一律拒绝。判定在基底 C `core/ipin_join.c`，各 shell 只执行或
  镜像同一规则并注明。
- 30 JOIN_REQUEST：payload `join_id\nfrom\nto\nname`，from/to 为
  角色名，name 为申请者显示名；申请者身份 = 验签 sender，不认
  payload 自报身份。
- 31 JOIN_DECISION：payload `join_id\nsubject\nfrom\nto\ndecision\nconfirm`，
  subject 为申请者 ipin1 id，decision 为 approve|reject|revoke，
  confirm 为 0|1。批准者签名（帧 sender）：接收方只认目标层
  授权者（物主/白名单）的签名，陌生人签的决定无效；confirm
  只是签名者声明，批准者外壳须先做平台物主确认（解锁/生物/
  种子码/推送批准）才置 1。防重放键为
  `join_id+subject+from+to+decision`（不能只用 join_id，否则
  同一加入的后续撤销会被误拦）；重放的旧批准帧拒绝，不能撤销
  已生效的 revoke。
- 决定门槛（`ipin_join_approve_decide`）：approve 与 revoke 须
  授权签名+物主确认+防重放新鲜三者齐；reject 须授权签名+新鲜，
  不要求确认。非法加入对/非法 decision 值一律拒绝；布尔输入
  只认严格的 1，垃圾值 fail-closed。
- 数据访问（`ipin_join_access`）：未批准陌生节点只有一级（存在
  感知），二级数据不可读；共享池仍开放只读——共享池条目的
  二级只读对未批准者照常开放（池内规则见 1.7）。批准后按等级
  读（一级+二级默认读）；批准本身永不授予三级，三级仍走 1.7
  的物主确认+白名单路径，共享池也不授予三级数据。
- 旧接收方验签后忽略 30/31；帧头/ver 不变，旧类型语义不动。


### 1.9 前向保密会话密钥（type 32/33，2026-12-26 新增，只增不改）
- 32 SESSION_KEY：收件人宣告本 epoch 会话公钥，payload
  `epoch u64大端 | session_pub(32) | not_before u64大端 |
  not_after u64大端`（共 56 字节），外层帧由物主身份密钥签名，
  sender 即物主。会话密钥对每 epoch 用外壳喂入的新鲜随机种子
  生成，**禁止由身份种子派生、禁止与身份种子同存**，否则身份
  泄露可重算会话密钥、前向保密失效。
- 33 ENCRYPTED3：payload `epoch u64大端 | eph_pub(32) | nonce(24)
  | ciphertext | tag(16)`，明文 `inner_type(1)|inner_payload`
  （inner 不得为 6/25/32/33/0）。XChaCha20-Poly1305 同 type 25；
  密钥 `SHA512("IPIN-AEAD3-KEY"||shared||eph_pub||session_pub||
  sender_pub||owner_id(57)||epoch大端)` 前 32 字节；AAD
  `"IPIN-ENCRYPTED3"||sender_id||owner_id||epoch大端||
  session_pub||eph_pub||nonce`。shared 为发送方临时密钥与
  session_pub 的 DH（非身份公钥），零 shared（小阶点）拒。
- 轮换：epoch 严格递增；轮换先擦旧会话私钥再装新钥，不留宽限
  旧钥（在途旧 epoch 帧轮换后解不开，属设计取舍）。发送方须
  按物主持久记录已见最高 epoch，宣告 epoch <= 已见最高一律拒
  （防重放旧宣告回滚到已退役密钥）；宣告须钉住预期物主 ID 并
  验时间窗 `[not_before,not_after)`。
- 效果边界：已轮换且旧私钥已擦的 epoch，截获密文用新会话钥、
  用身份钥都解不开（core/test_fs.c 隔离实测 46/46，2026-12-26）。
  当前 epoch 未轮换前、会话种子被派生/留存、发送方不记最高
  epoch 时不保证。type 6/25 语义不动、无前向保密，仍为旧帧
  兼容路径；新发送方应优先 type 33。旧接收方验签后忽略
  32/33 且可无回复；现行 HQ 已知 type32，合法宣告缓存并回签名
  RESULT `ok session_key...`，回滚/无效回 `err session_key_rollback...`/
  `err session_key_invalid...`，不断连。外壳/HQ 接线、自动轮换、宣告
  分发与最高 epoch 持久化已实现并隔离实测、已部署生产；生产实际
  epoch 轮换未单独实测，整包 PARTIAL。

- DELETE/去重语义：REPORT_EID eid 由 `(node_id,title,text)` 稳定派生，HQ seen 持久记录成功 eid；DELETE 不清 seen，删除后完全相同 title+text 重报被去重、不复活（防离线重放复活的设计）。重新发布须改 title 或 text。seen 满 8192 后新 eid 不记录，删除后重报可能复活，属已知上限。

## 2. 版本规则
1. 帧 `ver` 只在帧头布局变化时递增；新增 type/新 payload 不升 ver。
2. 任何已分配的数字（ver、type、purpose、域字符串）永不复用、永不改义。
3. 字段只增不改：新字段加尾部并给默认值；删除字段 = 新版本格式。
4. 接收方宽容：签名有效且载荷合法的未知 type 忽略无回复、未知尾字段忽略；畸形载荷回签名 `err malformed payload`；发送方严格：只发已冻结格式。
5. 旧格式解析永久保留（ID、备份 v1、帧 v1），新代码必须能读旧数据。
6. 破坏性变更必须：新版本号 + 迁移说明 + 旧版可读证明（测试）+ 涂涂拍板。

## 3. 认证方式（冻结）
- 一切帧以身份密钥签名认证，sender_id 即公钥，无中心发证、无账号体系。
- 子密钥（时间/会话）以固定身份签发的证书认证，过期/伪造/重放一律拒绝。
- 加密帧双重认证：外层帧签名（谁发的）+ 内层 MAC（没被改、是给我的）。
- 核心不读时钟、不取随机、不碰 OS：时间与随机种子由外壳喂入；
  外壳喂错时间/重用随机种子的后果由外壳负责，核心 API 文档必须写明。

## 3.1 审计修复口径（2026-12-27，只收紧不改义）
- 三级能力执行只认 `ipin_cap_decide2` + 已验证物主证明；无证明
  参数的 legacy `ipin_cap_decide` 永不放行三级（误用也拒绝）。
- store 注册/条目的 id 必须是规范 ipin1 ID；名字 ASCII 大小写
  不敏感查重（`Tutu`/`tutu` 同名），防影子。
- 全零种子拒绝建身份。gate/rate 损坏状态（started 非 0/1）拒绝。
- mini：call_id 授权通过后才记回放环；无批准名单回调时陌生人
  默认一级，不默认二级。
- Ed25519 验证方程：cofactorless `[S]B = R + [H(R,A,M)]A` 编码
  比较，另拒 S>=L 与小阶公钥；与 ZIP215 的互通差异在小阶 R 等
  边缘输入上，诚实标注，未做逐行复核。
- 备份/分类实现在 `shell/common/`（格式仍按 1.4 冻结），不在
  core；core 测试须带 shell/common 源文件。`core/seed.c` 是
  vendored Ed25519 的可选 OS 随机（`ED25519_NO_SEED` 可关），
  不属于纯核心判定路径；外壳应自备随机喂入。
- 规模口径：涂涂未设全网规模限制。单分片节点/条目数、单帧
  长度、证书/证明寿命、回放环大小都是实现/安全边界，靠分片、
  多帧、重签发扩展，不得写成协议全网限制。

## 4. 未冻结 / 实验中（不得当承诺）
- 加密信封的自组 AEAD 构造（见 1.5 标注）。
- 证书链、密钥吊销列表：未实现。会话密钥轮换核心与外壳自动轮换/宣告分发/最高 epoch 持久化已实现（1.9），生产实际轮换未单独实测。
- 助记词恢复：未实现（当前只有备份文件一种）。
- 会话 guard 256 条满即 fail-closed、不环绕；加密 guard 已持久化，256 条按发送方分 16 桶，单发送方灌满只挤自己桶，Sybil 碰桶/桶内环绕后旧帧仍可能重放（残余）。
