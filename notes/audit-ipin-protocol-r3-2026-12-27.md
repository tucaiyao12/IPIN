# IPIN 协议与 core 基底审计 R3（2026-12-27，R2 修复后复核）

IPIN by Tu Caiyao Ciallo~(∠・ω< )

状态：**PARTIAL**。只读审计，未改代码、未部署、未推 GitHub、未动挂网
1000 活/魅族/真种子。证据：`shell/evidence-audit-ipin-protocol-r3-2026-12-27.log`

## 标准与清单（同 R1/R2，14 项全项重查）

标准：standard-v0.2、spec-final、core/FREEZE.md（含 §3.1 规模口径：
涂涂未设全网规模限制，单帧/单分片/证书/回放环上限是安全/实现边界）、
ACCEPTANCE、验收矩阵、RFC 8032、OWASP 输入验证/错误处理、CWE 内存安全。
先读 R1/R2 审计清单与修复节，逐项复核 Q1–Q6，再全清单找新问题。

| # | 标准条目 | 方法 | R3 结果 |
|---|---|---|---|
| 1 | FREEZE 1.1 ID 规范 | 读 ipin_core.c、store/mini 探针 | 对；规范 ID 校验属实 |
| 2 | FREEZE 1.2 帧/验签/未知 type | 明文+三条加密路径探针 | Q1 已真修；见 R3-3/R3-5 |
| 3 | FREEZE 1.3 证书 | 小阶/零/非规范 subject 探针 | Q3 已真修 |
| 4 | FREEZE 1.4 备份 | test_keys/attack 复跑、读 backup | 对，归属文档化属实 |
| 5 | FREEZE 1.5/1.9 信封/FS | exact-cap/over-cap、FS 探针 | Q1 已真修；见 R3-3 |
| 6 | FREEZE 1.6 store | 名字/CR/极值往返探针 | Q2 已修；见 R3-4 |
| 7 | FREEZE 1.7 能力定级 | legacy 216 组合、cap/property | 对，P1 无回退 |
| 8 | FREEZE 1.8 加入批准 | test_join、垃圾布尔探针 | 对，垃圾值 DENY_LEVEL |
| 9 | FREEZE 2 只增不改 | FREEZE 表 1–33 对枚举 | 对；尾字段登记见 R3-5 |
| 10 | RFC 8032 | verify.c、test_aead/keys | 基本对；官方向量仍未加 |
| 11 | OWASP 输入验证 | malformed 14886、新探针 | 对；损坏状态见 R3-1/R3-2 |
| 12 | CWE 内存安全 | ASan/UBSan 全套+损坏状态探针 | 正常输入 0 失败；见 R3-1/R3-2 |
| 13 | 标准/规格/验收矩阵 | 对照 core 面、规模口径 | 无全网限制宣称；文档过期见 R3-5 |
| 14 | mini 核心面 | set_owner/陌生人/毒化/损坏状态探针 | Q5/P11 已修；见 R3-1 |

未覆盖：vendored Ed25519 逐行、常数时间实测、32 位真机、外部审计、
RFC 8032 官方向量、shell/HQ/Grid 面（另行审计）、staging 推送后 CI 实跑。

## 测试复跑（ASan/UBSan，-fno-sanitize-recover=all，隔离目录）

aead 全过、attack 90/90、cap 95/95、classify 全过、core 过
（verify real 1 fake 0）、fs 58/58、join 67/67、keys 全过、
malformed_fuzz 14886 checks 0 fails、property_fuzz 100000 轮
allows=13571 违规 0、proto 过。与 R2 修复节数字一致，无回退。

## R2 Q1–Q6 逐项复核（新对抗探针）

- **Q1 中 已真修**：inner 矩阵 -1/0/6/25/32/33/34/200 在 enc6/25/33
  三路径全拒（0），inner 1/5 正常。精确上限三路径均打包成功且自身
  unpack 成功：enc6 payload 1048519、enc25 1048503、enc33 1048495，
  帧长均为 1048707；各自 +1 字节全拒。明文 exact 1048707、over/type34/
  type200 全拒。位置 core/ipin_proto.c:134-145、160-165、511-516、811-818。
- **Q2 低 已修，残余明标**：空名、首尾空格/tab、内部 tab/LF/CR、DEL
  注册全拒；ASCII 大小写影子拒。全角 ｔutu 仍可与 tutu 并存，core 注释
  已明标 Unicode 折叠不做，属已知残余，不是修复回退。位置
  core/ipin_store.c:68-79。
- **Q3 低 已真修**：证书 subject 零、identity 点、y=0、非规范边值
  签发全拒，正常 subject 可签；篡改 subject 为 identity 点验证拒。
  位置 core/ipin_keys.c:29-48、84。
- **Q4 低 已真修**：rate now=-100/0/LONG_MIN 全拒且不建窗；正常窗口
  1/1/0、时钟回拨拒、到期恢复；started=99 拒。损坏 window_start<0+
  count=99 时按已过期重置并放行 1 次（core/ipin_store.c:356-374
  明写防溢出口径），不构成负 now 建窗。位置同上。
- **Q5 低 已真修**：mini set_owner 正常 ID 受、垃圾/超长拒且旧 owner
  保留、NULL 清除、m=NULL 拒。无 callback 与 deny-all callback 两场景：
  陌生人二级 status 执行 0，随后物主同 call_id 执行 1，毒化未复现。
  位置 shell/mini/ipin_mini.c:56-64、160-180、206-209。
- **Q6 中 已修**：private-ci-staging/core 32 个文件与现行 core 逐字节
  一致，含 FREEZE.md；shell/mini 两文件一致。core/DESIGN.md 不在
  staging，README 明写范围是非测试源码+FREEZE。shell/common 的
  backup.h/classify.h 与现行版只差后加的说明注释，无代码差异。
  未推 GitHub，CI 实跑仍未验证。

## 新问题（R3 新发现，按严重程度）

### R3-1 中：mini 损坏状态 ncaps/replay_next 越界读写
- 位置：shell/mini/ipin_mini.c:37-48、165-166、208-209。
- 复现：UBSan 独立进程三例均 rc=1：replay_next=999 时物主授权调用在
  :208 `index 999 out of bounds for char [8][65]`（越界写 call_id）；
  ncaps=-1 时 add_cap 在 :45 `index -1` 越界写；ncaps=999 时调用在
  :166 `index 8` 越界读。
- 违反：CWE-787/125、OWASP 错误处理；core 其他损坏状态（gate/rate/
  store 计数、replay guard）均 fail-closed，mini 未同口径。前提是本地
  状态已损坏，线缆帧不能直接写这两个字段，故非远程可达高危；但平台
  bug/内存损坏后会把小错放大成越界写。
- 建议：add_cap/handle 入口验 `0<=ncaps<=IPIN_MINI_MAX_CAPS`、
  `0<=replay_next<IPIN_MINI_REPLAY_MAX`，损坏 fail-closed；顺带验
  name/owner_id/l3_enabled/caps 字段终止性。

### R3-2 中：classify 对损坏 store 字段 strlen 越界读
- 位置：shell/common/ipin_classify.c:25-26、51-60；core/ipin_index.h:14-17。
- 复现：ASan 独立进程 rc=1，heap-buffer-overflow READ in strlen，
  ipin_index.h:17 ← ipin_classify.c:26 ← :60。构造：末条目 title/text/
  hash 无 NUL 且尾部计数非零字节，classify build 读出 store 分配外。
- 违反：CWE-125；core/ipin_index.c 搜索已用有界字段扫描并跳过损坏
  条目，classify 仍走无界 strlen，口径不一致。前提是 store 状态损坏；
  deserialize 正常路径不会造出无终止字段，故非线缆直接可达。
- 建议：classify 复用有界 count_sub_field 语义，损坏条目跳过或计
  OTHER；search/ranker 同改。

### R3-3 低：FS session pub 小阶/非规范点宣告被接受，随后 enc33 必拒
- 位置：core/ipin_proto.c:644-652 只拒全零 pub；717-731 pack announce
  不验小阶；733-762 unpack announce 不验小阶/可解码。
- 复现：identity 点与非规范边值 session pub 均 pack_announce=187、
  unpack=1，随后 pack_encrypted3=0（DH shared=0 被拒）。
- 违反：发送方严格/假成功面，与 Q3 证书 subject 同类不一致。不可
  利用解密（enc33 侧拒），但接收方会缓存一个永远用不了的 peer key，
  且 epoch 已推进时可能挡住后续真宣告的回滚检查。
- 建议：fs_peer_key_ok 与 pack_session_key 同口径拒小阶/不可解码点，
  复用证书 subject_pub_ok 的 [8]A 测试。

### R3-4 低：store 字段含 CR 或 last_seen 极值时序列化往返失败
- 位置：core/ipin_store.c:186-255 esc 只转义 tab/LF/backslash；
  302 deserialize 拒任何 CR；231 LONG_MIN 写成 -9223372036854775807；
  311-312 解析溢出检查过保守。
- 复现：addr/caps/status/title/text 任一含 CR，serialize=172 成功，
  deserialize=0 整库拒。last_seen=LONG_MIN 序列化尾字段
  -9223372036854775807 且 deserialize=0；LONG_MAX、LONG_MAX-1、
  -(LONG_MAX) 文本解析也全拒，1e18 正常往返。
- 违反：FREEZE 1.6 旧数据可读/序列化往返；register/append/set_status
  接受 CR 字段却写出自家解析器必拒的快照，属假成功。last_seen 极值
  现实不可达（unix 秒），CR 字段可由上报文本带入，影响面更大。
- 建议：入口拒 CR 或 esc 增加 \r 转义并保持旧解析兼容；last_seen
  解析按符号分别限界，LONG_MIN 正确输出。

### R3-5 低：协议文档三处过期/尾字段未进 FREEZE
- core/ipin_proto.h:296 写 inner_type 1..255，代码已收紧为已分配
  1..33 除信封/会话类（Q1 后注释未同步）。
- core/ipin_proto.h:397 写 FS shell/HQ 接线未做，FREEZE 1.9 与定版
  规格已写接线实现并部署、生产轮换未单独实测。
- shell/mini/ipin_mini.h:30 写 64KiB frame cap，core 单帧 payload
  安全上限现为 1MiB（mini 自身缓冲仍可配，注释口径混淆）。
- FREEZE 1.2 REGISTER 只登记 name/addr/caps，头文件已有可选
  ts/nonce 尾字段；FREEZE 1.7 CAP_CALL 只登记 5 字段，owner proof
  可选第 6 行只在 core/ipin_cap.h:90。尾字段符合只增不改，但第三方
  照 FREEZE 实现会漏掉防重放新鲜度与三级证明字段。
- 建议：同步三处注释；FREEZE 补登记 REGISTER 尾字段与 CAP_CALL
  proof 尾行（只增登记，不改语义）。

## 结论

R2 的 Q1–Q6 修复经独立探针复核全部属实，无修复回退，测试数字与
修复节一致。新问题 R3-1/R3-2 中（均需本地损坏状态前提，非线缆
直接可达）、R3-3–R3-5 低，无新高危。发布前至少修 R3-1、R3-2，
R3-4 的 CR 往返建议同批修。整体 PARTIAL，不写 PASS。

## 修复状态（2026-12-27 同日）

整体仍 **PARTIAL**。未部署、未推 GitHub、未动挂网 1000 活/魅族/真种子。
规模口径不变：涂涂未设全网限制，帧/分片/证书/回放环上限是安全/实现
边界，靠分片/多帧扩展。

- **R3-1 中 已修**：mini 新增 `mini_state_ok` 损坏状态守卫，
  `add_cap`/`handle_cap_call`/`run` 入口验
  `0<=ncaps<=IPIN_MINI_MAX_CAPS`、
  `0<=replay_next<IPIN_MINI_REPLAY_MAX`，name/owner_id/l3_enabled/
  me.id/caps name+desc/replay 槽终止性与 caps level 1–3，损坏
  fail-closed；`set_l3_enabled` 验 l3_enabled 终止性，`init` 验
  空指针/回调。位置 shell/mini/ipin_mini.c。
- **R3-2 中 已修**：classify 改有界字段扫描（同 core/ipin_index.c
  `count_sub_field` 语义），build/search/ranker 对损坏条目计
  OTHER/跳过，不再无界 strlen；index_search 负计数拒绝，extra
  规则 kw=NULL 守卫。位置 shell/common/ipin_classify.c。
- **R3-3 低 已修**：FS `session_pub_ok` [8]A 小阶/不可解码测试
  （同证书 subject_pub_ok），`fs_peer_key_ok` 与
  `pack_session_key` 收发同口径拒绝。位置 core/ipin_proto.c。
- **R3-4 低 已修**：store esc 增 `\r` 转义、split 接受 `\r`，
  含 CR 字段往返 intact（旧解析器遇 `\r` 转义整库拒绝，已明标
  FREEZE 1.6）；raw CR 快照仍拒。last_seen 序列化/解析按符号
  限界，LONG_MIN/LONG_MAX 精确往返、两端各超 1 拒绝。
  位置 core/ipin_store.c。
- **R3-5 低 已修**：proto.h inner_type 注释改已分配 1–33 除
  信封/会话类，FS 接线注释与 FREEZE 1.9 对齐，mini.h 帧上限
  改 core 1MiB 安全上限口径；FREEZE 补登记 REGISTER
  `ts/nonce_hex` 尾字段与 CAP_CALL 第 6 行 proof 尾字段、
  owner_confirm 0|1|2 语义（只增登记，不改语义）。

改动文件：shell/mini/ipin_mini.{c,h}、shell/common/ipin_classify.c、
core/ipin_store.c、core/ipin_proto.{c,h}、core/FREEZE.md；同批
同步 private-ci-staging 对应 7 文件（cmp 字节一致，未推 GitHub）。

测试（ASan/UBSan，-fno-sanitize-recover=all，隔离目录）：
对抗探针 45 项全过（mini 损坏 ncaps/replay_next/未终止字段全拒、
classify 损坏条目 OTHER/跳过、CR 字段往返 intact、LONG_MIN/MAX
精确且超界拒、FS identity 点/零/非规范 session pub 收发全拒）；
全套 aead 全过、attack 90/90、cap 95/95、classify 全过、core 过、
fs 58/58、join 67/67、keys 全过、malformed_fuzz 14886/0、
property_fuzz 10 万轮 0 违规、proto 过，无回退。

仍未验证：vendored Ed25519 逐行、常数时间、32 位真机、外部审计、
RFC 8032 官方向量、staging 推送后 CI 实跑、生产部署、普通人验证。
