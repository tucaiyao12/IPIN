# IPIN 安全审计报告（2026-12-26，PARTIAL）

范围：加密信封 type 6 自组构造（`core/ipin_proto.c` 审计前版本）+ 直接相连的外层签名
`core/verify.c` + 调用方随机源（linux/windows/mesh shell）。证据：
`shell/evidence-security-2026-12-26.log`。未发布、未推 GitHub。协议只加不改：
旧 type 6 语义不动，新增加密信封 type 25。

结论先行：type 6 自组构造本身的加密/MAC 顺序没有低级错误，但**没有重放保护、
发送者未绑定、小阶点可伪造/可解密**三处实证漏洞，且所有调用方把 counter 填成
`time(0)` 秒级时间戳。已换标准 AEAD（XChaCha20-Poly1305，新 type 25）并修掉
能修的；type 6 降级为只解密兼容、发送端全部切 type 25。仍是 PARTIAL：
重放 guard 是内存环（重启/环绕后窗口重开）、无前向保密、vendored Ed25519
原语未逐行审计，见第 5 节未审计/未修复项。

## 1. 审计前构造（type 6）

```
payload = eph_pub(32) | counter u64 BE | ciphertext | tag(16)
明文 = inner_type(1) | inner_payload
DH: 临时 Ed25519 密钥对 x 收件人身份公钥（ed25519_key_exchange，
    Ed25519->Montgomery 转换，等价 X25519）
KDF: SHA512("IPIN-ENC-1"||shared||eph_pub||recipient_pub) -> enc_key
     SHA512("IPIN-MAC-1"||shared||eph_pub||recipient_pub) -> mac_key
加密: SHA512(enc_key||counter||block) 密钥流 XOR（计数器模式）
tag: SHA512(mac_key||eph_pub||counter||ciphertext)[0..16)
     先加密后 MAC，解密前常数时间比较
外层: v1 帧 Ed25519 签名（sender_id 内嵌公钥）
```

做对的：encrypt-then-MAC、验 tag 后才解密、常数时间比较、ENC/MAC 域分离、
KDF 绑 eph_pub+recipient_pub、tag 128 位、密钥流块计数器与 counter 分字段
（不相加，无进位串扰）。截断到 16 字节的前缀 MAC 使 SHA512 长度扩展拿不到
完整状态、密钥流输入定长，长度扩展在此构造下不可利用（分析判断，未做
形式化证明）。

## 2. 实证漏洞（审计前 PoC，全部复现）

| # | 漏洞 | 实证 | 影响 |
|---|---|---|---|
| F1 | **无重放保护**：`ipin_unpack_encrypted` 不记已收帧，counter 从不检查 | 同一帧连解 3 次全成功 | 中继/HQ 都能看到密文帧，截获后重投递即重复执行。mesh 目的地路径还绕过 relay 去重（dst==me 在去重前返回），`delete` 类请求可被重放执行 |
| F2 | **发送者未绑定**：KDF/MAC 不含 sender | 截获信封换攻击者身份重签，收件人照常解密，内容是原发送者的、sender 显示攻击者 | 内容出处与 sender 字段可脱钩；靠内容本身信任的逻辑会被骗（mesh 按 sender 定级，所以重包是降级不是提权，但出处混淆成立） |
| F3 | **小阶点 shared=0**：DH 后不查 shared 是否全零 | eph_pub=单位元（y=1）时 shared 全零，陌生人用 shared=0 算出 enc/mac 密钥伪造信封，收件人解密成功；反向：给小阶点 recipient_id 发信，陌生人直接解出明文 `delete\tentry1`。y=0、y=p-1 等候选同样 shared=0 | 信封可伪造（冒充"加密给我的"内容）、给恶意 id 发的秘密对所有人可读 |
| F4 | **counter=time(0)**：linux/windows/mesh 共 4 处调用全填秒级时间戳 | 同 eph_seed+同秒+同收件人两帧 ct XOR == pt XOR（two-time pad） | 安全性全押 eph_seed 永不重复；随机源一重复（快照回滚/fork/短读）同秒即密钥流重用。counter 还泄露发送秒 |
| F5 | **随机源失败静默**：mesh `random_bytes` fopen/短读失败时留未初始化栈字节继续；`core/seed.c` fread 不查返回值；全零 eph_seed 不拒绝 | 零 seed 打包成功（临时私钥公开可推导） | 随机源出问题时从"报错"变"用可预测密钥加密" |
| F6 | **inner_type 接收不校验**：打包禁 6/0，解包照收 | 手工构造 inner_type=6/0 信封解包成功 | 类型混淆面（嵌套信封/未知类型进分发逻辑） |
| F7 | **长度溢出**：`ipin_pack` total=HEAD+plen+SIG 先加后查；plen>u32 截断帧头；`ipin_unpack` HEAD+plen+SIG 在 32 位 size_t 上可回绕 | 代码审查（本机无 32 位工具链，未实测回绕） | 32 位目标（ESP32 类）伪造 plen 近 4GiB 可绕过长度检查读越界 |
| F8 | **外层签名小阶公钥可伪造**：verify 不查 A 小阶 | sender pub=单位元、R=基点、S=1 的手造签名验过 | 任何人可冒充小阶点 id 发帧（诚实 id 不受影响，但注册/信任逻辑若收了这种 id 即被冒充） |
| F9 | **签名 S 延展性**：只查 S 顶 3 位，不查 S<L | 诚实签名 S+L 后仍验过 | 同一消息两份有效签名，绕过按签名去重的逻辑 |
| F10 | 密钥材料不擦除：eph_priv/shared/enc_key/mac_key 留栈 | 代码审查 | 内存转储/后续栈复用泄露面（低） |

设计层固有限制（非 bug，须明说）：

- **无前向保密（对收件人）**：收件人身份私钥日后泄露，历史截获密文全解。
  一次性离线信封的固有问题，修要预密钥/棘轮，属协议大改，未做。
- 身份密钥双用：同一 Ed25519 密钥既签名又做 DH（转换）。跨协议风险存在，
  本次靠域分离字符串隔离，未做密钥分离改造。
- 元数据全裸：sender/recipient/长度/时序中继与 HQ 可见，无填充。
- KDF 是裸 SHA512 拼接（非 HKDF）：字段全定长无歧义，shared 经哈希后使用，
  实践可接受，但无标准证明。

## 3. 修复：新 type 25 = XChaCha20-Poly1305

只加不改：type 6 帧格式与语义一字未动；新增 type 25（下一个空号，23/24 已被
mesh 占用）。旧接收方验签后忽略未知 type 25（与所有追加 type 同规则）。

```
type 25 payload = eph_pub(32) | nonce(24) | ciphertext | tag(16)
明文 = inner_type(1) | inner_payload（inner_type 1..255，禁 6/25 嵌套）
DH 同 type 6，但 shared 全零双向拒绝（小阶 eph_pub / recipient pub）
key = SHA512("IPIN-AEAD2-KEY"||shared||eph_pub||recipient_pub||sender_pub)[0..32)
AAD = "IPIN-ENCRYPTED2" || sender_id(57) || recipient_pub || eph_pub || nonce
AEAD = XChaCha20-Poly1305（RFC 8439 + HChaCha20），nonce 24 字节随机
```

- 发送者绑定进 key+AAD：换身份重包必失败（F2 修）。
- 随机 24 字节 nonce 取代 time(0) counter（F4 修）：nonce 与 eph_seed
  须同时重复才重用 key+nonce；全零 seed/nonce 拒绝（调用方 bug 绊线）。
- AEAD 实现放 `core/ipin_proto.c` 内（不新增文件，现有 9 处 build 列表
  全不用改）；`--gc-sections` 下不用加密的节点不带这份代码（实测见下）。
  原语以 `ipin_aead_encrypt/decrypt` 暴露供向量/跨语言互通核对。
- 重放 guard `ipin_enc_guard` + `ipin_unpack_encrypted_g`（type 6/25 通用）：
  记最近 256 个已认证信封的 `SHA512("IPIN-ENC-GUARD"||sender_id||eph_pub||type)[0..16)`
  环形覆盖，只在认证成功后记录（伪造帧不能毒化 guard；但任何人都能合法
  加密给你填满环、挤掉旧条目——guard 是缩小窗口不是关死，头文件明写）。
  重放时明文缓冲擦除。guard 4KiB，调用方分配、非线程安全须串行访问。
  mesh 目的地走 guard；mesh 的 RESULT 窥探路径不记 guard（否则同一帧
  目的地二次解密会被自己拒），请求由目的地 guarded 路径恰好消费一次。
- 旧信封不改线格式的修复同步生效：shared=0 拒绝、全零 seed 拒绝、
  inner_type 校验、长度溢出上限（plen>u32/溢出 size_t 拒绝，unpack
  先比后加）、密钥擦除（F3/F5/F6/F7/F10 修）。
- `core/verify.c`：S<L 检查 + 小阶公钥拒绝（[8]A=单位元即拒；诚实密钥
  素数阶永不误拒）（F8/F9 修）。
- 随机源 fail-closed：mesh `random_bytes` 失败直接退出报错（英文），
  `core/seed.c` 短读返回错误；linux/windows enc-send 一次取 seed+nonce
  并查全（F5 修）。
- 调用方切换：linux/windows `enc-send` 发 type 25、`enc-listen` guarded
  双收 6/25；mesh 两处发送切 type 25、目的地 guard。`gen_win.py` 同步
  生成规则，Windows shell 已重新生成（未在 Windows 编译验证）。

兼容策略（说清）：

| 方向 | 结果 | 实测 |
|---|---|---|
| 新 -> 新 | type 25，guard 防重放 | E2E 通，篡改拒（exit 2） |
| 旧 -> 新 | type 6 照常解密（guard 同样防重放） | 旧二进制 enc-send -> 新 enc-listen 通；预审计代码生成的 type 6 帧 hex 嵌进 test_aead 永久回归 |
| 新 -> 旧 | 旧接收方验签后忽略/拒未知 type 25，**不会误解** | 新 enc-send -> 旧 enc-listen 报 ENC REJECT exit 2 |
| 发送方回退 | 需确认对方收到时，先探活/等 ack，确认对方是旧版才回退 type 6；默认不回退（回退即重开 F1/F2） | 策略已写进 ipin_proto.h type 25 注释；自动探活回退未实现 |

## 4. 实测证据（2026-12-26 本机，详见 evidence log）

- AEAD 正确性三方互核：独立 Python 参考实现（大整数 Poly1305）先过
  RFC 8439 §2.5.2 Poly1305 向量与 §2.8.2 ChaCha20-Poly1305 向量，再与
  系统 libsodium `crypto_aead_xchacha20poly1305_ietf` 200 例随机零差异；
  C 实现与 libsodium 500 例随机（aad 0..79B、明文 0..399B）零差异。
- `core/test_aead.c` 43 项全过：向量、长度 0..200 往返+篡改、type25
  往返、eph/nonce/ct/tag 各区域篡改（有效外层签名下）全拒、重放拒且
  明文擦除、换身份重包拒、截断/延长拒、小阶双向拒、零 seed/nonce 拒、
  旧 type6 帧解密+guard 重放拒、inner_type/超大 plen/伪造 payload_len 拒、
  guard 环满不锁死、小阶公钥伪造签名拒、S+L 拒、诚实签名仍过。
- core 回归：test_core/test_proto/test_keys/test_classify/test_aead 全 exit 0。
  ASan 全程干净；UBSan 报 vendored `fe.c:735` 负数左移（既有问题，见未审计项）。
- E2E（本地 HQ）：新->新 type25 通、--tamper 拒、旧 type6->新通、新->旧拒。
- mesh 回归 test_mesh.py FAILURES=0（中继字节数 5012->5252，差 240 =
  15 帧 x 16B 线上开销，与预期一致）。
- 体积（同 harness、同 -Oz+gc-sections+strip 对照）：
  - 用 type6 旧代码 75,824B；用 type25 新代码 79,920B（**+4,096B，+5.4%**，
    ChaCha20+Poly1305+guard 逻辑）。
  - 新代码但只用 type6 入口 75,824B（与旧版相同：AEAD 被 gc-sections
    丢弃，安全修复本身零体积代价）。
  - 线上开销：type6 56B/帧 -> type25 72B/帧（**+16B/帧**，nonce 24 换 counter 8）。
  - guard RAM 4KiB（256x16B）+16B 计数，调用方静态分配。
  - linux shell 116,864B、mesh 104,968B（重编后；与旧二进制差含同期其他
    任务改动，不作纯增量口径，纯增量以上面 harness 为准）。

## 5. 未审计 / 未修复（如实标）

- **重放窗口未关死**：guard 内存环 256 条，重启后、环绕后、被合法信封
  填满挤掉后，旧帧可再投递。持久化 guard（落盘 eph 哈希）未做；
  enc-listen 是一次性进程，跨进程重放它防不住（目的地长驻节点才有效）。
- **无前向保密**（收件人密钥泄露解历史密文）、身份密钥签名/DH 双用、
  元数据无填充：设计层，未改。
- **vendored 原语未逐行审计**：orlp Ed25519 的 fe/ge/sc/sha512/key_exchange
  只做了黑盒与向量级核对；UBSan 已报 `fe.c:735` 负数左移 UB（实践中
  gcc/clang 行为稳定，但严格说未定义）；常数时间性未测（key_exchange
  ladder 结构上是常数时间的，未做时序测量）；`ge_frombytes_negate_vartime`
  本就变时。
- KDF 非 HKDF、无形式化证明；AEAD 本体是标准构造且经 libsodium 互核，
  但 key/AAD 组装是本项目自定的，未经第三方审计。
- DoS 面未系统测：任一已签名帧触发 DH+AEAD 的 CPU 成本、guard 填满、
  HQ 队列里 type25 帧的积压策略，均未压测。
- Windows shell 只重新生成未编译/未运行；Android/macOS/mini/wasm 构建
  未重编验证（AEAD 在 ipin_proto.c 内、构建列表不变，预期可编，未实测）。
- 32 位目标长度溢出修复只做了代码级检查（本机无 32 位工具链），未实测。
- 自动探活回退 type6 未实现（策略已定，代码未做）；生产节点（阿里云 HQ、
  真机）未升级、未验证——HQ 只转发密文不解密，升级与否不影响 type25
  透传，但未实测不写通。
- FREEZE.md 未改（协议文档变更等涂涂拍板，同 type 7-24 先例）：
  type 25 与 type6 弃用状态目前只记在 `core/ipin_proto.h` 与本报告。
