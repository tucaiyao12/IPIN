# IPIN 核心基底安全检查（2026-12-26，PARTIAL）

范围：`core/` 全部（身份/协议帧/加密信封/三层密钥/存储/检索分类 +
vendored Ed25519）。承接同日信封审计 `notes/security-audit-2026-12-26.md`
（type25 AEAD 已做），本轮查其余面。证据：
`shell/evidence-core-audit-2026-12-26.log`，攻击回归 `core/test_attack.c`
58 项。未发布、未推 GitHub。协议冻结未破：无线格式变更，只收紧
接收校验、追加带 issuer 的 API 变体（旧 API 保留）。

## 实证漏洞（修复前 PoC 全复现）

| # | 漏洞 | 实证 | 影响 |
|---|---|---|---|
| C1 | **ID 别名**：id_decode 不查长度/填充位 | 末字符翻填充位得到另一 id 字符串，公钥相同、签名验过；超长 id 也接受 | 一身份多字符串，绕过按字符串键的注册表/权限表/去重，冒充与影子身份 |
| C2 | **type 0 帧接受**：pack 禁 0，unpack 收 0 | 手签 type0 帧 unpack 成功 | 类型混淆面 |
| C3 | sign NULL 消息+len>0 返回成功 | `ipin_sign(me,NULL,5)` ret=1（哈希空串） | 调用方 bug 静默变签空消息 |
| C4 | **session guard 不绑 issuer** | 任意 issuer 的 session cert 都消费；同 subject+nonce 换 issuer 被误判重放 | 调用方拿不到"谁的 session"；跨 issuer 碰撞 DoS |
| C5 | 备份解析松：头行带尾巴、重复字段、内嵌 NUL 全接受 | `IPIN-BACKUP-1JUNK`、双 seed 行 import 成功 | 影子字段混淆；小缓冲导出留半截 seed hex |
| C6 | **节点重名影子**：同名不同 id 双注册 | find_name 只回第一个 | 按名中继/查找被先注册者劫持 |
| C7 | 存储反序列化：`Nevil` 当 N 记录、last_seen 溢出、超容量静默截断还报成功、负时间丢失 | Nevil 入库、时间变垃圾值、300 节点加载 256 报 ok | 快照同步静默丢数据/假记录注入 |
| C8 | 计数/指针不设防：register NULL/空 id 成功、class_index nentries 超界 OOB 写、guard 计数损坏 OOB | ASan heap-buffer-overflow 实证 | 崩溃/内存破坏（调用方或损坏状态触发） |
| C9 | 分类权重溢出、超长查询二次扫描 | weight=2e9 分数溢出；查询无上限 | UB + DoS 面 |
| C10 | vendored 负数左移/有符号移位溢出 UB（fe/ge/sc 多处） | UBSan 多点报错（fe.c:721 等） | 严格 UB，优化器可假设不发生 |

## 修复（越简单越安全，无线格式变更）

- ID 只认规范形式：恰 57 字符 + 重编码比对（填充位必零）；编解码改
  无符号+掩码，无溢出。诚实 id 不受影响，别名 id 全拒。
- unpack 拒 type 0；pack/信封查 sender id 长度；payload 用 memmove
  （别名安全）；sign/verify NULL+len>0 拒；AEAD 原始 API 长度上限防
  ChaCha 计数器回绕；重放 guard 计数 clamp。
- 新增 `ipin_cert_verify_msg_from` / `ipin_session_consume_from`
  （expected_issuer 钉住信任的 layer-1 id，旧 API 保留并注明
  "任意 issuer"）；session 重放键改 hash(issuer|subject|nonce)，
  条目仍 40B。
- 备份：头行精确匹配、内嵌 NUL 拒、字段重复拒、导出名 ≤63 与
  导入一致、导出先算总长（小缓冲不留半截 seed）、秘密擦除。
- 存储：NULL/空 id 拒；同名不同 id 注册拒（调用方须查返回值）；
  计数 sanity；反序列化只认精确 `N`/`E`、last_seen 溢出/非法拒、
  超容量/重名冲突整载失败且留空库（不半载、不静默截断）；
  负 last_seen 往返。
- 检索/分类：查询 ≥512B 直接 0（长于最长字段不可能命中，顺带
  限扫描）；nentries clamp；权重 cap 100、boost cap 1000。
- fe/ge/sc 负数左移改乘法、fe_tobytes 移位改无符号，语义不变。

## 实测

- `core/test_attack.c` 58/58（别名/超长/短/大写 id、type0、截断/
  延长/伪造 plen 4GiB、篡改/换 sender、信封重放/错收件人/篡改、
  损坏 guard、issuer 钉住/重放/跨 issuer、过期/伪造 cert、备份
  头/重复/NUL/长名/小缓冲、重名影子、Nevil、时间溢出、300 节点、
  负时间、损坏计数、超长查询、权重溢出、class index clamp）。
- 全回归 test_core/test_proto/test_keys/test_classify/test_aead/
  test_attack 在 ASan+UBSan（fno-sanitize-recover）下全 exit 0，
  UBSan 零报告（修复前 fe.c:735 等多点）。
- 随机畸形 fuzz 20 万轮（帧/信封/反序列化/备份/cert）ASan+UBSan
  干净。
- Linux shell 以新 core 编译通过（未替换现网二进制）。
- 体积同 harness（-Oz+gc-sections+strip，全核心入口）：文件
  96,384B -> 96,384B（页对齐不变）；text 82,748 -> 83,973B
  （+1,225B，+1.5%）。

## 未验证 / 风险（如实标）

- **兼容风险**：旧 store 快照若含同名不同 id 节点，新反序列化
  整载失败留空库。部署到 HQ 前须先查现网 store.txt 有无重名，
  有则先清理再升级。别名 id 若已被注册进现网（概率低），新
  verify 会拒其帧。
- 各 shell 二进制（linux/win/android/mac/mesh/wasm/APK）未重编
  部署；生产节点仍跑旧 core。
- vendored Ed25519 仍未逐行审计、常数时间未测；ge_frombytes
  非规范公钥编码（y+p，仅 y<19 时存在）未处理；无前向保密、
  身份密钥双用、元数据无填充（设计层，见信封审计）。
- 帧长上限仍由 shell 负责（core 只查 plen 与实际长度一致）；
  DoS 压测未做。32 位目标未实测。
