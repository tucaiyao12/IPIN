# IPIN 协议与 core 基底审计（2026-12-27）

IPIN by Tu Caiyao Ciallo~(∠・ω< )

状态：**PARTIAL**。只读审计，未改代码、未部署、未动挂网/魅族/真种子。
证据：`shell/evidence-audit-ipin-protocol-2026-12-27.log`

## 审计标准与清单（逐项执行）

| # | 标准条目 | 检查方法 | 结果 |
|---|---|---|---|
| 1 | FREEZE 1.1 ID 57 字符规范编码 | 读 ipin_core.c、探针非规范公钥 | 基本对，见 P5 |
| 2 | FREEZE 1.2 帧格式/验签/未知 type | 读 ipin_proto.c、test_proto/malformed | 对，见 P2/P8 |
| 3 | FREEZE 1.3 三层密钥证书 | 读 ipin_keys.c、探针窗口 | 见 P4 |
| 4 | FREEZE 1.4 种子备份 | shell/common/ipin_backup.c、test_keys/attack | 对，见 P9 |
| 5 | FREEZE 1.5/1.9 加密信封/前向保密 | test_aead 44 项、test_fs 58/58 | 对，type6 已停发 |
| 6 | FREEZE 1.6 store 序列化 | 读 ipin_store.c、探针注册 | 见 P3 |
| 7 | FREEZE 1.7 能力定级/共享公开隔离 | test_cap 92/92、property_fuzz 10 万轮 | 见 P1 |
| 8 | FREEZE 1.8 分层加入批准 | test_join 67/67、探针垃圾布尔 | 对 |
| 9 | FREEZE 2 只增不改 | 对比类型表 1–33 与文档 | 见 P6 |
| 10 | RFC 8032 Ed25519 | verify.c S<L/小阶拒绝、test_aead 伪造项 | 基本对，见 P7 |
| 11 | OWASP 输入验证/错误处理 | malformed_fuzz 14874 checks | 对，见 P8 |
| 12 | CWE 内存安全 | ASan/UBSan 全套复跑 | 0 失败，见 P10 |
| 13 | 标准 v0.2/定版规格/验收矩阵 | 逐节对照 core 面 | 见 P6 |
| 14 | mini 核心面 | 读 shell/mini/ipin_mini.c | 见 P11 |

清单覆盖：14/14 项已查。未覆盖：vendored Ed25519 逐行、常数时间实测、32 位真机、外部审计、shell/HQ/Grid 面（另行审计）。

## 测试复跑（ASan/UBSan，隔离目录）

- test_aead 全过、test_attack 82/82、test_cap 92/92、test_classify 全过
- test_core 过、test_fs 58/58、test_join 67/67、test_keys 全过
- test_malformed_fuzz 14874 checks 0 fails、test_property_fuzz 100000 轮 0 违规、test_proto 过
- 注：attack/classify/keys 需 shell/common 的 backup/classify 源文件，core 单独链接不过（见 P9）

## 问题清单（按严重程度）

### P1 高：legacy `ipin_cap_decide` 仍可被误用放行三级
- 位置：core/ipin_cap.c:182-189。探针实测 `legacy_cap_l3=0`（ALLOW），decide2 无 proof 返回 DENY_CONFIRM。
- 违反：定版规格 §6 三级须物主证明。头文件已警告不用，但函数仍公开链接，shell 误用即自报确认放行。
- 建议：删除或改名加编译警告，CI grep 禁止 node 路径调用。

### P2 中：`ipin_pack` 接受未分配 type，`ipin_unpack` 无载荷上限
- 位置：core/ipin_proto.c:42。探针 `pack_type200=132` 成功打包未分配类型。
- 违反：FREEZE 2 发送方严格只发已冻结格式。unpack 对 4GiB plen 只做等长校验，验签 CPU/内存上限靠 shell，core 无上限常量。
- 建议：pack 只许已分配 type；core 定义最大帧长或文档明写 shell 必须先限长。

### P3 中：store 注册不验 ID 规范性，名字大小写可影子
- 位置：core/ipin_store.c:45-54。探针 `not-an-ipin-id` 注册成功，`Tutu` 与 `tutu` 两节点并存。
- 违反：FREEZE 1.1 身份唯一、规格名字防影子。core 层把校验全推给 shell。
- 建议：register/append 验 ipin_pub_from_id；名字规范化（casefold）后查重。

### P4 中：证书窗口无上限，now=0 可验
- 位置：core/ipin_keys.c:29,68。探针 not_after=2^64-1 签发成功，now=0 验证通过。
- 违反：FREEZE 1.3 时间密钥应短/中寿命；FS 会话已有 366 天上限，证书没有。
- 建议：证书窗口上限、now=0 拒绝，与 FS 口径一致。

### P5 低：零种子可建身份，非规范公钥别名靠哈希挡住
- 位置：core/ipin_core.c:42。探针零种子建身份成功；y+p 非规范公钥别名 ID 验签失败（哈希含公钥字节），未构成冒充。
- 建议：identity_from_seed 拒全零种子（与加密路径 tripwire 一致）。

### P6 中：FREEZE 类型表不完整，第三方照 FREEZE 实现会缺类型
- FREEZE 1.2 表只列 type 1–6，7–25 只在 ipin_proto.h 注释，26–33 在 1.7–1.9。规格 §19 最小类型表也只列 1–5、30、31。
- 违反：FREEZE 自称代码冲突以本文件为准，但类型全表不在本文件。
- 建议：FREEZE 补 7–33 全表一行式登记。

### P7 低：Ed25519 验证为 cofactorless，R 小阶未单独拒绝
- verify.c 已拒 S>=L、小阶公钥；R 小阶靠方程与编码比较挡。RFC 8032 允许此式，但与 ZIP215 实现互通边界未文档化。
- 建议：文档明写验证方程与互通边界；补 RFC 8032 官方测试向量进 test_core。

### P8 低：gate/rate 损坏状态不全 fail-closed
- 探针 cap_gate started=99 被接受并计数（core/ipin_cap.c:388-392 只查 started 真假）。
- 建议：started 只认 0/1，store_rate 同。

### P9 低：backup/classify 代码在 shell/common 不在 core
- FREEZE 1.4 备份格式是协议面，实现却移出 core，core 测试单独链接失败，易漏测。
- 建议：文档明写归属，CI 固定带 shell/common 源文件跑 core 测试。

### P10 低：core/seed.c 做 OS 随机，与纯核心口径冲突
- seed.c 用 /dev/urandom/CryptGenRandom，FREEZE 3 写核心不取随机。CryptGenRandom 已过时。
- 建议：移出 core 或明标可选；Windows 改 BCryptGenRandom。

### P11 中：mini 回放先记后验、陌生人默认二级
- shell/mini/ipin_mini.c:155-170：call_id 在授权前写入回放环，攻击者可毒化 call_id 拒绝服务；caller_approved 为空时非物主默认 caller=2 读。
- 建议：授权通过后再记回放；无批准名单时陌生人默认一级。

## 结论

core 骨架与冻结协议基本一致，恶意输入与权限不变量实测强。发布前至少修 P1、P2、P3、P6、P11。整体 PARTIAL，不写 PASS。

## 修复状态（2026-12-27，涂涂确认规模未设限制）

整体仍 **PARTIAL**，未部署、未推 GitHub、未动挂网/魅族/真种子。
规模口径：涂涂没有设全网规模限制。单帧长度、单分片节点/条目、
证书/证明寿命、回放环均为实现/安全边界，靠分片、多帧、重签发
扩展，不写成协议全网限制。

| 项 | 状态 | 修法 |
|---|---|---|
| P1 高 legacy cap_decide | 已修 | proof 强制 0，三级永不放行；放行路径改 decide2+证明；property fuzz 不变量加强为 legacy 永不放行三级 |
| P2 中 pack 未分配 type / unpack 上限 | 已修 | pack 只许 1–33；`IPIN_FRAME_PAYLOAD_MAX` 默认 1MiB 安全上限（可编译期调，接收方须一致），pack/unpack 双拒；签名未知 type 接收兼容保留 |
| P3 中 store ID/名字影子 | 已修 | register/append 验规范 ipin1 ID；名字 ASCII 大小写不敏感查重与查找 |
| P4 中 证书窗口/now=0 | 已修 | 窗口上限 366 天，nb=0、now=0 签发/验证均拒 |
| P5 低 零种子 | 已修 | 拒绝且 out 清零 |
| P6 中 FREEZE 类型表 | 已修 | 补全 7–33 全表；规格 §19 最小表仍是子集，FREEZE 为全表 |
| P7 低 Ed25519 方程 | 已文档化 | FREEZE §3.1 写明 cofactorless 方程与 ZIP215 边界；官方向量未加，逐行审计未做 |
| P8 低 gate/rate 损坏状态 | 已修 | started 只认 0/1，其余 fail-closed |
| P9 低 backup/classify 归属 | 已文档化 | FREEZE §3.1 明写 shell/common，core 测试带 common 源 |
| P10 低 seed.c OS 随机 | 已文档化 | vendored 可选（ED25519_NO_SEED），非纯核心路径；BCrypt 迁移未做 |
| P11 中 mini 回放/陌生人默认 | 已修 | 授权后才记 call_id；无批准名单陌生人默认一级；example_posix 无名单回调改 fail-closed |

复跑（ASan/UBSan 隔离）：aead 全过、attack 82/82、cap 95/95
（原 92 + 新增 3）、classify 全过、core 过、fs 58/58、join 67/67、
keys 全过、malformed_fuzz 14886 checks 0 fails（原 14874 + 新增 12）、
property_fuzz 10 万轮 0 违规、proto 过、mini cap 11/11。

仍未修/未验证：vendored Ed25519 逐行与常数时间、RFC 8032 官方
向量、32 位真机、外部审计、Windows BCryptGenRandom、生产部署
与普通人验证。旧 store 文件若含非规范 ID 或大小写影子名，加载
将整库拒绝（fail-closed，须人工清理后迁移）。
