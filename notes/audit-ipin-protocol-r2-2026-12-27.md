# IPIN 协议与 core 基底审计 R2（2026-12-27，修复后复核）

IPIN by Tu Caiyao Ciallo~(∠・ω< )

状态：**PARTIAL**。只读审计，未改代码、未部署、未推 GitHub、未动挂网
1000 活/魅族/真种子。证据：`shell/evidence-audit-ipin-protocol-r2-2026-12-27.log`

## 标准与清单（同 R1，14 项全项重查，不只查修复点）

标准：standard-v0.2、spec-final、core/FREEZE.md（含 §3.1 规模口径：
涂涂未设全网规模限制，单帧/单分片/证书/回放环上限是安全/实现边界）、
ACCEPTANCE、验收矩阵、RFC 8032、OWASP 输入验证/错误处理、CWE 内存安全。

| # | 标准条目 | 方法 | R2 结果 |
|---|---|---|---|
| 1 | FREEZE 1.1 ID 规范 | 读 ipin_core.c、零种子探针 | 对，P5 已修 |
| 2 | FREEZE 1.2 帧/验签/未知 type | 探针 type 0/34/200、载荷上限 | 明文帧对；加密打包见 Q1 |
| 3 | FREEZE 1.3 证书 | 探针窗口/now=0/purpose | 对，P4 已修；Q3 低 |
| 4 | FREEZE 1.4 备份 | test_keys/attack 复跑 | 对，P9 文档化属实 |
| 5 | FREEZE 1.5/1.9 信封/FS | test_aead/fs 复跑 | 对 |
| 6 | FREEZE 1.6 store | 探针 ID/影子/反序列化 | 对，P3 已修；Q2 低 |
| 7 | FREEZE 1.7 能力定级 | legacy 216 组合探针、cap/property | 对，P1 已修 |
| 8 | FREEZE 1.8 加入批准 | test_join、垃圾布尔探针 | 对（垃圾判定=DENY_UNAUTHORIZED 3） |
| 9 | FREEZE 2 只增不改 | FREEZE 表 1–33 对 ipin_proto.h 逐项 | 对，P6 已修，名称/编号一致 |
| 10 | RFC 8032 | verify.c、test_aead S+L/小阶 | 基本对，P7 文档化属实 |
| 11 | OWASP 输入验证 | malformed_fuzz 14886、新探针 | 对，Q1/Q4 低 |
| 12 | CWE 内存安全 | ASan/UBSan 全套复跑 | 0 失败 |
| 13 | 标准/规格/验收矩阵 | 对照 core 面、规模口径 | 对，无全网限制宣称 |
| 14 | mini 核心面 | 平台模拟探针两场景 | 对，P11 已修；Q5 低 |

未覆盖：vendored Ed25519 逐行、常数时间、32 位真机、外部审计、
shell/HQ/Grid 面（另行审计）、RFC 8032 官方向量。

## 测试复跑（ASan/UBSan，-fno-sanitize-recover=all，隔离目录）

aead 全过、attack 82/82、cap 95/95、classify 全过、core 过
（verify real 1 fake 0）、fs 58/58、join 67/67、keys 全过、
malformed_fuzz 14886 checks 0 fails、property_fuzz 100000 轮
allows=13571 违规 0、proto 过。与 R1 修复节数字一致。

## R1 修复逐项复核（新对抗探针，非只跑原测试）

- **P1 高 已真修**：legacy `ipin_cap_decide` 三级 3 能力×caller 1–3×
  mode 0–2×allowlisted×shared×l3_enabled 共 216 组合，allow=0/216；
  decide2 无 proof 返回 DENY_CONFIRM(3)。core/ipin_cap.c:182-189
  proof 强制 0 属实。shell 内无 legacy 调用（grep 0 处）。
- **P2 中 明文帧已真修**：pack type 0/34/200/-1 全拒（0），33 正常；
  pack 载荷 =上限 1048707 成功、超上限拒；签名未知 type 34
  unpack 接受（向前兼容，符合 FREEZE）。加密打包路径漏上限，见 Q1。
- **P3 中 已真修**：坏 ID 注册 -1、Tutu 影子 -1、坏 ID append -1；
  构造影子/坏 ID 快照反序列化整库拒（0，nnodes=0）；正常往返对。
- **P4 中 已真修**：窗口 366 天整可签、366 天+1 拒、2^64-1 拒、
  nb=0 拒；verify now=0/到期点/窗前/purpose=99 全拒。
- **P5 低 已修**：零种子拒且 out 清零（id/pub 首字节 0）。
- **P6 中 已修**：FREEZE 1.2 表 1–33 与 ipin_proto.h 枚举逐项一致。
- **P7/P9/P10 低 文档化属实**：FREEZE §3.1 写明 cofactorless 方程与
  ZIP215 边界、backup/classify 在 shell/common、seed.c 可选 vendored。
  官方向量/BCrypt 仍未做，与修复节自述一致。
- **P8 低 已修**：gate started=99/-1、rate started=99 全拒。
- **P11 中 已真修**：mini 平台模拟两场景（无 caller_approved 回调 /
  回调全拒）：陌生人二级 status 被拒且 call_id 未毒化，随后物主同
  call_id status 成功执行；陌生人三级、物主无 proof 三级均拒；
  exec_count=1/场景（只有物主 status）。

## 新问题（R2 新发现，按严重程度）

### Q1 中：加密打包三路径绕过帧载荷安全上限，inner type 可未分配
- 位置：core/ipin_proto.c:129-133 inner_type_ok 只排除 0/6/25/32/33，
  放行未分配 inner 200；134/485/782 三个 pack_encrypted* 不查
  IPIN_FRAME_PAYLOAD_MAX（只有明文 ipin_pack:44 与 unpack:68 查）。
- 复现：enc2 超上限打包成功 1048781 字节，自身 unpack 拒（0）；
  enc6 超上限打包 1048765；inner=200 打包成功（189/205 字节）。
- 违反：FREEZE 1.2 发送方严格、单帧安全上限；发送端能造出接收端
  必拒的帧，shell 若按打包成功发送即假成功/对端资源消耗不一致。
- 建议：三路径加 env_len 上限校验，inner_type_ok 只许已分配 1–33
  （除加密类）。上限仍是安全边界，非规模限制。

### Q6 中：private-ci-staging 副本仍是修复前代码，含 P1 漏洞版
- 位置：private-ci-staging/core/ipin_cap.c:177-184 legacy 仍传
  `allowlisted==1?1:0` 作 proof；与 core/ 共 12 个文件不一致
  （cap/core/index/keys/proto/store 的 .c/.h），且无 FREEZE.md。
- 风险：私有 CI 若构建 staging 副本，测的不是现行代码，P1/P2/P3/P4
  修复不进 CI；若有人从 staging 取代码发布，漏洞版出门。
- 建议：同步 staging 到现行 core 或删除副本，CI 加哈希一致检查。

### Q2 低：名字影子只防 ASCII 大小写，尾空格/全角/控制符可并存
- 位置：core/ipin_store.c:55 name_eq、64 register。
- 复现：已有 tutu 时 `tutu `（尾空格）、全角 ｔutu、空名、
  `a\tb\nc` 均可注册到其他 id 并存。序列化转义无注入，但显示名
  影子/仿冒面仍在（规格防影子只做到 ASCII）。
- 建议：名字规范化拒绝首尾空白与控制符；Unicode 折叠明标不做。

### Q3 低：证书 subject_pub 小阶点可签发
- 位置：core/ipin_keys.c:34 只拒全零。复现：subject=identity 点
  （y=1）签发成功。验消息时小阶公钥在 verify 侧被拒，实际不可用，
  属签发侧宽松不一致，非可利用漏洞。
- 建议：签发与验证同口径拒小阶。

### Q4 低：store_rate 接受负 now 建窗
- 位置：core/ipin_store.c:339。复现：now=-100 首次 allow=1 并建窗，
  now=0 时重置计数。gate 侧 now<=0 已拒，rate 侧不一致；时钟回拨
  到负数可重置限速窗。LONG_MIN 窗口探针无溢出（UBSan 未触发）。
- 建议：rate 与 gate 同口径 now<=0 拒。

### Q5 低：mini set_owner 不验 ID，超长静默截断
- 位置：shell/mini/ipin_mini.c:52。复现：79 字符截断到 57 存入，
  `not-an-id` 照存。截断后的 owner 永不匹配真物主（fail-closed，
  不放行），但部署者以为设好了，属假成功面。
- 建议：改返回 int 验规范 ID，超长/非法拒绝。

## 结论

R1 的 P1–P11 修复经独立探针复核全部属实，无修复回退，测试数字
与修复节一致。新问题 Q1/Q6 中、Q2–Q5 低，无新高危。发布前至少
修 Q1、Q6。整体 PARTIAL，不写 PASS。

## 修复状态（2026-12-27，R2 修复轮）

整体仍 **PARTIAL**。未部署、未推 GitHub、未动挂网 1000 活/魅族/真种子。
规模口径不变：涂涂未设全网限制，帧上限是可配置安全边界
（`IPIN_FRAME_PAYLOAD_MAX` 编译期可调），靠分片/多帧扩展。

- **Q1 中 已修**：`inner_type_ok` 只许已分配 1–33（除加密/会话类），
  发送与接收同口径；三条加密打包路径（type 6/25/33）加
  `env_fits_cap`，信封长度不得超帧载荷安全上限。恰好上限可打包
  并被自身 unpack 接受，超上限/inner 200/34 全拒（test_aead 新增
  6 项 + 隔离探针 enc3 三项）。
- **Q6 中 已修**：private-ci-staging/core 12 个不一致文件已同步为
  现行 core，补 FREEZE.md，shell/mini 同步；staging README 写明
  字节一致同步规则。未推 GitHub（推送等涂涂拍板），CI 哈希检查
  无法在仓内对工作树执行，靠推送前 cmp 流程。
- **Q2 低 已修**：register 名字校验非空、无首尾空格/tab、无控制符；
  Unicode/全角折叠明标不做（core 注释）。副作用：空名节点注册
  将被拒，shell 须给名字。
- **Q3 低 已修**：证书签发与验证同口径拒小阶/不可解码 subject_pub
  （[8]A 身份点测试，与 verify.c 一致）。
- **Q4 低 已修**：store_rate now<=0 拒，不建窗不重置。
- **Q5 低 已修**：mini `ipin_mini_set_owner` 改返回 int，只接受规范
  ipin1 ID，超长/垃圾整拒且不覆盖旧 owner，NULL/"" 清除；
  example_posix 检查返回值。riot/qemu 调用方忽略返回值仍兼容
  （传的是真 ID）。

测试（ASan/UBSan 隔离全套）：aead 全过（+6）、attack 90/90（82+8）、
cap 95/95、classify 全过、core 过、fs 58/58、join 67/67、
keys 全过（+2）、malformed_fuzz 14886/0、property_fuzz 10 万轮
0 违规、proto 过；隔离探针 enc3 inner200=0/overcap=0/atcap 成功、
mini owner 超长/垃圾拒、真 ID 受、拒后旧 owner 保留，PROBE OK。

仍未验证：vendored Ed25519 逐行、常数时间、32 位真机、外部审计、
RFC 8032 官方向量、staging 推送后 CI 实跑、生产部署。
