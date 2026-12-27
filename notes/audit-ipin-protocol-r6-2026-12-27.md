# IPIN 协议与 core 基底审计 R6（2026-12-27，R5 修复后复核）

IPIN by Tu Caiyao Ciallo~(∠・ω< )

状态：**PARTIAL**。**内部标准完成（2026-12-27 涂涂标注）**：R1–R6 内部标准审计已知问题清零，无高无中；外部审计、Ed25519 逐行、常数时间、32 位真机、普通人验证未做，整体仍 PARTIAL，不写 PASS。只读审计，未改代码、未部署、未推 GitHub、未动挂网
1000 活/魅族/真种子。证据：`shell/evidence-audit-ipin-protocol-r6-2026-12-27.log`

## 标准与清单（同 R1–R5，14 项全项重查）

标准：standard-v0.2、spec-final、core/FREEZE.md（含 §3.1 规模口径：
涂涂未设全网规模限制，单帧/单分片/证书/回放环上限是安全/实现边界）、
ACCEPTANCE、验收矩阵、RFC 8032、OWASP 输入验证/错误处理、CWE 内存安全。
先读 R1–R5 审计清单与修复节，逐项复核 R5-1 与 HQ 钉，再全清单找新问题。

| # | 标准条目 | 方法 | R6 结果 |
|---|---|---|---|
| 1 | FREEZE 1.1 ID 规范 | store/mini 探针 | 对；见 R6-2 低 |
| 2 | FREEZE 1.2 帧/验签/未知 type | 全套+探针 | 对；RESULT 见 R6-3 低 |
| 3 | FREEZE 1.3 证书 | test_keys 复跑 | 对 |
| 4 | FREEZE 1.4 备份 | test_keys/attack 复跑 | 对 |
| 5 | FREEZE 1.5/1.9 信封/FS | test_aead/fs 复跑 | 对 |
| 6 | FREEZE 1.6 store | 全套复跑 | 对 |
| 7 | FREEZE 1.7 能力定级 | cap/property 复跑 | 对 |
| 8 | FREEZE 1.8 加入批准 | test_join 复跑 | 对 |
| 9 | FREEZE 2 只增不改 | FREEZE/proto.h 对照 | 对；名字卫生/HQ 钉已登记 |
| 10 | RFC 8032 | verify/test 复跑 | 基本对；官方向量仍未加 |
| 11 | OWASP 输入验证 | malformed 14886+新探针 | 对；见 R6-1 低 |
| 12 | CWE 内存安全 | ASan/UBSan 全套 | 0 失败 |
| 13 | 标准/规格/验收矩阵 | 规模口径/文档核对 | 无全网限制宣称 |
| 14 | mini 核心面 | name/pin/capcall 探针 | R5-1/HQ 钉已真修；见 R6 低项 |

未覆盖：vendored Ed25519 逐行、常数时间实测、32 位真机、外部审计、
RFC 8032 官方向量、shell/HQ/Grid 面（另行审计）、staging 推送后 CI 实跑。

## 测试复跑（ASan/UBSan，-fno-sanitize-recover=all，隔离目录）

aead 全过、attack 90/90、cap 95/95、classify 全过、core 过
（verify real 1 fake 0）、fs 58/58、join 67/67、keys 全过、
malformed_fuzz 14886 checks 0 fails、property_fuzz 100000 轮
allows=13571 违规 0、proto 过。与 R5 修复节数字一致，无回退。
（/tmp 满，构建改 workspace 隔离目录 shell/scratch-r6，TMPDIR 同目录。）

## R5-1 与 HQ 钉复核（新对抗探针，mock 平台）

- **R5-1 低 已真修**：LF/tab/空/首尾空格/CR/0x01/0x7f 名 init 全拒
  且 load/save 种子副作用 0 次；48 字符整拒（load=0）、47 受；
  内空格/UTF-8 名受。位置 shell/mini/ipin_mini.c:25-38 name_ok、66。
- **HQ 钉 已真修（可选）**：垃圾/超长 pin 拒、坏 pin 不覆盖旧钉；
  钉后陌生人 RESULT 被忽略、HQ ok 注册+心跳 run=1；仅陌生人 ok
  run=-1；清钉后未钉口径恢复（陌生人 ok 被接受，FREEZE 1.2 已
  文档化连接即信任边界，未钉不得宣称已验证 HQ 身份）。
  位置 ipin_mini.c:129-137 set_hq_id、330 wait_result 钉检查。
- staging ipin_mini.c/.h、FREEZE.md 与现行 cmp 一致，未推 GitHub。
- 钉范围核：钉后陌生人直发 CAP_CALL（不经 HQ）仍进权限判定，
  status 二级无批准名单被拒、exec=0。钉只管 RESULT，权限面不靠钉，
  与文档口径一致，不单列问题。
- desc 0x01/DEL 仍接受，FREEZE 只禁 `:`/LF/CR/tab，规格内残余
  （R5 已记），不重复定级。

## 新问题（R6 新发现，按严重程度）

### R6-1 低：set_hq_id/set_owner 在 init 前调用静默被 init 抹掉
- 复现：清零结构体上 set_hq_id=1、set_owner=1，随后 init=1，
  pin_kept=0、owner_kept=0（init memset 全结构体）。头文件未写
  调用顺序（init 后再 set），属 API 顺序假成功面：部署者以为钉了
  HQ/设了 owner，实际未钉（回落连接信任边界）/无 owner。
  本地部署者输入、非线缆攻击面，故低。重 init 同理抹 caps/
  pin/owner/replay 环（回放记录清零），一并明标。
- 建议：头文件明写顺序，或 set_* 在未 init（pf 为空）时拒绝。

### R6-2 低：mini_state_ok 对 hq_id/owner_id 只验长度不验规范性
- 复现：hq_id 改成 57 字符垃圾后 add_cap=1（状态守卫放行），
  run=-1（RESULT 永不匹配）。owner_id 同理只验终止/长度。
  fail-closed（不误放行），但与 R3-1 损坏状态守卫口径不一致：
  损坏 pin 不在入口被拒、只表现为连不上，排障误导。本地损坏
  状态前提，非线缆面，低。
- 建议：state_ok 对非空 hq_id/owner_id 加 ipin_pub_from_id 校验。

### R6-3 低：wait_result 的 ok/pending 只验前缀无词界
- 复现：钉 HQ 后 RESULT `okay not-ok` 被当 ok，run=1。
  FREEZE 未定 RESULT 文法词界，HQ 现行只发 `ok ...`/`pending ...`/
  `err ...`；钉的签名者本就是受信 HQ，未钉又是连接信任边界，
  实际影响疑似只到协议文法不严，故低。
- 建议：FREEZE 登记 RESULT 首词文法，wait_result 验 `ok` 后须
  空格/行尾/串尾，pending 同理。

### 疑似（未定级）：run 的 interval_ms 负值
- interval=-5000、heartbeats=3 时 run=3，sleep_ms 被以负值调用
  2 次；heartbeats<0（forever）+负 interval 会无间隔心跳刷 HQ。
  部署者参数、平台 sleep 负值语义未定，疑似低，建议 run 入口
  钳 interval_ms>=0 或拒绝。

无新高危、无新中。发布前 R6-1~R6-3 可同批顺手修，不构成阻断。

## 结论

R5 的 R5-1 与 HQ 钉修复经独立探针复核属实，无修复回退，测试数字与
修复节一致。新问题仅 R6-1~R6-3 低（+1 疑似）。整体 PARTIAL，不写
PASS。仍未验证：vendored Ed25519 逐行、常数时间、32 位真机、外部
审计、RFC 8032 官方向量、staging CI 实跑、生产部署、普通人验证；
HQ 钉为可选，现有部署未钉仍是连接信任边界。

## 修复状态（2026-12-27，R6 三低+疑似）

整体仍 **PARTIAL**。未部署、未推 GitHub、未动挂网/魅族/真种子。

- **R6-1 低 已修**：`ipin_mini_set_hq_id`/`set_owner` 在 init 前
  （pf 未设）整拒，不再静默被 init memset 抹掉；头文件明写调用
  顺序 init 先、set 后，重 init 抹 caps/pin/owner/replay 环。
- **R6-2 低 已修**：`mini_state_ok` 对非空 hq_id/owner_id 加
  `ipin_pub_from_id` 规范性校验（`id_canonical`），57 字符垃圾
  pin/owner 在入口被拒，不再只表现为连不上。
- **R6-3 低 已修**：`wait_result` 的 ok/pending 验词界（串尾/
  空格/tab/换行），`okay ...`/`pendingx` 不再当 ok/pending；
  FREEZE 1.2 登记 RESULT 首词文法 ok/pending/err。
- **疑似 interval_ms 负值 已修**：`ipin_mini_run` 入口钳
  `interval_ms<0` 为 0，不把负 sleep 交平台；0 为调用方自选
  无节拍，头文件明写。

对抗探针（ASan/UBSan 隔离，mock 平台）：init 前 set pin/owner
全拒、init 后受；垃圾 pin/owner 状态 add_cap 拒、恢复后受；
`okay not-ok` run=-1、`pendingx` run=-1、合法 ok/pending 词界
run 通；负 interval 心跳 2 次、负 sleep 调用 0 次。PROBE OK。

全套 ASan/UBSan 复跑无回退：aead 全过、attack 90/90、cap
95/95、classify 全过、core 过、fs 58/58、join 67/67、keys
全过、malformed_fuzz 14886/0、property_fuzz 10 万轮 0 违规、
proto 过、mini cap 11/11。

staging 同步 ipin_mini.c/.h、FREEZE.md，cmp 一致，未推。
仍未验证：vendored Ed25519 逐行、常数时间、32 位真机、外部
审计、RFC 8032 官方向量、staging CI 实跑、生产部署、普通人
验证；HQ 钉为可选，现有部署未钉仍是连接信任边界。
