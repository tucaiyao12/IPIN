# IPIN 协议与 core 基底审计 R5（2026-12-27，R4 修复后复核）

IPIN by Tu Caiyao Ciallo~(∠・ω< )

状态：**PARTIAL**。只读审计，未改代码、未部署、未推 GitHub、未动挂网
1000 活/魅族/真种子。证据：`shell/evidence-audit-ipin-protocol-r5-2026-12-27.log`

## 标准与清单（同 R1–R4，14 项全项重查）

标准：standard-v0.2、spec-final、core/FREEZE.md（含 §3.1 规模口径：
涂涂未设全网规模限制，单帧/单分片/证书/回放环上限是安全/实现边界）、
ACCEPTANCE、验收矩阵、RFC 8032、OWASP 输入验证/错误处理、CWE 内存安全。
先读 R1–R4 审计清单与修复节，逐项复核 R4-1，再全清单找新问题。

| # | 标准条目 | 方法 | R5 结果 |
|---|---|---|---|
| 1 | FREEZE 1.1 ID 规范 | store/mini 探针 | 对 |
| 2 | FREEZE 1.2 帧/验签/未知 type | 全套+探针 | 对 |
| 3 | FREEZE 1.3 证书 | test_keys 复跑 | 对 |
| 4 | FREEZE 1.4 备份 | test_keys/attack 复跑 | 对 |
| 5 | FREEZE 1.5/1.9 信封/FS | test_aead/fs 复跑 | 对 |
| 6 | FREEZE 1.6 store | 全套复跑 | 对 |
| 7 | FREEZE 1.7 能力定级 | cap/property 复跑 | 对；desc 见 R4-1 复核 |
| 8 | FREEZE 1.8 加入批准 | test_join 复跑 | 对 |
| 9 | FREEZE 2 只增不改 | FREEZE/proto.h 对照 | 对；desc 字符集已登记 |
| 10 | RFC 8032 | verify/test 复跑 | 基本对；官方向量仍未加 |
| 11 | OWASP 输入验证 | malformed 14886+新探针 | 对；见 R5-1 低 |
| 12 | CWE 内存安全 | ASan/UBSan 全套 | 0 失败 |
| 13 | 标准/规格/验收矩阵 | 规模口径/文档核对 | 无全网限制宣称 |
| 14 | mini 核心面 | desc/name/decl 探针 | R4-1 已真修；见 R5-1 低 |

未覆盖：vendored Ed25519 逐行、常数时间实测、32 位真机、外部审计、
RFC 8032 官方向量、shell/HQ/Grid 面（另行审计）、staging 推送后 CI 实跑。

## 测试复跑（ASan/UBSan，-fno-sanitize-recover=all，隔离目录）

aead 全过、attack 90/90、cap 95/95、classify 全过、core 过
（verify real 1 fake 0）、fs 58/58、join 67/67、keys 全过、
malformed_fuzz 14886 checks 0 fails、property_fuzz 100000 轮
allows=13571 违规 0、proto 过。与 R4 修复节数字一致，无回退。

## R4-1 复核（新对抗探针，mock 平台捕获发送帧）

- **R4-1 低 已真修**：desc plain/空受（add=1），colon/LF/CR/tab
  全拒（add=0）；存量 desc 改成含 tab 后续 add fail-closed（0）。
  位置 shell/mini/ipin_mini.c:16-20 desc_ok、33、76。
- FREEZE 1.7 与 ipin_proto.h CAP_DECLARE 注释已明写 desc 不得含
  `:`/LF/CR/tab，发送方拒。staging 非测试 core 文件与现行 core
  cmp 无差异，mini/classify/backup 一致，未推 GitHub。
- 顺带核：7 个已注册能力全声明、desc 各 47 字符，CAP_DECLARE
  422 字节 8 行完整，无 decl 缓冲静默截断。
- desc 含其他控制符（0x01/DEL）仍接受：FREEZE 只禁
  `:`/LF/CR/tab，属规格内残余，不单列问题；若要全控制符卫生
  须先改 FREEZE 字符集再收紧代码。

## 新问题（R5 新发现，按严重程度）

### R5-1 低：mini init 名字无卫生校验，LF 注入 REGISTER 行、超长静默截断
- 位置：shell/mini/ipin_mini.c:44-58 init 只截断拷贝 name；
  334-338 REGISTER payload 按 `name\naddr\ncaps` 拼。
- 复现：name=`evil\nadmin` init=1，捕获 REGISTER payload 为
  `evil\nadmin\nmini\nstore,report`，行错位（addr 行变 admin、
  caps 行变 mini）；tab 名、空名、首尾空格名 init 均=1；
  60 字符名 init=1 静默截断到 47 字符。
- 违反：发送方严格/名字卫生，与 store register 名字校验
  （非空、无首尾空白、无控制符，R2 Q2）口径不一致；超长截断
  与 set_owner 拒绝截断（R2 Q5）口径不一致，属假成功/影子面。
  名字是本地部署者填的，非线缆攻击面；HQ 侧 store 校验大概率
  整帧拒，实际影响疑似只到注册失败/名字变样，故定低。
- 建议：init 同 store 口径验名字（非空、无首尾空格/tab、无控制
  符、长度 <48 整拒不截断），或明标部署者责任。

### 疑似（未定级）：mini wait_result 不钉 HQ 身份
- shell/mini/ipin_mini.c wait_result 接受任意验签身份签的
  RESULT `ok`（探针无关身份签 ok 被接受、run 正常推进）。
  FREEZE 未要求节点钉 HQ id，连接本身即信任边界（HQ host/port
  由部署者配）；能注入该 TCP 连接者才能利用。属信任边界未
  文档化，疑似低，建议 FREEZE/mini.h 明写或加可选 HQ id 钉。

无新高危、无新中。发布前 R5-1 可同批顺手修，不构成阻断。

## 结论

R4 的 R4-1 修复经独立探针复核属实，无修复回退，测试数字与
修复节一致。新问题仅 R5-1 低（+1 疑似信任边界）。整体
PARTIAL，不写 PASS。仍未验证：vendored Ed25519 逐行、常数
时间、32 位真机、外部审计、RFC 8032 官方向量、staging CI
实跑、生产部署、普通人验证。

## 修复状态（2026-12-27，R5-1 + 疑似项）

- **R5-1 低 已修**：mini 新增 `name_ok`（同 store register 口径：
  非空、无首尾空格/tab、无控制字节 <0x20/0x7f）；`ipin_mini_init`
  名字坏或 ≥48 字符整拒不截断，且拒在种子 load/save 副作用之前；
  `mini_state_ok` 同口径守卫存量名字。FREEZE 1.2 登记名字卫生。
- **疑似 wait_result 不钉 HQ 身份 已钉（可选）+文档化**：新增
  `ipin_mini_set_hq_id`（规范 ipin1 id、超长/垃圾整拒保旧钉、
  NULL/"" 清钉）；钉了 `wait_result` 只认该 id 签的 RESULT，
  错签忽略不行动；未钉默认连接即信任边界，FREEZE 1.2 与
  ipin_mini.h 明写，未钉不得宣称已验证 HQ 身份。
- 对抗探针（ASan/UBSan 隔离，mock 平台）：LF/tab/空/首尾空格/
  CR/0x01/0x7f 名全拒且无种子副作用，60/48 字符整拒、47 受，
  内空格/UTF-8 名受；pin 垃圾/超长拒保旧钉，钉后陌生人 RESULT
  忽略、HQ ok 注册+心跳跑通、仅陌生人 ok 注册失败，清钉后
  连接信任口径恢复。PROBE OK。
- 全套 ASan/UBSan 复跑无回退：aead 全过、attack 90/90、cap
  95/95、classify 全过、core 过、fs 58/58、join 67/67、keys
  全过、malformed 14886/0、property 10 万轮 0 违规、proto 过
  （首建因 /tmp 满链接失败，清理后复跑过）、mini cap 11/11。
- staging 同步 ipin_mini.c/.h、FREEZE.md，cmp 一致，未推。
- 仍未验证：vendored Ed25519 逐行、常数时间、32 位真机、
  外部审计、RFC 8032 官方向量、staging CI 实跑、生产部署、
  普通人验证；HQ 钉为可选，现有部署未钉仍是连接信任边界。
  整体 PARTIAL，不写 PASS。
