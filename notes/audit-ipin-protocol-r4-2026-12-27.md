# IPIN 协议与 core 基底审计 R4（2026-12-27，R3 修复后复核）

IPIN by Tu Caiyao Ciallo~(∠・ω< )

状态：**PARTIAL**。只读审计，未改代码、未部署、未推 GitHub、未动挂网
1000 活/魅族/真种子。证据：`shell/evidence-audit-ipin-protocol-r4-2026-12-27.log`

## 标准与清单（同 R1–R3，14 项全项重查）

标准：standard-v0.2、spec-final、core/FREEZE.md（含 §3.1 规模口径：
涂涂未设全网规模限制，单帧/单分片/证书/回放环上限是安全/实现边界）、
ACCEPTANCE、验收矩阵、RFC 8032、OWASP 输入验证/错误处理、CWE 内存安全。
先读 R1–R3 审计清单与修复节，逐项复核 R3-1 至 R3-5，再全清单找新问题。

| # | 标准条目 | 方法 | R4 结果 |
|---|---|---|---|
| 1 | FREEZE 1.1 ID 规范 | store/mini 探针 | 对 |
| 2 | FREEZE 1.2 帧/验签/未知 type | 全套+探针 | 对 |
| 3 | FREEZE 1.3 证书 | test_keys 复跑 | 对 |
| 4 | FREEZE 1.4 备份 | test_keys/attack 复跑 | 对 |
| 5 | FREEZE 1.5/1.9 信封/FS | session pub 探针 | R3-3 已真修 |
| 6 | FREEZE 1.6 store | CR/极值往返探针 | R3-4 已真修 |
| 7 | FREEZE 1.7 能力定级 | cap/property 复跑 | 对 |
| 8 | FREEZE 1.8 加入批准 | test_join 复跑 | 对 |
| 9 | FREEZE 2 只增不改 | 尾字段登记核对 | R3-5 已真修 |
| 10 | RFC 8032 | verify/test 复跑 | 基本对；官方向量仍未加 |
| 11 | OWASP 输入验证 | malformed 14886+新探针 | 对；见 R4-1 低 |
| 12 | CWE 内存安全 | ASan/UBSan 全套+损坏状态探针 | R3-1/R3-2 已真修 |
| 13 | 标准/规格/验收矩阵 | 规模口径/文档核对 | 无全网限制宣称 |
| 14 | mini 核心面 | 损坏状态/desc 探针 | R3-1 已修；见 R4-1 低 |

未覆盖：vendored Ed25519 逐行、常数时间实测、32 位真机、外部审计、
RFC 8032 官方向量、shell/HQ/Grid 面（另行审计）、staging 推送后 CI 实跑。

## 测试复跑（ASan/UBSan，-fno-sanitize-recover=all，隔离目录）

aead 全过、attack 90/90、cap 95/95、classify 全过、core 过
（verify real 1 fake 0）、fs 58/58、join 67/67、keys 全过、
malformed_fuzz 14886 checks 0 fails、property_fuzz 100000 轮
allows=13571 违规 0、proto 过。与 R3 修复节数字一致，无回退。

## R3-1 至 R3-5 逐项复核（新对抗探针）

- **R3-1 中 已真修**：mini 损坏状态七例全拒（add=0）：replay_next=999、
  ncaps=-1/999、name 未终止、replay 槽未终止、caps level=9、
  l3_enabled 未终止（set 与 add 均 0）。无越界崩溃。位置
  shell/mini/ipin_mini.c:10-27 mini_state_ok。
- **R3-2 中 已真修**：classify 损坏条目（title/text/node_id 全无 NUL）
  build 计 OTHER=1、search=0、ranker=0，无 ASan 崩溃；nentries=-5
  build n=0，nentries=999999 钳到 4096；extra 规则 kw=NULL、nextra<0
  不崩。位置 shell/common/ipin_classify.c。
- **R3-3 低 已真修**：FS session pub 零/identity/非规范/owner pub
  pack_session_key 全拒（0），正常 session pack=187。位置
  core/ipin_proto.c:649-664、732-739。
- **R3-4 低 已真修**：addr/title/text 含 CR 及字面 `\r`+CRLF 混合
  serialize=181、deserialize=1、三字段逐字往返；last_seen
  LONG_MIN/LONG_MAX/±(极值-1) 精确往返；raw CR 快照仍整库拒。
  位置 core/ipin_store.c:185-195、262-278、309。
- **R3-5 低 已真修**：proto.h:296-297 inner_type 改已分配 1..33 除
  信封/会话类；mini.h:30 改 core 1MiB 口径；FREEZE:24、64-65 登记
  REGISTER ts/nonce_hex 尾字段，FREEZE:130-135 登记 CAP_CALL proof
  第 6 行。staging core 非测试文件与现行 core cmp 无差异，
  mini/classify 字节一致，未推 GitHub。

## 新问题（R4 新发现，按严重程度）

### R4-1 低：mini cap desc 接受 CR/tab，声明行格式口径不一致
- 位置：shell/mini/ipin_mini.c:67-68 只拒 `:` 与 LF；342-351
  CAP_DECLARE 按 `name:level:desc` 逐行拼。
- 复现：desc 含 tab add=1、含 CR add=1，含 `:`/LF add=0。
- 违反：发送方严格/行格式卫生，与 store 名字卫生、CR 转义口径不
  一致。desc 带 CR 进入声明行后，接收方 shell 解析是否截断/错行
  未在 core 面验证（cap1 解析在 shell，不在本轮 core 范围），故只
  定低、影响面疑似。本地调用方自己填 desc，非线缆攻击面。
- 建议：add_cap desc 同拒 CR/tab，或声明格式明写 desc 字符集。

无新高危、无新中。发布前 R4-1 可同批顺手修，不构成阻断。

## 结论

R3 的 R3-1 至 R3-5 修复经独立探针复核全部属实，无修复回退，测试
数字与修复节一致。新问题仅 R4-1 低。整体 PARTIAL，不写 PASS。
仍未验证：vendored Ed25519 逐行、常数时间、32 位真机、外部审计、
RFC 8032 官方向量、staging CI 实跑、生产部署、普通人验证。

## 修复状态（2026-12-27 R4-1）

- **R4-1 低 已修**：shell/mini/ipin_mini.c 新增 `desc_ok`，desc 含
  `:`/LF/CR/tab 全拒；add_cap 与 mini_state_ok 损坏状态守卫同口径
  （存量 desc 被改成含 CR/tab 后续 add fail-closed）。FREEZE 1.7 与
  core/ipin_proto.h CAP_DECLARE 注释明写 desc 字符集。
- 对抗探针（ASan/UBSan 隔离）：plain/空 desc 受，colon/LF/CR/tab/
  尾 CR/首 tab/CRLF 全拒且 ncaps 不增，损坏 desc add=0，PROBE OK。
- 全套 ASan/UBSan 复跑无回退：aead 全过、attack 90/90、cap 95/95、
  classify 全过、core 过、fs 58/58、join 67/67、keys 全过、
  malformed_fuzz 14886/0、property_fuzz 10 万轮 0 违规、proto 过、
  mini cap 11/11。
- staging 同步 ipin_mini.c/FREEZE.md/ipin_proto.h，cmp 一致，未推。
- 整体仍 PARTIAL，未部署、未推 GitHub、未动挂网/魅族/真种子。
