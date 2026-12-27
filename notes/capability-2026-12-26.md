# IPIN 调用能力分级 + 共享池（2026-12-26 涂涂定版，PARTIAL；本批当时未部署生产）

> **批次标注（F3 对账）**：本文件记录的是**能力定级批次**（同日较早）。其后分层批准/定版构建已于 2026-12-26 14:49–14:55 CST 部署生产（APK v0.2.8 vc10，PARTIAL，见 ACCEPTANCE §33（分层批准生产升级，14:53））；同日**加固批次**（store.enc/防重放持久化/前向保密/溢出修复）仍未部署生产。本文件「未部署生产/生产共享池保持关」中，共享池关仍成立，部署状态以此横幅为准。
IPIN by Tu Caiyao Ciallo~(∠・ω< )

## 定版规则
- 每个能力、每个代码/函数能力单独定级，物主定级（`IPIN_CAP_LEVELS=status=3,code.read=3` 只能升不能降，地板不可破）。
- 一级：只列有哪些能力/代码函数（`code.list=1`）。
- 二级：只读数据/只读代码（`status=2`、`files.list=2`、`code.read=2`），默认。
- 三级：直接操控/执行/修改代码（`light.sim=3`、`code.run=3` 沙盒、`code.write=3`），须物主确认 + 调用者 ID 在 HQ 与节点双白名单；网关须 owner token。
- 代码同级：`code.list` 列文件+函数，`code.read` 只读单文件（basename+扩展名白名单），`code.run` 只跑共享 .py 沙盒（临时目录、清环境、CPU/内存/文件限额、超时杀），`code.write` 追加文本。无 shell、无任意路径。
- 安全判定进基底原生 C：`core/ipin_cap.c`（定级/参数白名单/共享池资格/限速时间窗门/防重放），shell 只执行适配；签名校验在 core 帧层。core 政策对象 text 2,662 B（**能力定级批次**，开关判定加入前；优化/定版批次 `ipin_cap.c` text 为 2,890 B，引用须标批次）；Linux shell 137,904 B（能力+代码能力全套，2026-12-26 能力定级批次）。
- 共享池：默认关，物主密钥（owner token）开启、逐项放入数据/能力，公众免逐次物主验证。能力三级可逐项开（如 light.sim），带参数白名单、限速+时间窗（rate_limit/window_sec/ttl_sec）、调用记录（public_call_log）、撤销立即生效。执行代码（code.run）、改/删数据（code.write/data.*）、改权限（perm.*）永不进共享池；数据三级不共享，不做共享追加区。生产共享池保持关。
- 入口：`ipin call`、HTTP GET /capabilities（1级可列）+ POST /call、GET /public/capabilities + POST /public/call、POST /public-pool（owner 管理）、MCP ipin_capabilities/ipin_call/ipin_public_capabilities/ipin_public_call、WS capabilities/call/public_capabilities/public_call。共享调用走签名帧 mode=2，HQ+节点 core 复核资格/参数/签名者白名单/限速门。

## 实测（2026-12-26，只写真测）
- core 政策攻击测试 test_cap.c 35/35（**能力定级批次**；定版批次 test_cap 为 54/54，引用须标批次）：越级、伪造确认、共享越界参数、code.run/code.write/data.delete/perm 永不进池、限速、过期、防重放全拒。
- 本地 HQ+节点+网关 test_capability.py 39 项全过：1级列/code.list、1级读拒、2级读通、三级无确认/非物主拒、物主确认通、沙盒跑通、共享池关拒/物主开/逐项放/公众免验证读通/三级灯限参限速/撤销后拒。
- 阿里云服务器隔离环境同套 test_capability.py 全过（静态二进制，生产 HQ/页书未动，临时目录 /tmp/ipin-cap-levels）。
- 回归：core 六套（core/proto/keys/classify/aead/attack 58/58）+ cap 35/35（能力定级批次）全 rc=0；gateway 50/50；dualdb 26/26。
- 证据：shell/evidence-capability-levels-2026-12-26.log。

## 未验证（本批当时口径，部署状态已被上方横幅取代）
生产部署（本批当时未部署；其后分层批准构建已部署生产、加固批次未部署，见横幅）、生产共享池开启（保持关）、真实硬件动作（light.sim 模拟）、Windows 沙盒 code.run（平台不支持，明确报错）、普通人验证、外部安全审计、APK 内置新能力。
