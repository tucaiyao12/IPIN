# Shell 调用方传参链审查（2026-12-26，PARTIAL）

core 判定收裸布尔，真实性靠 shell。逐路核五布尔来源：

| 布尔 | 来源（验签/授权/确认/时效） | 结论 |
|---|---|---|
| approved（join） | HQ join.state 持久化，批准须 approver 签名帧+confirm+防重放（join_decided 持久）；祖父迁移/预批准 env | ✅ 链完整 |
| approver_authorized | 帧验签后 sender ∈ HQ自身/JOIN_OWNER/CAP_OWNER env | ✅ |
| owner_confirmed（join/switch） | payload confirm 字段，仅因帧由授权者签名才可信；严格 "0"/"1" | ✅ 自报但签名背书 |
| owner_signed（switch） | 帧验签 + sender ∈ owner ids（self/env） | ✅ |
| replay_fresh（switch/call） | 内存环128 + 精确字段日志持久化；call 执行前落日志，switch 本批改为应用前落日志、落盘失败拒 | ✅ 本批修顺序 |
| shared（pool） | 节点本地 cap-switch.state 每调用重读（撤销即时）或 HQ/物主 pool proof 验签+过期窗；confirm=2 自报不算 | ✅；env 引导本批加 l3_off/pool_off 可撤销 |
| allowlisted（L3） | sender ∈ IPIN_CAP_LEVEL3_IDS 或 self，HQ+节点双查 | ✅ |
| proof_verified | proof1 签名绑定 mode/call/target/cap/caller/args/expiry，节点查 signer 授权+过期窗 | ✅ |
| l3_enabled | state 文件每调用重读 / env 引导，off 列表优先 | ✅ 本批修 |
| gateway 池行 | public.db 每调用新读，过期边界本批改 >= 与 core 一致，caps 列表隐藏过期行 | ✅ 本批修 |

core 裸布尔加固（本批）：
- gate 过期边界 now>=expires_at 拒（此前已修，test_cap 覆盖 999/1000）
- replay 环导出/导入接口已有；shell 精确日志为最终持久化，环绕不重开
- code.write 内容约束进 core（1..400B、无控制字符、无双空格）+ 网关镜像
- ipin_sign pub/priv/id 一致性校验（id 解码=pub 且 priv 标量派生 pub=pub）

mode2：一级陌生人读池内二级项为规格本意（公开池预授权），已明写规格 §7。
未验证：Windows 新构建真机、APK 同步、外部审计、普通人验证。PARTIAL。
