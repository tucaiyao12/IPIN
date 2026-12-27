# IPIN 隐藏问题全查（2026-12-26，PARTIAL）

结论：机制没问题，问题在实现层三类——写死规模上限、静默/假成功、文档宣称过期。core 纪律好（超限明确拒绝 fail-closed），shell 层不一致。

## 写死限制（不该写死的规模上限）
- store 256 节点/4096 条目定长数组（core/ipin_store.h:6-7），字段 title127/text511
- SYNC 快照 >60000B 跳过 vs store 上限 5.7MB 自相矛盾，备 HQ 静默过期
- JOIN 512 / ONLINE 256（满了静默，REGISTER 仍回 ok）/ RQUEUE 128 全局 / PENDING 128 / RATE_SENDERS 512 / FS_PEERS 128 / SEEN 8192
- QUERY hits50 静默截断无标记；code.list 50 静默截断；cap result 8192 静默截断仍 ok
- mesh 邻居64/条目256/grants64/peers16/seen512，邻居无过期；TTL 写死 8 跳
- mini 帧2048/caps8/result384，name/owner 超长静默截断
- HQ accept 无连接上限每连接一线程无 socket 超时；QUERY/DISCOVER/PUNCH 无限速
- Python: gateway 节点256/条目4096(env可调但C核不解锁)、title/text 静默截断；midlayer 连接256、cap重放128；highlayer shard512、fan-out池128；bridges MQTT包长无上限、CoAP >2048 静默截断；relay 一连接一线程无界
- 安全必需该留：crypto尺寸、proof TTL≤3600、args≤512、速率(env可配不可关)、沙箱rlimit

## 静默失败/假成功（高危）
C: join_save/cap_state_save void不查落盘；heartbeat未知id假ok；online_set满假ok；seen_add假持久化；enc-send wrap堆溢出；32位recv_frame长度回绕；malloc不查多处；CLI收到err仍退出0；mesh邻居满报discovered；connect_to无连接超时
Python: bridges forward不查ok、MQTT失败照发PUBACK；federation全shard失败顶层ok=True、count双计；gateway公共库损坏=空、switch_seen/recent_calls出错fail-open；tool wipe无条件wiped:True、demo能删真目录、install假installed；gen_win replace无命中静默出未补丁版；label batch部分成功不具名；cap waiter超时不摘错位

## 未验证宣称/过期
- promo心跳1127用于8h段（明令禁止口径，8h是958）
- 论文/promo规模联邦过期：写未验证，实际64片8192联邦全过/128片32768原生/16片中继
- 论文加固批次写未部署，实际已部署生产
- outreach ESP32写已运行，真机未验；publish现时态LoRa/WiFiDirect/抗删除/普通人一键未验
- 三套final体积互斥；中英稿tool体积不一致；矩阵H1/H2/H3标✅不成立
- 论文仿真/模拟标注合格，无整体PASS冒充

修复派单：C高危、Python假成功、文档过期三路并行。未修完前 PARTIAL。

## tool 假成功修复（2026-12-26 晚，PARTIAL）
- install：`installed` 默认 False，仅 deploy 实测 + 上报 exit0 + search hits>=1 且 marker 命中才 True；--no-report/pending/上报失败/查不到均为 False 并具名 `install_failed`。
- deploy：seed 实存 + silent worker 实测 running（+guard 实测 alive）才 `deployed=True`；失败 telemetry deploy ok=false 且不写 survival。
- wipe：逐项验证删除，`wiped` 仅 identity_gone 且无 remove/shred 失败才 True，失败具名 `remove_failed/shred_failed`；链接只删链接本身不穿透。
- demo：mid demo 改临时目录 catalog，真 root 不碰（`real_root_touched=False`）；safe_delete_tree 拒 symlink、realpath、删后验证。
- 回归 `shell/tool/test_false_success.py` 本地首跑 6/6；随后 VM /tmp 满（98%）致 install/spec/remote 复测本地未跑完，改涂涂电脑复测（见 evidence）。
- 体积统一 Batch E：tool pyz 1,605,447 B `bc707e51…406d`（opt 1,564,421 B）、Linux 187,288 B、Windows 244,736 B、APK 188,929 B、mesh 90,320 B、WASM 62,465 B；论文中英/promo/quickstart/tool README 已同步，历史批次保留标注。
