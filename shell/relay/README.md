# IPIN 电脑 + GitHub 集成极限拓扑 — PARTIAL (2026-12-26)

## 问题
GitHub runner 无入站（临时机、NAT 后），涂涂电脑高层也在 NAT 后。
联邦默认高层主动拨分片 endpoint，两边都拨不通对方。scale-matrix
256 台只是各跑各的、日志汇总，没有真联邦查询。

## 可行拓扑（选定：自有中继反向隧道）
```
GitHub runner ×N                阿里云(公网)              涂涂电脑
中层分片(仅loopback) ──出站──▶  relay :8092  ◀──出站── proxy×N(loopback端口)
节点上报标签/持原文              只配对转发                高层联邦 endpoint=proxy端口
```
- 两边只出站，relay 在自己服务器，不用第三方账号/密钥。
- 字节透明转发：IPIN 帧签名/权限不变，relay 伪造不了帧；
  但 relay 能看到查询/命中/取回原文的明文帧，只能放自己服务器。
- token 只防陌生人占用配对，身份仍靠帧签名。
- 分片预批准：seed 由 secret+分片号派生，高层提前算出 shard id
  写 `--preapproved-shards`，免 join 回连（join-over-relay 待做）。

备选：Tailscale ephemeral auth key 让 runner 入 tailnet、高层直拨
100.x——更简单，但要把 tailnet 钥匙放进 Actions secret，runner
能看到内网其他设备，隔离性差于中继。直连公网不可行（runner 无入站）。

## 组件
- `ipin_relay.py`：relay / agent(runner侧) / proxy(电脑侧) 三模式
- `runner_shard.py`：runner 上起分片+节点上报+agent，常驻 N 分钟
- `../test_relay_federation.py`：16 分片 loopback 集成实测
- workflow 草稿：`private-ci-staging/.github/workflows/federation-relay.yml`
  （需父 agent 经浏览器推私有仓 + 配 secrets 后触发，本子任务无 gh 登录）

## 真跑前置（未验证）
1. relay 已在阿里云 systemd `ipin-relay` 跑 0.0.0.0:8092
   （/opt/ipin/relay/，token 文件 0600，本地副本 notes/relay-token.txt
   勿提交）。阿里云本机配对转发实测通；安全组公网放行未验证
   （VM 出口拦原始 TCP），runner 实测或控制台确认。
2. 私有仓 secrets：`IPIN_RELAY_TOKEN`、`IPIN_SHARD_SECRET`、
   `IPIN_HIGH_ID`；relay 地址写 workflow input。
3. 电脑侧：起 N 个 proxy + 高层（preapproved 配置由 secret 派生），
   runner 上线后查 unique topic / common / fetch / 陌生人。
4. 规模上限估算：256 runner × 256 节点 = 65,536 节点真联邦；
   高层单机 Python 验签是瓶颈（32 片基线 p50 286ms），Bloom
   路由下 unique 查询只问 ~1 片；common 全扇出 256 片未测，
   大概率秒级——这正是要测的数，别预先宣称。

## 缺口
- CAP_CALL 高层→分片→节点已实现（2026-12-26，test_federation_cap
  10/10，模拟灯；runner node0 声明 status/light.sim，日志打 CAPNODE）。
  路由靠查询命中学 node->shard，未知节点报错不扇出执行。
- relay 单点、无多路复用（一连接一配对，agent 连接池补位）。

## 多分片 runner（十万节点拓扑）— PARTIAL (2026-12-26)

GitHub 免费并发约 20 job，256 个单片 job 无法同时在线（排队）。
改为每 runner 一进程多分片：

```
20 runner x 16 片 x 256 节点 = 81,920   (GitHub, 片号 1000..1319)
电脑 128 片 x 256 节点       = 32,768   (片号 0..127, 直连 endpoint)
合计 114,688 节点, 1 高层经阿里云 relay hq.example.com:8092 联邦
runner r 托管片 1000+r*16 .. 1000+r*16+15
```

- `runner_shard.py --shard <首片号> --shards-per-runner 16`
  （默认 1 = 旧单片行为；CAPNODE/REPORTED/AGENT UP 逐片打印，
  另有 RUNNER READY 汇总 setup_s）。片内唯一主题词
  `sharduniq<base26片号>`（纯字母：标签抽取丢弃非字母 token，
  旧 `shardtopic<词>` 100 片一循环会撞，保留兼容）。
- `high_side.py --shard-range 1000-1319`（或
  `--shard-offset 1000 --shards 320`）起 320 个 proxy 并生成
  对应 PREAPPROVED；电脑片 0..127 的条目由其启动器生成、
  合并进同一 JSON（high_side 不代管电脑片）。
- workflow `federation-relay.yml`：matrix 20 runner、每 job
  16 片、nodes 256、entries 默认 4（见下）、minutes 默认 20、
  timeout 45。未真推 GitHub（无 gh 登录、secrets 待父 agent）。

### entries 为什么降到 4
上报量 = 片 x 节点 x entries，签名/验签/落库都随它线性涨，
节点数（规模口径）不随它涨。entries=16 时每 runner
65,536 条上报，按下测速率 setup 约 11 分钟，吃掉大半
20 分钟在线窗；entries=4 时 16,384 条、约 3 分钟，
2 常用 + 2 片唯一主题仍覆盖 common 扇出与 unique 路由。

### 本地实测（loopback, 2026-12-26, 4 vCPU VM, Python 3.12）
`shell/test_multishard_runner.py`，证据
`shell/evidence-multishard-runner-2026-12-26.log`，18/18：
2 runner x 8 片 x 64 节点 x 4 entries（片 1000..1015）经
relay + high_side proxy + 高层；unique 查询只命中目标片
（Bloom 剪枝 queried=1/16，count=128）、common count=2048
全 16 片、fetch 原文、cap status/light.sim 等级+确认规则、
陌生人查询/cap 拒、旧单片默认 K=1 兼容退出 0。
单片旧规模 1x256x4 单独 setup 10.9s。

### 每 runner 估算（16 片 x 256 节点 x 4 entries，未实测）
- setup：实测 2 runner 并发各 8x64x4（2048 条上报）setup
  40.2/40.7s，聚合约 100 条上报/s/4 核。目标 16,384 条
  按此约 164s；主进程签名串行下限 16,384x0.8ms 约 13s
  （实测 sign 0.8ms、verify 3.1ms、建身份 1.15ms/个，
  纯 Python Ed25519）。估 2.5-5 分钟（16 mid + 4096 线程
  竞争未测，取宽区间）。
- 内存：实测每 runner 进程树 RSS 351MB（8 片 x 64 节点：
  主进程 65MB/553 线程，mid 约 35.8MB/片）。按节点线性
  上界 351x8 约 2.8GB；按固定+每节点分量模型约 1.5GB
  （固定项为假设、只有一个实测规模点）。报 1.5-2.8GB。
- 线程/fd：主进程约 4096 节点 reader + 64 agent，
  16 个 mid 各约 256 连接线程，合计约 8.4k 线程/runner；
  主进程 fd 约 4.2k，workflow 已抬软上限并打印。
  relay 侧空闲 agent 连接 320 片 x pool4 = 1280 条，
  阿里云 relay 的 fd 上限（systemd LimitNOFILE）未验证，
  真跑前须查/抬。high_side 320 个 proxy 监听同理查电脑 fd。

### 未验证
真 GitHub runner 并发与规格、16x256 单 runner 真机
setup/内存、relay 公网口与 fd 上限、448 片 common 全扇出
延迟、电脑 128 片与 GitHub 320 片合并 preapproved 的
整机联调。以上任一未过，十万口径只算拓扑成立、PARTIAL。
