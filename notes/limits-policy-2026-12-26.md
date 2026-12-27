# IPIN 上限政策（2026-12-26，涂涂定：超大规模项目不设写死限制）

原则：**机制不设全网规模上限**。规模靠分片（单分片 store × 中层分片数 × 高层联邦）横向扩。
写死值分两类处理：

## 1. 规模类 → 可配 / 随规模缩放（默认值不变，运营方放开）

### Python（env，0 = 无上限，启动前设置；CLI 可覆盖）
- 中层 `IPIN_MID_*`：MAX_STORE_BYTES/NODES/ENTRIES、MAX_CATALOG_ENTRIES、
  MAX_QUERY_LIMIT、MAX_LABEL_BATCH、MAX_KEYWORDS、MAX_GRAPH_TAGS、BLOOM_MAX_BITS、
  MAX_CONNS（CLI 默认 1024）、DISPATCH_WORKERS/QUEUE、LISTEN_BACKLOG、
  FETCH_CONCURRENCY、LABEL_CHUNK、查询候选 base/mult、缓存 chunk 等。
- 高层 `IPIN_FED_*`：MAX_SHARDS（默认 512）、MAX_LIMIT（1000）、MAX_CONNS、
  FANOUT_WORKERS/BUDGET、REFRESH_WORKERS/BUDGET、DISPATCH_WORKERS/QUEUE、
  LISTEN_BACKLOG、ROUTE_CACHE_MAX。扇出预算默认随分片数缩放
  （max(128, 2×分片+32)），刷新与查询分预算。
- 网关 `IPIN_GW_*`：MAX_NODES/ENTRIES（须与 HQ 编译值一致）、
  MAX_STORE_ENC_BYTES、MAX_SEARCH_LIMIT、各类缓存/日志环、LISTEN_BACKLOG。
- 收集 `IPIN_COLLECT_*`：MAX_ROWS、MAX_CARDINALITY、RETENTION_DAYS、速率类。
- 中继 `IPIN_RELAY_*`：MAX_POOL_PER_SHARD、MAX_CONNS、BACKLOG。

### C（编译期 `#ifndef` + `-D`，默认不变）
- `IPIN_MAX_NODES` 256 / `IPIN_MAX_ENTRIES` 4096：**单分片** store 上限，
  不是全网限制；大分片编译时调大（RAM ≈680B/节点+720B/条目，线性扫描变慢），
  或加分片。同程序所有 TU 必须同值；序列化格式不变。
- linux/windows 表：`IPIN_SEEN_MAX/TAB`、`IPIN_FS_PEER_MAX`、`IPIN_ONLINE_MAX`、
  `IPIN_RQUEUE_MAX`、`IPIN_PENDING_MAX`、`IPIN_REG_NONCE_MAX`、
  `IPIN_RATE_SENDER_MAX`、`IPIN_JOIN_MAX/DECIDED_MAX`、`IPIN_PUNCHEP_MAX`、
  `IPIN_DELIVER_MAX`、`IPIN_QUERY_HITS_MAX`、`IPIN_LISTEN_BACKLOG`；
  store 缓冲 `IPIN_STORE_BUF_CAP` 默认随节点+条目公式自动涨。
- mesh：`IPIN_MESH_NEIGHBOR/ENTRY/GRANT/PEER/SEEN_MAX`（单节点本地视图）。
- mini：`IPIN_MINI_BUF/MAX_CAPS/RESULT_MAX/REPLAY_MAX`（叶子节点靠数量扩，
  默认不变、体积不涨）。

## 2. 安全类 → 保留写死（防滥用/格式一致，不是规模限制）
- 帧长 64KiB、SYNC 60000：各接收方统一缓冲，内容靠分帧/分片。
  （已知边界：大分片全量 SYNC 受此限，增量 SYNC 未实现。）
- 字段长：name/addr/caps/status/title/text、cap 声明 ≤16/节点、args ≤512：
  防无界分配与截断别名，各端解析上限一致。
- proof 固定格式 256、TTL ≤3600：限捕获 proof 重放窗。
- replay guard 256/256/128：持久化状态格式假定此尺寸，抬高须新格式版本；
  满时 fail-closed 不逐出。
- FS 窗口 ≤366 天：会话钥不得近乎永久。
- 速率防滥用：per-sender 保持小（运行时 env 可调，peer 调不了）；
  大分片抬 global 速率 + sender 表。
- 备份格式 v1 512、分类规则数 50（数据计数，运行时 extra rules 可扩）。

补充（Python 侧细节）：ranker 三缓存、runner_shard nodes/entries/agent-pool/
setup-workers/unique_topic 宽度、high_side 端口溢出明确报错均已可配；
顺带修 WS 单帧读 payload 前 64KiB 早拒（原 DoS 面）、LOG_CAPS=0 删光坑、
relay pool=0 静默挂死。唯一默认变化：mid/federation listen backlog 128→256。

## 验证状态（PARTIAL）
- Python：8 文件语法+CLI --help 过；自写内存验证 26 项全过（默认值不变、
  cap=0 放行 513 batch/limit 5000、线程缩放公式、路由缓存淘汰、限速
  fail-closed）；现有 DB 类测试套件本沙箱落盘被拦，未实测，须可写环境补跑。
- C：gcc -fsyntax-only 默认+放大构建全过（core 10 测试文件+linux/mesh/mini，
  windows zig 前端过）；二进制链接被 exec 写权限拦，core 测试未实跑。
  复跑脚本 `scratch/run_scale_tests.sh`。
- 未推 GitHub、未部署生产；private-ci-staging/publish 副本未同步，等拍板。
- 单分片线性扫描大表变慢、增量 SYNC：后续优化，未做。
