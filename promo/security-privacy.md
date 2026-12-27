# IPIN security & privacy — one page / 安全与隐私——一页（draft, PARTIAL — not published / 草稿，PARTIAL，未发布）

Author / 作者: Tu Caiyao (涂财铫), Independent Researcher / 独立研究者. Concept and standard by the author; implementation developed with Muse AI assistance, disclosed. / 理念与标准归作者；实现由 Muse AI 协助开发，已披露。
Mark / 标记: `IPIN by Tu Caiyao Ciallo~(∠・ω< )`
Status / 状态: PARTIAL / early, author's devices only, no public users yet, no external security audit yet. / PARTIAL / 早期，只在作者设备上运行，还没有公开用户，还没有外部安全审计。

---

## English

### Where your data lives

No central data lake by design. Originals stay on your devices. The middle layer holds only tags and a directory (which node has what); AI fetches the current original from the node at query time and hash-verifies it. A headquarters/relay forwards ciphertext it cannot read; node mesh relays announce identity/capability only, never data, and relay ciphertext for unreachable nodes. Public sharing is opt-in per item: the owner copies selected items one-way into a physically separate public database; revoking deletes the copy. Everything is private by default.

Signatures prove **who sent** data, not that the content is **true**. IPIN gives provenance and live state; it does not guarantee content truth, coverage, or retrieval quality.

### Three permission levels (owner above all)

| Level | Meaning |
|---|---|
| 1 — presence | Others can sense the device/capabilities exist; cannot read data. Unapproved strangers get only this. |
| 2 — read-only (**default**) | Query data, call read-only capabilities. |
| 3 — modify/control | Requires owner confirmation. |

The owner is above level 3 and can downgrade or revoke at any time; revocation takes effect immediately. Each capability and each piece of code is graded separately by the owner, and the judgment runs in the native C core, not just in a shell or gateway. Joining is approved layer by layer (node → middle, middle → high).

### Shared pool: off by default

The shared pool starts **off**. The owner puts items in one by one — selected data, read-only capabilities, or read-only code. Placement is pre-authorization (AI may read/call those items without asking each time), and revocation is immediate. Shared level-3 capabilities are off by default and enabled per item only, with parameter whitelist, rate limit, time window, revocation, and call records. Never shared: data level 3, code execution, data modification/deletion, permission changes. Untrusted shared code runs only in a sandbox. Relay/sharing carry **no points, no settlement, no earnings promise** — only records the owner can inspect. In the author's production deployment the shared pool is not enabled.

### Collection: deployment results only, can be turned off

Deployment-result collection covers success/failure, device/system type, and survival — explained in the tool, and it can be turned off. It never collects content, accounts, or location (an extra `location` field is rejected, tested 2026-12-26). Current production collect store holds **2 real survival rows from the author's own Android devices**; that is not external-user data and must not be quoted as adoption or a success rate.

### Seed custody — read this before installing

Save your seed at install time, offline, only yours. The seed is full identity material: whoever holds it, holds the identity.

Honest deployment note: in the author's production deployment, the gateway reads the encrypted private store (`store.enc`) with the owner seed (0600 file; the seed enters gateway memory) because native frames have no whole-store dump for gateway search. A leaked gateway seed equals one approved node. Seed rotation is unverified. Self-hosters who do not accept this can run without the gateway search surface; do not copy the author's deployment blindly.

### No backdoor

Anti-delete applies against everyone except the owner. The owner wipes through the tool after verification — identity keys, private database, shared pool, deployment layers, guardian — like a factory reset; reinstall creates a new identity. Forgot password with no seed backup: **there is no backdoor**; wipe and reinstall, old data is lost. Layer honesty: most devices get application-layer guardian protection; true firmware embedding needs vendor signatures on closed devices. IPIN states the actual deployment layer and does not claim firmware where it is not. Formal deployment is native resident running, not sandbox software; the tool offers a sandbox trial before installation.

### Known limits (stated, not hidden)

- No external security audit. Local/isolated tests only (2026-12-26: core attack 58/58, capability grading 54/54 final-specification batch, join-approval 63/63, dual-database isolation 26/26, gateway regression 50/50, malformed fuzz 200,000 rounds clean). Tests are not an audit.
- Ordinary-person validation pending; no public users; compatibility data = author's devices only.
- Samsung OneUI freezes the APK on locked screen (~5–6 s). Symmetric-NAT direct connection does not work; relay fallback is default. Real hardware actuator unverified (light is simulated). ESP32 and LoRa real hardware unverified. Real iPhone/iPad unverified; iOS is client/intermittent node, no resident-background promise.
- Single-HQ native cap: 256 nodes / 4,096 entries per shard; overflow now fails loudly (explicit STORE_FULL, deployed 2026-12-26) instead of silently dropping. Multi-shard scale measured 2026-12-26: high-layer federation 64 shards / 8,192 directory nodes (query/fetch/call all passed), native real processes 128 shards / 32,768 directory nodes, computer+GitHub relay federation 16 shards (PARTIAL; WAN federation scale unverified; node counts are directory nodes (registered/reported identities, not simultaneously live); the largest live-node test measured 1,024 live nodes (128-shard common call, all returned in 0.82-0.86 s, about 1,200 calls/s), and no larger live-node scale is claimed).
- Replay guard ring is finite (256), persistent across restart (isolated-tested). Forward secrecy core-tested and deployed 2026-12-26; production epoch rotation not separately measured.
- 24-hour phone survival not yet complete at last snapshot (8-hour segment completed: 958 heartbeats, max gap 41 s, Meizu 20, 2026-12-26).

---

## 中文

### 数据在哪

设计上没有中央数据湖。原件留在你的设备上。中间层只存标签和目录（哪个节点有什么）；AI 查询时才去节点取当前原件，并校验哈希。总部/中继转发的是它读不了的密文；节点网状中继只广播身份/能力、从不广播数据，为直连不到的节点转发密文。公开共享是逐项自愿：主人把选中项单向复制进一个物理隔离的公开库；撤回即删除副本。一切默认私有。

签名证明的是**谁发的**，不是内容**是真的**。IPIN 给的是来源可溯和实时状态；不保证内容真实、覆盖完整或检索质量。

### 三级权限（主人在所有级别之上）

| 级别 | 含义 |
|---|---|
| 1 级——存在感 | 别人能感知设备/能力存在；读不到数据。未批准的陌生人只有这一级。 |
| 2 级——只读（**默认**） | 查询数据、调用只读能力。 |
| 3 级——修改/控制 | 需要主人确认。 |

主人在 3 级之上，随时可以降级或撤回；撤回立即生效。每个能力、每段代码由主人分别定级，判定在原生 C 核心里执行，不只靠外壳或网关。加入逐层批准（节点→中间层、中间层→高层）。

### 共享池：默认关

共享池初始**关闭**。主人逐项放入——选中的数据、只读能力或只读代码。放入即预授权（AI 可直接读/调这些项，不必每次问），撤回立即生效。共享的 3 级能力默认关、只能逐项开启，且带参数白名单、限流、时间窗、撤回和调用记录。永远不共享：数据 3 级、代码执行、数据修改/删除、权限变更。不受信任的共享代码只在沙箱里跑。中继/共享**没有积分、没有结算、没有收益承诺**——只有主人可查的记录。作者的生产部署里共享池未启用。

### 收集：只收部署结果，可关

部署结果收集只包括成功/失败、设备/系统类型和存活情况——工具里有说明，可以关掉。它从不收集内容、账号或位置（多带一个 `location` 字段会被拒绝，2026-12-26 已测试）。当前生产收集库里有 **2 条作者自己安卓设备的真实存活记录**；那不是外部用户数据，不得当作采用量或成功率引用。

### 种子保管——安装前先读这段

安装时保存种子，离线存放，只归你。种子是完整的身份材料：谁拿到种子，谁就拿到这个身份。

部署实情要说清：作者的生产部署里，网关用主人种子读取加密私有库（`store.enc`；种子存在 0600 文件里，并进入网关内存），因为原生帧没有整库导出给网关搜索。网关种子泄露，等于多了一个已批准节点。种子轮换未验证。不接受这一点的自部署者可以不用网关搜索面；不要盲目照抄作者的部署。

### 无后门

防删除针对主人以外的所有人。主人经验证后用工具擦除——身份密钥、私有库、共享池、部署层、守护，一并清掉，像恢复出厂；重装生成新身份。忘密码又没种子备份：**没有后门**；擦除重装，旧数据丢失。层级要诚实：多数设备是应用层守护保护；真固件嵌入需要厂商签名。IPIN 标注实际部署层，不冒充固件。正式部署是原生常驻运行，不是沙箱软件；工具提供安装前的沙箱试用。

### 已知限制（明说，不藏）

- 没有外部安全审计。只有本地/隔离测试（2026-12-26：核心攻击 58/58、能力定级 54/54 定版批次、加入批准 63/63、双库隔离 26/26、网关回归 50/50、畸形输入模糊测试 200,000 轮干净）。测试不等于审计。
- 普通人验证待做；没有公开用户；兼容性数据只有作者的设备。
- 三星 OneUI 锁屏约 5–6 秒冻结 APK。对称 NAT 直连不通，默认中继兜底。真实硬件执行器未验证（灯是模拟的）。ESP32、LoRa 真硬件未验证。真 iPhone/iPad 未验证；iOS 是客户端/间歇节点，不承诺后台常驻。
- 单总部原生上限：每分片 256 节点 / 4,096 条目；溢出现在会明确报错（显式 STORE_FULL，2026-12-26 已部署），不再静默丢弃。多分片规模 2026-12-26 已实测：高层联邦 64 片 / 8,192 目录节点查询/取原文/调用全过、原生真实进程 128 片 / 32,768 目录节点、电脑+GitHub 中继联邦 16 片真跑通（PARTIAL；WAN 联邦规模未验证；节点数为目录节点（注册/上报身份，非同时在线）；活节点实测最大 1,024（128 片共同调用，0.82–0.86 秒全回、约 1,200 次/秒），不宣称更大活节点规模）。
- 重放防护环有限（256），重启后持久（隔离测试）。前向保密核心测试通过并于 2026-12-26 部署；生产环境密钥周期轮换未单独测量。
- 上次快照时手机 24 小时存活尚未完成（8 小时段已完成：958 次心跳、最大间隔 41 秒，魅族 20，2026-12-26）。

---

*IPIN by Tu Caiyao Ciallo~(∠・ω< ) — security & privacy draft / 安全与隐私草稿, not yet published / 未发布. Numbers / 数字出处: `measured-numbers.md` (2026-12-26).*
