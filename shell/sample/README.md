# IPIN System Sample — HQ + Mid-Layer + Gateway (MCP/API) + Dual DB

PARTIAL sample. Not released, not pushed to GitHub.
样板未发布，未推 GitHub。
IPIN by Tu Caiyao Ciallo~(∠・ω< )

One command starts the whole stack and generates AI-client (MCP)
connection configs. Python 3 standard library only; the HQ and the
sample node are the native C binary running natively on this machine
(not a sandbox runtime; sandbox is only an optional tool trial and
safe execution of untrusted shared code).
一条命令启动全部，并生成 AI 客户端接入配置。HQ 与样板节点是原生
二进制在本机原生运行，不是沙盒运行。

## Start / 启动

```sh
cd shell/sample            # in the repo, or the extracted bundle dir
./start.sh                 # = python3 ipin_sample.py start
# or: python3 ipin_sample.py start --detach   (background / 后台)
#     python3 ipin_sample.py stop             (stop detached / 停后台)
#     python3 ipin_sample.py demo             (temp dir, verify, stop)
#     python3 ipin_sample.py check            (verify a running stack)
#     python3 ipin_sample.py ai-config        (only regenerate AI configs)
#     python3 ipin_sample.py pack             (build dist/ipin-sample.tar.gz)
```

Default data dir `~/.ipin-sample` (`--data-dir` / `$IPIN_SAMPLE_HOME`
to change). Ports: HQ `14711`, gateway HTTP `18443`, mid-layer
`18096` (`--hq-port/--gw-port/--mid-port`, `0` = auto).
默认数据目录 `~/.ipin-sample`，端口如上，可改。

## What runs / 跑了什么

| Layer | Component | Entry |
|---|---|---|
| HQ | native C node, signed frames, `hq/store.txt` | `127.0.0.1:14711` |
| Node | `sample-node` capability node, graded capability/code (code.list L1, status/files.list/code.read L2, light.sim/code.run/code.write L3), shared pool off by default | via HQ/gateway |
| Gateway | HTTP API + WebSocket, 3 permission levels, `/collect` + owner-only `/collect/stats` (separate collect.db) | `http://127.0.0.1:18443/health` |
| Gateway | MCP over stdio (spawned by the AI client) | generated config, see below |
| Mid-layer | label-only navigation index (SQLite), label frames 16–22 | `127.0.0.1:18096`, `midlayer.db` |
| Private DB | `hq/store.txt`, default for everything | level ≥2 token / owner |
| Public DB | separate `hq/public.db`, owner-copied snapshots only | fixed level 2, **no token** |

On first start the sample seeds two entries: a private note
(`sample-private-marker`, never in public.db) and a public note
(`sample-public-marker`, owner-copied into public.db). `--no-seed`
skips this. 首次启动写入一条私人、一条公用示例数据。

```sh
curl 'http://127.0.0.1:18443/public/search?q=sample-public-marker'   # no token
curl 'http://127.0.0.1:18443/public/search?q=sample-private-marker'  # empty: private
```

## Connect an AI client (MCP) / AI 一键接入

`start` (and `ai-config`) writes `~/.ipin-sample/ai/`:

| File | For |
|---|---|
| `claude-desktop.json` | merge into `claude_desktop_config.json` |
| `claude-code.mcp.json` | copy to project `.mcp.json` |
| `cursor.mcp.json` | copy to `.cursor/mcp.json` |
| `generic-mcp.json` | any MCP host (stdio) |
| `http-api.txt` | HTTP API base + reader token |
| `README-AI.md` | step-by-step, bilingual |

Configs carry a **level-2 reader token** by default (AI can search
private + public, cannot write). `--level 3` only if you want the AI
to write. The owner token is never put in AI configs. Config files
are mode `0600`; do not share them.
默认给 AI 二级只读令牌；物主令牌不进 AI 配置；文件 0600 别外发。

Then ask the AI: “Use ipin_search to find sample-private-marker”.
Tools: `ipin_devices`, `ipin_search`, `ipin_public_search`,
`ipin_capabilities`, `ipin_call` (graded capability/code; L3 needs
owner), `ipin_public_capabilities`, `ipin_public_call` (shared pool
off by default, owner opens item by item; level-3 data never
shared), `ipin_write` (level 3).
然后让 AI 用 ipin_search 查示例标记、ipin_call 调 sample-node 能力验证。

## Verify / 实测

`python3 ipin_sample.py demo` starts in a temp dir with auto ports,
seeds data, then checks: gateway health, HTTP reader search, public
no-token search, private absent from public, reader write denied,
MCP initialize/tools/list/tools/call **spawned from the generated
config exactly as an AI client would**, mid-layer label-only query +
fetch original + label-frame query. Then stops and cleans up.
`demo` 全链路实测：含按生成配置拉起 MCP 查数据与调能力、逐项定级、
三级非物主拒/物主通、共享池默认关/逐项开/撤回立即失效、中层只回标签。

`python3 shell/sample/test_sample.py` additionally packs the bundle,
extracts it elsewhere, and runs `demo` from the extracted copy.
测试还会打包、解压到别处、再跑一遍 demo。

## Bundle / 打包

`python3 ipin_sample.py pack` → `dist/ipin-sample.tar.gz` containing
the launcher, `bin/ipin` (Linux x86-64 static HQ), gateway, mid-layer,
this README, LICENSE/NOTICE and `MANIFEST.txt` (sha256 + sizes).
No data, no tokens. Extract anywhere and `./start.sh`.
打包不含数据和令牌；解压后一条命令启动。

## PARTIAL / 未验证

- Bundle HQ binary is Linux x86-64 only. Windows/macOS/Android nodes
  exist in the repo but are not in this sample bundle.
  包内 HQ 只有 Linux x86-64；其他平台节点不在样板包内。
- MCP verified over raw stdio JSON-RPC from the generated config;
  specific AI hosts (Claude Desktop/Code, Cursor) not tested here —
  config shape is the standard `mcpServers` stdio form.
  MCP 用生成配置实测了协议；具体 AI 客户端未在本机实测。
- Localhost sample: no TLS, no public port, no NAT traversal,
  mid-layer sync is from the local HQ store at startup (label frames
  are live). Ordinary-user validation not done.
  本地样板：无 TLS/公网/打洞，中层启动时同步标签；普通人验证未做。
- Layered join approval: the sample pre-approves its own node+gateway
  ids for the node->mid join (`IPIN_JOIN_APPROVED_IDS`); unapproved
  strangers stay level-1 presence only. Direct-to-high without a mid
  index is `index=none` in the full system. 样板预批准自有节点/网关，
  未批准陌生节点仅一级存在感。
- Collection endpoint: the bundled gateway includes `ipin_collect.py`
  (pack fixed 2026-12-26; extracted-bundle demo re-verified 29/29,
  sample test 25/25). Production collect is live standalone at
  POST https://ipin.yaoyaoai.top/collect; this sample stays localhost.
  收集端点生产已独立上线，样板仍只跑本机。
- Production status (evidence logs only, 2026-12-26 CST, PARTIAL): 10:56-11:00 Aliyun HQ upgraded to the core-audit build with the dual-database gateway (shared/public pool off, public.db not created), Azure JP node upgraded, and Windows/tablet/Samsung/Meizu nodes upgraded (APK v0.2.6, identities preserved, unique markers hits=1); 11:25 the optimization batch was deployed to production HQ (160,560 B, sha256 71c1ff04...) and gateway (70,011 B, sha256 1ae92ff2...), nodes=18 entries=52, pool still off (evidence-upgrade-prod / evidence-upgrade-nodes / evidence-deploy-opt-2026-12-26.log). The collection endpoint is live standalone (ipin-collect 127.0.0.1:8444 behind POST https://ipin.yaoyaoai.top/collect; isolated 21/21, public-443 test row deleted, total back to 0; evidence-collect-2026-12-26.log). The layered-approval / final-specification build WAS deployed to production on 2026-12-26 14:49-14:55 CST (PARTIAL, not published, no GitHub push): Aliyun HQ 201,072 B (sha256 123d1dd5...) + gateway 102,478 B (sha256 22b16e5d...), grandfather migration of 18 nodes (approved=18, pending=0), nodes=18, entries 53->56; a stranger level-2 query was denied (err pending join approval level=1, zero content returned); the shared pool stays OFF (public_pool enabled=false, entries=0, no public.db); the collection endpoint was tested over public 443 and the test row deleted (total back to 0). Azure Japan node upgraded to 194,928 B (sha256 c3dcf922...) with real report/search hits=1; Windows exe 199,168 B (sha256 e00d92c7...) and tablet/Samsung APK v0.2.8 vc10 164,353 B (sha256 16f80f10...) upgraded with identities preserved and unique markers hits=1, menu-14 collection consent verified HTTP 200 on both devices; Meizu untouched (24h survival segment to 2026-12-27 11:03 CST). Unverified: ordinary-person approval/consent comprehension, device-triggered APK pending-approval prompt, Samsung lock-screen heartbeat still Freecess-frozen (reproduced on the new build), mid->high multi-instance approval consistency, long-run survival after the upgrade. Evidence: shell/evidence-prod-upgrade-2026-12-26.log, shell/evidence-device-upgrade-2026-12-26.log.
- Not released, not pushed to GitHub. 未发布，未推 GitHub。
