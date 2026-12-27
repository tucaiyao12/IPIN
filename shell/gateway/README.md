# IPIN Gateway (three interfaces in parallel) — PARTIAL

One interface definition, three native forms in parallel, zero third-party
dependencies (Python 3 standard library only).

Runtime form: IPIN runs natively resident on the machine after
deployment -- it is not a sandbox runtime. A sandbox exists only as
a tool trial option (`ipin try <file.py>`) and for safely executing
shared untrusted code; owner code runs natively on the machine
after level-3 confirmation.
运行形态：IPIN 部署后本机原生常驻运行，不是沙盒运行；沙盒仅工具
试用选项（`ipin try <file.py>`）与共享不可信代码安全执行，物主
代码三级确认后本机原生运行。

| Form | Entry point | Notes |
|---|---|---|
| Native frames | `shell/linux/ipin hq/node/search` (C core, signed QUERY/RESULT frames) | Not in this directory, unchanged; the gateway reads the same data |
| HTTP API + token | `ipin_gateway.py serve` | `GET /health` `/devices` `/search?q=` `/capabilities`, `POST /entries` `/call` |
| MCP | `ipin_gateway.py mcp` (stdio JSON-RPC) | `initialize` / `tools/list` / `tools/call`; tools `ipin_devices`, `ipin_search`, `ipin_public_search`, `ipin_capabilities`, `ipin_call`, `ipin_write` |
| WebSocket shell | `/ws` on the same port (hand-written minimal RFC 6455) | Send a text frame `{"op":"search","q":"..."}` (or plain text = query); also `devices` / `health`; ping -> pong |
| HTTPS shell | `serve --tls CERT KEY` | Same port becomes HTTPS, `/ws` becomes WSS (port 443 = `--port 443 --tls ...`; needs a real certificate + privileges, unverified) |

Data source: the HQ `store.txt` (`--store` path; format in
`core/ipin_store.c`: `N\tname\tid\taddr\tcaps\tlast_seen`,
`E\tnode_id\ttitle\ttext`, with `\t \n \\` escaped inside fields).
The file is stat-checked on every request and re-parsed only when it
changed (inode/mtime_ns/size), so entries a native node reports to HQ
are searchable through the gateway immediately (all three forms in
parallel: tested) without a full parse per request.

**Writes go through native frames (2026-12-26 fix for HQ overwrites):**
with `--hq HOST:PORT` the gateway is a native node — its own Ed25519
identity (seed file `gateway.seed` next to the tokens file by default,
mode 0600, pure-stdlib signing), a persistent connection that REGISTERs,
then writes with REPORT and deletes with DELETE (new frame type 13,
added after the frozen set per the FREEZE rule). Entries belong to the
gateway node id, HQ memory and `store.txt` stay consistent, and later HQ
saves cannot wipe them. DELETE only removes the sender's own entries (HQ
decides from the verified sender, the payload cannot forge it), so in
native mode the gateway can only delete entries it wrote.

**Gateway seed rotation (identity seed, not the HQ owner/store seed):**
the gateway registers under `--name NAME` / `$IPIN_GW_NAME` (default
`gateway`; `serve` and `mcp`). Supported paths, both drilled in
isolation (`shell/test_gateway_rotation.py` 25/25, PARTIAL):
(a) same name — owner approves the successor identity, then revokes
the old one: HQ removes the old node record in the revoke step
(`ok join revoke ... node_removed=1`; entries stay attributed to the
old id), and the successor then registers/writes as `gateway`. While
the old identity is still approved the successor is refused
`NAME_CONFLICT` (no name hijack). (b) rename — run the successor as
`--name gateway2` in parallel, revoke the old identity after.
Rollback: revoke the successor, re-approve the old identity with a
FRESH decision join_id (no re-request needed; replaying the original
approve frame is still refused), restart the old gateway (or it
re-registers automatically on its next write/heartbeat via
`NOT_REGISTERED` retry). Note: an id in `IPIN_JOIN_APPROVED_IDS`
stays approved regardless of revoke — remove it from the env list
first. Production seed rotation itself is NOT done by this change.

Tabs/newlines
in title/text become spaces (frame format limit); truncation is by UTF-8
bytes, 127/511. On HQ disconnect it reconnects and retries once (REPORT
dedup / DELETE idempotent, so retry is safe); 60s heartbeat keeps it
online. Without `--hq` it uses the legacy direct `store.txt` write (for
when no HQ runs; a running HQ would overwrite it, and `/health` reports
`write_path` honestly as `store-file-legacy`; native mode reports
`native-frame`).

**Pluggable search ranker (`ipin_ranker.py`, strong-node side):**
`--ranker auto|rule|tfidf|onnx|http`, overridable per request (HTTP
`?ranker=`, MCP/WS `ranker` field). rule = substring rules (fallback, not
AI); tfidf = local TF-IDF cosine (CJK character bigrams, pure stdlib,
lexical, not a neural model); onnx = local small embedding model
(BERT-style ONNX, e.g. bge-small-zh-v1.5 int8, ~24MB; needs
`pip install onnxruntime tokenizers` + `--embed-model DIR` with
model.onnx + tokenizer.json; CLS pooling + cosine, entry vectors
cached); http = OpenAI-compatible `/embeddings`
(`IPIN_EMBED_API_BASE/KEY/MODEL`; no key = unavailable, never faked).
auto = first available of onnx > http > tfidf. An unavailable/failing
ranker falls back to rule, and the response `ranker` / `ranker_fallback`
fields state which one actually ran. The C core's reserved
`ipin_ai_ranker` slot is unchanged.

## Three permission levels (same checks for HTTP / MCP / WS)

| Level | Meaning | health | devices | search | write/delete |
|---|---|---|---|---|---|
| 1 | Sense presence (**default without token**) | `ok` only | `online` flag only, no name/id/address/content | denied (403 / MCP isError / WS error) | denied |
| 2 | Read-only (reader token) | includes node/entry counts, never filesystem paths or HQ address | all fields | yes | denied 403 |
| 3 | Modify | same as 2 | all fields | yes | yes |
| Owner | Highest = level 3 + `owner=true` | same as 3, `owner:true` | all fields | yes | yes |

- An invalid token is always 401; it never degrades. Anonymous
  level-2 private read is explicit opt-in only:
  `serve|mcp --allow-anonymous-level2` (or
  `$IPIN_ALLOW_ANONYMOUS_LEVEL2=1`). Query-string tokens are
  refused on plain HTTP; `?token=` is accepted for `/ws` only
  (browser WS clients cannot set headers).
- Tokens live in local `tokens.json` (`--tokens`; file forced to 0600;
  only SHA-256 hashes stored, never plaintext).
- `online` means `now - last_seen <= 300s` (node heartbeat is 30s).

## Usage

```sh
# Generate tokens (bound to a level; add --owner for the owner)
python3 ipin_gateway.py gen-token --level 1 --label guest  --tokens tokens.json
# Level-3 legacy (no --hq) write/delete tokens must bind node+owner:
python3 ipin_gateway.py gen-token --level 3 --label writer --tokens tokens.json \
    --node-id gateway --owner-id ipin1<owner-id>
python3 ipin_gateway.py gen-token --owner   --label owner  --tokens tokens.json \
    --node-id gateway --owner-id ipin1<owner-id>

# HTTP/WS gateway (--hq makes writes use native frames; --embed-model enables the onnx ranker)
python3 ipin_gateway.py serve --host 127.0.0.1 --port 8443 \
    --store ~/.ipin/store.txt --tokens tokens.json \
    --hq 127.0.0.1:4711 --ranker auto --embed-model /path/to/bge-small-zh

# HTTPS/WSS (self-signed example; use a real certificate in production)
openssl req -x509 -newkey rsa:2048 -keyout key.pem -out cert.pem -days 365 -nodes -subj "/CN=localhost"
python3 ipin_gateway.py serve --port 8443 --store ~/.ipin/store.txt \
    --tokens tokens.json --tls cert.pem key.pem

# MCP (stdio; token via --token or env IPIN_TOKEN; no token = level 1)
IPIN_TOKEN=ipin_xxx python3 ipin_gateway.py mcp \
    --store ~/.ipin/store.txt --tokens tokens.json --hq 127.0.0.1:4711
```

HTTP examples:

```sh
curl localhost:8443/health                                   # no token = level 1 presence
curl -H "Authorization: Bearer <level-2-token>" localhost:8443/health
curl -H "Authorization: Bearer ipin_xxx" "localhost:8443/search?q=keyword"
curl -H "Authorization: Bearer <level-3-token>" -X POST localhost:8443/entries \
     -d '{"action":"write","title":"Title","text":"Content"}'
curl -H "Authorization: Bearer <level-3-token>" -X POST localhost:8443/entries \
     -d '{"action":"delete","title":"Title","text":"Content"}'
```

The token can also go in the `X-IPIN-Token` header. `?token=` is
accepted for `/ws` only (browser WS clients cannot set headers)
and refused on plain HTTP, where it would leak into logs/history. Writes are truncated by the core rules
(node_id 63 / title 127 / text 511) and deduplicated by
(node_id, title, text); delete matches by title, or exactly when
text/node_id are given.

## Tests

```sh
python3 shell/gateway/test_gateway.py        # original full flow (legacy direct-write mode), 50 checks
python3 shell/gateway/test_gateway2.py       # native-frame writes / concurrency / ranker comparison
python3 shell/gateway/test_mcp_client.py     # official mcp SDK client (needs pip install mcp)
```

Built-in full flow: start a local native HQ + node report -> native QUERY
finds it -> gateway HTTP/MCP/WS/HTTPS find the same entry; three-level
permission positive/negative cases, owner token, invalid token 401,
tokens.json 0600 + hash-only, the three MCP tools, WS handshake/search/
ping-pong, openssl self-signed HTTPS+WSS.
Tested locally 2026-12-26, 50/50 OK; evidence
`shell/evidence-gateway-2026-12-26.log`. Round 2 (native-frame writes +
concurrency + ranker + official MCP client) evidence:
`shell/evidence-gateway2-2026-12-26.log`.

**Speed pass (2026-12-26, PARTIAL):** store parse cached by file stat
(version counter feeds ranker index caches: rule lowercased fields,
tfidf document vectors + inverted index, both rebuilt only when the
store changes); token file stat-cached; ranker availability/auto
resolution cached 5s; Ed25519 fixed-base window table + wNAF
(signatures byte-identical, checked against pre-change vectors);
`TCP_NODELAY` on HTTP and native-HQ sockets (Nagle + delayed ACK was
adding ~40ms to small responses); per-request stderr logging is now
opt-in via `IPIN_GW_LOG=1`. Local bench (temp HQ + gateway, 2000
entries / 50 nodes, keep-alive, n=60, p50): `/health` 112ms -> 0.28ms,
`/search` tfidf 190ms -> 7.1ms, REPORT 53.5ms -> 6.0ms; concurrent
search tfidf 20x10 throughput 5.9 -> 74 req/s, concurrent REPORT 20x5
75 -> 119 req/s. Evidence: `shell/evidence-opt-speed-2026-12-26.log`.
Aliyun HQ query latency unverified from the bench VM (egress proxy
intercepts direct TCP); needs measuring from a device/PC network.

**Full-chain pass (2026-12-26, PARTIAL):** search results are now
bounded (`limit` default 50, max 500, on HTTP `?limit=`, WS and MCP;
`count` = hits returned, `total` = all matches) -- a common-word
search previously returned 1518 hits / ~450KB JSON. Public search
filters in SQL with the same limit, public `entry(title)` has a
title index, and `/health`'s public-pool status is stat-cached.
50-node full-chain bench (`shell/bench-fullchain.py`, evidence
`shell/evidence-fullchain-2026-12-26.log`): HTTP tfidf search
101 -> 305 req/s, MCP search p50 15.7 -> 2.8ms, health
2203 -> 2944 req/s. Write throughput stays ~170 req/s (pure-Python
Ed25519 sign+verify behind one NativeHQ lock, GIL-bound).

## PARTIAL / unverified (do not treat as done)

- Public port 443 + real CA certificate unverified (only local random
  port + self-signed certificate tested).
- Browser WS client unverified; MCP tested with the official Python SDK
  client (specific hosts such as Claude untested).
- Gateway writes being overwritten by HQ is fixed (native frames, see
  above); but the Windows/Android/macOS HQ binaries are not rebuilt, so
  DELETE type 13 is only tested on the Linux HQ. An old HQ ignores type
  13 and gateway deletes time out with an error (no silent fallback to
  direct writes).
- The onnx ranker is only tested on a small set (12 entries / 10
  queries); the http embedding ranker is untested (no API key); gateway
  seed backup/rotation not done.
- Token revocation/rotation and IPv6 unverified; the owner has no extra
  powers defined beyond level 3 + the owner flag.
- Not released, not pushed to GitHub.

## Capability calls (2026-12-26, PARTIAL)

Nodes declare actions with frame type 26 (`status=2`, `files.list=2`,
`light.sim=3`); HQ records `;act1:...` in node caps. `GET /capabilities`
(level 1 lists names/levels; level >= 2 also ids) lists them; `POST /call {"target","capability","args"}`
invokes through signed CAP_CALL (type 27) and returns CAP_RESULT
(type 28). MCP: `ipin_capabilities` / `ipin_call`; WS ops
`capabilities` / `call`. Level 3 execute requires an **owner token**
(owner confirmation) plus the gateway identity allowlisted in
`IPIN_CAP_LEVEL3_IDS` on both HQ and the target node; the node
re-checks independently. `confirm=1/2` alone is refused: after the
owner-token check (level 3) or pool membership/whitelist/rate/TTL
check (shared pool), the gateway signs a short-lived
`proof1:<signer>:<expiry>:<sig>` bound to
mode/call_id/target/capability/caller/args and forwards it. Signer
is `--proof-seed`/`$IPIN_PROOF_SEED_FILE` owner identity when
configured, else the gateway identity; authorize that signer on the
node (`IPIN_CAP_OWNER_IDS` for level 3,
`IPIN_CAP_POOL_IDS`/`IPIN_PRIMARY_HQ_IDS`/owner for pool), or set
the item pool-on in node-local state. Public/shared access is
level 1/2 only: level-3 capabilities (e.g. `light.sim` control)
can never be marked public or called anonymously, with no
enable override; code execution / data or permission changes
never enter the pool. Public capability rows and copied
entry/device rows in `public.db` are HMAC-signed (key in
`public.db.caps.key` beside it); unsigned/tampered/legacy
rows fail closed (legacy copies must be re-copied by the
owner). A public call re-checks the node's current grading
before forwarding: a capability raised to level 3 (or above
its marked level) after marking is not forwarded under the
old row.
Failed shared-pool calls consume the rate budget; denied calls
create no `public.db` and the call log is capped. Whole-file
rollback of `public.db` is anchored: every completed owner
mutation (enable/disable, mark/unmark, copy/remove, switch
claim, executed/consumed-switch log) advances a monotonic
sequence signed in `public.db` and in `public.db.anchor`
(`$IPIN_GW_PUBLIC_ANCHOR` moves it, e.g. beside a moved
`$IPIN_GW_CAPS_KEY`). A missing/corrupt anchor beside signed
state, a missing `public.db` beside its anchor, or a DB
sequence behind the anchor fails closed (pool off, dangerous
owner ops refused, disable/remove still allowed); owner reset
removes `public.db` + `.anchor` + `.caps.key` and re-marks. Pre-anchor DBs
with signed state fail closed the same way. Rolling back DB
and anchor together is inside the same-directory trust
boundary.
No shell / arbitrary path actions exist.
