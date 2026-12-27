# IPIN Mid-Layer Navigation Index (sample) — PARTIAL

Middle of the three layers: bottom nodes keep originals on the
device, this layer only navigates, the top AI reads catalog hits
and fetches originals from nodes on demand. **Data does not pass
through the middle layer; it only attaches labels** — category,
keywords, owner, node, permission. Command line only, English
output, strong-node side (heavy work never runs on a phone).

## What is stored (SQLite, Python stdlib only)

| Table | Contents |
|---|---|
| `catalog` | eid, node, owner, category, min_level, content hash. **No title, no body.** |
| `catalog_fts` | FTS5 over label text only (category + keywords + owner + node; CJK pre-segmented into bigrams) |
| `vectors` + `term_df` | Sparse TF keyword vectors; IDF applied at query time from incrementally maintained document frequencies |
| `entry_tags` + `tag_edges` | Auto tag graph: `cat:`/`kw:`/`owner:`/`node:`/`perm:` tags, co-occurrence edges among category+keyword tags |

Vector backend: the existing gateway TF-IDF ranker idea
(`shell/gateway/ipin_ranker.py`) persisted as an index. sqlite-vec
and ONNX embeddings can replace it later; neither is installed on
this host (checked at runtime, reported in `stats`, never faked).

Auto-tagging mirrors `core/ipin_classify.c` (6 classes, 50
keywords, title x3) plus top-12 keywords by TF-IDF. Tokens with
digits (codes/ids/numbers) are never labels. Residual honesty:
keyword labels do reveal topic words — that is what a navigation
index is; visibility is gated by the permission label.

## Flow

1. Node declares a label packet (eid, node, owner, category,
   keywords, min_level, content hash) — no body, no title.
   Canonical path is now the label protocol frame (below);
   `ingest-labels` (JSONL) and `sync --store` (HQ `store.txt`
   simulation) remain for bulk/backfill. Bodies are read
   transiently and never persisted (tests byte-scan the DB).
2. Query hits the catalog first: FTS5 BM25 + vector cosine +
   tag-graph bonus, permission-filtered in SQL. Hits carry labels
   and score breakdown only.
3. `fetch <eid>` re-reads the original from the node source at
   fetch time and verifies the content hash (`stale=true` if the
   body changed after sync). Over frames, mid forwards the fetch
   to the live node connection and the node answers with the
   original at that moment; node offline is an honest error,
   the catalog never substitutes a stored body (it has none).
4. Incremental sync compares eid + content hash: only
   added/changed entries are re-tagged/re-indexed, removed ones
   purged, unchanged ones not even label-extracted. The delta
   report lists only changes.

## Permission levels (same three as the gateway)

| Level | stats | query / fetch | sync labels |
|---|---|---|---|
| 1 presence | node count only | denied | denied |
| 2 read (default) | full | entries with min_level <= 2 | denied |
| 3 modify / owner | full | all entries | allowed |

Entry `min_level` is declared by its node. Legacy HQ `store.txt`
has no permission field yet, so store sync uses `--default-level`
(2) plus `--perm-map '{"title-substring": 3}'`.

## CLI

```
ipin_midlayer.py --db mid.db sync --store /path/store.txt [--perm-map '{"private":3}']
ipin_midlayer.py --db mid.db ingest-labels --file labels.jsonl
ipin_midlayer.py --db mid.db query "english exam" [--level 2] [--owner]
ipin_midlayer.py --db mid.db fetch <eid> [--level 2] [--owner]
ipin_midlayer.py --db mid.db neighbors kw:english
ipin_midlayer.py --db mid.db stats [--level 1]
# label protocol frames (types 16-22, see below)
ipin_midlayer.py --db mid.db serve --port 8096 --seed mid-seed \
    --levels '{"ipin1...":1}' --owners ipin1...
# serve prints its mid id + approval entrance; in a terminal it
# prompts for pending joins (approve <join_id>). Alternatives:
# --join-owners <approver-id> + join-decision, --approved <node-id>,
# or --auto-approve (trusted LAN only, explicit).
ipin_midlayer.py node --mid 127.0.0.1:8096 --mid-id ipin1... \
    --share ./share --name my-node --seed node-seed [--duration 60]
ipin_midlayer.py query-frame "english exam" --mid 127.0.0.1:8096 \
    --mid-id ipin1...
ipin_midlayer.py fetch-frame <eid> --mid 127.0.0.1:8096 \
    --mid-id ipin1...
ipin_midlayer.py join-decision --mid 127.0.0.1:8096 \
    --seed approver-seed --join-id join-... --subject ipin1...
```

## Label protocol frames (2026-12-26, PARTIAL)

New frame types appended per `core/FREEZE.md` (old types never
reused or redefined; unknown types are verified then ignored):

| type | name | direction | payload |
|---|---|---|---|
| 16 | LABEL_REPORT | node -> mid | JSON label packet, title/body fields rejected |
| 17 | LABEL_ACK | mid -> node | `{ok,eid,added/changed/unchanged/removed}` or error |
| 18 | LABEL_QUERY | top -> mid | `{q,level?,owner?,limit?}` |
| 19 | LABEL_RESULT | mid -> top | label hits + scores only |
| 20 | FETCH_REQUEST | top -> mid -> node | `{eid}` |
| 21 | FETCH_RESULT | node -> mid -> top | `{eid,title,text,stale,source:live-node}` or error |
| 22 | LABEL_REMOVE | node -> mid | `{eid}`, owning node only |

Trust rules: `node_id` is always the verified frame sender (an
eid owned by another node cannot be relabelled or removed);
`owner`/`node_name` are self-reported display strings (bounded,
refused overlong, marked `*_verified: false` in hits).
Effective permission level is mapped server-side from the sender
id (`--levels`, approved default 2, `--owners` for owner rights)
— a payload level claim only caps it, never raises it, and a
malformed claim caps to 1. Level 1 query/fetch denied, level 2
sees `min_level<=2` only -- neighbors/stats/query statistics
(DF/FTS/graph) are computed from the level<=2 slice, so level-3
labels do not leak through aggregates; level 3/owner sees all.
Missing `min_level` fails closed to 3. Unchanged detection
compares the full label signature (keywords/vector/name too),
never a stale subset.

Node/caller trust (R2+R3): `MidClient(expected_mid_id=...)` /
`--mid-id` / `$IPIN_EXPECTED_MID_ID` pins the one mid whose
fetch/cap requests are served and whose replies are accepted;
unpinned serving AND unpinned caller use (query/fetch/cap/
label-report) are refused by default, so a fake shard cannot
feed forged hits to an unpinned caller (`--allow-unpinned-mid`
is the explicit unsafe legacy opt-in; `join_request` alone may
go unpinned, its status reply carries no data). Production
callers pin: federation passes `expected_mid_id=shard.sid`,
the relay runner pins its shard mid id. A cap call whose
target is not this node is refused even with a valid owner
proof for the other node. Capability declarations use the
shared core floors/never-list/parameter whitelist (a level-3
capability cannot be declared at level 2); level-3 calls need
owner confirm plus an owner-signed `proof1` (expiry
<=300s+30s skew), consumed single-use at both shard and node
(inter-process locked + re-read, symlink-refusing, compacted
proof-state file; CLI defaults configure one). A proof
presented by a non-relay caller whose signer is someone else
(bearer replay) is refused unconsumed; federation forwards
only proofs signed by the caller itself. Join revoke clears
approval/route/capabilities, takes the node's labels out of
the catalog (takedown failure is reported not-ok, retry
finishes it), and stops in-flight fetch/cap delivery (a cap
already executing on the node cannot be un-executed; its
result is suppressed). Pending joins expire (default 1h,
`$IPIN_MID_JOIN_PENDING_TTL_S`; re-requesting does not extend
the expiry, and changing frm/to/name under a pending join_id
is refused), are capped per shard (`--max-join-pending`), and
join names with control characters are refused (terminal
injection). Join approvals persist in a shard-signed
join-state v3 file (monotonic seq + revoked tombstones) with
a signed `.hwm` anchor written first: config identities and
auto-approve cannot revive a revoked subject, and restoring
an old signed snapshot is refused as rollback (anchor
tombstones still apply). Residual: rolling back state+anchor
as a consistent pair needs an external anchor. Copy both
files together when moving a shard. Eid binding: the first
verified reporter binds an eid to its node; no other node may
relabel/remove/be fetch-routed for it, even after removal or
revoke (per-node catalog quota
`$IPIN_MID_MAX_CATALOG_PER_NODE`, default 100000, 0 = no cap).
Residual protocol gap: packets carry no title, so a squatter
reporting a victim's eid before the victim ever does is
indistinguishable from the victim; operator recovery is
remove/revoke + `MidLayer.forget_eid_binding(eid)` + victim
re-report. Unapproved connections idle out (default 300s,
`$IPIN_MID_UNAPPROVED_IDLE_TIMEOUT_S`); approved idle timeout
is off by default (`$IPIN_MID_CONN_IDLE_TIMEOUT_S`).
Oversized fetch results are chunked (`part`/`parts` extension
inside type 21) and reassembled; oversized query results are
trimmed with `truncated: true`; oversized cap results are
refused explicitly -- never an over-cap frame that drops the
connection. Scale caps are per-shard and env-configurable, not
protocol network limits; total scale grows by adding
shards/federation. Frame signing reuses the gateway
pure-Python Ed25519 identity; forged frames drop the
connection.

Measured 2026-12-26 (evidence-midlayer-frame-2026-12-26.log):
local frame test 30/30, CLI serve/node/query-frame/fetch-frame
end to end, and on the Aliyun server against the real HQ
(type14 report -> label frame -> query -> live fetch, text equal
to HQ query result, cleanup back to entries=41).

## Measured (2026-12-26, this host, see evidence log)

- Labeled set 30 entries: category accuracy 30/30, expected
  keyword in tags 30/30; hybrid query hit@1 9/10.
- Catalog DB byte scan: 0 body markers, private code absent.
- Live HQ node report -> sync -> query -> fetch; gateway
  `/search` (tfidf) body matches mid-layer fetch.
- Scale 2000 entries / 50 nodes: sync 0.77s, query p50 2.28ms
  p95 3.59ms (n=60, hit@1 60/60), fetch p50 3.10ms,
  incremental 1/2000 changed sync 24.5ms, DB 5,832,704 bytes
  (~2.9KB/entry; keywords stored in tags+FTS+vectors).
- Permission: level1 query/fetch/graph denied, level2 cannot see
  or fetch a level3 entry, level3/owner can, level2 sync denied.
- Full-chain pass 2026-12-26 (evidence-fullchain log): common-word
  query at 2200 entries 60.1 -> 16.5ms p50 in-process (CLI 218 ->
  98ms) via top-k-before-fetch, cross-query df cache
  (data_version invalidation), index-time `vec_norm2` norms
  (migration backfill; approximate between re-indexes as IDF
  drifts), and candidate caps (FTS BM25 / SQL cosine top-300;
  `count` = candidates scored when matches exceed the cap).

## Not verified / limits (PARTIAL)

- Label frames run in the Python mid-layer sample; the C core
  node does not send LABEL_REPORT yet (types reserved in
  `core/ipin_proto.h`, FREEZE.md table update awaits owner sign-off
  like types 7-15). NAT traversal for node->mid connections and
  mid-server deployment as a resident service are untested;
  fetch requires the node to hold a live connection to mid.
- sqlite-vec / ONNX vector backend not installed here, untested.
- Keyword labels leak topic words by design; no label encryption.
- Multi-owner catalogs, label signing, catalog replication and
  ordinary-user validation not done. Not published.
