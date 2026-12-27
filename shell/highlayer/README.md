# IPIN High-Layer Federation Aggregation — PARTIAL (2026-12-26)

Server-side cross-shard aggregation, closing the §5.8 gap where
aggregation was client fan-out. One query to the high layer fans
out to the approved mid shards whose Bloom tag summary may match
(all of them when a summary is missing/expired, or with
`--no-bloom`), merges/dedupes label hits, and fetch routes to the
holding shard, which forwards to the live node; the original
returns through the high layer. No new frame types — frozen
label/join frames only (16–22, 30/31); the Bloom summary rides in
`LABEL_RESULT` when `LABEL_QUERY` asks for it.

## Flow

1. Shard registers: `JOIN_REQUEST` mid→high, name field
   `shard-name@host:port` (the endpoint the high layer will dial).
   Pending shards are never queried.
2. Approver (owner / `--join-owners` / server identity) signs
   `JOIN_DECISION` approve with confirm=1; replay-guarded.
   The approver must verify the endpoint out-of-band first —
   approval is what authorizes dialing it. Revoke/reject take
   effect on the next query. Registry persists in `--state` JSON
   (0600, atomic replace); `--preapproved-shards` is operator
   config that counts as approval.
3. AI caller sends `LABEL_QUERY` / `FETCH_REQUEST` to the high
   layer. Caller level is mapped server-side
   (`--levels`/`--owners`/`--approved-callers`); payload level
   only caps. Level-1/stranger: denied, zero hits, zero fan-out.
4. Forwarding caps at the caller's level/owner flag, enforced
   again at the shard per entry `min_level`. Shard operator
   registers the high identity at level 3 / owner and trusts it
   to cap — explicit trust boundary: the original caller's
   signature is not in the frozen frames, so a compromised high
   layer could read level-3 entries of its approved shards.
5. A dead shard yields partial results plus a named
   `shards_failed` entry, never a silent whole-query failure.
6. Bloom shard selection (default on): each shard summarizes its
   label tokens in two filters (entries `min_level<=2`, and all
   entries), identity-gated at the shard to owner/level-3 senders
   so the summary never reaches ordinary callers. The high layer
   polls summaries (`--bloom-refresh-s`, default 15), piggybacks
   refresh on forwarded queries, and treats a missing/expired
   summary (`--bloom-ttl-s`, default 60) as unknown → shard
   included. False positives query an extra shard; a fresh
   summary never prunes a shard that could hit; a zero-hit pruned
   query retries the pruned shards once
   (`--no-bloom-retry-on-empty` disables). Responses carry
   `shards_total`, `shards_pruned`, and a `bloom` stats object.

## Run

```sh
python3 shell/highlayer/ipin_federation.py serve --port 8097 \
  --seed high.seed --levels '{"<ai-id>":2}' \
  --owners <owner-id> --join-owners <owner-id> \
  --state federation-state.json
python3 shell/highlayer/ipin_federation.py register \
  --high 127.0.0.1:8097 --seed mid.seed --join-id j1 \
  --shard-name shard0 --endpoint 127.0.0.1:8096
python3 shell/highlayer/ipin_federation.py decision \
  --high 127.0.0.1:8097 --seed owner.seed --join-id j1 \
  --subject <shard-id> --decision approve
python3 shell/highlayer/ipin_federation.py query \
  --high 127.0.0.1:8097 --seed ai.seed "english exam" --limit 10
python3 shell/highlayer/ipin_federation.py fetch \
  --high 127.0.0.1:8097 --seed ai.seed <eid>
```

Shard side: run `ipin_midlayer.py serve --role mid` with
`--levels '{"<high-id>":3}' --owners <high-id>` plus its nodes
approved as usual.

## Evidence / limits

`shell/test_federation_e2e.py` (3 shard subprocesses × 4 nodes,
121 entries, high subprocess, kill + restart):
`shell/evidence-federation-2026-12-26.log`, 29/29.
`shell/test_federation_bloom.py` (unit + in-process 4 shards +
subprocess 16 shards Bloom on/off): `shell/evidence-bloom-2026-12-26.log`,
25/25; 16-shard unique-topic query p50 19–22 ms with Bloom vs
148–156 ms full fan-out (two runs), mean shards queried 1.06 vs
16, identical hit sets.
Dead-shard fast fail: per-shard deadline `--shard-timeout-s`
(default 2, connect+reply, timeout never retried in-query) plus
circuit breaker `--shard-cooldown-s` (default 5; queries name the
shard in `shards_failed` with `circuit_open: true` without
dialing it, next call after cooldown is the probe).
`shell/test_federation_dead_shard.py` (32 shard subprocesses,
kill 8, hang 4 via SIGSTOP, recovery):
`shell/evidence-federation-dead-shard-2026-12-26.log`, 7/7;
baseline p50 271.7 ms, kill-8 p50 178.7 ms (24 live shards),
hung-shard first query 2014 ms (bounded by the 2 s deadline,
previously 10 s reply timeout + retry), breaker queries
p50 177.6 ms.
PARTIAL: loopback only; no WAN/NAT shard reachability (endpoint
must be dialable), no direct node→high `index=none` here (stays
on `MidServer role=high`), capability-call federation routes by node->shard learned from query hits (test_federation_cap 10/10, simulated light), one
in-flight call per shard connection, summary size/refresh cost at
a full 4096-entry shard not measured. Not deployed to production.
