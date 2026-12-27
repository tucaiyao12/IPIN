#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
IPIN zero-cost experiment A (expanded scale): self-developed discrete-event simulation.
NOT ns-3 (not installed), NOT real devices, NOT production. Overall status: PARTIAL.

Scales: 1k / 3k / 10k / 30k nodes. Mid-layer shards capped at 256 nodes and
4,096 entries per shard (spec-final-2026-12-26.md section 20 / standard-v0.2 section 19),
so 30k nodes = ceil(30000/256) = 118 shards.
Primary entries/node = 16 (256*16 = 4096, exactly at the entry cap).
Sensitivity entries/node = 4 and 64 for directory volume.

Measures:
 1) Query latency distribution (high-layer shard selection + mid-layer label
    lookup + fetch original from node), packet loss 0/1/5/10% with
    retransmission, multi-hop relay loss recovery, plus candidate fan-out.
 2) Label directory volume: actually built compact serialized records and
    CSR-style inverted-index counts; per-shard vs whole-network; high-layer
    shard-summary (Bloom) volume; naive Python-object cost for one shard.
 3) Fault recovery: one mid shard down, 10% nodes offline, single shard
    full at 256 (overflow / hash-assignment imbalance / entry-cap overflow).

Deterministic: fixed seeds; JSON results are byte-reproducible across runs
(runtime / RSS are printed to the log only, never into the JSON).
Memory-frugal: directories are built shard-by-shard and discarded; only
aggregates are kept. Stdlib only.
"""
import hashlib
import heapq
import json
import math
import os
import random
import resource
import struct
import sys
import time
import zlib
from array import array

SEED = 20261226
SCALES = [1000, 3000, 10000, 30000]
SHARD_NODE_CAP = 256
SHARD_ENTRY_CAP = 4096
ENTRIES_PER_NODE = 16
SENSITIVITY_EPN = [4, 64]
LOSS_RATES = [0.0, 0.01, 0.05, 0.10]
QUERIES_PER_CONFIG = 20000
WARMUP_FRACTION = 0.05

# ---- directory model assumptions ----
TAGS_PER_ENTRY = 4          # keyword/category tags per entry
TAG_VOCAB = 20000           # distinct tag ids in the global vocabulary
TAG_SKEW_EXP = 2.5          # tag = int(V * u**2.5): Zipf-like skew to low ids
# Serialized directory record (compact binary, defined here, actually built):
#   node_id u32 | entry_id u32 | content_hash 32B (SHA-256) | perm u8 |
#   tag_count u8 | reserved u16 | tag_ids 4 x u32          = 60 bytes/entry
# NOTE: real node ids / signatures / plaintext tag strings would be larger;
# this is a lower-bound compact encoding (see limitations).
RECORD = struct.Struct("<II32sBBHIIII")
BLOOM_BITS_PER_TAG = 10     # high-layer per-shard tag Bloom filter
SHARD_SUMMARY_META_BYTES = 64

# ---- network / latency model assumptions (all stated, none measured) ----
# One-way delay = (median RTT / 2) * lognormal(sigma). Loss p is per
# one-way packet. A lost segment waits RTO * 2**attempt and is resent,
# up to MAX_ATTEMPTS attempts total, then the query fails at that segment.
RTT_MEDIAN_MS = {"querier_high": 30.0, "high_mid": 25.0,
                 "high_node": 40.0, "relay_hop": 35.0}
RTT_SIGMA = {"querier_high": 0.4, "high_mid": 0.4,
             "high_node": 0.5, "relay_hop": 0.5}
RELAY_PROB = 0.20           # fraction of target nodes needing relay
RELAY_HOPS_DIST = [(1, 0.7), (2, 0.3)]   # extra relay hops when relayed
RTO_MS = 250.0
MAX_ATTEMPTS = 4            # 1 initial + 3 retries
HIGH_SELECT_BASE_MS = 0.02
HIGH_SELECT_PER_SHARD_MS = 0.005   # linear Bloom scan over shard summaries
MID_LOOKUP_BASE_MS = 0.05
MID_LOOKUP_PER_HIT_MS = 0.002
HITS_CAP = 10               # top-k returned by mid lookup
NODE_PROC_MEDIAN_MS = 2.0
NODE_PROC_SIGMA = 0.3
ORIGINAL_BYTES = 2048       # fetched original size assumption
NODE_UPLINK_MBPS = 5.0
QUERY_RATE_PER_NODE_QPS = 0.01     # each node originates 1 query / 100 s avg

# ---- fault model assumptions ----
HEARTBEAT_S = 5.0
HEARTBEAT_MISSES = 3        # detection = 15 s
REREPORT_JITTER_S = 30.0    # nodes re-report uniformly within 30 s
MID_INGEST_ENTRIES_PER_S = 1000.0
NEW_SHARD_START_S = 2.0     # process start + registration (pre-approved pool)

ASSUMPTIONS = {
    "kind": "self-developed discrete-event simulation (stdlib Python); NOT ns-3, NOT real devices",
    "seed": SEED,
    "scales_nodes": SCALES,
    "shard_node_cap": SHARD_NODE_CAP,
    "shard_entry_cap": SHARD_ENTRY_CAP,
    "entries_per_node_primary": ENTRIES_PER_NODE,
    "entries_per_node_sensitivity": SENSITIVITY_EPN,
    "tags_per_entry": TAGS_PER_ENTRY,
    "tag_vocab": TAG_VOCAB,
    "tag_distribution": "tag_id = int(vocab * u**2.5), u~U(0,1) (Zipf-like skew)",
    "directory_record_format": "node_id u32 + entry_id u32 + content_hash 32B + perm u8 + tag_count u8 + reserved u16 + 4*tag_id u32 = 60 B/entry (compact lower bound)",
    "bloom_bits_per_distinct_tag": BLOOM_BITS_PER_TAG,
    "rtt_median_ms": RTT_MEDIAN_MS,
    "rtt_lognormal_sigma": RTT_SIGMA,
    "one_way_delay": "median RTT/2 * exp(sigma * N(0,1))",
    "loss_model": "independent per one-way packet, p in {0,1,5,10}%; lost segment waits RTO*2^attempt, resent; max 4 attempts (1+3 retries), then query fails",
    "rto_ms": RTO_MS,
    "max_attempts": MAX_ATTEMPTS,
    "relay_prob": RELAY_PROB,
    "relay_hops_dist": RELAY_HOPS_DIST,
    "high_select_ms": f"{HIGH_SELECT_BASE_MS} + {HIGH_SELECT_PER_SHARD_MS} * n_shards (linear Bloom scan, single server queue)",
    "mid_lookup_ms": f"{MID_LOOKUP_BASE_MS} + {MID_LOOKUP_PER_HIT_MS} * hits_returned (hits capped at {HITS_CAP}, single server queue per shard)",
    "node_proc_median_ms": NODE_PROC_MEDIAN_MS,
    "original_bytes": ORIGINAL_BYTES,
    "node_uplink_mbps": NODE_UPLINK_MBPS,
    "query_arrival": f"Poisson, {QUERY_RATE_PER_NODE_QPS} qps/node originating",
    "queries_per_config": QUERIES_PER_CONFIG,
    "warmup_fraction_discarded": WARMUP_FRACTION,
    "heartbeat_s": HEARTBEAT_S,
    "heartbeat_misses_to_detect": HEARTBEAT_MISSES,
    "rereport_jitter_s": REREPORT_JITTER_S,
    "mid_ingest_entries_per_s": MID_INGEST_ENTRIES_PER_S,
    "new_shard_start_s": NEW_SHARD_START_S,
}

LIMITATIONS = [
    "Simulation only (PARTIAL): no real devices, no ns-3, no measured RTT/loss; every network parameter above is an assumption, not a measurement.",
    "Loss is independent per packet; real loss is bursty/correlated and NAT traversal failure, churn during a query, and bandwidth contention are not modelled.",
    "Directory record is a compact lower bound: real node IDs, signatures, plaintext tag strings, timestamps and DB page/index overhead will make real directories larger (naive Python-object cost is reported for contrast).",
    "Primary query path assumes the high layer routes to exactly 1 shard (known-item / routed query); tag search fan-out is modelled separately via Bloom false positives and full broadcast.",
    "High layer is one logical server with a linear shard scan; replication/partitioning of the high layer itself is not simulated (utilisation threshold is computed).",
    "Entries/node is fixed at 16 in the primary run (exactly the 4096/256 cap ratio); variance around that mean is analysed in the overflow section, not in the latency run.",
    "Fault recovery times depend on assumed heartbeat/jitter/ingest parameters; manual approval for a new shard is unbounded and excluded from the automated numbers.",
    "No adversary, no encryption CPU cost, no mobile OS background-kill behaviour in this simulation.",
]


def pct(sorted_vals, q):
    if not sorted_vals:
        return None
    i = min(len(sorted_vals) - 1, max(0, int(math.ceil(q / 100.0 * len(sorted_vals))) - 1))
    return sorted_vals[i]


def dist_stats(vals):
    if not vals:
        return {"n": 0}
    s = sorted(vals)
    return {
        "n": len(s),
        "mean": round(sum(s) / len(s), 3),
        "p50": round(pct(s, 50), 3),
        "p90": round(pct(s, 90), 3),
        "p95": round(pct(s, 95), 3),
        "p99": round(pct(s, 99), 3),
        "max": round(s[-1], 3),
    }


def shards_for(nodes, epn=ENTRIES_PER_NODE, enforce_entry_cap=False):
    by_nodes = math.ceil(nodes / SHARD_NODE_CAP)
    if enforce_entry_cap:
        by_entries = math.ceil(nodes * epn / SHARD_ENTRY_CAP)
        return max(by_nodes, by_entries)
    return by_nodes


# ---------------------------------------------------------------- directory
def build_directory(nodes, epn, seed, keep_first_shard=False):
    """Actually build serialized directory shard-by-shard; keep aggregates only.
    Returns measured sizes. Tag generation is seeded/deterministic."""
    rng = random.Random(seed)
    n_shards = shards_for(nodes)
    total_entries = nodes * epn
    per_shard_serialized = []
    per_shard_distinct_tags = []
    total_postings = 0
    checksum = 0
    first_shard_blob = None
    first_shard_records = None  # (tag_ids per entry) for naive-object costing
    node = 0
    for shard in range(n_shards):
        shard_nodes = min(SHARD_NODE_CAP, nodes - node)
        shard_entries = shard_nodes * epn
        blob = bytearray()
        counts = array("I", bytes(4 * TAG_VOCAB))  # CSR tag counts (compact)
        postings = array("I")                      # CSR posting entry indices
        recs = [] if (keep_first_shard and shard == 0) else None
        for _ in range(shard_nodes):
            for eid in range(epn):
                tags = [int(TAG_VOCAB * (rng.random() ** TAG_SKEW_EXP))
                        for _ in range(TAGS_PER_ENTRY)]
                chash = hashlib.sha256(struct.pack("<II", node, eid)).digest()
                blob += RECORD.pack(node, eid, chash, 2, TAGS_PER_ENTRY, 0, *tags)
                local_idx = len(postings) // TAGS_PER_ENTRY
                for t in tags:
                    counts[t] += 1
                    postings.append(local_idx)
                if recs is not None:
                    recs.append((node, eid, tags))
            node += 1
        assert len(blob) == shard_entries * RECORD.size
        checksum ^= zlib.crc32(bytes(blob[:4096])) ^ len(blob)
        per_shard_serialized.append(len(blob))
        distinct = sum(1 for c in counts if c)
        per_shard_distinct_tags.append(distinct)
        total_postings += len(postings)
        if shard == 0:
            first_shard_blob = bytes(blob)
            first_shard_records = recs
        # blob / counts / postings discarded here (memory-frugal)
    # CSR inverted index compact size from measured distinct/posting counts:
    # per distinct tag: tag_id u32 + offset u32 + count u32 = 12 B;
    # per posting: local entry index u32 = 4 B.
    csr_bytes_total = sum(d * 12 for d in per_shard_distinct_tags) + total_postings * 4
    bloom_bytes_total = sum(
        math.ceil(d * BLOOM_BITS_PER_TAG / 8) + SHARD_SUMMARY_META_BYTES
        for d in per_shard_distinct_tags)
    out = {
        "nodes": nodes,
        "entries_per_node": epn,
        "shards_by_node_cap": n_shards,
        "shards_if_entry_cap_enforced": shards_for(nodes, epn, True),
        "total_entries": total_entries,
        "entries_per_full_shard": SHARD_NODE_CAP * epn,
        "serialized_record_bytes": RECORD.size,
        "serialized_total_bytes": sum(per_shard_serialized),
        "serialized_per_shard_max_bytes": max(per_shard_serialized),
        "serialized_per_shard_mean_bytes": round(sum(per_shard_serialized) / n_shards, 1),
        "distinct_tags_per_shard_mean": round(sum(per_shard_distinct_tags) / n_shards, 1),
        "distinct_tags_per_shard_max": max(per_shard_distinct_tags),
        "postings_total": total_postings,
        "csr_inverted_index_total_bytes": csr_bytes_total,
        "csr_per_shard_mean_bytes": round(csr_bytes_total / n_shards, 1),
        "directory_plus_csr_total_bytes": sum(per_shard_serialized) + csr_bytes_total,
        "directory_plus_csr_per_shard_mean_bytes": round(
            (sum(per_shard_serialized) + csr_bytes_total) / n_shards, 1),
        "high_layer_shard_summaries_total_bytes": bloom_bytes_total,
        "high_layer_summary_per_shard_mean_bytes": round(bloom_bytes_total / n_shards, 1),
        "build_checksum": checksum,
    }
    if first_shard_blob is not None:
        comp = zlib.compress(first_shard_blob, 6)
        out["first_shard_zlib_bytes"] = len(comp)
        out["first_shard_zlib_ratio"] = round(len(comp) / len(first_shard_blob), 4)
    if first_shard_records:
        out["naive_python_one_shard"] = naive_python_cost(first_shard_records)
    return out


def deep_sizeof(obj, seen=None):
    if seen is None:
        seen = set()
    oid = id(obj)
    if oid in seen:
        return 0
    seen.add(oid)
    size = sys.getsizeof(obj)
    if isinstance(obj, dict):
        size += sum(deep_sizeof(k, seen) + deep_sizeof(v, seen) for k, v in obj.items())
    elif isinstance(obj, (list, tuple, set)):
        size += sum(deep_sizeof(v, seen) for v in obj)
    return size


def naive_python_cost(records):
    """Build dict tag -> list[(node,eid)] for one shard; measure deep size."""
    index = {}
    for node, eid, tags in records:
        for t in tags:
            index.setdefault(t, []).append((node, eid))
    return {
        "entries": len(records),
        "distinct_tags": len(index),
        "postings": sum(len(v) for v in index.values()),
        "deep_getsizeof_bytes": deep_sizeof(index),
        "note": "dict[int, list[tuple[int,int]]] inverted index only, one shard; excludes entry records themselves",
    }


# ---------------------------------------------------------------- latency DES
def one_way(rng, kind):
    return (RTT_MEDIAN_MS[kind] / 2.0) * math.exp(RTT_SIGMA[kind] * rng.gauss(0, 1))


def gen_queries(nodes, n_shards, seed):
    """Pre-generate query structure once per scale (common random numbers
    across loss levels): arrivals, target shard, relay hops, hits, and the
    base one-way delay of every segment."""
    rng = random.Random(seed)
    lam = QUERY_RATE_PER_NODE_QPS * nodes  # queries per second
    queries = []
    t = 0.0
    for _ in range(QUERIES_PER_CONFIG):
        t += rng.expovariate(lam) * 1000.0  # ms
        relay_hops = 0
        if rng.random() < RELAY_PROB:
            relay_hops = 1 if rng.random() < 0.7 else 2
        hits = min(HITS_CAP, 1 + int(rng.expovariate(1.0 / 4.0)))
        fetch_out = [one_way(rng, "high_node")] if relay_hops == 0 else \
            [one_way(rng, "relay_hop") for _ in range(relay_hops + 1)]
        fetch_back = [one_way(rng, "high_node")] if relay_hops == 0 else \
            [one_way(rng, "relay_hop") for _ in range(relay_hops + 1)]
        queries.append({
            "arrival_ms": t,
            "shard": rng.randrange(n_shards),
            "relay_hops": relay_hops,
            "hits": hits,
            "d_qh": one_way(rng, "querier_high"),
            "d_hm": one_way(rng, "high_mid"),
            "d_mh": one_way(rng, "high_mid"),
            "fetch_out": fetch_out,
            "fetch_back": fetch_back,
            "node_proc_ms": NODE_PROC_MEDIAN_MS * math.exp(NODE_PROC_SIGMA * rng.gauss(0, 1))
                            + ORIGINAL_BYTES * 8 / (NODE_UPLINK_MBPS * 1e6) * 1000.0,
            "d_hq": one_way(rng, "querier_high"),
        })
    return queries


def segment(base_one_way_ms, loss_p, rng):
    """Send one segment with retransmission. Returns (duration_ms, ok, retries)."""
    if loss_p == 0.0:
        return base_one_way_ms, True, 0
    dur = 0.0
    for attempt in range(MAX_ATTEMPTS):
        if rng.random() < loss_p:
            dur += RTO_MS * (2 ** attempt)
            if attempt == MAX_ATTEMPTS - 1:
                return dur, False, attempt
        else:
            return dur + base_one_way_ms, True, attempt
    return dur, False, MAX_ATTEMPTS - 1  # unreachable


def run_des(queries, n_shards, loss_p, seed):
    """Discrete-event simulation: event heap in time order; high layer and
    each mid shard are FIFO single servers (reservation = exact under
    time-ordered processing). Network segments have no contention."""
    rng = random.Random(seed)  # same loss-uniform stream for every loss level
    high_service = HIGH_SELECT_BASE_MS + HIGH_SELECT_PER_SHARD_MS * n_shards
    high_free = 0.0
    mid_free = [0.0] * n_shards
    warmup = int(len(queries) * WARMUP_FRACTION)
    latencies, fail_latencies = [], []
    failures_by_stage = {}
    total_retries = 0
    high_waits, mid_waits = [], []

    # Events: (time, seq, qid, stage). Stages walk the fixed path; network
    # segment durations (incl. retries) are sampled when the segment starts.
    heap = []
    seq = 0
    for qid, q in enumerate(queries):
        heapq.heappush(heap, (q["arrival_ms"], seq, qid, "arrive"))
        seq += 1
    state = [None] * len(queries)  # per-query scratch

    def push(time_ms, qid, stage):
        nonlocal seq
        heapq.heappush(heap, (time_ms, seq, qid, stage))
        seq += 1

    while heap:
        now, _, qid, stage = heapq.heappop(heap)
        q = queries[qid]
        if stage == "arrive":
            dur, ok, r = segment(q["d_qh"], loss_p, rng)
            total_retries += r
            if not ok:
                state[qid] = ("fail", "querier->high", now + dur)
            else:
                push(now + dur, qid, "high")
        elif stage == "high":
            start = max(now, high_free)
            high_waits.append(start - now)
            high_free = start + high_service
            push(start + high_service, qid, "to_mid")
        elif stage == "to_mid":
            dur, ok, r = segment(q["d_hm"], loss_p, rng)
            total_retries += r
            if not ok:
                state[qid] = ("fail", "high->mid", now + dur)
            else:
                push(now + dur, qid, "mid")
        elif stage == "mid":
            svc = MID_LOOKUP_BASE_MS + MID_LOOKUP_PER_HIT_MS * q["hits"]
            start = max(now, mid_free[q["shard"]])
            mid_waits.append(start - now)
            mid_free[q["shard"]] = start + svc
            push(start + svc, qid, "to_high2")
        elif stage == "to_high2":
            dur, ok, r = segment(q["d_mh"], loss_p, rng)
            total_retries += r
            if not ok:
                state[qid] = ("fail", "mid->high", now + dur)
            else:
                state[qid] = ("fetch_out", 0)
                push(now, qid, "fetch_out")
        elif stage == "fetch_out":
            _, idx = state[qid]
            dur, ok, r = segment(q["fetch_out"][idx], loss_p, rng)
            total_retries += r
            if not ok:
                state[qid] = ("fail", "high->node(fetch)", now + dur)
            elif idx + 1 < len(q["fetch_out"]):
                state[qid] = ("fetch_out", idx + 1)
                push(now + dur, qid, "fetch_out")
            else:
                push(now + dur + q["node_proc_ms"], qid, "fetch_back_start")
        elif stage == "fetch_back_start":
            state[qid] = ("fetch_back", 0)
            push(now, qid, "fetch_back")
        elif stage == "fetch_back":
            _, idx = state[qid]
            dur, ok, r = segment(q["fetch_back"][idx], loss_p, rng)
            total_retries += r
            if not ok:
                state[qid] = ("fail", "node->high(fetch)", now + dur)
            elif idx + 1 < len(q["fetch_back"]):
                state[qid] = ("fetch_back", idx + 1)
                push(now + dur, qid, "fetch_back")
            else:
                push(now + dur, qid, "to_querier")
        elif stage == "to_querier":
            dur, ok, r = segment(q["d_hq"], loss_p, rng)
            total_retries += r
            if not ok:
                state[qid] = ("fail", "high->querier", now + dur)
            else:
                state[qid] = ("ok", None, now + dur)

    n_ok = n_fail = 0
    for qid, q in enumerate(queries):
        if qid < warmup:
            continue
        status, fail_stage, end = state[qid]
        if status == "ok":
            n_ok += 1
            latencies.append(end - q["arrival_ms"])
        else:
            n_fail += 1
            fail_latencies.append(end - q["arrival_ms"])
            failures_by_stage[fail_stage] = failures_by_stage.get(fail_stage, 0) + 1
    counted = n_ok + n_fail
    # Analytic success for the modal path (no relay, 6 segments):
    analytic_6seg = (1.0 - loss_p ** MAX_ATTEMPTS) ** 6 if loss_p > 0 else 1.0
    analytic_no_retry_6seg = (1.0 - loss_p) ** 6
    lam = QUERY_RATE_PER_NODE_QPS * (n_shards * SHARD_NODE_CAP)  # approx, refined by caller
    return {
        "loss_p": loss_p,
        "queries_counted": counted,
        "success_rate": round(n_ok / counted, 6) if counted else None,
        "failures": n_fail,
        "failures_by_stage": failures_by_stage,
        "latency_ms": dist_stats(latencies),
        "failed_query_latency_ms": dist_stats(fail_latencies),
        "mean_retries_per_query_all": round(total_retries / len(queries), 4),
        "high_queue_wait_ms": dist_stats(high_waits[warmup:]),
        "mid_queue_wait_ms": dist_stats(mid_waits[warmup:]),
        "analytic_success_6segment_with_retries": round(analytic_6seg, 6),
        "analytic_success_6segment_no_retry": round(analytic_no_retry_6seg, 6),
    }


def fanout_mc(nodes, n_shards, seed, samples=5000):
    """Tag-search fan-out (Monte Carlo, loss=0): high layer checks shard
    Bloom summaries; false positives add candidate shards queried in
    parallel. Also full-broadcast comparison. Latency = querier-high RTT +
    high scan + max candidate high-mid RTT + fetch RTT + node proc."""
    rng = random.Random(seed)
    fp_rate = 0.6185 ** BLOOM_BITS_PER_TAG  # optimal Bloom FP approx
    cand_counts, lat_cand, lat_bcast, msgs_cand = [], [], [], []
    high_scan = HIGH_SELECT_BASE_MS + HIGH_SELECT_PER_SHARD_MS * n_shards
    for _ in range(samples):
        extra = sum(1 for _ in range(n_shards - 1) if rng.random() < fp_rate) \
            if n_shards <= 200 else int(rng.gauss((n_shards - 1) * fp_rate,
                                                   math.sqrt((n_shards - 1) * fp_rate * (1 - fp_rate))))
        cand = 1 + max(0, extra)
        cand_counts.append(cand)
        msgs_cand.append(2 + 2 * cand + 2)  # q<->H, H<->each cand, H<->node
        base = (RTT_MEDIAN_MS["querier_high"] * math.exp(RTT_SIGMA["querier_high"] * rng.gauss(0, 1))
                + high_scan
                + RTT_MEDIAN_MS["high_node"] * math.exp(RTT_SIGMA["high_node"] * rng.gauss(0, 1))
                + NODE_PROC_MEDIAN_MS + ORIGINAL_BYTES * 8 / (NODE_UPLINK_MBPS * 1e6) * 1000.0)
        cand_rtts = [RTT_MEDIAN_MS["high_mid"] * math.exp(RTT_SIGMA["high_mid"] * rng.gauss(0, 1))
                     for _ in range(cand)]
        lat_cand.append(base + max(cand_rtts))
        bcast_rtts = [RTT_MEDIAN_MS["high_mid"] * math.exp(RTT_SIGMA["high_mid"] * rng.gauss(0, 1))
                      for _ in range(n_shards)]
        lat_bcast.append(base + max(bcast_rtts))
    return {
        "bloom_fp_rate_approx": round(fp_rate, 5),
        "candidate_shards": dist_stats([float(c) for c in cand_counts]),
        "expected_candidates_analytic": round(1 + (n_shards - 1) * fp_rate, 3),
        "messages_per_query_bloom_routed": dist_stats([float(m) for m in msgs_cand]),
        "messages_per_query_full_broadcast": 2 + 2 * n_shards + 2,
        "latency_ms_bloom_routed_loss0": dist_stats(lat_cand),
        "latency_ms_full_broadcast_loss0": dist_stats(lat_bcast),
        "samples": samples,
    }


# ---------------------------------------------------------------- faults
def fault_shard_down(nodes, n_shards, dir_per_shard_bytes, seed):
    rng = random.Random(seed)
    detect_s = HEARTBEAT_S * HEARTBEAT_MISSES
    # Rebuild: 256 nodes re-report entries, jitter U(0,30s), serial ingest.
    full_times, t95_times = [], []
    for _ in range(2000):
        jitter = sorted(rng.uniform(0, REREPORT_JITTER_S) for _ in range(SHARD_NODE_CAP))
        finish = 0.0
        finishes = []
        per_node_s = ENTRIES_PER_NODE / MID_INGEST_ENTRIES_PER_S
        for j in jitter:
            finish = max(j, finish) + per_node_s
            finishes.append(finish)
        full_times.append(finishes[-1])
        t95_times.append(finishes[int(0.95 * SHARD_NODE_CAP) - 1])
    lam_total = QUERY_RATE_PER_NODE_QPS * nodes
    lam_shard = lam_total / n_shards
    rebuild_p50 = dist_stats(full_times)["p50"]
    return {
        "shards": n_shards,
        "fraction_of_queries_targeting_down_shard": round(1.0 / n_shards, 5),
        "success_rate_no_replica_during_outage": round(1.0 - 1.0 / n_shards, 5),
        "detection_time_s": detect_s,
        "rebuild_directory_time_s": dist_stats(full_times),
        "rebuild_95pct_nodes_time_s": dist_stats(t95_times),
        "queries_affected_no_replica_until_rebuilt_p50": round(
            lam_shard * (detect_s + rebuild_p50), 1),
        "queries_affected_with_1_replica_until_failover": round(lam_shard * detect_s, 1),
        "success_rate_with_1_replica_after_failover": 1.0,
        "replica_extra_storage_per_shard_bytes": dir_per_shard_bytes,
        "note": "replica = full directory+CSR copy on a neighbour shard (+100% directory storage for that shard); failover adds ~1 extra high-mid RTT to affected queries",
    }


def fault_nodes_offline():
    off = 0.10
    # Fetch to a dead node: every attempt times out.
    dead_fetch_ms = sum(RTO_MS * (2 ** a) for a in range(MAX_ATTEMPTS))
    return {
        "offline_fraction": off,
        "single_copy_fetch_success": round(1 - off, 4),
        "replicated_r2_fetch_success": round(1 - off ** 2, 4),
        "replicated_r3_fetch_success": round(1 - off ** 3, 4),
        "stale_directory_fraction": off,
        "failed_fetch_latency_ms_if_mid_unaware": dead_fetch_ms,
        "failed_fetch_latency_note": "if mid knows node is offline via heartbeat (stale > detection window), fetch fails fast after lookup instead of exhausting retries; between those bounds in practice",
        "relay_path_note": "relay-needed queries (20%) whose 1 relay is offline (10%) reroute once: +1 relay RTT; both relays offline prob 1% of relay-needed queries",
        "relay_reroute_fraction_of_all_queries": round(RELAY_PROB * off, 4),
    }


def fault_overflow(nodes, n_shards, seed):
    rng = random.Random(seed)
    # (a) Random hash assignment of nodes to shards vs hard 256 cap.
    trials = 100
    overflow_nodes, max_loads, shards_over = [], [], []
    for _ in range(trials):
        counts = [0] * n_shards
        for _ in range(nodes):
            counts[rng.randrange(n_shards)] += 1
        overflow_nodes.append(sum(max(0, c - SHARD_NODE_CAP) for c in counts))
        max_loads.append(max(counts))
        shards_over.append(sum(1 for c in counts if c > SHARD_NODE_CAP))
    # (b) Entry-cap overflow when entries/node varies around the mean.
    # Sum of 256 iid Poisson(mean) ~ Normal(256*mean, sqrt(256*mean)).
    def entry_cap(mean_epn):
        mu = SHARD_NODE_CAP * mean_epn
        sd = math.sqrt(SHARD_NODE_CAP * mean_epn)
        z = (SHARD_ENTRY_CAP - mu) / sd
        p_over = 0.5 * math.erfc(z / math.sqrt(2))
        # E[max(0, X-cap)] for normal: sd*phi(z) - (cap-mu)*(1-Phi(z))
        phi = math.exp(-z * z / 2) / math.sqrt(2 * math.pi)
        exp_excess = sd * phi - (SHARD_ENTRY_CAP - mu) * p_over
        return {"mean_entries_per_node": mean_epn, "shard_mean_entries": mu,
                "shard_sd_entries": round(sd, 1),
                "p_shard_over_entry_cap": round(p_over, 4),
                "expected_excess_entries_per_shard": round(exp_excess, 2)}
    return {
        "nodes": nodes, "shards": n_shards,
        "mean_nodes_per_shard": round(nodes / n_shards, 2),
        "hash_assignment_trials": trials,
        "hash_assignment_max_load": dist_stats([float(x) for x in max_loads]),
        "hash_assignment_shards_over_256": dist_stats([float(x) for x in shards_over]),
        "hash_assignment_overflow_nodes_rejected_or_moved": dist_stats(
            [float(x) for x in overflow_nodes]),
        "least_loaded_assignment_max_load": math.ceil(nodes / n_shards),
        "entry_cap_variance_poisson": [entry_cap(16), entry_cap(12), entry_cap(8)],
        "join_when_shard_full": {
            "behaviour": "257th node cannot join that shard (256 cap); must be redirected to a shard with space or a new shard",
            "new_shard_automated_provision_s": NEW_SHARD_START_S,
            "new_shard_manual_approval": "unbounded (human approval gate); excluded from automated number",
            "migrate_half_shard_128_nodes_rereport": "same jitter/ingest model as rebuild, half the nodes",
        },
        "single_node_64_entries_into_full_shard": {
            "slots_if_shard_at_cap_minus_16": 16,
            "unindexed_entries": 48,
            "unindexed_fraction_of_that_node": 0.75,
            "note": "excess entries stay index=none / unindexed until space frees or node moves shard; not silently stored over cap",
        },
    }


# ---------------------------------------------------------------- main
def main():
    t_start = time.time()
    results = {
        "experiment": "IPIN zero-cost experiment A expanded scale simulation",
        "status": "PARTIAL (simulation only; not ns-3, not real devices, not production)",
        "date": "2026-12-26",
        "assumptions": ASSUMPTIONS,
        "limitations": LIMITATIONS,
        "directory": {},
        "directory_sensitivity": {},
        "latency": {},
        "fanout": {},
        "faults": {},
        "checks": [],
    }
    log = []
    def emit(s=""):
        log.append(s)
        print(s)

    emit("IPIN SIM-SCALE 2026-12-26  status=PARTIAL")
    emit("self-developed discrete-event simulation (stdlib Python); NOT ns-3, NOT real devices, NOT production")
    emit(f"seed={SEED} scales={SCALES} shard_cap={SHARD_NODE_CAP} nodes/{SHARD_ENTRY_CAP} entries "
         f"entries/node={ENTRIES_PER_NODE} (sensitivity {SENSITIVITY_EPN})")
    emit("")

    # ---- 2) directory volume (built first; faults reuse per-shard size) ----
    emit("== 2) LABEL DIRECTORY VOLUME (actually built, shard-by-shard, discarded) ==")
    emit(f"record={RECORD.size}B/entry tags/entry={TAGS_PER_ENTRY} vocab={TAG_VOCAB} "
         f"bloom={BLOOM_BITS_PER_TAG} bits/distinct-tag")
    emit(f"{'nodes':>6} {'shards':>6} {'entries':>8} {'serial/shard':>13} {'serial total':>13} "
         f"{'dir+CSR/shard':>14} {'dir+CSR total':>14} {'high summaries':>15} {'distinct/shard':>14}")
    dir_by_scale = {}
    for nodes in SCALES:
        d = build_directory(nodes, ENTRIES_PER_NODE, SEED + nodes,
                            keep_first_shard=(nodes == 30000))
        dir_by_scale[nodes] = d
        results["directory"][str(nodes)] = d
        emit(f"{nodes:>6} {d['shards_by_node_cap']:>6} {d['total_entries']:>8} "
             f"{d['serialized_per_shard_max_bytes']:>13,} {d['serialized_total_bytes']:>13,} "
             f"{d['directory_plus_csr_per_shard_mean_bytes']:>14,.0f} "
             f"{d['directory_plus_csr_total_bytes']:>14,} "
             f"{d['high_layer_shard_summaries_total_bytes']:>15,} "
             f"{d['distinct_tags_per_shard_mean']:>14}")
    d30 = dir_by_scale[30000]
    emit(f"30k first-shard zlib: {d30['first_shard_zlib_bytes']:,} B "
         f"(ratio {d30['first_shard_zlib_ratio']}; content hashes are incompressible)")
    nv = d30["naive_python_one_shard"]
    emit(f"30k naive Python dict index, one shard ({nv['entries']} entries, "
         f"{nv['distinct_tags']} distinct tags, {nv['postings']} postings): "
         f"deep getsizeof {nv['deep_getsizeof_bytes']:,} B "
         f"vs compact dir+CSR/shard mean {d30['directory_plus_csr_per_shard_mean_bytes']:,.0f} B")
    emit("")
    emit("-- sensitivity: entries/node 4 and 64 (directory only) --")
    emit(f"{'epn':>4} {'nodes':>6} {'shards(node-cap)':>17} {'shards(entry-cap)':>18} "
         f"{'entries/shard':>14} {'serial/shard':>13} {'serial total':>13} {'dir+CSR total':>14}")
    for epn in SENSITIVITY_EPN:
        for nodes in SCALES:
            d = build_directory(nodes, epn, SEED + nodes * 7 + epn)
            results["directory_sensitivity"][f"epn{epn}_{nodes}"] = d
            emit(f"{epn:>4} {nodes:>6} {d['shards_by_node_cap']:>17} "
                 f"{d['shards_if_entry_cap_enforced']:>18} {d['entries_per_full_shard']:>14,} "
                 f"{d['serialized_per_shard_max_bytes']:>13,} {d['serialized_total_bytes']:>13,} "
                 f"{d['directory_plus_csr_total_bytes']:>14,}")
    emit("note: epn=64 at 256 nodes/shard = 16384 entries/shard = 4x the 4096 entry cap;")
    emit("      entry-cap-compliant sharding needs ceil(N/64) shards (see column).")
    emit("")

    # ---- 1) latency ----
    emit("== 1) QUERY LATENCY (discrete-event; high select + mid lookup + fetch original) ==")
    emit(f"RTT medians ms={RTT_MEDIAN_MS} sigma={RTT_SIGMA} relay_p={RELAY_PROB} "
         f"RTO={RTO_MS}ms max_attempts={MAX_ATTEMPTS} arrival={QUERY_RATE_PER_NODE_QPS} qps/node "
         f"queries/config={QUERIES_PER_CONFIG}")
    for nodes in SCALES:
        n_shards = shards_for(nodes)
        queries = gen_queries(nodes, n_shards, SEED + 1000 + nodes)
        lam = QUERY_RATE_PER_NODE_QPS * nodes
        high_service = HIGH_SELECT_BASE_MS + HIGH_SELECT_PER_SHARD_MS * n_shards
        rho_high = lam * high_service / 1000.0
        emit(f"-- nodes={nodes} shards={n_shards} arrival={lam:.0f} qps "
             f"high_service={high_service:.3f}ms high_utilisation={rho_high:.3f} --")
        emit(f"{'loss':>5} {'success':>9} {'p50ms':>8} {'p90ms':>8} {'p95ms':>8} {'p99ms':>9} "
             f"{'meanms':>8} {'retries/q':>10} {'highQ p95':>10} {'midQ p95':>9}")
        scale_res = {"shards": n_shards, "arrival_qps": lam,
                     "high_service_ms": round(high_service, 4),
                     "high_utilisation": round(rho_high, 4),
                     "high_scan_cost_for_rho1_ms_per_shard": round(
                         (1000.0 / lam - HIGH_SELECT_BASE_MS) / n_shards, 4),
                     "by_loss": {}}
        for loss in LOSS_RATES:
            r = run_des(queries, n_shards, loss, SEED + 2000 + nodes)
            scale_res["by_loss"][str(loss)] = r
            L = r["latency_ms"]
            emit(f"{loss:>5.0%} {r['success_rate']:>9.5f} {L['p50']:>8.1f} {L['p90']:>8.1f} "
                 f"{L['p95']:>8.1f} {L['p99']:>9.1f} {L['mean']:>8.1f} "
                 f"{r['mean_retries_per_query_all']:>10.4f} "
                 f"{r['high_queue_wait_ms']['p95']:>10.3f} {r['mid_queue_wait_ms']['p95']:>9.3f}")
        results["latency"][str(nodes)] = scale_res
    emit("analytic check (6-segment no-relay path): success with retries = (1-p^4)^6; "
         "without retries = (1-p)^6; see JSON per config.")
    emit("")

    emit("-- tag-search fan-out (Bloom-routed candidates vs full broadcast, loss=0 MC) --")
    emit(f"{'nodes':>6} {'shards':>6} {'E[candidates]':>14} {'msgs bloom':>11} {'msgs bcast':>11} "
         f"{'p50 bloom ms':>13} {'p95 bloom ms':>13} {'p50 bcast ms':>13} {'p95 bcast ms':>13}")
    for nodes in SCALES:
        n_shards = shards_for(nodes)
        f = fanout_mc(nodes, n_shards, SEED + 3000 + nodes)
        results["fanout"][str(nodes)] = f
        emit(f"{nodes:>6} {n_shards:>6} {f['expected_candidates_analytic']:>14.2f} "
             f"{f['messages_per_query_bloom_routed']['mean']:>11.2f} "
             f"{f['messages_per_query_full_broadcast']:>11} "
             f"{f['latency_ms_bloom_routed_loss0']['p50']:>13.1f} "
             f"{f['latency_ms_bloom_routed_loss0']['p95']:>13.1f} "
             f"{f['latency_ms_full_broadcast_loss0']['p50']:>13.1f} "
             f"{f['latency_ms_full_broadcast_loss0']['p95']:>13.1f}")
    emit("")

    # ---- 3) faults ----
    emit("== 3) FAULTS ==")
    emit("-- one mid shard down --")
    emit(f"{'nodes':>6} {'shards':>6} {'queries hit':>12} {'success no-replica':>19} "
         f"{'detect s':>9} {'rebuild p50 s':>14} {'rebuild p95 s':>14} "
         f"{'affected no-rep':>16} {'affected 1-rep':>15}")
    for nodes in SCALES:
        n_shards = shards_for(nodes)
        per_shard = dir_by_scale[nodes]["directory_plus_csr_per_shard_mean_bytes"]
        f = fault_shard_down(nodes, n_shards, per_shard, SEED + 4000 + nodes)
        results["faults"][f"shard_down_{nodes}"] = f
        emit(f"{nodes:>6} {n_shards:>6} {f['fraction_of_queries_targeting_down_shard']:>12.4f} "
             f"{f['success_rate_no_replica_during_outage']:>19.4f} {f['detection_time_s']:>9.0f} "
             f"{f['rebuild_directory_time_s']['p50']:>14.1f} {f['rebuild_directory_time_s']['p95']:>14.1f} "
             f"{f['queries_affected_no_replica_until_rebuilt_p50']:>16.1f} "
             f"{f['queries_affected_with_1_replica_until_failover']:>15.1f}")
    off = fault_nodes_offline()
    results["faults"]["nodes_offline_10pct"] = off
    emit(f"-- 10% nodes offline: single-copy fetch success={off['single_copy_fetch_success']} "
         f"r=2:{off['replicated_r2_fetch_success']} r=3:{off['replicated_r3_fetch_success']} "
         f"stale directory fraction={off['stale_directory_fraction']} "
         f"dead-node fetch timeout={off['failed_fetch_latency_ms_if_mid_unaware']:.0f}ms "
         f"(fail-fast if heartbeat knows) --")
    emit("-- single shard full / overflow --")
    for nodes in SCALES:
        n_shards = shards_for(nodes)
        f = fault_overflow(nodes, n_shards, SEED + 5000 + nodes)
        results["faults"][f"overflow_{nodes}"] = f
        emit(f"nodes={nodes} shards={n_shards} mean/shard={f['mean_nodes_per_shard']} "
             f"hash-assign max_load p50={f['hash_assignment_max_load']['p50']:.0f} "
             f"shards>256 p50={f['hash_assignment_shards_over_256']['p50']:.0f} "
             f"overflow nodes p50={f['hash_assignment_overflow_nodes_rejected_or_moved']['p50']:.0f} "
             f"least-loaded max={f['least_loaded_assignment_max_load']}")
    ec = results["faults"]["overflow_30000"]["entry_cap_variance_poisson"]
    for row in ec:
        emit(f"entry-cap Poisson variance: mean {row['mean_entries_per_node']}/node -> "
             f"shard mean {row['shard_mean_entries']} sd {row['shard_sd_entries']} "
             f"P(over 4096)={row['p_shard_over_entry_cap']} "
             f"E[excess]={row['expected_excess_entries_per_shard']} entries/shard")
    emit("")

    # ---- internal checks ----
    checks = []
    checks.append(("30k shards == 118", shards_for(30000) == 118))
    checks.append(("serialized == entries*60 at all scales",
                   all(dir_by_scale[n]["serialized_total_bytes"] == n * ENTRIES_PER_NODE * RECORD.size
                       for n in SCALES)))
    checks.append(("loss=0 success == 1.0 at all scales",
                   all(results["latency"][str(n)]["by_loss"]["0.0"]["success_rate"] == 1.0
                       for n in SCALES)))
    checks.append(("success non-increasing in loss (30k)",
                   all(results["latency"]["30000"]["by_loss"][str(a)]["success_rate"] >=
                       results["latency"]["30000"]["by_loss"][str(b)]["success_rate"]
                       for a, b in zip(LOSS_RATES, LOSS_RATES[1:]))))
    checks.append(("p99 latency increases with loss (30k, 0% vs 10%)",
                   results["latency"]["30000"]["by_loss"]["0.1"]["latency_ms"]["p99"] >
                   results["latency"]["30000"]["by_loss"]["0.0"]["latency_ms"]["p99"]))
    results["checks"] = [{"check": name, "ok": bool(ok)} for name, ok in checks]
    emit("== INTERNAL CHECKS ==")
    for name, ok in checks:
        emit(f"  {'ok' if ok else 'FAIL'}: {name}")
    emit("")
    emit("LIMITATIONS:")
    for lim in LIMITATIONS:
        emit(f"  - {lim}")
    emit("")
    emit("STATUS: PARTIAL (simulation only; assumptions above are not measurements)")

    here = os.path.dirname(os.path.abspath(__file__))
    json_path = os.path.join(here, "sim-scale-results-2026-12-26.json")
    log_path = os.path.join(here, "evidence-sim-scale-2026-12-26.log")
    with open(json_path, "w", encoding="utf-8") as fh:
        json.dump(results, fh, ensure_ascii=False, indent=1, sort_keys=True)
        fh.write("\n")
    rss_mb = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024.0
    emit(f"runtime_s={time.time() - t_start:.1f} peak_rss_mb={rss_mb:.0f} "
         f"python={sys.version.split()[0]}")
    emit(f"wrote {json_path}")
    emit(f"wrote {log_path}")
    with open(log_path, "w", encoding="utf-8") as fh:
        fh.write("\n".join(log) + "\n")
    if not all(ok for _, ok in checks):
        sys.exit(1)


if __name__ == "__main__":
    main()
