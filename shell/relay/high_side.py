#!/usr/bin/env python3
"""Owner-computer side of relay federation (PARTIAL, 2026-12-26).

Starts one loopback proxy per runner shard and prints the
--preapproved-shards JSON (shard ids derived from the shared
secret, matching runner_shard.py) plus the high-layer serve
command. Run this first, then trigger the GitHub workflow, then
query the high layer once runners report AGENT UP.

Shard numbering ranges keep sources disjoint: computer-local
shards use 0..127 (direct loopback endpoints, preapproved by
their own launcher and merged into the same JSON by the
operator), GitHub runner shards use 1000..1319
(20 runners x 16 shards/runner). Select the GitHub range with
--shard-offset 1000 --shards 320 or --shard-range 1000-1319;
proxy ports are base_port + (shard - range_start) so they stay
compact regardless of the numbering offset.
"""
import argparse
import json
import os
import sys
import threading

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import ipin_relay as R
from runner_shard import shard_id


def parse_range(text):
    lo, sep, hi = text.partition("-")
    if not sep:
        raise argparse.ArgumentTypeError(
            "range must be START-END inclusive, e.g. 1000-1319")
    lo, hi = int(lo), int(hi)
    if hi < lo:
        raise argparse.ArgumentTypeError("range end < start")
    return lo, hi


def shard_numbers(args):
    """Resolve --shard-range / --shard-offset+--shards to a list."""
    if args.shard_range is not None:
        lo, hi = args.shard_range
        if args.shards is not None and args.shards != hi - lo + 1:
            raise SystemExit("--shards %d disagrees with "
                             "--shard-range %d-%d (%d shards)"
                             % (args.shards, lo, hi, hi - lo + 1))
        return list(range(lo, hi + 1))
    if args.shards is None:
        raise SystemExit("give --shards N (with optional "
                         "--shard-offset) or --shard-range A-B")
    if args.shards < 1:
        raise SystemExit("--shards must be >= 1")
    return list(range(args.shard_offset,
                      args.shard_offset + args.shards))


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shards", type=int, default=None,
                    help="shard count (with --shard-offset)")
    ap.add_argument("--shard-offset", type=int, default=0,
                    help="first shard number, e.g. 1000 for GitHub "
                         "shards so they never collide with "
                         "computer shards 0..127 (default 0)")
    ap.add_argument("--shard-range", type=parse_range, default=None,
                    metavar="START-END",
                    help="inclusive shard range, e.g. 1000-1319 "
                         "(alternative to --shards/--shard-offset)")
    ap.add_argument("--secret", required=True)
    ap.add_argument("--relay", required=True, help="host:port")
    ap.add_argument("--token", required=True)
    ap.add_argument("--base-port", type=int, default=18100,
                    help="first proxy port; shard s uses "
                         "base_port + (s - range_start)")
    ap.add_argument("--proxy-backlog", type=int, default=0,
                    help="per-proxy listen() backlog (0 = 64)")
    ap.add_argument("--proxy-max-conns", type=int, default=0,
                    help="per-proxy concurrent connections "
                         "(0 = no cap)")
    args = ap.parse_args()
    nums = shard_numbers(args)
    # Port space is the real scale ceiling here: one loopback
    # proxy port per shard, so a range wider than the free
    # port span cannot be served by this process -- fail with
    # a clear message instead of a bind error mid-startup.
    # Split ranges across processes/hosts beyond that.
    if args.base_port < 1 or \
            args.base_port + len(nums) - 1 > 65535:
        raise SystemExit(
            "proxy ports %d..%d exceed 65535: lower --base-port "
            "or split the shard range across high_side processes"
            % (args.base_port, args.base_port + len(nums) - 1))
    rh, rp = args.relay.rsplit(":", 1)
    preapproved = {}
    for i, s in enumerate(nums):
        proxy = R.Proxy(args.base_port + i, rh, int(rp),
                        "shard%d" % s, args.token,
                        backlog=args.proxy_backlog,
                        max_conns=args.proxy_max_conns)
        threading.Thread(target=proxy.serve_forever,
                         daemon=True).start()
        preapproved[shard_id(args.secret, s)] = [
            "shard%d" % s, "127.0.0.1", proxy.port]
    print("proxies up: %d shards %d..%d ports %d..%d"
          % (len(nums), nums[0], nums[-1], args.base_port,
             args.base_port + len(nums) - 1), flush=True)
    print("PREAPPROVED=" + json.dumps(preapproved), flush=True)
    print("high: python3 shell/highlayer/ipin_federation.py serve "
          "--port 18097 --seed <high.seed> --levels '<ai levels>' "
          "--owners <owner-id> --preapproved-shards '<PREAPPROVED>'",
          flush=True)
    print("note: merge computer-local shard entries (0..127, "
          "direct endpoints) into the same PREAPPROVED JSON "
          "before starting the high layer", flush=True)
    threading.Event().wait()


if __name__ == "__main__":
    main()
