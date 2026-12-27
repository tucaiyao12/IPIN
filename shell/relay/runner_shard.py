#!/usr/bin/env python3
"""GitHub-runner shards for relay federation (PARTIAL, 2026-12-26).

Runs on an ephemeral runner with no inbound reachability: starts
--shards-per-runner loopback mid shards in this one process
(each shard = one mid subprocess + N signed node clients held
in-process for fetch/cap + one outbound relay agent), registers
N nodes x E label entries per shard, then holds the agent
connections so the owner's high layer can query/fetch through
the relay. Stays alive --minutes, then exits (runner teardown).

--shard is the FIRST shard number hosted by this runner; the
runner hosts shard .. shard+shards_per_runner-1. Default
--shards-per-runner 1 reproduces the original one-shard runner.
Multi-shard exists because GitHub free concurrency is ~20 jobs:
256 one-shard jobs cannot be online at once (they queue), while
20 runners x 16 shards x 256 nodes = 81,920 GitHub nodes can.
Shard setup runs in parallel threads (one per shard); node
clients stay connected (fetch originals / cap calls need the
live connection), so thread count is ~nodes*shards_per_runner
reader threads in this process plus the same again spread over
the mid subprocesses -- see README.md for measured estimates.

Seeds derive from --secret + shard index so the high side can
precompute shard ids for --preapproved-shards without a join
round-trip (join-over-relay is TODO). The secret comes from a
private-repo Actions secret; never commit it.
"""
import argparse
import hashlib
import json
import os
import socket
import subprocess
import sys
import tempfile
import threading
import time

HERE = os.path.dirname(os.path.abspath(__file__))
SHELL = os.path.dirname(HERE)
sys.path.insert(0, os.path.join(SHELL, "midlayer"))
sys.path.insert(0, os.path.join(SHELL, "gateway"))
sys.path.insert(0, HERE)
import ipin_midlayer as M
import ipin_relay as R
from ipin_gateway import Identity

# 16 shards x 256 nodes = 4096 node reader threads in-process;
# default 8 MiB stacks would be mostly virtual but still heavy.
# 512 KiB is ample for frame recv/JSON/fetch/cap handlers.
def _env_int(name, default):
    """Operator scale knob from env (CLI flag wins over env);
    unset/invalid -> default. Defaults unchanged."""
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


try:
    threading.stack_size(max(64, _env_int(
        "IPIN_RUNNER_STACK_KB", 512)) * 1024)
except (ValueError, RuntimeError):
    pass


def seed_bytes(secret, tag):
    return hashlib.sha256((secret + ":" + tag).encode()).digest()


def ident(tmp, secret, tag):
    p = os.path.join(tmp, tag + ".seed")
    with open(p, "wb") as f:
        f.write(seed_bytes(secret, tag))
    return Identity(p), p


_WORDS = ["orchard", "harbor", "desert", "glacier", "volcano",
          "meadow", "canyon", "lagoon", "tundra", "savanna"]


def _word(s):
    return _WORDS[s % len(_WORDS)] + _WORDS[(s // len(_WORDS))
                                             % len(_WORDS)]


def unique_topic(s):
    """Per-shard unique query token. The legacy shardtopic<word>
    token repeats every 100 shards (10x10 word pairs), which
    collides at 320 GitHub + 128 computer shards, so entries also
    carry a shard-unique token. It must be pure letters: label
    extraction drops non-alpha tokens (codes/numbers are never
    labels), so the shard number is base-26 letter-encoded.
    Width scales with shard number (4 letters up to 456975,
    wider beyond) so numbering is not capped at 26**4."""
    width = 4
    while 26 ** width <= s:
        width += 1
    chars = []
    n = s
    for _ in range(width):
        chars.append(chr(97 + n % 26))
        n //= 26
    return "sharduniq" + "".join(reversed(chars))


def shard_id(secret, shard):
    # in-memory: high_side calls this once per shard in range
    return Identity.from_seed(
        seed_bytes(secret, "mid%d" % shard)).id


def run_shard(args, s, tmp, port_sock):
    """Set up one shard; returns dict with proc/agent/clients.
    CAPNODE/REPORTED/AGENT UP print per shard as before."""
    stmp = os.path.join(tmp, "shard%d" % s)
    os.makedirs(stmp, exist_ok=True)
    mid_ident, mid_seed = ident(stmp, args.secret, "mid%d" % s)
    # Level-3 proof signers recognized by shard + nodes: the
    # high layer plus any operator owner ids (--owner-ids).
    owner_ids = [args.high_id] + [
        o for o in (getattr(args, "owner_ids", "") or "").split(",")
        if o and o != args.high_id]
    node_idents = [ident(stmp, args.secret, "n%d-%d" % (s, n))
                   for n in range(args.nodes)]
    port = port_sock.getsockname()[1]
    port_sock.close()  # release reservation just before mid binds
    proc = subprocess.Popen(
        [sys.executable,
         os.path.join(SHELL, "midlayer", "ipin_midlayer.py"),
         "--db", os.path.join(stmp, "mid.db"), "serve",
         "--port", str(port), "--seed", mid_seed, "--role", "mid",
         "--levels", json.dumps({args.high_id: 3}),
         "--owners", ",".join(owner_ids),
         "--approved", ",".join(n.id for n, _ in node_idents),
         # mid connection cap scales with nodes (headroom for
         # high-layer + fetch callers); --mid-max-conns / env
         # override, headroom itself env-tunable.
         "--max-conns", str(args.mid_max_conns or (
             args.nodes + _env_int(
                 "IPIN_RUNNER_MID_CONN_HEADROOM", 64)))],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    ready = proc.stdout.readline().strip()
    print("shard ready", ready, flush=True)
    if (":%d" % port) not in ready:
        proc.kill()
        raise RuntimeError("shard %d mid failed to start: %s"
                           % (s, ready))
    extractor = M.MidLayer(os.path.join(stmp, "ex.db"))
    # One connection per shard, identity swapped per signed frame:
    # 4096 retained node clients = 4096 reader threads and the
    # runner dies with "can't start new thread" (2026-12-26).
    # Mid registers every reporting sender -> this connection, so
    # fetch for any node still routes here; files are shared.
    files = {}
    eid_owner = {}
    light = {"v": "off"}
    def cap_handler(cap, cargs, confirm, sender, light=light):
        if cap == "status":
            return True, "light=" + light["v"]
        if cap == "light.sim" and confirm == "1":
            light["v"] = cargs or "on"
            return True, "light=" + light["v"]
        return False, "denied"
    client = M.MidClient(
        "127.0.0.1", port, node_idents[0][0],
        fetch_handler=lambda eid, f=files: {
            "title": f[eid][0], "text": f[eid][1]},
        cap_handler=cap_handler,
        fetch_identity=lambda eid, m=eid_owner: m.get(eid),
        # Pin the shard identity (R3 N2): serve/fetch/cap only
        # for this shard's mid, replies only from it. Owner id
        # authorizes level-3 cap proofs relayed by the shard.
        expected_mid_id=mid_ident.id,
        owner_ids=owner_ids)
    clients = [client]
    node0_pkts = None
    t0 = time.time()
    for n, (nid, _) in enumerate(node_idents):
        client.identity = nid
        if n == 0:
            print("CAPNODE shard=%d node=%s" % (s, nid.id), flush=True)
        pkts = []
        for e in range(args.entries):
            topic = ("english exam study" if e < args.entries // 2
                     else "shardtopic%s %s harvest"
                     % (_word(s), unique_topic(s)))
            title = "s%d-n%d-note%d.txt" % (s, n, e)
            text = "%s %s shard%d node%d entry%d" % (topic, topic,
                                                     s, n, e)
            eid = M.entry_id(nid.id, title)
            files[eid] = (title, text)
            eid_owner[eid] = nid
            pkts.append(M.make_label_packet(
                extractor, nid.id, "node-%d-%d" % (s, n), "owner-a",
                title, text, min_level=2))
        ack = client.label_report_batch(pkts)
        assert ack.get("ok"), ack
        if n == 0:
            node0_pkts = pkts
            print(client.cap_declare(
                {"status": 2, "light.sim": 3}), flush=True)
    client.identity = node_idents[0][0]
    ack = client.label_report_batch(node0_pkts)
    assert ack.get("ok"), ack
    print("REPORTED shard=%d id=%s nodes=%d entries=%d topic=%s "
          "in %.1fs"
          % (s, mid_ident.id, args.nodes,
             args.nodes * args.entries, unique_topic(s),
             time.time() - t0), flush=True)
    rh, rp = args.relay.rsplit(":", 1)
    agent = R.Agent(rh, int(rp), "shard%d" % s, args.token,
                    "127.0.0.1", port, pool=args.agent_pool)
    threading.Thread(target=agent.run_forever, daemon=True).start()
    print("AGENT UP shard=%d relay=%s" % (s, args.relay), flush=True)
    return {"shard": s, "id": mid_ident.id, "proc": proc,
            "agent": agent, "clients": clients, "port": port}


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", type=int, required=True,
                    help="first shard number hosted by this runner")
    ap.add_argument("--shards-per-runner", type=int,
                    default=_env_int(
                        "IPIN_RUNNER_SHARDS_PER_RUNNER", 1),
                    help="shards hosted in this process: "
                         "shard .. shard+N-1 (default 1 = legacy)")
    ap.add_argument("--secret", required=True)
    ap.add_argument("--relay", required=True, help="host:port")
    ap.add_argument("--token", required=True)
    ap.add_argument("--high-id", required=True)
    ap.add_argument("--owner-ids", default="",
                    help="comma-separated extra owner ids whose "
                         "level-3 cap proofs shards/nodes accept")
    ap.add_argument("--nodes", type=int,
                    default=_env_int("IPIN_RUNNER_NODES", 256),
                    help="nodes per shard")
    ap.add_argument("--entries", type=int,
                    default=_env_int("IPIN_RUNNER_ENTRIES", 16),
                    help="entries per node (half common topic, "
                         "half shard-unique topic)")
    ap.add_argument("--minutes", type=float, default=15)
    ap.add_argument("--agent-pool", type=int,
                    default=_env_int("IPIN_RUNNER_AGENT_POOL", 16),
                    help="idle relay connections per shard agent")
    ap.add_argument("--mid-max-conns", type=int, default=0,
                    help="mid --max-conns per shard (0 = nodes + "
                         "headroom, auto-scaling)")
    ap.add_argument("--setup-workers", type=int, default=0,
                    help="parallel shard setups (0 = all shards "
                         "at once, old behaviour; cap it when "
                         "shards-per-runner is huge)")
    ap.add_argument("--tmp-dir", default=None,
                    help="parent dir for shard DBs/seeds "
                         "(default: system temp; point at real "
                         "disk if /tmp is small tmpfs)")
    args = ap.parse_args()
    if args.shards_per_runner < 1 or args.nodes < 1 \
            or args.entries < 1 or args.agent_pool < 1:
        ap.error("--shards-per-runner/--nodes/--entries/"
                 "--agent-pool must be >= 1")
    k = args.shards_per_runner
    shard_nums = list(range(args.shard, args.shard + k))
    tmp = tempfile.mkdtemp(prefix="ipin-runner-", dir=args.tmp_dir)
    # Reserve all mid ports up front (sockets held) so parallel
    # shard setup cannot hand the same free port to two shards.
    port_socks = []
    for _ in shard_nums:
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port_socks.append(sock)
    print("RUNNER START base_shard=%d shards=%d range=%d..%d "
          "nodes_per_shard=%d entries=%d nodes_total=%d"
          % (args.shard, k, shard_nums[0], shard_nums[-1],
             args.nodes, args.entries, k * args.nodes), flush=True)
    t0 = time.time()
    results, errors = {}, {}

    _setup_sem = threading.BoundedSemaphore(
        args.setup_workers) if args.setup_workers > 0 else None

    def setup(s, sock):
        if _setup_sem is not None:
            _setup_sem.acquire()
        try:
            results[s] = run_shard(args, s, tmp, sock)
        except Exception as exc:  # noqa: BLE001 - reported below
            errors[s] = exc
            try:
                sock.close()
            except OSError:
                pass
        finally:
            if _setup_sem is not None:
                _setup_sem.release()

    threads = [threading.Thread(target=setup, args=(s, sock))
               for s, sock in zip(shard_nums, port_socks)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    if errors:
        for s in sorted(errors):
            print("SHARD FAIL shard=%d error=%r" % (s, errors[s]),
                  flush=True)
        for r in results.values():
            r["proc"].kill()
        print("RUNNER FAIL base_shard=%d ok=%d/%d"
              % (args.shard, len(results), k), flush=True)
        return 1
    print("RUNNER READY base_shard=%d shards=%d nodes_total=%d "
          "entries_total=%d setup_s=%.1f"
          % (args.shard, k, k * args.nodes,
             k * args.nodes * args.entries, time.time() - t0),
          flush=True)
    try:
        time.sleep(args.minutes * 60)
    finally:
        served = 0
        for s in shard_nums:
            r = results[s]
            served += r["agent"].served
            print("DONE shard=%d served=%d" % (s, r["agent"].served),
                  flush=True)
            r["proc"].kill()
        print("DONE runner base_shard=%d shards=%d served_total=%d"
              % (args.shard, k, served), flush=True)
    return 0


if __name__ == "__main__":
    sys.exit(main())
