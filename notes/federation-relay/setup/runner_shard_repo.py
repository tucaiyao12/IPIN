#!/usr/bin/env python3
"""GitHub-runner shard for relay federation (PARTIAL, 2026-12-26).

Runs on an ephemeral runner with no inbound reachability: starts a
loopback mid shard, registers N signed nodes x E label entries
(originals held in-process for fetch), then holds outbound relay
agent connections so the owner's high layer can query/fetch through
the relay. Stays alive --minutes, then exits (runner teardown).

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


def shard_id(secret, shard):
    tmp = tempfile.mkdtemp()
    return ident(tmp, secret, "mid%d" % shard)[0].id


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--shard", type=int, required=True)
    ap.add_argument("--secret", required=True)
    ap.add_argument("--relay", required=True, help="host:port")
    ap.add_argument("--token", required=True)
    ap.add_argument("--high-id", required=True)
    ap.add_argument("--nodes", type=int, default=256)
    ap.add_argument("--entries", type=int, default=16)
    ap.add_argument("--minutes", type=float, default=15)
    args = ap.parse_args()
    s = args.shard
    tmp = tempfile.mkdtemp(prefix="ipin-runner-")
    mid_ident, mid_seed = ident(tmp, args.secret, "mid%d" % s)
    node_idents = [ident(tmp, args.secret, "n%d-%d" % (s, n))
                   for n in range(args.nodes)]
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    proc = subprocess.Popen(
        [sys.executable,
         os.path.join(SHELL, "midlayer", "ipin_midlayer.py"),
         "--db", os.path.join(tmp, "mid.db"), "serve",
         "--port", str(port), "--seed", mid_seed, "--role", "mid",
         "--levels", json.dumps({args.high_id: 3}),
         "--owners", args.high_id,
         "--approved", ",".join(n.id for n, _ in node_idents)],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    print("shard ready", proc.stdout.readline().strip(), flush=True)
    extractor = M.MidLayer(os.path.join(tmp, "ex.db"))
    t0 = time.time()
    for n, (nid, _) in enumerate(node_idents):
        files = {}
        light = {"v": "off"}
        def cap_handler(cap, cargs, confirm, sender, light=light):
            if cap == "status":
                return True, "light=" + light["v"]
            if cap == "light.sim" and confirm == "1":
                light["v"] = cargs or "on"
                return True, "light=" + light["v"]
            return False, "denied"
        client = M.MidClient(
            "127.0.0.1", port, nid,
            fetch_handler=lambda eid, f=files: {
                "title": f[eid][0], "text": f[eid][1]},
            cap_handler=cap_handler if n == 0 else None)
        if n == 0:
            print("CAPNODE shard=%d node=%s" % (s, nid.id), flush=True)
        for e in range(args.entries):
            topic = ("english exam study" if e < args.entries // 2
                     else "shardtopic%s harvest" % _word(s))
            title = "s%d-n%d-note%d.txt" % (s, n, e)
            text = "%s %s shard%d node%d entry%d" % (topic, topic,
                                                     s, n, e)
            eid = M.entry_id(nid.id, title)
            files[eid] = (title, text)
            ack = client.label_report(M.make_label_packet(
                extractor, nid.id, "node-%d-%d" % (s, n), "owner-a",
                title, text, min_level=2))
            assert ack.get("ok"), ack
        if n == 0:
            print(client.cap_declare(
                {"status": 2, "light.sim": 3}), flush=True)
    print("REPORTED shard=%d id=%s nodes=%d entries=%d in %.1fs"
          % (s, mid_ident.id, args.nodes,
             args.nodes * args.entries, time.time() - t0), flush=True)
    rh, rp = args.relay.rsplit(":", 1)
    agent = R.Agent(rh, int(rp), "shard%d" % s, args.token,
                    "127.0.0.1", port, pool=4)
    threading.Thread(target=agent.run_forever, daemon=True).start()
    print("AGENT UP shard=%d relay=%s" % (s, args.relay), flush=True)
    time.sleep(args.minutes * 60)
    print("DONE shard=%d served=%d" % (s, agent.served), flush=True)
    proc.kill()
    return 0


if __name__ == "__main__":
    sys.exit(main())
