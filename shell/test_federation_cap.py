#!/usr/bin/env python3
"""Federation CAP_CALL high->shard->node test (2026-12-26) PARTIAL.

2 shards, node with status=2/light.sim=3 (simulated). Checks:
query learns route, L2 status ok, L2 light denied, owner light
ok, stranger denied, unknown node error, replay refused.
Loopback only; real actuator/WAN unverified.
"""
import os, sys, tempfile
HERE = os.path.dirname(os.path.abspath(__file__))
for d in ("midlayer", "gateway", "highlayer"):
    sys.path.insert(0, os.path.join(HERE, d))
import ipin_midlayer as M
from ipin_gateway import Identity
from ipin_federation import FederationServer, FedClient

CHECKS = []
def check(n, c, d=""):
    CHECKS.append((n, bool(c))); print("ok  " if c else "FAIL", n, d)
tmp = tempfile.mkdtemp(dir=os.path.join(HERE, "scratch-cap"))
def ident(name):
    p = os.path.join(tmp, name + ".seed")
    open(p, "wb").write((name * 8).encode()[:32].ljust(32, b"0"))
    return Identity(p)
high, owner, ai, stranger = ident("high"), ident("owner"), ident("ai"), ident("stranger")
state = {"light": "off"}
def cap_handler(cap, args, confirm, sender):
    if cap == "status":
        return True, "light=" + state["light"]
    if cap == "light.sim":
        if confirm != "1":
            return False, "owner confirm required"
        state["light"] = args or "on"
        return True, "light=" + state["light"]
    return False, "unknown cap"
shards, nodes = [], []
for i in range(2):
    mid_id = ident("mid%d" % i)
    srv = M.MidServer(M.MidLayer(os.path.join(tmp, "m%d.db" % i)),
                      mid_id, levels={high.id: 3}, owners=[high.id, owner.id])
    port = srv.start_background()
    node = ident("node%d" % i)
    client = M.MidClient("127.0.0.1", port, node,
                         fetch_handler=lambda eid: {"title": "t", "text": "orchard notes"},
                         cap_handler=cap_handler, expected_mid_id=mid_id.id,
                         owner_ids=[high.id, owner.id])
    pkt = M.make_label_packet(srv.mid, node.id, "n%d" % i, "o",
                              "orchard guide", "orchard apple harvest",
                              min_level=2)
    # approve node then report+declare
    srv.approved[node.id] = ("node", "mid")
    client.label_report(pkt)
    print(client.cap_declare({"status": 2, "light.sim": 3}))
    shards.append((mid_id, port)); nodes.append((node, client))
fed = FederationServer(high, levels={ai.id: 2}, owners=[owner.id],
    preapproved_shards={m.id: ("shard%d" % i, "127.0.0.1", p)
                        for i, (m, p) in enumerate(shards)})
fport = fed.start_background()
ai_c = FedClient("127.0.0.1", fport, ai, expected_high_id=high.id)
own_c = FedClient("127.0.0.1", fport, owner, expected_high_id=high.id)
str_c = FedClient("127.0.0.1", fport, stranger, expected_high_id=high.id)
target = nodes[0][0].id
r = ai_c.cap_call("c0", target, "status")
check("unknown route before query", not r["ok"], r["result"])
q = ai_c.query("orchard")
check("query hits", q.get("ok") and q.get("count", 0) >= 1, str(q.get("count")))
r = ai_c.cap_call("c1", target, "status")
check("L2 status via federation", r["ok"] and "light=" in r["result"], r["result"])
r = ai_c.cap_call("c2", target, "light.sim", confirm=1, args="on")
check("L2 light denied despite confirm", not r["ok"], r["result"])
check("light unchanged", state["light"] == "off")
r = own_c.cap_call("c3", target, "light.sim", confirm=0, args="on")
check("owner no-confirm denied", not r["ok"], r["result"])
r = own_c.cap_call("c4", target, "light.sim", confirm=1, args="on",
                   proof_identity=owner)
check("owner light ok", r["ok"] and state["light"] == "on", r["result"])
r = str_c.cap_call("c5", target, "status")
check("stranger denied", not r["ok"], r["result"])
r = ai_c.cap_call("c1", target, "status")
check("replay call_id refused", not r["ok"], r["result"])
r = ai_c.cap_call("c6", target, "nope")
check("undeclared cap denied", not r["ok"], r["result"])
fails = [n for n, ok in CHECKS if not ok]
print("RESULT", "%d/%d" % (len(CHECKS) - len(fails), len(CHECKS)),
      "FAILURES", fails or "none")
sys.exit(1 if fails else 0)
