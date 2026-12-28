#!/usr/bin/env python3
"""R5 audit regressions (C gateway, 2026-12-27).

C-H1: external-anchor advance failure must never be swallowed:
- an anchor-bearing log row (executed public call / consumed
  pool-switch) raises ExternalAnchorError instead of returning
  False, so public_call cannot report success without its
  anchor record;
- a consumed switch stays consumed (rollback cannot revive it).
Isolation only: loopback/tmp dirs, fake anchor object.
Run: python3 shell/gateway/test_r5_regressions.py
"""
import os
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_gateway as G

CHECKS = []


def check(name, cond, detail=""):
    CHECKS.append((name, bool(cond)))
    print(("ok  " if cond else "FAIL"), name,
          "" if cond else str(detail)[:300])
    return cond


tmp = tempfile.mkdtemp(prefix="ipin-r5c-")


class FlakyAnchor:
    """External anchor that can be made to fail on advance."""

    def __init__(self):
        self.recs = {}
        self.fail = False
        self.advances = 0

    def read(self, stream):
        return self.recs.get(stream)

    def advance(self, rec):
        if self.fail:
            raise G.ExternalAnchorError(
                "anchor service down (test fault)")
        self.recs[rec["stream"]] = rec
        self.advances += 1
        return rec


def raises(fn, exc):
    try:
        fn()
        return False
    except exc:
        return True

# ---------- PublicDB level ----------
anchor = FlakyAnchor()
pub = os.path.join(tmp, "c1", "public.db")
os.makedirs(os.path.dirname(pub))
db = G.PublicDB(pub, external_anchor=anchor,
                external_anchor_stream="c1")
db.set_enabled(True)
db.add_cap("node-a", "status", 2, rate_limit=50, window_sec=60)
db.log_call("node-a", "status", True, "", executed=True)
seq0 = anchor.recs["c1"]["seq"]
anchor.fail = True
check("C-H1 executed log_call raises when external anchor "
      "advance fails (no swallowed False)",
      raises(lambda: db.log_call("node-a", "status", True, "",
                                 executed=True),
             G.ExternalAnchorError))
check("C-H1 consumed pool-switch row raises on anchor failure",
      raises(lambda: db.log_call(
          "node-a", "pool-switch", True,
          "switch-c1-consume01 enable - ok"),
          G.ExternalAnchorError))
# a plain unanchored audit row is not anchor-bearing: no raise
db.log_call("-", "pool-switch", False, "- enable - not-owner")
anchor.fail = False
# after anchor recovers the next executed row advances it again
db.log_call("node-a", "status", True, "", executed=True)
check("C-H1 anchor advances again after recovery",
      anchor.recs["c1"]["seq"] > seq0, anchor.recs["c1"]["seq"])

# ---------- Gateway.public_call level ----------
tmp2 = os.path.join(tmp, "gw")
os.makedirs(tmp2)
store = os.path.join(tmp2, "store.txt")
tokens = os.path.join(tmp2, "tokens.json")
pub2 = os.path.join(tmp2, "public.db")
now = 9999999999
with open(store, "w", encoding="utf-8") as f:
    f.write("N\towner-pc\tipin1ownernode\t127.0.0.1\t"
            "server,sensor;act1:status=2\t%d\n" % now)
    f.write("E\tipin1ownernode\tpublic weather\t"
            "room temperature 21C shared\n")
anchor2 = FlakyAnchor()
gw = G.Gateway(store, tokens, public_path=pub2, ranker="rule",
               external_anchor=anchor2,
               external_anchor_stream="gw-c1")
gw.public.set_enabled(True)
gw.public.add_cap("owner-pc", "status", 2,
                  rate_limit=50, window_sec=60)


class _OkHQ:
    def call_capability(self, *a, **k):
        return True, "status ok", "cid-1"


gw.hq = _OkHQ()
res0 = gw.public_call("owner-pc", "status", "")
check("C-H1 baseline: public call succeeds with healthy anchor",
      res0.get("ok") is True and "result" in res0, res0)
anchor2.fail = True
check("C-H1 public call does NOT report success when anchor "
      "advance fails (raises instead)",
      raises(lambda: gw.public_call("owner-pc", "status", ""),
             G.ExternalAnchorError))
anchor2.fail = False
res1 = gw.public_call("owner-pc", "status", "")
check("C-H1 public call succeeds again after anchor recovers",
      res1.get("ok") is True, res1)

# pool admin: a dangerous switch whose anchor cannot be recorded
# must raise (never report success), and after recovery the same
# switch id is refused as replay (cannot be revived by rollback)
rm = gw.public_pool_admin(True, "remove_cap", target="owner-pc",
                          capability="status")
check("C-H1 admin remove_cap with healthy anchor ok",
      rm.get("removed") == 1, rm)
anchor2.fail = True
raised = raises(lambda: gw.public_pool_admin(
    True, "add_cap", target="owner-pc", capability="status",
    rate_limit=50, window_sec=60, confirm=True,
    switch_id="switch-c1-admin0001"), G.ExternalAnchorError)
check("C-H1 admin add_cap with failing anchor raises "
      "(no fake success)", raised)
anchor2.fail = False
try:
    out = gw.public_pool_admin(
        True, "add_cap", target="owner-pc", capability="status",
        rate_limit=50, window_sec=60, confirm=True,
        switch_id="switch-c1-admin0001")
    revived = bool(out)
except Exception:
    revived = False
check("C-H1 consumed switch id not revived after anchor recovery",
      revived is False)

print("r5 gateway tests: %d ok / %d fail" % (
    sum(1 for _n, c in CHECKS if c),
    sum(1 for _n, c in CHECKS if not c)))
sys.exit(0 if all(c for _n, c in CHECKS) else 1)
