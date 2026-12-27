#!/usr/bin/env python3
"""Capability call E2E: native HQ + node + gateway HTTP/MCP.

Level 2 status/files.list; level 3 items default OFF until the
owner switches each on (signed type-29, confirm + replay guard);
shared pool likewise owner-confirmed item by item.
Run: python3 test_capability.py  (needs shell/linux/ipin built)
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import urllib.request
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", ".."))
IPIN = os.path.join(ROOT, "shell", "linux", "ipin")
GW = os.path.join(HERE, "ipin_gateway.py")
sys.path.insert(0, HERE)
from ipin_gateway import Identity, Tokens  # noqa: E402

HQ_PORT, GW_PORT = 18581, 18582
fails = []


def check(name, cond, extra=""):
    print(("ok  " if cond else "FAIL"), name, extra)
    if not cond:
        fails.append(name)


def http(method, path, token=None, body=None):
    req = urllib.request.Request(
        "http://127.0.0.1:%d%s" % (GW_PORT, path), method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + token} if token else {})})
    try:
        with urllib.request.urlopen(req, timeout=10) as r:
            return r.status, json.loads(r.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


def main():
    t = tempfile.mkdtemp(prefix="ipin-cap-gw-")
    share = os.path.join(t, "share"); os.makedirs(share)
    open(os.path.join(share, "alpha.txt"), "w").write("hello")
    open(os.path.join(share, "demo.py"), "w").write(
        "def greet():\n    return 'hi'\nprint(greet())\n")
    seed = os.path.join(t, "gateway.seed")
    gw_id = Identity(seed).id
    tokens_path = os.path.join(t, "tokens.json")
    tk = Tokens(tokens_path)
    t1 = tk.generate(1, "l1"); t2 = tk.generate(2, "l2")
    t3 = tk.generate(3, "l3")
    town = tk.generate(3, "owner", owner=True)
    # owner identity (switch signer) + stranger (forged switch)
    owner_home = os.path.join(t, "owner"); os.makedirs(owner_home)
    subprocess.run([IPIN, "init", "owner"], check=True,
                   env=dict(os.environ, IPIN_HOME=owner_home),
                   capture_output=True)
    owner_id = subprocess.run([IPIN, "id"], check=True,
                              env=dict(os.environ, IPIN_HOME=owner_home),
                              capture_output=True, text=True
                              ).stdout.split()[-1]
    stranger_home = os.path.join(t, "stranger"); os.makedirs(stranger_home)
    subprocess.run([IPIN, "init", "stranger"], check=True,
                   env=dict(os.environ, IPIN_HOME=stranger_home),
                   capture_output=True)
    stranger_id = subprocess.run([IPIN, "id"], check=True,
                                 env=dict(os.environ,
                                          IPIN_HOME=stranger_home),
                                 capture_output=True, text=True
                                 ).stdout.split()[-1]
    # Gateway signs cap proofs with its own identity after owner-token
    # (mode 1) / pool (mode 2) checks, so node authorizes gw signer
    # as owner+pool; switch signer is still the separate owner_id.
    env = dict(os.environ, IPIN_CAP_LEVEL3_IDS=gw_id,
               IPIN_CAP_OWNER_IDS=owner_id + "," + gw_id,
               IPIN_CAP_POOL_IDS=gw_id)
    # layered approval: node/gateway/owner/stranger pre-approved
    # below once the node identity exists. Join approval is not
    # ownership: stranger's forged switch must still get verdict 10
    # from the node (it would otherwise die at the HQ join gate).

    def switch(home, kind, cap, value=None, yes=True, sid=None,
               stdin=""):
        cmd = [IPIN, "switch", "127.0.0.1:%d" % HQ_PORT, "capnode",
               kind, cap]
        if value is not None:
            cmd.append(str(value))
        if yes:
            cmd.append("--yes")
        if sid:
            cmd += ["--id", sid]
        r = subprocess.run(cmd, env=dict(os.environ, IPIN_HOME=home),
                           input=stdin, capture_output=True, text=True,
                           timeout=15)
        return r.returncode, r.stdout + r.stderr
    procs = []
    try:
        # init node first so HQ can pre-approve node+gateway+owner
        os.makedirs(os.path.join(t, "node"))
        subprocess.run([IPIN, "init", "capnode"], check=True,
                       env=dict(env, IPIN_HOME=os.path.join(t, "node")),
                       capture_output=True)
        node_id = subprocess.run(
            [IPIN, "id"], check=True,
            env=dict(env, IPIN_HOME=os.path.join(t, "node")),
            capture_output=True, text=True).stdout.split()[-1]
        env["IPIN_JOIN_APPROVED_IDS"] = ",".join(
            [node_id, gw_id, owner_id, stranger_id])
        for name, home, args in [
                ("hq", "hq", ["hq", str(HQ_PORT), "--role", "mid"]),
                ("node", "node", ["node", "127.0.0.1:%d" % HQ_PORT, share])]:
            os.makedirs(os.path.join(t, home), exist_ok=True)
            procs.append(subprocess.Popen(
                [IPIN] + args, env=dict(env, IPIN_HOME=os.path.join(t, home)),
                stdout=open(os.path.join(t, name + ".log"), "w"),
                stderr=subprocess.STDOUT))
            time.sleep(1.5)
        procs.append(subprocess.Popen(
            [sys.executable, GW, "serve", "--port", str(GW_PORT),
             "--store", os.path.join(t, "hq", "store.txt"),
             "--tokens", tokens_path, "--hq", "127.0.0.1:%d" % HQ_PORT,
             "--seed", seed, "--ranker", "rule"],
            stdout=open(os.path.join(t, "gw.log"), "w"),
            stderr=subprocess.STDOUT))
        time.sleep(1.5)
        code, r = http("GET", "/capabilities?target=capnode")
        caps = {c["name"]: c["level"]
                for c in r["devices"][0]["capabilities"]} if code == 200 else {}
        check("capabilities list", caps == {
            "code.list": 1, "status": 2, "files.list": 2,
            "code.read": 2, "light.sim": 3, "code.run": 3,
            "code.write": 3}, str(caps))
        code, r = http("GET", "/capabilities", token=t1)
        check("level1 lists capabilities only", code == 200
              and "id" not in r["devices"][0], str(r)[:160])
        code, r = http("POST", "/call", token=t1, body={
            "target": "capnode", "capability": "code.list"})
        check("level1 code.list", code == 200 and r["ok"]
              and "demo.py" in r["result"] and "greet()" in r["result"],
              str(r)[:200])
        code, r = http("POST", "/call", token=t1, body={
            "target": "capnode", "capability": "code.read",
            "args": "demo.py"})
        check("level1 code.read denied", code == 403, str(code))
        code, r = http("POST", "/call", body={
            "target": "capnode", "capability": "code.read",
            "args": "demo.py"})
        check("no-token code.read denied (level1 default)",
              code == 403, str(code))
        code, r = http("POST", "/call", token=t2, body={
            "target": "capnode", "capability": "code.read",
            "args": "demo.py"})
        check("level2 code.read", code == 200 and r["ok"]
              and "def greet" in r["result"], str(r)[:200])
        code, r = http("POST", "/call", token=t3, body={
            "target": "capnode", "capability": "code.run",
            "args": "demo.py"})
        check("code.run non-owner denied", code == 403, str(code))
        # level-3 default OFF: even owner call refused until switched on
        code, r = http("POST", "/call", token=town, body={
            "target": "capnode", "capability": "light.sim", "args": "on"})
        check("L3 default off owner denied", code == 200 and not r["ok"]
              and "verdict 9" in r["result"], str(r)[:200])
        # accidental open: wrong confirmation sends nothing
        rc, out = switch(owner_home, "l3-on", "light.sim", yes=False,
                         stdin="yes\n")
        check("switch accidental no-confirm aborted", rc == 2
              and "not sent" in out, out.strip()[-120:])
        # forged switch: stranger key, even with --yes
        rc, out = switch(stranger_home, "l3-on", "light.sim")
        check("switch forged owner denied", rc == 1
              and "verdict 10" in out, out.strip()[-160:])
        # owner enables each L3 item; replay of same switch_id refused
        for cap in ("light.sim", "code.run", "code.write"):
            rc, out = switch(owner_home, "l3-on", cap,
                             sid="sw-test-%s-0001" % cap.replace(".", "-"))
            check("switch l3-on " + cap, rc == 0 and "applied" in out,
                  out.strip()[-120:])
        rc, out = switch(owner_home, "l3-on", "light.sim",
                         sid="sw-test-light-sim-0001")
        check("switch replay denied", rc == 1 and "verdict 8" in out,
              out.strip()[-160:])
        # grading change: raise status to 3, then back to floor 2;
        # below-floor grading refused
        rc, out = switch(owner_home, "set-level", "light.sim", 1)
        check("set-level below floor denied", rc == 1
              and "verdict 2" in out, out.strip()[-160:])
        rc, out = switch(owner_home, "set-level", "status", 3)
        check("set-level status=3", rc == 0, out.strip()[-120:])
        time.sleep(0.5)
        code, r = http("POST", "/call", token=t2, body={
            "target": "capnode", "capability": "status"})
        check("raised status L2 denied", code == 403, str(code))
        rc, out = switch(owner_home, "set-level", "status", 2)
        check("set-level status back to 2", rc == 0, out.strip()[-120:])
        time.sleep(0.5)
        code, r = http("POST", "/call", token=town, body={
            "target": "capnode", "capability": "code.run",
            "args": "demo.py"})
        check("code.run owner native", code == 200 and r["ok"]
              and "native: hi" in r["result"], str(r)[:200])
        code, r = http("POST", "/call", token=town, body={
            "target": "capnode", "capability": "code.write",
            "args": "demo.py # owner-note"})
        check("code.write owner", code == 200 and r["ok"], str(r)[:160])
        code, r = http("POST", "/call", token=t2, body={
            "target": "capnode", "capability": "status"})
        check("HTTP status L2", code == 200 and r["ok"]
              and "light.sim=" in r["result"], str(r)[:160])
        code, r = http("POST", "/call", token=t2, body={
            "target": "capnode", "capability": "files.list"})
        check("HTTP files.list L2", code == 200 and r["ok"]
              and "alpha.txt" in r["result"], str(r)[:160])
        code, r = http("POST", "/call", token=t3, body={
            "target": "capnode", "capability": "light.sim", "args": "on"})
        check("HTTP light L3 non-owner denied", code == 403, str(code))
        code, r = http("POST", "/call", token=town, body={
            "target": "capnode", "capability": "light.sim", "args": "on"})
        check("HTTP light owner ok", code == 200 and r["ok"]
              and "light.sim=on" in r["result"], str(r)[:160])
        # shared pool: default off, owner key opens + puts items in,
        # shared pool: owner-shared level-1/2 items only; L3 never public,
        # code exec/data/perm never, revoke immediate
        code, r = http("POST", "/public/call", body={
            "target": "capnode", "capability": "code.read",
            "args": "demo.py"})
        check("pool off public denied", code == 403, str(code))
        code, r = http("POST", "/public-pool", token=t3, body={
            "action": "enable"})
        check("pool enable non-owner denied", code == 403, str(code))
        code, r = http("POST", "/public-pool", token=town, body={
            "action": "enable"})
        check("pool enable no-confirm denied", code == 403, str(code))
        code, r = http("POST", "/public-pool", token=town, body={
            "action": "enable", "confirm": True,
            "switch_id": "sw-pool-enable-0001"})
        check("pool enable owner confirmed", code == 200, str(r)[:120])
        code, r = http("POST", "/public-pool", token=town, body={
            "action": "enable", "confirm": True,
            "switch_id": "sw-pool-enable-0001"})
        check("pool switch replay denied", code == 403, str(code))
        for cap in ("code.run", "code.write", "data.delete", "perm.set"):
            code, r = http("POST", "/public-pool", token=town, body={
                "action": "add_cap", "target": "capnode",
                "capability": cap, "confirm": True,
                "switch_id": "sw-pool-never-" + cap.replace(".", "-")})
            check("pool never " + cap, code == 403, str(code))
        code, r = http("POST", "/public-pool", token=town, body={
            "action": "add_cap", "target": "capnode",
            "capability": "light.sim", "rate_limit": 2,
            "window_sec": 60, "ttl_sec": 3600, "confirm": True, "enable_level3": True, "switch_id": "sw-pool-add-0001"})
        check("pool add L3 light hard denied even enable_level3", code == 403, str(r)[:120])
        code, r = http("POST", "/public-pool", token=town, body={
            "action": "add_cap", "target": "capnode",
            "capability": "light.sim", "confirm": True,
            "switch_id": "sw-pool-add-l3-noflag"})
        check("pool add L3 without enable_level3 denied",
              code == 403, str((code, r))[:160])
        for cap in ("code.list", "code.read", "status"):
            code, r = http("POST", "/public-pool", token=town, body={
                "action": "add_cap", "target": "capnode",
                "capability": cap, "confirm": True,
                "switch_id": "sw-pool-add-" + cap.replace(".", "-")})
            check("pool add " + cap, code == 200, str(r)[:120])
        code, r = http("GET", "/public/capabilities")
        check("public capabilities list", code == 200
              and r["count"] == 3, str(r)[:200])
        code, r = http("POST", "/public/call", body={
            "target": "capnode", "capability": "code.read",
            "args": "demo.py"})
        check("public code.read no token", code == 200 and r["ok"]
              and "def greet" in r["result"], str(r)[:200])
        code, r = http("POST", "/public/call", body={
            "target": "capnode", "capability": "status"})
        check("public status no token", code == 200 and r["ok"],
              str(r)[:160])
        code, r = http("POST", "/public/call", body={
            "target": "capnode", "capability": "light.sim",
            "args": "on;rm"})
        check("public L3 bad param refused", code == 403, str(code))
        for a in ("on", "off", "toggle", "status"):
            code, r = http("POST", "/public/call", body={
                "target": "capnode", "capability": "light.sim",
                "args": a})
            check("public L3 light hard denied " + a, code == 403,
                  str(r)[:160])
        for cap, a in (("code.run", "demo.py"),
                       ("code.write", "demo.py # x"),
                       ("data.delete", "")):
            code, r = http("POST", "/public/call", body={
                "target": "capnode", "capability": cap, "args": a})
            check("public never " + cap, code == 403, str(code))
        code, r = http("POST", "/public-pool", token=town, body={
            "action": "remove_cap", "target": "capnode",
            "capability": "light.sim"})
        check("pool revoke L3 (never added)", code == 200 and r["removed"] == 0,
              str(r)[:120])
        code, r = http("POST", "/public/call", body={
            "target": "capnode", "capability": "light.sim",
            "args": "on"})
        check("public L3 revoked denied", code == 403, str(code))
        code, r = http("POST", "/public-pool", token=town, body={
            "action": "remove_cap", "target": "capnode",
            "capability": "code.read"})
        check("pool revoke owner", code == 200 and r["removed"] == 1,
              str(r)[:120])
        code, r = http("POST", "/public/call", body={
            "target": "capnode", "capability": "code.read",
            "args": "demo.py"})
        check("public revoked immediately denied", code == 403, str(code))
        # MCP over stdio, owner token
        reqs = [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {
                "name": "ipin_capabilities", "arguments": {}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {
                "name": "ipin_call", "arguments": {
                    "target": "capnode", "capability": "light.sim",
                    "args": "toggle"}}},
        ]
        out = subprocess.run(
            [sys.executable, GW, "mcp", "--store",
             os.path.join(t, "hq", "store.txt"), "--tokens", tokens_path,
             "--token", town, "--hq", "127.0.0.1:%d" % HQ_PORT,
             "--seed", seed, "--ranker", "rule"],
            input="\n".join(json.dumps(x) for x in reqs),
            capture_output=True, text=True, timeout=30)
        lines = [json.loads(x) for x in out.stdout.splitlines() if x.strip()]
        tools = [x["name"] for x in lines[1]["result"]["tools"]]
        check("MCP tools listed", "ipin_capabilities" in tools
              and "ipin_call" in tools, str(tools))
        mcp_call = lines[3]["result"]["structuredContent"]
        # Light is on (owner HTTP call); public toggle was hard
        # denied above, so owner MCP toggle turns it off.
        check("MCP light toggle owner", mcp_call["ok"]
              and "light.sim=off" in mcp_call["result"], str(mcp_call)[:160])
        # revoke: safe direction needs owner key only, immediate
        rc, out = switch(owner_home, "l3-off", "light.sim", yes=False)
        check("switch l3-off revoke", rc == 0 and "applied" in out,
              out.strip()[-120:])
        code, r = http("POST", "/call", token=town, body={
            "target": "capnode", "capability": "light.sim", "args": "off"})
        check("revoked L3 denied immediately", code == 200
              and not r["ok"] and "verdict 9" in r["result"],
              str(r)[:200])
        log = open(os.path.join(t, "node", "cap-switch.log")).read()
        check("switch attempts recorded", "l3-on" in log
              and "l3-off" in log and "verdict=10" in log
              and "verdict=8" in log, log[-200:])
    finally:
        for p in procs:
            p.terminate()
        for p in procs:
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
    print("FAILURES", fails if fails else "none", "tmp", t)
    return 1 if fails else 0


if __name__ == "__main__":
    sys.exit(main())
