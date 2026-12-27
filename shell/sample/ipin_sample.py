#!/usr/bin/env python3
"""IPIN system sample: HQ + mid-layer + gateway (MCP/API) + dual DB.

One command starts the whole sample stack and generates AI-client
(MCP) connection configs:

    python3 ipin_sample.py            # start (foreground, Ctrl-C stops)
    python3 ipin_sample.py demo       # start in temp dir, verify, stop
    python3 ipin_sample.py ai-config  # only (re)generate AI configs
    python3 ipin_sample.py pack       # build dist/ipin-sample.tar.gz

Stack / 组成:
  HQ        native C node (bin/ipin or ../linux/ipin-static-opt)
  Node      sample-node capability node (graded capability/code,
            shared pool off by default, owner opens item by item)
  Gateway   HTTP API + WebSocket + MCP (stdio), three permission levels
  Mid-layer label-only navigation index (SQLite), data stays on nodes
  Dual DB   private store.txt (default) + separate public.db copies
            (owner-copied only, fixed level 2, AI reads with no token)

Python 3 standard library only. PARTIAL sample: not released,
not pushed to GitHub. / 样板未发布，未推 GitHub。
"""
import argparse
import hashlib
import json
import os
import shutil
import signal
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
PRIVATE_MARKER = "sample-private-marker"
PUBLIC_MARKER = "sample-public-marker"
SEED_ENTRIES = [
    ("IPIN sample private note",
     PRIVATE_MARKER + " private by default; only level>=2 token or "
     "owner can read this. 私人数据默认不公开。"),
    ("IPIN sample public note",
     PUBLIC_MARKER + " owner copied this entry into public.db; any "
     "AI can read the copy with no token. 物主复制到公用库的副本。"),
]


def say(en, zh=""):
    print(en + ((" / " + zh) if zh else ""), flush=True)


# ---------------------------------------------------------------- layout
def find_components():
    """Locate HQ binary / gateway / mid-layer in repo or bundle layout."""
    def first(paths):
        for p in paths:
            p = os.path.normpath(p)
            if os.path.isfile(p):
                return p
        return None
    # Prefer the current native build (capability declaration); the
    # older static-opt build predates graded capabilities.
    hq = first([os.path.join(HERE, "bin", "ipin"),
                os.path.join(HERE, "..", "linux", "ipin"),
                os.path.join(HERE, "..", "linux", "ipin-static-opt")])
    gw = first([os.path.join(HERE, "gateway", "ipin_gateway.py"),
                os.path.join(HERE, "..", "gateway", "ipin_gateway.py")])
    mid = first([os.path.join(HERE, "midlayer", "ipin_midlayer.py"),
                 os.path.join(HERE, "..", "midlayer", "ipin_midlayer.py")])
    missing = [n for n, p in (("hq", hq), ("gateway", gw), ("midlayer", mid))
               if not p]
    if missing:
        raise SystemExit("missing components: %s (run from the IPIN repo "
                         "shell/sample/ or the extracted sample bundle)"
                         % ", ".join(missing))
    return {"hq": hq, "gateway": gw, "midlayer": mid}


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class Sample:
    def __init__(self, data_dir, hq_port=14711, gw_port=18443,
                 mid_port=18096, host="127.0.0.1"):
        self.comp = find_components()
        self.data = os.path.abspath(data_dir)
        self.host = host
        self.hq_port = hq_port or free_port()
        self.gw_port = gw_port or free_port()
        self.mid_port = mid_port or free_port()
        self.hq_home = os.path.join(self.data, "hq")
        self.node_home = os.path.join(self.data, "node")
        self.share_dir = os.path.join(self.data, "share")
        self.store = os.path.join(self.hq_home, "store.txt")
        self.public_db = os.path.join(self.hq_home, "public.db")
        self.tokens = os.path.join(self.data, "tokens.json")
        self.plain_tokens = os.path.join(self.data, "tokens-plain.json")
        self.gw_seed = os.path.join(self.data, "gateway.seed")
        self.mid_db = os.path.join(self.data, "midlayer.db")
        self.mid_seed = os.path.join(self.data, "mid-seed")
        self.check_seed = os.path.join(self.data, "check-seed")
        self.ai_dir = os.path.join(self.data, "ai")
        self.log_dir = os.path.join(self.data, "logs")
        self.state_file = os.path.join(self.data, "state.json")
        self.procs = {}

    # ------------------------------------------------------------ tokens
    def ensure_tokens(self):
        """Owner + AI reader (level 2) + AI writer (level 3) tokens.

        Gateway stores only SHA-256 hashes; plaintext is kept once in
        tokens-plain.json (0600) so AI configs can be regenerated.
        The owner token is never written into AI configs.
        """
        if os.path.isfile(self.plain_tokens):
            with open(self.plain_tokens, encoding="utf-8") as f:
                return json.load(f)
        os.makedirs(self.data, exist_ok=True)
        out = {}
        for name, args in (("owner", ["--owner", "--label", "sample-owner"]),
                           ("reader", ["--level", "2", "--label", "ai-reader"]),
                           ("writer", ["--level", "3", "--label", "ai-writer"])):
            r = subprocess.run([sys.executable, self.comp["gateway"],
                                "gen-token", "--tokens", self.tokens] + args,
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise SystemExit("gen-token failed: " + r.stderr.strip())
            out[name] = r.stdout.strip().splitlines()[0].strip()
        fd = os.open(self.plain_tokens, os.O_WRONLY | os.O_CREAT | os.O_TRUNC,
                     0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            json.dump(out, f, indent=1)
        os.chmod(self.plain_tokens, 0o600)
        return out

    # ------------------------------------------------------------ AI cfg
    def mcp_server_block(self, token):
        return {
            "command": sys.executable,
            "args": [self.comp["gateway"], "mcp",
                     "--store", self.store,
                     "--tokens", self.tokens,
                     "--hq", "%s:%d" % (self.host, self.hq_port),
                     "--seed", self.gw_seed,
                     "--public", self.public_db],
            "env": {"IPIN_TOKEN": token},
        }

    def write_ai_configs(self, level=2):
        """Generate one-click MCP configs for common AI clients."""
        tokens = self.ensure_tokens()
        token = tokens["reader"] if level == 2 else tokens["writer"]
        os.makedirs(self.ai_dir, exist_ok=True)
        block = {"mcpServers": {"ipin": self.mcp_server_block(token)}}
        written = []
        for name in ("claude-desktop.json", "claude-code.mcp.json",
                     "cursor.mcp.json", "generic-mcp.json"):
            path = os.path.join(self.ai_dir, name)
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(block, f, indent=2, ensure_ascii=False)
                f.write("\n")
            os.chmod(path, 0o600)  # contains the AI token
            written.append(path)
        api = os.path.join(self.ai_dir, "http-api.txt")
        fd = os.open(api, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(
                "IPIN sample HTTP API (gateway must be running)\n"
                "base=http://%s:%d\n"
                "reader_token(level2)=%s\n"
                "GET  /health\n"
                "GET  /devices                 (Authorization: Bearer <reader_token>)\n"
                "GET  /search?q=keyword        (Authorization: Bearer <reader_token>)\n"
                "GET  /public/search?q=keyword (no token; public.db copies only)\n"
                "GET  /public/devices          (no token)\n"
                "POST /entries                 (level 3 writer token only)\n"
                % (self.host, self.gw_port, tokens["reader"]))
        os.chmod(api, 0o600)
        written.append(api)
        guide = os.path.join(self.ai_dir, "README-AI.md")
        with open(guide, "w", encoding="utf-8") as f:
            f.write(AI_GUIDE)
        written.append(guide)
        return written

    # ------------------------------------------------------------ spawn
    def _spawn(self, name, argv, env_extra=None):
        os.makedirs(self.log_dir, exist_ok=True)
        log = open(os.path.join(self.log_dir, name + ".log"), "ab")
        env = dict(os.environ, **(env_extra or {}))
        proc = subprocess.Popen(argv, stdout=log, stderr=subprocess.STDOUT,
                                env=env, start_new_session=True)
        self.procs[name] = proc
        return proc

    def _wait_tcp(self, port, name, timeout=15):
        deadline = time.time() + timeout
        while time.time() < deadline:
            proc = self.procs.get(name)
            if proc is not None and proc.poll() is not None:
                raise SystemExit("%s exited early rc=%s; see %s"
                                 % (name, proc.returncode,
                                    os.path.join(self.log_dir, name + ".log")))
            try:
                with socket.create_connection((self.host, port), 1):
                    return True
            except OSError:
                time.sleep(0.1)
        raise SystemExit("%s did not listen on %s:%d in %ss"
                         % (name, self.host, port, timeout))

    def http(self, path, token=None, body=None):
        req = urllib.request.Request(
            "http://%s:%d%s" % (self.host, self.gw_port, path),
            data=json.dumps(body).encode() if body is not None else None,
            headers={"Content-Type": "application/json",
                     **({"Authorization": "Bearer " + token} if token else {})},
            method="POST" if body is not None else "GET")
        try:
            with urllib.request.urlopen(req, timeout=10) as r:
                return r.status, json.loads(r.read().decode("utf-8"))
        except urllib.error.HTTPError as e:
            return e.code, json.loads(e.read().decode("utf-8") or "{}")

    def start(self, seed_demo=True):
        for d in (self.data, self.hq_home, self.node_home,
                  self.share_dir, self.log_dir, self.ai_dir):
            os.makedirs(d, exist_ok=True)
        tokens = self.ensure_tokens()
        # Layered join approval: init the sample node BEFORE HQ so
        # its id (and the gateway's) can be pre-approved for the
        # node->mid join; unapproved strangers stay level 1.
        if not os.path.exists(os.path.join(self.node_home, "seed")):
            r = subprocess.run([self.comp["hq"], "init", "sample-node"],
                               env=dict(os.environ,
                                        IPIN_HOME=self.node_home),
                               capture_output=True, text=True)
            if r.returncode != 0:
                raise SystemExit("sample node init failed: "
                                 + (r.stderr or r.stdout))
        r = subprocess.run([self.comp["hq"], "id"],
                           env=dict(os.environ, IPIN_HOME=self.node_home),
                           capture_output=True, text=True)
        node_id = r.stdout.strip().split()[-1] if r.stdout.strip() else ""
        if r.returncode != 0 or not node_id.startswith("ipin1"):
            raise SystemExit("sample node id failed: "
                             + (r.stderr or r.stdout))
        # Gateway identity allowlisted for level-3 capability calls
        # on HQ + node (owner token still required per call), and
        # authorized as proof signer: mode-1 owner proof and mode-2
        # pool proof are signed by the gateway id after those checks
        # (confirm=1/2 self-report alone is refused by the node).
        sys.path.insert(0, os.path.dirname(self.comp["gateway"]))
        from ipin_gateway import Identity
        gw_id = Identity(self.gw_seed).id
        cap_env = {"IPIN_CAP_LEVEL3_IDS": gw_id,
                   "IPIN_CAP_OWNER_IDS": gw_id,
                   "IPIN_CAP_POOL_IDS": gw_id}
        # 1) HQ as mid layer (native frames; store.txt + public.db
        # live in hq_home), node+gateway joins pre-approved.
        self._spawn("hq", [self.comp["hq"], "hq", str(self.hq_port),
                           "--role", "mid"],
                    {"IPIN_HOME": self.hq_home, **cap_env,
                     "IPIN_JOIN_APPROVED_IDS": node_id + "," + gw_id})
        self._wait_tcp(self.hq_port, "hq")
        # 1b) Capability node: shared code/data + graded capabilities
        # (code.list L1, status/files.list/code.read L2,
        #  light.sim/code.run/code.write L3; pool off by default).
        demo_py = os.path.join(self.share_dir, "demo.py")
        if not os.path.exists(demo_py):
            with open(demo_py, "w", encoding="utf-8") as f:
                f.write("def greet():\n    return 'hi'\nprint(greet())\n")
        # (node identity was initialised before HQ, above)
        # Level-3 items are OFF by default; the sample owner enables
        # light.sim only (local bootstrap), code.run/code.write stay off.
        self._spawn("node",
                    [self.comp["hq"], "node",
                     "%s:%d" % (self.host, self.hq_port), self.share_dir],
                    {"IPIN_HOME": self.node_home, **cap_env,
                     "IPIN_CAP_L3_ENABLED": "light.sim"})
        # 2) Gateway HTTP/WS (+ MCP is spawned by the AI client itself)
        self._spawn("gateway",
                    [sys.executable, self.comp["gateway"], "serve",
                     "--host", self.host, "--port", str(self.gw_port),
                     "--store", self.store, "--tokens", self.tokens,
                     "--hq", "%s:%d" % (self.host, self.hq_port),
                     "--seed", self.gw_seed, "--public", self.public_db])
        self._wait_tcp(self.gw_port, "gateway")
        deadline = time.time() + 15
        while True:
            try:
                code, _ = self.http("/health")
                if code == 200:
                    break
            except Exception:
                pass
            if time.time() > deadline:
                raise SystemExit("gateway /health never returned 200")
            time.sleep(0.1)
        # Capability node must have registered its graded capabilities.
        deadline = time.time() + 15
        while True:
            try:
                code, out = self.http("/capabilities?target=sample-node")
                devs = out.get("devices") or []
                if code == 200 and devs and devs[0].get("capabilities"):
                    break
            except Exception:
                pass
            if time.time() > deadline:
                raise SystemExit("sample-node capabilities never registered")
            time.sleep(0.2)
        # 3) Demo data: private entry + owner-copied public entry
        if seed_demo:
            self.seed_demo(tokens)
        # 4) Mid-layer: label sync from HQ store, then label-frame server
        r = subprocess.run([sys.executable, self.comp["midlayer"],
                            "--db", self.mid_db, "sync",
                            "--store", self.store],
                           capture_output=True, text=True)
        if r.returncode != 0:
            raise SystemExit("midlayer sync failed: " + (r.stderr or r.stdout))
        # Mid-layer serve as role=mid; the check client identity
        # (check-seed, used by check() query-frame) is pre-approved
        # for its node->mid join, strangers stay pending/level 1.
        r = subprocess.run([sys.executable, self.comp["midlayer"],
                            "--db", self.mid_db, "identity",
                            "--seed", self.check_seed],
                           capture_output=True, text=True)
        check_id = r.stdout.strip().split()[-1] if r.stdout.strip() else ""
        if r.returncode != 0 or not check_id.startswith("ipin1"):
            raise SystemExit("midlayer check identity failed: "
                             + (r.stderr or r.stdout))
        self._spawn("midlayer",
                    [sys.executable, self.comp["midlayer"],
                     "--db", self.mid_db, "serve",
                     "--host", self.host, "--port", str(self.mid_port),
                     "--seed", self.mid_seed, "--role", "mid",
                     "--approved", check_id])
        self._wait_tcp(self.mid_port, "midlayer")
        # 5) AI one-click configs + state
        written = self.write_ai_configs(level=2)
        state = {"pids": {k: p.pid for k, p in self.procs.items()},
                 "host": self.host, "hq_port": self.hq_port,
                 "gw_port": self.gw_port, "mid_port": self.mid_port,
                 "data": self.data, "started_at": int(time.time())}
        with open(self.state_file, "w", encoding="utf-8") as f:
            json.dump(state, f, indent=1)
        return written

    def seed_demo(self, tokens):
        for title, text in SEED_ENTRIES:
            code, out = self.http("/entries", token=tokens["owner"],
                                  body={"action": "write", "title": title,
                                        "text": text})
            if code != 200:
                raise SystemExit("seed write failed %s %s" % (code, out))
        # Owner one-way copy of ONLY the public entry into public.db.
        code, out = self.http("/search?q=" + PUBLIC_MARKER,
                              token=tokens["reader"])
        hits = out.get("hits") or out.get("results") or []
        entry = next((h for h in hits
                      if h.get("title") == SEED_ENTRIES[1][0]), None)
        if entry is None:
            raise SystemExit("seeded public entry not searchable: %s" % out)
        sys.path.insert(0, os.path.dirname(self.comp["gateway"]))
        from ipin_gateway import PublicDB
        pdb = PublicDB(self.public_db, private_path=self.store)
        pdb.copy_entries([{"node_id": entry.get("node_id", "gateway"),
                           "title": entry["title"], "text": entry["text"]}])
        pdb.set_enabled(True)

    def stop(self):
        pids = {}
        if self.procs:
            pids = {k: p.pid for k, p in self.procs.items()}
        elif os.path.isfile(self.state_file):
            with open(self.state_file, encoding="utf-8") as f:
                pids = json.load(f).get("pids", {})
        for name, pid in pids.items():
            try:
                os.killpg(pid, signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
        deadline = time.time() + 5
        for name, pid in pids.items():
            while time.time() < deadline:
                try:
                    os.kill(pid, 0)
                except ProcessLookupError:
                    break
                time.sleep(0.1)
            else:
                try:
                    os.killpg(pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
        for proc in self.procs.values():
            try:
                proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                pass
        self.procs = {}
        if os.path.isfile(self.state_file):
            os.remove(self.state_file)
        return sorted(pids)

    # ------------------------------------------------------------ check
    def mcp_call_via_config(self, config_path, calls):
        """Spawn the MCP server exactly as an AI client would (from the
        generated config) and speak JSON-RPC over stdio."""
        with open(config_path, encoding="utf-8") as f:
            srv = json.load(f)["mcpServers"]["ipin"]
        env = dict(os.environ, **srv.get("env", {}))
        proc = subprocess.Popen([srv["command"]] + srv["args"],
                                stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, text=True, env=env)
        results = {}
        try:
            def rpc(mid, method, params=None):
                proc.stdin.write(json.dumps(
                    {"jsonrpc": "2.0", "id": mid, "method": method,
                     "params": params or {}}) + "\n")
                proc.stdin.flush()
                line = proc.stdout.readline()
                if not line:
                    raise RuntimeError("MCP server closed stdout; stderr=%s"
                                       % proc.stderr.read()[:500])
                return json.loads(line)
            results["initialize"] = rpc(1, "initialize", {
                "protocolVersion": "2024-11-05", "capabilities": {},
                "clientInfo": {"name": "ipin-sample-check", "version": "0.1"}})
            proc.stdin.write(json.dumps(
                {"jsonrpc": "2.0", "method": "notifications/initialized"}) + "\n")
            proc.stdin.flush()
            results["tools/list"] = rpc(2, "tools/list")
            for i, (name, args) in enumerate(calls):
                results[name] = rpc(10 + i, "tools/call",
                                    {"name": name, "arguments": args})
        finally:
            proc.stdin.close()
            proc.wait(timeout=10)
        return results

    def check(self):
        """End-to-end verification. Returns list of (ok, label)."""
        tokens = self.ensure_tokens()
        checks = []

        def add(ok, label):
            checks.append((bool(ok), label))

        code, health = self.http("/health")
        add(code == 200 and health.get("ok", True) is not False,
            "gateway /health 200")
        code, out = self.http("/search?q=" + PRIVATE_MARKER,
                              token=tokens["reader"])
        add(code == 200 and PRIVATE_MARKER in json.dumps(out),
            "HTTP API reader search finds private entry")
        code, out = self.http("/public/search?q=" + PUBLIC_MARKER)
        add(code == 200 and PUBLIC_MARKER in json.dumps(out),
            "HTTP public search (no token) finds public copy")
        code, out = self.http("/public/search?q=" + PRIVATE_MARKER)
        # Response echoes the query string; assert on hits only.
        add(not out.get("hits")
            and PRIVATE_MARKER not in json.dumps(out.get("hits", [])),
            "private entry absent from public.db search")
        code, out = self.http("/entries", token=tokens["reader"],
                              body={"action": "write", "title": "x",
                                    "text": "reader must not write"})
        add(code == 403, "reader token write denied 403 (level 2)")
        # High-level AI: graded capabilities, call data/code/capability.
        code, out = self.http("/capabilities?target=sample-node")
        caps = {c["name"]: c["level"] for c in
                (out.get("devices") or [{}])[0].get("capabilities", [])}
        add(caps == {"code.list": 1, "status": 2, "files.list": 2,
                     "code.read": 2, "light.sim": 3, "code.run": 3,
                     "code.write": 3},
            "per capability/code grading %s" % caps)
        code, out = self.http("/call", token=tokens["reader"], body={
            "target": "sample-node", "capability": "status"})
        add(code == 200 and out.get("ok"),
            "AI reader (L2) calls status capability")
        code, out = self.http("/call", token=tokens["reader"], body={
            "target": "sample-node", "capability": "code.read",
            "args": "demo.py"})
        add(code == 200 and "def greet" in json.dumps(out),
            "AI reader (L2) reads shared code")
        code, out = self.http("/call", token=tokens["writer"], body={
            "target": "sample-node", "capability": "light.sim",
            "args": "on"})
        add(code == 403, "L3 light non-owner denied 403")
        code, out = self.http("/call", token=tokens["owner"], body={
            "target": "sample-node", "capability": "light.sim",
            "args": "on"})
        add(code == 200 and out.get("ok"),
            "L3 light owner-confirmed ok")
        # Shared pool: capability items off by default, owner opens
        # one by one; code.run never enters; revoke is immediate.
        code, out = self.http("/public/call", body={
            "target": "sample-node", "capability": "light.sim",
            "args": "status"})
        add(code == 403, "pool cap default off: public call denied")
        code, out = self.http("/public-pool", token=tokens["owner"],
                              body={"action": "add_cap",
                                    "target": "sample-node",
                                    "capability": "code.run"})
        add(code == 403, "pool never code.run (L3 data/code exec)")
        code, out = self.http("/public-pool", token=tokens["reader"],
                              body={"action": "add_cap",
                                    "target": "sample-node",
                                    "capability": "light.sim"})
        add(code == 403, "pool open non-owner denied")
        code, out = self.http("/public-pool", token=tokens["owner"],
                              body={"action": "add_cap",
                                    "target": "sample-node",
                                    "capability": "light.sim",
                                    "rate_limit": 30, "window_sec": 60,
                                    "ttl_sec": 3600})
        add(code == 403,
            "pool open without owner confirmation refused")
        switch_id = "sample-switch-%d-%s" % (
            int(time.time()), hashlib.sha256(
                os.urandom(8)).hexdigest()[:8])
        code, out = self.http("/public-pool", token=tokens["owner"],
                              body={"action": "add_cap",
                                    "target": "sample-node",
                                    "capability": "light.sim",
                                    "rate_limit": 30, "window_sec": 60,
                                    "ttl_sec": 3600, "confirm": True,
                                    "enable_level3": True,
                                    "switch_id": switch_id})
        add(code == 200, "owner opens L3 light item by item")
        code, out = self.http("/public-pool", token=tokens["owner"],
                              body={"action": "add_cap",
                                    "target": "sample-node",
                                    "capability": "light.sim",
                                    "confirm": True,
                                    "switch_id": switch_id})
        add(code == 403, "pool switch_id replay refused")
        code, out = self.http("/public/call", body={
            "target": "sample-node", "capability": "light.sim",
            "args": "off"})
        add(code == 200 and out.get("ok"),
            "public calls owner-shared L3 item (whitelist args)")
        code, out = self.http("/public/call", body={
            "target": "sample-node", "capability": "light.sim",
            "args": "on;rm"})
        add(code == 403, "public L3 bad parameter refused")
        code, out = self.http("/public-pool", token=tokens["owner"],
                              body={"action": "remove_cap",
                                    "target": "sample-node",
                                    "capability": "light.sim"})
        add(code == 200 and out.get("removed") == 1,
            "owner revokes shared item")
        code, out = self.http("/public/call", body={
            "target": "sample-node", "capability": "light.sim",
            "args": "status"})
        add(code == 403, "revoked item denied immediately")
        # MCP through the generated AI config, as a client would.
        cfg = os.path.join(self.ai_dir, "claude-code.mcp.json")
        res = self.mcp_call_via_config(cfg, [
            ("ipin_search", {"q": PRIVATE_MARKER}),
            ("ipin_public_search", {"q": PUBLIC_MARKER}),
            ("ipin_devices", {}),
            ("ipin_capabilities", {"target": "sample-node"}),
            ("ipin_call", {"target": "sample-node",
                           "capability": "status"}),
        ])
        init = res["initialize"].get("result", {})
        add(init.get("serverInfo", {}).get("name") == "ipin-gateway",
            "MCP initialize via generated config")
        tools = [t["name"] for t in
                 res["tools/list"].get("result", {}).get("tools", [])]
        add({"ipin_devices", "ipin_search", "ipin_public_search",
             "ipin_capabilities", "ipin_call", "ipin_write"} <= set(tools),
            "MCP tools/list = %s" % ",".join(sorted(tools)))
        add("light.sim" in json.dumps(res["ipin_capabilities"]),
            "MCP ipin_capabilities lists graded capabilities")
        add("sample-node" in json.dumps(res["ipin_call"]),
            "MCP ipin_call status (reader L2, no repeated verification)")
        add(PRIVATE_MARKER in json.dumps(res["ipin_search"]),
            "MCP ipin_search finds private entry (reader token)")
        add(PUBLIC_MARKER in json.dumps(res["ipin_public_search"]),
            "MCP ipin_public_search finds public copy")
        # Mid-layer: labels only, then fetch original from store.
        r = subprocess.run([sys.executable, self.comp["midlayer"],
                            "--db", self.mid_db, "query", "sample private",
                            "--level", "2"],
                           capture_output=True, text=True)
        add(r.returncode == 0 and PRIVATE_MARKER not in r.stdout
            and '"hits"' in r.stdout and r.stdout.count('"eid"') >= 1,
            "mid-layer query returns labels only (no body marker)")
        hits = json.loads(r.stdout).get("hits", []) if r.returncode == 0 else []
        if hits:
            r2 = subprocess.run([sys.executable, self.comp["midlayer"],
                                 "--db", self.mid_db, "fetch", hits[0]["eid"],
                                 "--store", self.store, "--level", "2"],
                                capture_output=True, text=True)
            add(r2.returncode == 0 and "sample" in r2.stdout.lower(),
                "mid-layer fetch returns original from node store")
        else:
            add(False, "mid-layer fetch (no hits to fetch)")
        # Mid-layer label-frame server is listening (query-frame).
        r = subprocess.run([sys.executable, self.comp["midlayer"],
                            "--db", self.mid_db, "query-frame",
                            "sample public",
                            "--mid", "%s:%d" % (self.host, self.mid_port),
                            "--seed", self.check_seed],
                           capture_output=True, text=True, timeout=30)
        add(r.returncode == 0 and PUBLIC_MARKER not in r.stdout,
            "mid-layer label-frame query (types 16-22) labels only")
        return checks


AI_GUIDE = """# Connect your AI client to IPIN / 把 AI 客户端接上 IPIN

Generated by `ipin_sample.py ai-config` (also on every `start`).
Files here contain a level-2 reader token: keep them private (0600).
本目录文件含二级只读令牌，不要外发。

## MCP (recommended / 推荐)

Pick your client, merge the `ipin` server into its MCP config:

- Claude Desktop: merge `claude-desktop.json` into
  `claude_desktop_config.json` (`mcpServers` object), restart the app.
- Claude Code: copy `claude-code.mcp.json` to `.mcp.json` in your
  project (or run `claude mcp add-json ipin '<ipin object>'`).
- Cursor: copy `cursor.mcp.json` to `.cursor/mcp.json`.
- Any other MCP host: use `generic-mcp.json` (stdio server).

Then ask the AI: "Use ipin_search to find sample-private-marker"
or "Use ipin_public_search to find sample-public-marker".
然后让 AI 用 ipin_search 查 sample-private-marker 验证。

Tools: `ipin_devices`, `ipin_search` (level>=2),
`ipin_public_search` (public.db copies, no token needed),
`ipin_capabilities` / `ipin_call` (each capability/code graded
separately: code.list L1, status/files.list/code.read L2,
light.sim/code.run/code.write L3 owner-confirmed),
`ipin_public_capabilities` / `ipin_public_call` (shared pool,
off by default, owner opens item by item; a shared light.sim is
level-3 control with whitelist/rate/ttl and explicit
enable_level3; level-3 data never shared),
`ipin_write` (level 3 only; regenerate with `ai-config --level 3`
only if you really want the AI to write).
工具：查设备/查私人库/查公用库/查能力/调能力/共享池/写入（写入要三级，默认不给）。

The MCP server is spawned by the AI client itself; the sample stack
(`ipin_sample.py start`) should be running so HQ accepts writes and
the HTTP API is up. Reads work from the local store file.
MCP 服务由 AI 客户端自己拉起；样板栈保持运行即可。

## HTTP API

See `http-api.txt` in this directory. Public endpoints need no token;
private search needs the reader token. 见同目录 http-api.txt。
"""


# ------------------------------------------------------------------ pack
def pack(out_path):
    comp = find_components()
    root = "ipin-sample"
    members = []  # (arcname, source path, mode)

    def add(arc, src):
        if not os.path.isfile(src):
            raise SystemExit("pack: missing %s" % src)
        members.append((arc, src))

    add(root + "/ipin_sample.py", os.path.join(HERE, "ipin_sample.py"))
    add(root + "/README.md", os.path.join(HERE, "README.md"))
    add(root + "/start.sh", os.path.join(HERE, "start.sh"))
    add(root + "/bin/ipin", comp["hq"])
    gw_dir = os.path.dirname(comp["gateway"])
    add(root + "/gateway/ipin_gateway.py", comp["gateway"])
    add(root + "/gateway/ipin_ranker.py",
        os.path.join(gw_dir, "ipin_ranker.py"))
    add(root + "/gateway/ipin_collect.py",
        os.path.join(gw_dir, "ipin_collect.py"))
    add(root + "/midlayer/ipin_midlayer.py", comp["midlayer"])
    for name in ("LICENSE", "NOTICE"):
        for cand in (os.path.join(HERE, "..", "..", "publish", name),
                     os.path.join(HERE, name)):
            if os.path.isfile(cand):
                add(root + "/" + name, cand)
                break
    manifest = ["IPIN system sample bundle (PARTIAL, not released)",
                "built %s" % time.strftime("%Y-%m-%d %H:%M:%S %z"), ""]
    for arc, src in members:
        h = hashlib.sha256()
        with open(src, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 16), b""):
                h.update(chunk)
        manifest.append("%s  %9d  %s" % (h.hexdigest(),
                                         os.path.getsize(src), arc))
    os.makedirs(os.path.dirname(os.path.abspath(out_path)), exist_ok=True)
    with tarfile.open(out_path, "w:gz") as tar:
        for arc, src in members:
            info = tar.gettarinfo(src, arcname=arc)
            info.mtime = int(os.path.getmtime(src))
            if arc.endswith((".py", ".sh")) or arc.endswith("/bin/ipin"):
                info.mode = 0o755
            with open(src, "rb") as f:
                tar.addfile(info, f)
        data = ("\n".join(manifest) + "\n").encode()
        info = tarfile.TarInfo(root + "/MANIFEST.txt")
        info.size = len(data)
        info.mtime = int(time.time())
        import io
        tar.addfile(info, io.BytesIO(data))
    h = hashlib.sha256()
    with open(out_path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return out_path, os.path.getsize(out_path), h.hexdigest(), manifest


# ------------------------------------------------------------------- CLI
def banner(sample, written):
    say("IPIN sample running / IPIN 样板已启动 (PARTIAL, not released)")
    say("  HQ        native frames  %s:%d" % (sample.host, sample.hq_port))
    say("  Node      sample-node capabilities (graded, pool off)")
    say("  Gateway   HTTP API       http://%s:%d/health"
        % (sample.host, sample.gw_port))
    say("  Mid-layer label frames   %s:%d" % (sample.host, sample.mid_port))
    say("  Private DB %s" % sample.store)
    say("  Public DB  %s (owner-copied only, no-token read)"
        % sample.public_db)
    say("  AI configs %s" % sample.ai_dir)
    for p in written:
        say("    " + p)
    say("Try / 试一下: curl 'http://%s:%d/public/search?q=%s'"
        % (sample.host, sample.gw_port, PUBLIC_MARKER))


def main(argv=None):
    p = argparse.ArgumentParser(
        prog="ipin_sample.py",
        description="IPIN system sample: HQ + mid-layer + gateway "
                    "MCP/API + dual DB, one command (PARTIAL)")
    p.add_argument("cmd", nargs="?", default="start",
                   choices=["start", "demo", "check", "stop", "status",
                            "ai-config", "pack"])
    p.add_argument("--data-dir",
                   default=os.environ.get(
                       "IPIN_SAMPLE_HOME",
                       os.path.join(os.path.expanduser("~"), ".ipin-sample")))
    p.add_argument("--host", default="127.0.0.1")
    p.add_argument("--hq-port", type=int, default=14711)
    p.add_argument("--gw-port", type=int, default=18443)
    p.add_argument("--mid-port", type=int, default=18096)
    p.add_argument("--detach", action="store_true",
                   help="start in background, print state, exit")
    p.add_argument("--no-seed", action="store_true",
                   help="do not write demo entries / public copy")
    p.add_argument("--level", type=int, choices=[2, 3], default=2,
                   help="AI config token level (default 2 read-only)")
    p.add_argument("--out", default=os.path.join(HERE, "dist",
                                                 "ipin-sample.tar.gz"))
    p.add_argument("--keep", action="store_true",
                   help="demo: keep the temp data dir")
    args = p.parse_args(argv)

    if args.cmd == "pack":
        out, size, sha, manifest = pack(args.out)
        say("packed / 已打包: %s (%d bytes)" % (out, size))
        say("sha256 " + sha)
        for line in manifest:
            print("  " + line)
        say("Not published, not pushed to GitHub. / 未发布，未推 GitHub。")
        return 0

    if args.cmd == "demo":
        tmp = tempfile.mkdtemp(prefix="ipin-sample-demo-")
        sample = Sample(tmp, hq_port=0, gw_port=0, mid_port=0)
        try:
            written = sample.start(seed_demo=True)
            banner(sample, written)
            checks = sample.check()
            for ok, label in checks:
                print("%s %s" % ("OK  " if ok else "FAIL", label))
            failed = [l for ok, l in checks if not ok]
            print("demo: %d/%d OK" % (len(checks) - len(failed), len(checks)))
            return 1 if failed else 0
        finally:
            sample.stop()
            if args.keep:
                say("kept data dir / 保留数据目录: " + tmp)
            else:
                shutil.rmtree(tmp, ignore_errors=True)

    sample = Sample(args.data_dir, args.hq_port, args.gw_port,
                    args.mid_port, host=args.host)
    if args.cmd == "ai-config":
        for path in sample.write_ai_configs(level=args.level):
            say("wrote / 已生成 " + path)
        say("Merge the ipin server into your AI client MCP config; "
            "see ai/README-AI.md / 按 ai/README-AI.md 合并进 AI 客户端。")
        return 0
    if args.cmd == "stop":
        say("stopped / 已停止: %s" % ", ".join(sample.stop()) or "none")
        return 0
    if args.cmd == "status":
        if os.path.isfile(sample.state_file):
            with open(sample.state_file, encoding="utf-8") as f:
                print(json.dumps(json.load(f), indent=1))
        else:
            say("not running (no state file) / 未运行")
        try:
            code, health = sample.http("/health")
            print("gateway /health -> %s %s" % (code, json.dumps(health)))
        except Exception as e:
            print("gateway /health unreachable: %s" % e)
        return 0
    if args.cmd == "check":
        # Reuse ports from state file if the stack was started detached.
        if os.path.isfile(sample.state_file):
            with open(sample.state_file, encoding="utf-8") as f:
                st = json.load(f)
            sample.hq_port = st.get("hq_port", sample.hq_port)
            sample.gw_port = st.get("gw_port", sample.gw_port)
            sample.mid_port = st.get("mid_port", sample.mid_port)
        checks = sample.check()
        for ok, label in checks:
            print("%s %s" % ("OK  " if ok else "FAIL", label))
        failed = [l for ok, l in checks if not ok]
        print("check: %d/%d OK" % (len(checks) - len(failed), len(checks)))
        return 1 if failed else 0

    # start
    if os.path.isfile(sample.state_file):
        raise SystemExit("already running (state file %s); "
                         "run `stop` first / 已在运行，先 stop"
                         % sample.state_file)
    written = sample.start(seed_demo=not args.no_seed)
    banner(sample, written)
    if args.detach:
        say("detached; stop with: python3 ipin_sample.py stop "
            "--data-dir %s / 后台运行，用 stop 停" % sample.data)
        return 0
    say("Ctrl-C to stop all / Ctrl-C 停全部")
    stop_flag = {"stop": False}

    def on_signal(signum, frame):
        stop_flag["stop"] = True
    signal.signal(signal.SIGINT, on_signal)
    signal.signal(signal.SIGTERM, on_signal)
    try:
        while not stop_flag["stop"]:
            for name, proc in sample.procs.items():
                if proc.poll() is not None:
                    say("%s exited rc=%s, stopping sample"
                        % (name, proc.returncode))
                    stop_flag["stop"] = True
            time.sleep(0.3)
    finally:
        sample.stop()
        say("stopped / 已停止")
    return 0


if __name__ == "__main__":
    sys.exit(main())
