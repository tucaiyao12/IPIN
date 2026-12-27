#!/usr/bin/env python3
"""IPIN AI one-click connect: generate MCP configs for AI clients.

Usage:
  python3 ai_connect.py --store PATH --tokens PATH [--hq HOST:PORT]
                        [--token LEVEL2_TOKEN] [--out DIR] [--check QUERY]

Writes claude-desktop.json, claude-code.mcp.json, cursor.mcp.json,
generic-mcp.json and http-api.txt (mode 0600). No token = level 1
presence only (private search refused), so when --token is not
given a fresh level-2 reader token is generated into the tokens
file and embedded in the 0600 configs. The owner token must never
be put in AI configs.
--check spawns the MCP server exactly as the generated config says
(stdio JSON-RPC) and calls ipin_search, proving the config works.
Python 3 standard library only. PARTIAL, not released.
"""
import argparse, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
GATEWAY = os.path.normpath(os.path.join(HERE, "..", "..", "gateway", "ipin_gateway.py"))

def build_config(store, tokens, hq=None, token=None, python=None):
    args = [GATEWAY, "mcp", "--store", os.path.abspath(store),
            "--tokens", os.path.abspath(tokens)]
    if hq:
        args += ["--hq", hq]
    env = {}
    if token:
        env["IPIN_TOKEN"] = token
    server = {"command": python or sys.executable, "args": args}
    if env:
        server["env"] = env
    return {"mcpServers": {"ipin": server}}

def write_configs(out, config, http_base="http://127.0.0.1:18443", token=None):
    os.makedirs(out, exist_ok=True)
    files = {}
    for name in ("claude-desktop.json", "claude-code.mcp.json",
                 "cursor.mcp.json", "generic-mcp.json"):
        path = os.path.join(out, name)
        with open(path, "w", encoding="utf-8") as f:
            json.dump(config, f, indent=2)
            f.write("\n")
        os.chmod(path, 0o600)
        files[name] = path
    path = os.path.join(out, "http-api.txt")
    with open(path, "w", encoding="utf-8") as f:
        f.write("IPIN HTTP API base: %s\n" % http_base)
        f.write("Level-2 reader token: %s\n" % (token or "(none: level 1 presence only)"))
        f.write("Search: GET /search?q=keyword  (Authorization: Bearer <token>)\n")
        f.write("Public pool, no token: GET /public/search?q=keyword\n")
    os.chmod(path, 0o600)
    files["http-api.txt"] = path
    return files

def check_config(config, query):
    """Spawn MCP server from the generated config and call ipin_search."""
    server = config["mcpServers"]["ipin"]
    env = dict(os.environ, **server.get("env", {}))
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "ipin_search", "arguments": {"q": query}}},
    ]
    proc = subprocess.run([server["command"]] + server["args"],
                          input="\n".join(json.dumps(m) for m in msgs) + "\n",
                          capture_output=True, text=True, timeout=30, env=env)
    replies = [json.loads(l) for l in proc.stdout.splitlines() if l.strip()]
    by_id = {r.get("id"): r for r in replies}
    tools = [t["name"] for t in by_id[2]["result"]["tools"]]
    result = by_id[3]["result"]["structuredContent"]
    return {"tools": tools, "search": result, "returncode": proc.returncode}

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--store", required=True, help="path to HQ store.txt")
    p.add_argument("--tokens", required=True, help="path to gateway tokens.json")
    p.add_argument("--hq", default=None, help="HQ HOST:PORT for native-frame writes")
    p.add_argument("--token", default=None, help="level-2 reader token (default: generate one)")
    p.add_argument("--out", default="ipin-ai", help="output directory")
    p.add_argument("--http-base", default="http://127.0.0.1:18443")
    p.add_argument("--check", default=None, metavar="QUERY",
                   help="spawn MCP from generated config and search QUERY")
    a = p.parse_args(argv)
    if not os.path.isfile(GATEWAY):
        raise SystemExit("gateway not found: %s" % GATEWAY)
    token = a.token
    if not token:
        # Anonymous = level 1 by default; an AI config that can
        # search needs a real level-2 token, generated here.
        sys.path.insert(0, os.path.dirname(GATEWAY))
        import ipin_gateway as _gw
        token = _gw.Tokens(a.tokens).generate(2, "ai-reader")
    config = build_config(a.store, a.tokens, a.hq, token)
    files = write_configs(a.out, config, a.http_base, token)
    for name, path in files.items():
        print("wrote", path)
    print("Next: merge claude-desktop.json into claude_desktop_config.json,")
    print("or copy claude-code.mcp.json to .mcp.json, cursor.mcp.json to .cursor/mcp.json.")
    print('Then ask the AI: "Use ipin_search to find <keyword>".')
    if a.check is not None:
        r = check_config(config, a.check)
        print("check tools:", ",".join(r["tools"]))
        print("check search count:", r["search"].get("count"))
        if r["returncode"] != 0:
            raise SystemExit("MCP check failed rc=%d" % r["returncode"])
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
