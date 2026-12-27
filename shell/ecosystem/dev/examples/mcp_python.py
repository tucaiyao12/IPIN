#!/usr/bin/env python3
"""IPIN MCP example: spawn the gateway MCP server over stdio, call tools.

  python3 mcp_python.py --store PATH --tokens PATH [keyword]
This is the same stdio JSON-RPC shape AI clients use; see ../ai/.
No token = level 1 (private search refused), so this example
generates a level-2 reader token into --tokens unless IPIN_TOKEN
is already set.
"""
import argparse, json, os, subprocess, sys

HERE = os.path.dirname(os.path.abspath(__file__))
GATEWAY = os.path.normpath(os.path.join(HERE, "..", "..", "..", "gateway", "ipin_gateway.py"))

def main():
    p = argparse.ArgumentParser()
    p.add_argument("--store", required=True)
    p.add_argument("--tokens", required=True)
    p.add_argument("query", nargs="?", default="sample")
    a = p.parse_args()
    msgs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/initialized"},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
         "params": {"name": "ipin_search", "arguments": {"q": a.query}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
         "params": {"name": "ipin_public_search", "arguments": {"q": a.query}}},
    ]
    env = dict(os.environ)
    if not env.get("IPIN_TOKEN"):
        sys.path.insert(0, os.path.dirname(GATEWAY))
        import ipin_gateway as _gw
        env["IPIN_TOKEN"] = _gw.Tokens(a.tokens).generate(
            2, "dev-example")
    proc = subprocess.run(
        [sys.executable, GATEWAY, "mcp", "--store", a.store,
         "--tokens", a.tokens],
        input="\n".join(json.dumps(m) for m in msgs) + "\n",
        capture_output=True, text=True, timeout=30, env=env)
    for line in proc.stdout.splitlines():
        if line.strip():
            print(line)
    return proc.returncode

if __name__ == "__main__":
    raise SystemExit(main())
