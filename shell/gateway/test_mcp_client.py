#!/usr/bin/env python3
"""Real MCP client verification: official `mcp` Python SDK client
(stdio) against ipin_gateway.py mcp.  Needs the SDK installed in the
python running this script (pip install mcp); the gateway itself
stays zero-dependency.  Spawns its own HQ + gateway MCP server.

Usage: python3 test_mcp_client.py [--embed-model DIR]
Prints initialize result, tool list, and tool call results; exit 0
only if search finds the entry written through MCP itself.
Note: the Chinese query string below is test data (sample user
content), not product UI; product output is English-only.
"""
import argparse
import asyncio
import json
import os
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
IPIN = os.path.join(HERE, "..", "linux", "ipin")
GW = os.path.join(HERE, "ipin_gateway.py")


def free_port():
    s = socket.socket()
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


async def amain(args, tmp, hq_addr, store, tokens, writer):
    from mcp import ClientSession, StdioServerParameters
    from mcp.client.stdio import stdio_client

    gw_args = [GW, "mcp", "--store", store, "--tokens", tokens,
               "--token", writer, "--hq", hq_addr,
               "--seed", os.path.join(tmp, "gateway.seed")]
    if args.embed_model:
        gw_args += ["--embed-model", args.embed_model]
    params = StdioServerParameters(command=sys.executable, args=gw_args)
    async with stdio_client(params) as (read, write):
        async with ClientSession(read, write) as session:
            init = await session.initialize()
            info = getattr(init, "server_info", None) or init.serverInfo
            print("initialize: server=%s version=%s protocol=%s"
                  % (info.name, info.version,
                     getattr(init, "protocol_version", None)
                     or init.protocolVersion))
            tools = await session.list_tools()
            print("tools/list:", [t.name for t in tools.tools])
            for t in tools.tools:
                schema = getattr(t, "input_schema", None) or t.inputSchema
                print("  tool %s schema=%s"
                      % (t.name, json.dumps(schema, ensure_ascii=False)))

            async def call(name, arguments):
                r = await session.call_tool(name, arguments)
                text = "".join(getattr(c, "text", "") for c in r.content)
                is_err = getattr(r, "is_error", False)
                print("tools/call %s %s -> isError=%s %s"
                      % (name, json.dumps(arguments, ensure_ascii=False),
                         is_err, text[:300]))
                return r, text

            await call("ipin_devices", {})
            r, text = await call("ipin_write", {
                "action": "write", "title": "mcp-sdk-entry",
                "text": "written through official mcp sdk client mcpprobe"})
            assert not getattr(r, "is_error", False) and '"added": true' in text, text
            r, text = await call("ipin_search", {"q": "mcpprobe",
                                                 "ranker": "rule"})
            assert not getattr(r, "is_error", False) and "mcp-sdk-entry" in text, text
            r, text = await call("ipin_search", {
                "q": "官方客户端写入的数据", "ranker": "auto"})
            print("semantic-ish search via MCP done (see ranker field)")
            r, text = await call("ipin_write", {
                "action": "delete", "title": "mcp-sdk-entry",
                "text": "written through official mcp sdk client mcpprobe"})
            assert not getattr(r, "is_error", False) and '"removed": 1' in text, text
    print("MCP SDK client verification OK")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--embed-model",
                    default=os.environ.get("IPIN_EMBED_MODEL", ""))
    args = ap.parse_args()
    try:
        import mcp  # noqa: F401
    except ImportError:
        print("SKIP: official mcp SDK not installed in %s "
              "(pip install mcp)" % sys.executable)
        return 2
    import importlib.metadata as md
    print("mcp SDK version:", md.version("mcp"),
          "python:", sys.executable)
    tmp = tempfile.mkdtemp(prefix="ipin-mcp-test-")
    hq_home = os.path.join(tmp, "hq")
    os.makedirs(hq_home)
    store = os.path.join(hq_home, "store.txt")
    tokens = os.path.join(tmp, "tokens.json")
    hq_port = free_port()
    hq_addr = "127.0.0.1:%d" % hq_port
    env_hq = dict(os.environ, IPIN_HOME=hq_home)
    print("tmp=%s hq=%s" % (tmp, hq_addr))
    subprocess.run([IPIN, "init", "hqtest"], env=env_hq,
                   capture_output=True, text=True)
    # layered approval: pre-approve the gateway identity (its seed
    # is created here, same file the MCP gateway will use)
    sys.path.insert(0, HERE)
    from ipin_gateway import Identity
    env_hq["IPIN_JOIN_APPROVED_IDS"] = Identity(
        os.path.join(tmp, "gateway.seed")).id
    hq_log = open(os.path.join(tmp, "hq.log"), "w")
    hq = subprocess.Popen([IPIN, "hq", str(hq_port), "--role", "mid"],
                          env=env_hq,
                          stdout=hq_log, stderr=subprocess.STDOUT)
    try:
        time.sleep(0.5)
        r = subprocess.run([sys.executable, GW, "gen-token", "--level",
                            "3", "--label", "writer", "--tokens", tokens],
                           capture_output=True, text=True)
        writer = r.stdout.strip()
        asyncio.run(amain(args, tmp, hq_addr, store, tokens, writer))
        with open(store, encoding="utf-8") as f:
            store_text = f.read()
        print("store.txt after MCP write+delete: mcp-sdk-entry present=%s "
              "gateway node present=%s"
              % ("mcp-sdk-entry" in store_text, "gateway" in store_text))
        assert "mcp-sdk-entry" not in store_text
    finally:
        hq.terminate()
        hq.wait(timeout=5)
    return 0


if __name__ == "__main__":
    sys.exit(main())
