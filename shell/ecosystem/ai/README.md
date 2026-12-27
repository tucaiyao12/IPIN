# IPIN AI One-Click Connect

Generate MCP configuration for AI clients in one command. The AI then
queries your devices directly with `ipin_search`, `ipin_devices`,
`ipin_public_search`, `ipin_capabilities` and `ipin_call` (each
capability/code item graded separately; level 3 needs the owner).
The generated config carries a level-2 reader token (generated
when `--token` is not given; no token at all = level 1 presence
only, private search refused). Level 2 is read-only with no
repeated verification;
the owner token is never written into AI configs. The shared pool is
off by default; the owner opens items one by one.

```sh
python3 ai_connect.py --store ~/.ipin-sample/hq/store.txt \
    --tokens ~/.ipin-sample/tokens.json --out ipin-ai \
    --check sample-public-marker
```

Outputs (mode 0600, do not share):

| File | Use |
|---|---|
| `claude-desktop.json` | Merge into `claude_desktop_config.json` |
| `claude-code.mcp.json` | Copy to project `.mcp.json` |
| `cursor.mcp.json` | Copy to `.cursor/mcp.json` |
| `generic-mcp.json` | Any MCP host (stdio) |
| `http-api.txt` | HTTP API base, reader token, public-pool endpoint |

`--check QUERY` spawns the MCP server exactly as the generated config
says and calls `ipin_search`, so a broken config fails here, not in
the AI client. Then ask the AI: "Use ipin_search to find <keyword>".

PARTIAL: specific AI hosts not tested here; config shape is the
standard `mcpServers` stdio form, verified by spawning from it.
