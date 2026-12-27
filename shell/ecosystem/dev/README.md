# IPIN Developer Examples

Working examples against a running gateway (`shell/gateway/` or the
system sample in `shell/sample/`). One interface definition, three
native forms; these examples cover HTTP API + Token and MCP. The
native frame form is the C core (`core/`, `shell/linux/ipin`).

| Example | Run |
|---|---|
| `examples/http_python.py` | `IPIN_BASE=http://127.0.0.1:18443 python3 examples/http_python.py keyword` |
| `examples/http_node.mjs` | `IPIN_BASE=http://127.0.0.1:18443 node examples/http_node.mjs keyword` |
| `examples/curl.sh` | `IPIN_BASE=http://127.0.0.1:18443 sh examples/curl.sh keyword` |
| `examples/mcp_python.py` | `python3 examples/mcp_python.py --store PATH --tokens PATH keyword` |

Permission model for developers:

| Level | Meaning |
|---|---|
| 1 | Presence only: sense the device exists and is online |
| 1 (no token, default) | Presence only: health ok, online flags; private search refused |
| 2 (reader token) | Read-only: `GET /devices`, `GET /search?q=` |
| 3 | Modify: `POST /entries` write/delete |
| Owner | Highest; never embed in apps or AI configs |

Public pool needs no token: `GET /public/search?q=`,
`GET /public/entry?title=`, `GET /public/devices`,
`GET /public/capabilities`, `POST /public/call`. Data copies are
read-only and come only from the separate public database; private
entries are never returned. An owner-shared level-3 item such as
`light.sim` is *control* (on/off/toggle/status), shared item by
item with whitelist + rate limit + ttl -- not read-only. Execute
code / modify or delete data / change permissions never enters
the pool. Anonymous private access is level 1 unless the operator
explicitly started the gateway with `--allow-anonymous-level2`.

Tokens: `Authorization: Bearer <token>` (or `X-IPIN-Token`).
An invalid token is always 401; it never degrades. Query-string
tokens are refused on HTTP (accepted for `/ws` only).
Generate tokens with `ipin_gateway.py gen-token --level 2`.

PARTIAL: examples verified locally against a loopback gateway;
specific AI hosts and public deployment not verified here.
