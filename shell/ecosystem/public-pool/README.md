# IPIN Public-Pool Demo

The public pool lets AI use owner-shared node data and capabilities
without a password, while everything private stays private.

Model: everything starts in the private store (owner key, three
calling levels; each capability/code item graded separately). The
shared pool is off by default. The owner opens items one by one:
selected data entries are copied one way into a physically separate
public database (`public.db`, no private key; data copies are
read-only), and individual capability items are put in one by
one - including a level-3 *control* capability such as
`light.sim` (on/off/toggle/status; that is control, not
read-only), with parameter whitelist, rate limit and time window. Level-3 data, code
execution (`code.run`), code/data modification (`code.write`,
`data.*`) and permission changes never enter the pool. Opening
sharing needs owner confirmation; closing/revoking does not and
takes effect immediately. AI uses copies/shared items with no token
via `GET /public/search`, `GET /public/entry`, `GET /public/devices`,
`GET /public/capabilities`, `POST /public/call`, WebSocket
`public_search`, or MCP `ipin_public_search` / `ipin_public_call`.
Public writes are refused. No points.

Run the self-contained local demo (temp dir, loopback only):

```sh
python3 public_pool_demo.py
```

It proves: default off, owner copy, no-token search finds the copy
only, private diary never appears, public delete refused, revoke
deletes the copy. Exit code 0 means all demo checks passed.

PARTIAL: local demo only; production public pool stays off until the
owner enables it. Ordinary-user validation not done.
