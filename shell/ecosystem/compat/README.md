# IPIN Compatibility Self-Check

One command tells whether this device can run an IPIN node and reach
a gateway, and produces a JSON report that can build a real
compatibility database once users opt in.

```sh
python3 ipin_compat.py --gateway http://127.0.0.1:18443
python3 ipin_compat.py --gateway http://127.0.0.1:18443 \
    --report-url https://example.org/ipin-compat   # opt-in upload
```

Checks: OS, architecture, Python version, loopback TCP, loopback UDP,
writable data directory, free disk, clock, gateway health, and
public-pool search (fixed level 2, no token).

Privacy: this diagnostic report is user-initiated; nothing is
uploaded unless `--report-url` is passed explicitly. The report
contains no hostname, username, IP address, token, or entry content —
only system/architecture and check results. (Separate from this, the
tool's collection consent - menu 14, on by default, can be turned
off - covers only deployment success/failure, device system and
survival, never content; that deployment-result endpoint,
POST https://ipin.yaoyaoai.top/collect, is live - separate from
this opt-in diagnostic report.)
A failed check is reported as failed (exit code 1), never hidden:
for example, sandboxed environments that block UDP show
`loopback-udp: ok=false`, which is exactly the data a compatibility
database needs.

PARTIAL: compatibility-report upload verified only against a local
sink; no public compatibility-report endpoint. Deployment-result
collection (above) is live in production, standalone ipin-collect
behind the 443 gateway, shared pool still off; layered-approval
production switch-over pending confirmation (no evidence log).
