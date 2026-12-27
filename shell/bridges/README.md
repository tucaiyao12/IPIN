# IPIN bridges (CoAP / MQTT / BLE) — PARTIAL

Tiny devices that already speak CoAP or MQTT report through a bridge on a
strong node; the bridge re-issues each report as a signed IPIN REPORT
frame (frozen v1 layout) under its own identity. Stdlib-only Python,
English CLI, no GUI. OTA delta updates live in `../ota/`.

## Trust boundary

The bridge vouches for the device. Servers bind **loopback by
default** (`--host 127.0.0.1`); binding a non-loopback address
requires `--token` (shared secret the device must include; the
MQTT broker takes it as the CONNECT password, clients pass
`--broker-token`), and report/publish paths are rate limited per
source (`--rate-limit`/`--rate-window`, failed attempts count).
A bridged device is **not** authenticated by IPIN beyond that
shared secret. Entries are
titled `coap:<device>` / `mqtt:<device>` / `ble:<device>` so bridged
data is never confused with a native node's own signed data. HQ dedups
identical title+text, so forwarded reports carry device seq (or a bridge
counter) plus timestamp; CoAP CON retransmits and MQTT QoS1 duplicates
are dropped at the bridge.

## CoAP bridge (RFC 7252 subset)

```
ipin_bridges.py coap-serve --hq HOST:PORT [--host 127.0.0.1]
                [--port 5683] [--seed F] [--name N] [--token T]
                [--rate-limit N] [--run-seconds N]
ipin_bridges.py coap-send  --to HOST:PORT --device D --text T
                [--seq N] [--token T] [--non] [--count N]
```

- `POST`/`PUT /r/<device>` (or `/report/<device>`), JSON
  `{"text": "...", "seq": N, "k": "<token>"}` or plain text.
  Token may also be `?k=...`. Replies: 2.04 on forward, 4.01 on bad
  token, 4.29 rate limited, 4.04 unknown path, 4.13 payload over
  1024 bytes.
- `GET /.well-known/core` returns the report resource.
- CON with piggyback ACK, MID dedup (60 s), NON supported.
- Not implemented: Block-wise, Observe, DTLS. Payload cap 1024 bytes.

## MQTT bridge (MQTT 3.1.1 subset)

```
ipin_bridges.py mqtt-bridge --hq HOST:PORT --broker HOST:PORT
                [--topic ipin/report/+] [--seed F] [--name N] [--token T]
ipin_bridges.py mqtt-pub    --broker HOST:PORT --device D --text T
                [--seq N] [--token T] [--qos 0|1] [--count N]
ipin_bridges.py mqtt-broker [--host 127.0.0.1] [--port 1883]
                [--token T] [--rate-limit N]  # test-grade broker
```

- Devices publish to `ipin/report/<device>`, JSON or plain text as above.
  Bridge subscribes QoS1, forwards, PUBACKs after forwarding, publishes
  retained status on `ipin/bridge/status`, auto-reconnects.
- The bundled broker (CONNECT/PUBLISH QoS0-1/SUBSCRIBE, `+`/`#`
  wildcards, retained, PING) exists for local testing only: no TLS,
  no QoS2, no persistence; `--token` enforces the CONNECT password
  and publishes are rate limited per client. Point `--broker` at a real
  broker (e.g. mosquitto) for deployment — that combination is
  **unverified** here because mosquitto is not installed on this VM.

## BLE (design + simulation, no radio verified)

Design: `../deploy/BLE-iOS.md`. Implemented and simulated here:
advertising payload (service UUID draft
`4950494e-0001-4000-8000-000000000000` + caps byte, no node id),
fragmentation of a real signed IPIN frame
(`msg_id u16 | seq u16 | flags u8`; seq widened from the draft's u8
because an 8 KiB frame at MTU 23 needs ~547 fragments), reassembly with
duplicate/reorder tolerance, NACK retransmit of missing fragments only.

```
ipin_bridges.py ble-sim  --hq HOST:PORT [--mtu 23] [--loss 0.2]
ipin_bridges.py ble-scan   # probe real Bluetooth; exit 3 if blocked
```

`ble-sim` runs over UDP loopback with injected loss/duplication/reorder
and forwards the reassembled, signature-verified report to HQ. It proves
the fragmentation logic only. This VM has no Bluetooth adapter, no
BlueZ tools, and no AF_BLUETOOTH support, so real scan/advertise/GATT,
MTU negotiation, and OS permission flows are **not verified**.

## Verified (2026-12-26, loopback, native HQ)

See `../evidence-bridges-2026-12-26.log` and `test_bridges.py`:
bridge id equals native id for the same seed; CoAP reports searchable in
HQ, wrong token rejected (4.01, nothing stored), duplicate CON stored
once; MQTT QoS1 reports searchable, wrong token stored nowhere, retained
status readable; BLE-sim at MTU 23 with 20% loss reassembles in 2 rounds
and forwards. Note: this VM's sandbox only allows connected UDP sockets;
the CoAP code handles both connected and unconnected peers.

## Not verified

Third-party CoAP stacks / real sensors, mosquitto or any external
broker, DTLS/TLS, BLE radio of any kind, ESP32, long-running stability,
rate limiting under real flood (per-source caps implemented,
not flood-tested).
