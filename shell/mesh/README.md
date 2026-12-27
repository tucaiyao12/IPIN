# IPIN Node Mesh (PARTIAL, 2026-12-26)

Every device is a router. After install a node announces itself to
the whole area, nodes discover the devices around them, and a node
the AI or middle layer cannot reach directly is reached by
hop-by-hop relay through other nodes. Bluetooth / infrared /
radio-only devices ride the same relay through a neighbour that
speaks IP.

## Rules (decided 2026-12-26)

- **Announce (frame type 23):** identity + capability only
  (`name`, `caps`, `links`, `port`). Never data. The strong
  signature/encryption mechanism is why announcing is safe.
- **Permission is the existing three levels, no new tier:**
  1 = presence only (announce/discover), 2 = read (default),
  3 = modify. The destination node checks the caller's level;
  entries may also declare a minimum level.
- **Relay (frame type 24):** payload is
  `dst_id|src_id|ttl|msg_id|` + the inner ENCRYPTED frame (type 6),
  forwarded byte for byte. Each hop re-signs the outer frame.
  Relay nodes see ciphertext only and cannot read plaintext;
  tampering is rejected at the destination.
- **Metering:** every relayed frame is counted (count + bytes) in
  the stats file, so relay contribution can be credited later.
  This is the incentive to stay online and carry neighbours.

## Run

```
./build.sh
./ipin-mesh id --name sensor --seed-file sensor.seed
./ipin-mesh node --name sensor --seed-file sensor.seed --port 4811 \
  --links ble,ir --caps sensor,ble,ir --adjacent relay \
  --peer 127.0.0.1:4810 --data-file sensor.tsv \
  --grants-file grants.txt --stats-file sensor.stats
./ipin-mesh node --name relay --seed-file relay.seed --port 4810 \
  --links wifi,ble,ir --adjacent ai,sensor \
  --peer 127.0.0.1:4811 --stats-file relay.stats
./ipin-mesh fetch --name ai --seed-file ai.seed --port 4812 \
  --adjacent relay --peer 127.0.0.1:4810 --via 127.0.0.1:4810 \
  --target-id ipin1... --op get --title temperature
```

Data file lines: `min_level<TAB>title<TAB>text`.
Grants file lines: `<ipin1-id> <level>`; unlisted callers get the
default level 2. `--adjacent a,b` models radio reachability
(which devices can hear each other); empty means all.

## Measured (2026-12-26, this host, `test_mesh.py` 17/17)

Five nodes `ai/owner/guest -- relay -- sensor(ble,ir)`; the three
callers cannot hear the sensor, all traffic hops through relay.

- Announce/discover: relay discovered sensor with `links=ble,ir`;
  sensor discovered only relay; announce and relay logs contain
  no data values (secret marker scan = 0).
- Two-hop fetch: level 2 read ok; level 1 denied (presence only)
  but still discovers neighbours; level 2 cannot read a level-3
  entry and cannot delete; level 3 reads and deletes; deleted
  entry is gone.
- Tampered ciphertext forwarded by relay is rejected at the
  destination; caller gets no data.
- Relay metering: `relay_count=15`, `relay_bytes=5012` for the
  test run (requests + replies).
- Binary: 104,968 bytes, native C core, no third-party deps.
- Full-chain pass 2026-12-26: thread per connection (one dead
  neighbour no longer stalls all relay/announce), 2s bounded
  connect, backlog 128, TCP_NODELAY, atomic metering counters.
  test_mesh.py still passes; where broadcast is refused the
  announce falls back to loopback UDP, so same-host discovery
  still works (test_mesh_multihop.py).

## Not verified (PARTIAL)

- Real BLE / infrared / LoRa radio transport: adjacency here is
  simulated by `--adjacent`; the frames are transport-agnostic
  but no real radio carried them yet.
- UDP broadcast announce on a real LAN: this host's sandbox
  refuses broadcast send, so announce falls back to loopback UDP
  (same-host discovery, logged) plus unicast to seed
  peers/neighbours. Real-LAN broadcast remains unverified.
- Multi-hop beyond two hops, route choice under churn, relay
  credit settlement, NAT traversal for mesh, ordinary-user trial.
- Encrypted envelope is the existing homebrew composition
  (FREEZE.md 1.5), not an audited AEAD.

Not published, not pushed. Product surface English only.
