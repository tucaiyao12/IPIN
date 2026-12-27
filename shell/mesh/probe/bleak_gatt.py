#!/usr/bin/env python3
"""IPIN BLE GATT central probe (computer / bleak). PARTIAL, not published.

Scan for the IPIN service, connect, read TX (0002), subscribe notify,
write a signed IPIN frame fragmented over RX (0003)
(header 5B: msg_id u16 | seq u16 | flags u8 bit0=last, same as
shell/bridges ble_fragment), reassemble the echo notify
(msg_id|0x8000) and compare SHA-256.

Usage: python bleak_gatt.py [--attempts N] [--no-response] [--chunk N]
       python bleak_gatt.py --self-test
       python bleak_gatt.py --print-frame-hex
The signed test frame is generated at runtime from a fresh ephemeral
identity; no signed frame or identity is embedded in this source.
Exit 0 only if read + write + echo reassembly all match.
"""
import argparse
import asyncio
import hashlib
import os
import struct
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "..", "gateway"))
from ipin_gateway import Identity  # noqa: E402

SVC = "4950494e-1001-1000-8000-00805f9b34fb"
TX = "4950494e-1002-1000-8000-00805f9b34fb"
RX = "4950494e-1003-1000-8000-00805f9b34fb"

def make_frame():
    """Runtime-generated signed IPIN frame (type 2, payload 247B).

    A fresh ephemeral identity signs each run, so the source carries
    no embedded signed frame, sender id, or reusable test identity.
    Payload is padded to 247 bytes to exercise BLE fragmentation.
    """
    ident = Identity.from_seed(os.urandom(32))
    payload = b"ble-gatt	IPIN frame over BLE GATT fragmentation test "
    payload += b"runtime-generated "
    payload = payload + b"x" * (247 - len(payload))
    head = b"IPIN" + bytes([1, 2]) + ident.id.encode() \
        + struct.pack(">I", len(payload))
    body = head + payload
    return body + ident.sign(body)


def verify_frame(frame):
    if len(frame) < 67 + 64 or frame[:4] != b"IPIN":
        return False
    sender = frame[6:63].decode("ascii", "replace")
    plen = struct.unpack(">I", frame[63:67])[0]
    if len(frame) != 67 + plen + 64:
        return False
    pub = Identity.pub_from_id(sender)
    return bool(pub) and Identity.verify(pub, frame[:-64], frame[-64:])


def log(msg):
    print(f"{time.strftime('%H:%M:%S')} {msg}", flush=True)


async def attempt(n, response, chunk_override, frame):
    from bleak import BleakClient, BleakScanner
    log(f"attempt {n}: frame len={len(frame)} sha256={hashlib.sha256(frame).hexdigest()}")
    dev = await BleakScanner.find_device_by_filter(
        lambda d, adv: SVC.lower() in [u.lower() for u in (adv.service_uuids or [])],
        timeout=20.0,
    )
    if dev is None:
        log(f"attempt {n}: scan FAIL no IPIN advertiser in 20s")
        return False
    log(f"attempt {n}: found addr={dev.address} name={dev.name}")
    parts = {}
    state = {"total": None}
    echo_done = asyncio.Event()

    def on_notify(_char, data):
        if len(data) < 5:
            log(f"notify short len={len(data)}")
            return
        msg = int.from_bytes(data[0:2], "big")
        seq = int.from_bytes(data[2:4], "big")
        flags = data[4]
        parts[seq] = bytes(data[5:])
        if flags & 1:
            state["total"] = seq + 1
        log(f"notify msg={msg} seq={seq} flags={flags} len={len(data)} "
            f"have={len(parts)}/{state['total']}")
        if state["total"] and len(parts) == state["total"]:
            echo_done.set()

    async with BleakClient(dev, timeout=30.0) as client:
        log(f"attempt {n}: connected={client.is_connected} mtu={client.mtu_size}")
        for svc in client.services:
            log(f"svc {svc.uuid} chars={[c.uuid for c in svc.characteristics]}")
        tx = client.services.get_characteristic(TX)
        rx = client.services.get_characteristic(RX)
        if tx is None or rx is None:
            log(f"attempt {n}: TX/RX characteristic missing tx={tx} rx={rx}")
            return False
        val = await client.read_gatt_char(TX)
        log(f"read TX len={len(val)} val={val!r}")
        await client.start_notify(TX, on_notify)
        log("notify subscribed (CCCD written by bleak)")
        chunk = chunk_override or max(1, client.mtu_size - 3 - 5)
        log(f"write chunk={chunk} response={response}")
        seq = 0
        for pos in range(0, len(frame), chunk):
            piece = frame[pos:pos + chunk]
            last = pos + len(piece) >= len(frame)
            frag = (7).to_bytes(2, "big") + seq.to_bytes(2, "big") \
                + bytes([1 if last else 0]) + piece
            await client.write_gatt_char(RX, frag, response=response)
            log(f"write seq={seq} len={len(frag)} last={last} ok")
            seq += 1
            if not response:
                await asyncio.sleep(0.05)
        try:
            await asyncio.wait_for(echo_done.wait(), timeout=30.0)
        except asyncio.TimeoutError:
            log(f"attempt {n}: echo TIMEOUT have={len(parts)}/{state['total']}")
            return False
        echo = b"".join(parts[i] for i in range(state["total"]))
        match = echo == frame
        log(f"ECHO len={len(echo)} sha256={hashlib.sha256(echo).hexdigest()} match={match}")
        await client.stop_notify(TX)
        return match and len(val) > 0


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--attempts", type=int, default=3)
    ap.add_argument("--no-response", action="store_true")
    ap.add_argument("--chunk", type=int, default=0)
    ap.add_argument("--self-test", action="store_true",
                    help="generate+verify a runtime frame, no BLE")
    ap.add_argument("--print-frame-hex", action="store_true",
                    help="print a runtime-generated signed frame as hex "
                         "(for CentralActivity --es frame_hex)")
    args = ap.parse_args()
    frame = make_frame()
    if args.print_frame_hex:
        print(frame.hex())
        return 0
    if args.self_test:
        ok = verify_frame(frame) and len(frame) == 378
        log(f"self-test runtime frame len={len(frame)} "
            f"sha256={hashlib.sha256(frame).hexdigest()} verify={ok}")
        return 0 if ok else 1
    for n in range(1, args.attempts + 1):
        try:
            if await attempt(n, not args.no_response, args.chunk, frame):
                log(f"RESULT PASS attempt={n}")
                return 0
        except Exception as e:  # noqa: BLE001 - probe: log and retry
            log(f"attempt {n}: ERROR {type(e).__name__}: {e}")
        await asyncio.sleep(2)
    log("RESULT FAIL all attempts")
    return 1


if __name__ == "__main__":
    sys.exit(asyncio.run(main()))
