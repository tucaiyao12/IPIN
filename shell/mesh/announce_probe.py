#!/usr/bin/env python3
"""IPIN mesh announce probe: UDP broadcast shout send/listen + verify.
Frame: IPIN | ver=1 | type=23 | sender id(57) | plen(4 BE) | payload
       name\\ncaps\\nlinks\\nport | Ed25519 sig(64) over all before sig.
Usage:
  announce_probe.py listen --port 4799 --sec 20
  announce_probe.py shout --port 4799 --name pc --seed-file pc.seed
Identity/sign/verify reused from ../gateway/ipin_gateway.py.
"""
import argparse, os, socket, struct, sys, time

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)),
                                "..", "gateway"))
from ipin_gateway import Identity  # noqa: E402

MAGIC, VER, TYPE_ANNOUNCE, HEAD = b"IPIN", 1, 23, 4 + 1 + 1 + 57 + 4


def pack_announce(ident, name, caps, links, port):
    payload = ("%s\n%s\n%s\n%d" % (name, caps, links, port)).encode()
    head = MAGIC + bytes([VER, TYPE_ANNOUNCE]) + ident.id.encode() \
        + struct.pack(">I", len(payload))
    body = head + payload
    return body + ident.sign(body)


def parse(frame):
    if len(frame) < HEAD + 64 or frame[:4] != MAGIC:
        return None
    ver, typ = frame[4], frame[5]
    sender = frame[6:63].decode("ascii", "replace")
    plen = struct.unpack(">I", frame[63:67])[0]
    if len(frame) != HEAD + plen + 64:
        return None
    payload = frame[HEAD:HEAD + plen]
    pub = Identity.pub_from_id(sender)
    ok = bool(pub) and Identity.verify(pub, frame[:-64], frame[-64:])
    return ver, typ, sender, payload.decode("utf-8", "replace"), ok


def listen(port, sec):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind(("", port))
    s.settimeout(1.0)
    print("listening udp %d for %ds" % (port, sec), flush=True)
    end, seen = time.time() + sec, 0
    while time.time() < end:
        try:
            data, addr = s.recvfrom(65536)
        except socket.timeout:
            continue
        p = parse(data)
        if p:
            seen += 1
            print("announce from=%s:%d ver=%d type=%d sender=%s "
                  "sig_ok=%s payload=%r" % (addr[0], addr[1], p[0],
                                            p[1], p[2], p[4], p[3]),
                  flush=True)
        else:
            print("non-ipin udp from=%s:%d bytes=%d"
                  % (addr[0], addr[1], len(data)), flush=True)
    print("done announces=%d" % seen, flush=True)
    return 0 if seen else 1


def shout(port, name, seed_file, caps, links, node_port, count):
    ident = Identity(seed_file)
    frame = pack_announce(ident, name, caps, links, node_port)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_BROADCAST, 1)
    for i in range(count):
        n = s.sendto(frame, ("255.255.255.255", port))
        print("shout %d sent bytes=%d to 255.255.255.255:%d id=%s"
              % (i + 1, n, port, ident.id), flush=True)
        time.sleep(0.7)
    return 0


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("cmd", choices=["listen", "shout"])
    ap.add_argument("--port", type=int, default=4799)
    ap.add_argument("--sec", type=int, default=20)
    ap.add_argument("--name", default="probe")
    ap.add_argument("--seed-file", default="probe.seed")
    ap.add_argument("--caps", default="probe,wifi")
    ap.add_argument("--links", default="wifi")
    ap.add_argument("--node-port", type=int, default=4810)
    ap.add_argument("--count", type=int, default=5)
    a = ap.parse_args()
    if a.cmd == "listen":
        sys.exit(listen(a.port, a.sec))
    sys.exit(shout(a.port, a.name, a.seed_file, a.caps, a.links,
                   a.node_port, a.count))
