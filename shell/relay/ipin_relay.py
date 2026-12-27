#!/usr/bin/env python3
"""IPIN reverse-tunnel relay (PARTIAL, 2026-12-26).

Problem: a GitHub Actions runner (or any NAT/ephemeral host) has no
inbound reachability, and the high layer on the owner's computer is
also behind NAT. Federation normally dials the shard endpoint, so
neither side can dial the other.

Topology: both sides dial OUT to a relay on a public host (the
owner's Alibaba Cloud box). The shard-side agent keeps a pool of
idle outbound connections registered under its shard name; the
high-side proxy listens on loopback (one port per shard, registered
as the shard endpoint) and, per accepted connection, asks the relay
to pair it with an idle agent connection. Frames then flow
high -> proxy -> relay -> agent -> shard, byte-transparent: IPIN
frame signatures/permissions are unchanged, the relay sees only
ciphertext-equivalent signed frames and cannot forge them.

Trust/limits: a shared token gates pairing (not identity; frame
signatures still decide). Relay is a single point and sees traffic
metadata + frame payloads (label queries/hits, fetched originals)
-- run it only on the owner's own server. No multiplexing: one
relay connection per high->shard connection, pool replenished by
the agent. PARTIAL: loopback-tested only; public-port reachability
of the relay host and a real GitHub runner are unverified.
"""
import argparse
import os
import socket
import threading
import time


def _env_int(name, default):
    """Operator scale knob from env; unset/invalid -> default.
    Connection/pool caps: 0 = no cap (explicit operator
    opt-in; defaults preserve the old unbounded behaviour)."""
    try:
        return int(os.environ.get(name, "") or default)
    except ValueError:
        return default


# SECURITY CAP (retained fixed): pairing line is
# "AGENT|DIAL <shard> <token>"; bounding it bounds what an
# unauthenticated peer can make the relay buffer pre-token.
MAX_LINE = 512


def _readline(sock):
    buf = b""
    while not buf.endswith(b"\n") and len(buf) <= MAX_LINE:
        chunk = sock.recv(1)
        if not chunk:
            break
        buf += chunk
    return buf.decode("utf-8", "replace").strip()


def _splice(a, b):
    def pump(src, dst):
        try:
            while True:
                data = src.recv(65536)
                if not data:
                    break
                dst.sendall(data)
        except OSError:
            pass
        finally:
            for s in (src, dst):
                try:
                    s.shutdown(socket.SHUT_RDWR)
                except OSError:
                    pass
    t = threading.Thread(target=pump, args=(a, b), daemon=True)
    t.start()
    pump(b, a)
    t.join(timeout=2)
    for s in (a, b):
        try:
            s.close()
        except OSError:
            pass


class Relay:
    """Public rendezvous: pairs DIAL requests with idle AGENT conns."""

    def __init__(self, host, port, token, backlog=0,
                 max_conns=0, max_pool_per_shard=0):
        self.token = token
        self.pools = {}          # shard name -> list of idle sockets
        self.lock = threading.Lock()
        # Scale knobs (0 = old behaviour): backlog default 256;
        # max_conns bounds handler threads (anti-DoS when set);
        # max_pool_per_shard bounds idle agent sockets per shard
        # (excess agents are closed, agent re-dials later).
        self.max_pool_per_shard = int(max_pool_per_shard) or \
            _env_int("IPIN_RELAY_MAX_POOL_PER_SHARD", 0)
        _mc = int(max_conns) or _env_int("IPIN_RELAY_MAX_CONNS", 0)
        self._conn_sem = threading.BoundedSemaphore(_mc) \
            if _mc > 0 else None
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind((host, port))
        self.srv.listen(max(1, int(backlog) or _env_int(
            "IPIN_RELAY_BACKLOG", 256)))
        self.port = self.srv.getsockname()[1]
        self.stats = {"paired": 0, "rejected": 0, "dial_no_agent": 0}

    def serve_forever(self):
        while True:
            conn, _ = self.srv.accept()
            if self._conn_sem is not None and \
                    not self._conn_sem.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._handle_guarded,
                             args=(conn,), daemon=True).start()

    def _handle_guarded(self, conn):
        try:
            self._handle(conn)
        finally:
            if self._conn_sem is not None:
                self._conn_sem.release()

    def _handle(self, conn):
        try:
            conn.settimeout(30)
            parts = _readline(conn).split(" ")
            if len(parts) != 3 or parts[2] != self.token:
                self.stats["rejected"] += 1
                conn.close()
                return
            kind, shard = parts[0], parts[1]
            if kind == "AGENT":
                conn.settimeout(None)
                with self.lock:
                    pool = self.pools.setdefault(shard, [])
                    if self.max_pool_per_shard > 0 and \
                            len(pool) >= self.max_pool_per_shard:
                        conn.close()
                        return
                    pool.append(conn)
                return
            if kind == "DIAL":
                agent = None
                with self.lock:
                    pool = self.pools.get(shard) or []
                    while pool:
                        cand = pool.pop()
                        try:
                            cand.sendall(b"GO\n")
                            agent = cand
                            break
                        except OSError:
                            continue
                if agent is None:
                    self.stats["dial_no_agent"] += 1
                    conn.sendall(b"NOAGENT\n")
                    conn.close()
                    return
                conn.settimeout(None)
                conn.sendall(b"GO\n")
                self.stats["paired"] += 1
                _splice(conn, agent)
                return
            conn.close()
        except OSError:
            try:
                conn.close()
            except OSError:
                pass


class Agent:
    """Shard side (runner): outbound pool to relay, forwards to the
    local shard port. The shard itself only ever listens loopback."""

    def __init__(self, relay_host, relay_port, shard, token,
                 local_host, local_port, pool=0):
        self.addr = (relay_host, relay_port)
        self.shard = shard
        self.token = token
        self.local = (local_host, local_port)
        # Idle outbound connections kept ready; scale with
        # concurrent high->shard calls (each call consumes one
        # until the agent re-dials). Default 4 as before.
        self.pool = max(1, int(pool) or _env_int(
            "IPIN_RELAY_POOL", 4))
        self.stop = False
        self.served = 0

    def run_forever(self):
        threads = [threading.Thread(target=self._slot, daemon=True)
                   for _ in range(self.pool)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()

    def _slot(self):
        while not self.stop:
            try:
                conn = socket.create_connection(self.addr, timeout=10)
                conn.sendall(("AGENT %s %s\n"
                              % (self.shard, self.token)).encode())
                conn.settimeout(None)
                line = _readline(conn)
                if line != "GO":
                    conn.close()
                    time.sleep(0.2)
                    continue
                local = socket.create_connection(self.local, timeout=10)
                self.served += 1
                _splice(conn, local)
            except OSError:
                time.sleep(0.5)


class Proxy:
    """High side (owner computer): loopback listener per shard; the
    federation registers 127.0.0.1:<proxy port> as shard endpoint."""

    def __init__(self, listen_port, relay_host, relay_port, shard,
                 token, backlog=0, max_conns=0):
        self.addr = (relay_host, relay_port)
        self.shard = shard
        self.token = token
        _mc = int(max_conns) or _env_int(
            "IPIN_RELAY_PROXY_MAX_CONNS", 0)
        self._conn_sem = threading.BoundedSemaphore(_mc) \
            if _mc > 0 else None
        self.srv = socket.socket()
        self.srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.srv.bind(("127.0.0.1", listen_port))
        self.srv.listen(max(1, int(backlog) or _env_int(
            "IPIN_RELAY_PROXY_BACKLOG", 64)))
        self.port = self.srv.getsockname()[1]

    def serve_forever(self):
        while True:
            conn, _ = self.srv.accept()
            if self._conn_sem is not None and \
                    not self._conn_sem.acquire(blocking=False):
                conn.close()
                continue
            threading.Thread(target=self._handle_guarded,
                             args=(conn,), daemon=True).start()

    def _handle_guarded(self, conn):
        try:
            self._handle(conn)
        finally:
            if self._conn_sem is not None:
                self._conn_sem.release()

    def _handle(self, conn):
        try:
            relay = socket.create_connection(self.addr, timeout=10)
            relay.sendall(("DIAL %s %s\n"
                           % (self.shard, self.token)).encode())
            if _readline(relay) != "GO":
                relay.close()
                conn.close()
                return
            _splice(conn, relay)
        except OSError:
            try:
                conn.close()
            except OSError:
                pass


def main():
    ap = argparse.ArgumentParser()
    sub = ap.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("relay")
    r.add_argument("--host", default="0.0.0.0")
    r.add_argument("--port", type=int, default=18097)
    r.add_argument("--token", required=True)
    r.add_argument("--backlog", type=int, default=0,
                   help="listen() backlog (0 = 256 or "
                        "$IPIN_RELAY_BACKLOG)")
    r.add_argument("--max-conns", type=int, default=0,
                   help="max concurrent relay connections "
                        "(0 = no cap; set it on a public relay)")
    r.add_argument("--max-pool-per-shard", type=int, default=0,
                   help="max idle agent conns per shard "
                        "(0 = no cap)")
    a = sub.add_parser("agent")
    a.add_argument("--relay", required=True, help="host:port")
    a.add_argument("--shard", required=True)
    a.add_argument("--token", required=True)
    a.add_argument("--local", required=True, help="host:port of shard")
    a.add_argument("--pool", type=int, default=0,
                   help="idle relay connections (0 = 4 or "
                        "$IPIN_RELAY_POOL)")
    p = sub.add_parser("proxy")
    p.add_argument("--listen", type=int, required=True)
    p.add_argument("--relay", required=True)
    p.add_argument("--shard", required=True)
    p.add_argument("--token", required=True)
    p.add_argument("--backlog", type=int, default=0,
                   help="listen() backlog (0 = 64)")
    p.add_argument("--max-conns", type=int, default=0,
                   help="max concurrent proxied connections "
                        "(0 = no cap)")
    args = ap.parse_args()
    if args.cmd == "relay":
        Relay(args.host, args.port, args.token,
              backlog=args.backlog, max_conns=args.max_conns,
              max_pool_per_shard=args.max_pool_per_shard
              ).serve_forever()
    elif args.cmd == "agent":
        rh, rp = args.relay.rsplit(":", 1)
        lh, lp = args.local.rsplit(":", 1)
        Agent(rh, int(rp), args.shard, args.token, lh,
              int(lp), args.pool).run_forever()
    else:
        rh, rp = args.relay.rsplit(":", 1)
        Proxy(args.listen, rh, int(rp), args.shard,
              args.token, backlog=args.backlog,
              max_conns=args.max_conns).serve_forever()


if __name__ == "__main__":
    main()
