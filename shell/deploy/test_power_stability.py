#!/usr/bin/env python3
"""IPIN power + stability stress tests (local simulation only). PARTIAL.

No real device, no external network: loopback TCP + temp dirs only.
Run: python3 test_power_stability.py   (prints a summary table, exit 0/1)
"""
import hashlib, json, os, signal, socket, statistics, sys, tempfile, threading, time

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ipin_deploy as dep
import ipin_heartbeat as hb

RESULTS = []
def check(name, ok, detail=""):
    RESULTS.append((name, bool(ok), detail))
    print(f"{'ok  ' if ok else 'FAIL'} {name}  {detail}")
    return ok

# ---------------------------------------------------------- 1. adaptive policy
def test_policy():
    cases = [
        ("charging_active", hb.Observation(charging=True, screen_on=True), 15),
        ("charging_idle", hb.Observation(charging=True, screen_on=False,
                                         seconds_since_activity=3600,
                                         seconds_screen_off=3600), 30),
        ("active", hb.Observation(screen_on=True, battery_pct=80), 30),
        ("active_low_battery", hb.Observation(screen_on=True, battery_pct=15), 60),
        ("idle", hb.Observation(seconds_since_activity=300,
                                seconds_screen_off=300), 120),
        ("locked", hb.Observation(seconds_since_activity=3600,
                                  seconds_screen_off=3600), 300),
    ]
    for want_state, obs, want_iv in cases:
        pol = hb.AdaptiveHeartbeat(); pol.prime(obs)
        check(f"state {want_state}", pol.state == want_state
              and pol.interval == want_iv, f"state={pol.state} interval={pol.interval:g}s")

    # NAT keep-alive cap: locked 300 s capped to 80% of 120 s timeout.
    pol = hb.AdaptiveHeartbeat(nat_timeout_s=120)
    pol.prime(hb.Observation(seconds_since_activity=3600, seconds_screen_off=3600))
    check("nat cap", pol.interval == 96, f"locked interval capped to {pol.interval:g}s")

    # Hysteresis 1: screen flapping every 10 s for 600 s never goes sparse.
    pol = hb.AdaptiveHeartbeat(); pol.prime(hb.Observation(screen_on=True))
    t, worst = 0.0, 0.0
    while t < 600:
        on = (int(t) // 10) % 2 == 0
        obs = hb.Observation(screen_on=on,
                             seconds_since_activity=0 if on else 10,
                             seconds_screen_off=0 if on else 10)
        _, iv = pol.update(obs, t); worst = max(worst, iv); t += 5
    check("flap hysteresis", worst <= 30 and pol.transitions == 0,
          f"600s screen flap: max interval={worst:g}s transitions={pol.transitions}")

    # Hysteresis 2: sustained screen-off walks active -> idle -> locked,
    # each sparse step only after the 45 s dwell.
    pol = hb.AdaptiveHeartbeat(); pol.prime(hb.Observation(screen_on=True))
    seen, t = [], 0.0
    while t <= 900:
        obs = hb.Observation(screen_on=False, seconds_since_activity=t,
                             seconds_screen_off=t)
        st, _ = pol.update(obs, t)
        if not seen or seen[-1][1] != st: seen.append((t, st))
        t += 5
    seq = [s for _, s in seen]
    check("sparse walk", seq == ["active", "idle", "locked"],
          f"transitions at {seen}")

    # Hysteresis 3: denser switch is immediate (pick up / plug in).
    st, iv = pol.update(hb.Observation(screen_on=True), 905)
    check("immediate denser (pickup)", (st, iv) == ("active", 30), f"{st} {iv:g}s")
    pol.prime(hb.Observation(seconds_since_activity=3600, seconds_screen_off=3600))
    pol2 = hb.AdaptiveHeartbeat()
    pol2.prime(hb.Observation(seconds_since_activity=3600, seconds_screen_off=3600))
    st, iv = pol2.update(hb.Observation(charging=True, screen_on=True), 10)
    check("immediate denser (charger)", (st, iv) == ("charging_active", 15),
          f"{st} {iv:g}s")

    # Backoff bounds worst-case recovery.
    check("backoff cap", hb.reconnect_backoff_s(0) == 0.5
          and hb.reconnect_backoff_s(100) == 60,
          f"attempt0={hb.reconnect_backoff_s(0)}s cap={hb.reconnect_backoff_s(100)}s")

# ---------------------------------------------------------- 2. power estimate
def test_estimate():
    est = hb.estimate_all()
    expect = {"typical": (1464, 49.2), "mostly_locked": (540, 81.2),
              "heavy_use": (2316, 19.6)}
    for name, (count, pct) in expect.items():
        e = est[name]
        check(f"estimate {name}",
              e["adaptive_per_day"] == count and e["reduction_pct"] == pct
              and e["fixed_30s_per_day"] == 2880,
              f"fixed=2880/day adaptive={e['adaptive_per_day']:g}/day "
              f"reduction={e['reduction_pct']}% illustrative_saved_wh="
              f"{e['illustrative_saved_wh_per_day']} (assumed 0.5/1/2 J per "
              f"heartbeat, NOT measured)")

# ---------------------------------------------------------- 3a. reconnect x20
class EchoServer:
    def __init__(self, port=0):
        self.port = port; self.sock = None; self.conns = []
        self.thread = None; self.stop_flag = False
    def start(self):
        self.stop_flag = False
        self.sock = socket.socket()
        self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", self.port)); self.sock.listen(5)
        self.port = self.sock.getsockname()[1]
        self.thread = threading.Thread(target=self._serve, daemon=True)
        self.thread.start()
    def _serve(self):
        self.sock.settimeout(0.1)
        while not self.stop_flag:
            try: c, _ = self.sock.accept()
            except OSError: continue
            self.conns.append(c)
            threading.Thread(target=self._echo, args=(c,), daemon=True).start()
    def _echo(self, c):
        try:
            while True:
                d = c.recv(4096)
                if not d: break
                c.sendall(b"ACK " + d)
        except OSError: pass
    def drop_all(self):
        """Hard disconnect: kill listener + live connections."""
        self.stop_flag = True
        for c in self.conns:
            try: c.shutdown(socket.SHUT_RDWR)
            except OSError: pass
            c.close()
        self.conns = []
        try: self.sock.close()
        except OSError: pass
        if self.thread: self.thread.join(timeout=2)

def _roundtrip(sock, seq):
    sock.sendall(f"hb-{seq}".encode())
    data = sock.recv(4096)
    return data == f"ACK hb-{seq}".encode()

def test_reconnect(rounds=20):
    srv = EchoServer(); srv.start()
    sent = acked = 0; recoveries = []; ok_rounds = 0
    # Scaled-down backoff for test speed (production: base 0.5 s, cap 60 s).
    try:
        for r in range(rounds):
            sock = socket.create_connection(("127.0.0.1", srv.port), timeout=2)
            sent += 1
            if _roundtrip(sock, r): acked += 1
            t0 = time.monotonic()
            srv.drop_all(); sock.close()
            time.sleep(0.05)          # outage window
            srv.start()               # server comes back on same port
            attempt = 0; recovered = False
            while time.monotonic() - t0 < 5:
                try:
                    sock = socket.create_connection(("127.0.0.1", srv.port),
                                                    timeout=1)
                    sent += 1
                    if _roundtrip(sock, 1000 + r):
                        acked += 1; recovered = True
                    sock.close(); break
                except OSError:
                    time.sleep(hb.reconnect_backoff_s(attempt, base_s=0.02,
                                                      cap_s=0.5))
                    attempt += 1
            if recovered:
                ok_rounds += 1
                recoveries.append(time.monotonic() - t0)
    finally:
        srv.drop_all()
    check("reconnect x20", ok_rounds == rounds and acked == sent,
          f"rounds={ok_rounds}/{rounds} sent={sent} acked={acked} "
          f"lost={sent - acked} recovery_s avg={statistics.mean(recoveries):.3f} "
          f"max={max(recoveries):.3f} (incl. 0.05s forced outage, loopback)")

# ---------------------------------------------------------- 3b. guard respawn
def test_guard(kills=5):
    with tempfile.TemporaryDirectory(prefix="ipin-guard-") as root:
        dep.guard_start(root)
        times = []; ok = 0
        try:
            for i in range(kills):
                name = "A" if i % 2 == 0 else "B"
                pid = dep.guard_status(root)[name]["pid"]
                t0 = time.monotonic()
                os.kill(pid, signal.SIGKILL)
                new_pid = 0
                while time.monotonic() - t0 < 6:
                    st = dep.guard_status(root)[name]
                    if st["alive"] and st["pid"] not in (0, pid):
                        new_pid = st["pid"]; break
                    time.sleep(0.1)
                if new_pid:
                    ok += 1; times.append(time.monotonic() - t0)
        finally:
            dep.guard_stop(root)
            deadline = time.monotonic() + 4
            while time.monotonic() < deadline:
                st = dep.guard_status(root)
                if not st["A"]["alive"] and not st["B"]["alive"]: break
                time.sleep(0.2)
            stopped = not (dep.guard_status(root)["A"]["alive"]
                           or dep.guard_status(root)["B"]["alive"])
    check("guard kill respawn x5", ok == kills and stopped,
          f"respawned={ok}/{kills} "
          f"avg={(statistics.mean(times) if times else float('nan')):.2f}s "
          f"max={(max(times) if times else float('nan')):.2f}s "
          f"owner_stop_clean={stopped}")

# ---------------------------------------------------------- 3c. outbox x50
def test_outbox(n=50):
    with tempfile.TemporaryDirectory(prefix="ipin-outbox-") as home:
        dep.ensure_dir(home)
        dep.write_private(os.path.join(home, "seed"), os.urandom(32))
        for i in range(n // 2):
            dep.outbox_enqueue(home, f"msg-{i:02d}", f"payload {i}")
        r1 = dep.outbox_flush(home, [])               # offline: keep queued
        for i in range(n // 2, n):
            dep.outbox_enqueue(home, f"msg-{i:02d}", f"payload {i}")
        r2 = dep.outbox_flush(home, [])               # still offline
        t0 = time.monotonic()
        r3 = dep.outbox_flush(home, ["lora", "ble"])  # recovery, ble wins
        flush_s = time.monotonic() - t0
        delivered = [json.loads(l) for l in
                     open(os.path.join(home, "delivered.log"))]
        # delivered.log carries title hashes only (no plaintext)
        hashes = [d["title_sha256"] for d in delivered]
        fifo = hashes == [hashlib.sha256(
            f"msg-{i:02d}".encode()).hexdigest()[:16]
            for i in range(n)]
        uniq = len({d["id"] for d in delivered}) == n
        depth = len(dep.outbox_load(home, dep.read_seed(home)))
        check("outbox offline store + recovery flush x50",
              r1["delivered"] == 0 and r1["depth"] == n // 2
              and r2["delivered"] == 0 and r2["depth"] == n
              and r3["delivered"] == n and r3["link"] == "ble"
              and fifo and uniq and depth == 0,
              f"offline_depth={r1['depth']}->{r2['depth']} delivered={r3['delivered']} "
              f"link={r3['link']} fifo={fifo} duplicates={n - len({d['id'] for d in delivered})} "
              f"lost={n - len(delivered)} depth_after={depth} flush_s={flush_s:.3f} "
              f"(simulated sink, not a real radio)")

# ------------------------------------------------- 3d. silent adaptive wiring
def test_silent_adaptive():
    with tempfile.TemporaryDirectory(prefix="ipin-silent-") as home:
        with open(os.path.join(home, "device-state.json"), "w") as f:
            json.dump({"charging": False, "screen_on": False,
                       "seconds_since_activity": 3600,
                       "seconds_screen_off": 3600}, f)
        dep.silent_start(home, 30, adaptive=True)
        try:
            st = dep.status(home)
            locked_ok = (st.get("heartbeat_state") == "locked"
                         and st.get("heartbeat_interval_s") == 300
                         and st.get("running"))
            with open(os.path.join(home, "device-state.json"), "w") as f:
                json.dump({"charging": False, "screen_on": True,
                           "seconds_since_activity": 0,
                           "seconds_screen_off": 0}, f)
            t0 = time.monotonic(); active_ok = False
            while time.monotonic() - t0 < 6:
                st = dep.status(home)
                if st.get("heartbeat_state") == "active" \
                        and st.get("heartbeat_interval_s") == 30:
                    active_ok = True; break
                time.sleep(0.2)
            wake_s = time.monotonic() - t0
        finally:
            dep.silent_stop(home)
    check("silent --adaptive wiring", locked_ok and active_ok,
          f"locked=300s at start, pickup -> active=30s within {wake_s:.1f}s "
          f"(device-state.json simulated, no real device)")

def main():
    t0 = time.monotonic()
    test_policy(); test_estimate(); test_reconnect(); test_guard()
    test_outbox(); test_silent_adaptive()
    failed = [n for n, ok, _ in RESULTS if not ok]
    print(f"\nSUMMARY PARTIAL: {len(RESULTS) - len(failed)}/{len(RESULTS)} "
          f"checks ok, failed={failed}, elapsed={time.monotonic() - t0:.1f}s")
    print("Unverified: real-device power draw, real NAT/carrier timeouts, "
          "Android/iOS battery+screen state wiring, real radio links.")
    return 1 if failed else 0

if __name__ == "__main__":
    sys.exit(main())
