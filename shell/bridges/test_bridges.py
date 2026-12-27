#!/usr/bin/env python3
"""Integration test: CoAP/MQTT/BLE-sim bridges + OTA delta, local native HQ.

Spins up the real native `ipin hq`, the bridges, and checks reports land
in HQ by searching with the native binary. Prints measured numbers.
Exit 0 only if every check passes. PARTIAL scope: loopback only, no
third-party CoAP/MQTT stacks, no BLE radio.
"""
import hashlib
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
IPIN = os.path.join(ROOT, "shell", "linux", "ipin")
BRIDGES = os.path.join(HERE, "ipin_bridges.py")
OTA = os.path.join(ROOT, "shell", "ota", "ipin_ota.py")
HQ_PORT, COAP_PORT, MQTT_PORT = 18093, 15683, 11883
sys.path.insert(0, HERE)
import ipin_bridges as B  # noqa: E402

FAILURES = []


def check(name, cond, detail=""):
    print("%s %s %s" % ("OK  " if cond else "FAIL", name, detail))
    if not cond:
        FAILURES.append(name)


def run(cmd, env=None, timeout=30):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       env=env, timeout=timeout)
    return r


def wait_port(port, udp=False, timeout=10):
    deadline = time.time() + timeout
    while time.time() < deadline:
        try:
            if udp:
                s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                s.settimeout(1)
                pkt = B.coap_build(B.COAP_CON, B.COAP_GET, 1, b"t",
                                   [(B.OPT_URI_PATH, b".well-known"),
                                    (B.OPT_URI_PATH, b"core")])
                s.connect(("127.0.0.1", port))
                s.send(pkt)
                s.recvfrom(2048)
            else:
                socket.create_connection(("127.0.0.1", port), 1).close()
            return True
        except OSError:
            time.sleep(0.2)
    return False


def main():
    # default loopback / non-loopback token / rate-limit units
    check("bridge loopback detection",
          B.is_loopback_host("127.0.0.1")
          and B.is_loopback_host("localhost")
          and not B.is_loopback_host("0.0.0.0"))
    try:
        B.require_token_for_host("0.0.0.0", None, "coap-serve")
        _refused = False
    except SystemExit:
        _refused = True
    check("non-loopback bridge without token refused", _refused)
    _lim = B.RateLimiter(per_key=2, window=60)
    check("bridge rate limiter caps per source",
          [_lim.allow("a") for _ in range(3)] == [True, True, False]
          and _lim.allow("b") is True)
    tmp = tempfile.mkdtemp(prefix="ipin-bridges-test-")
    procs = []
    print("tmp=%s" % tmp)
    try:
        def env_for(home):
            env = dict(os.environ)
            env["IPIN_HOME"] = home
            return env

        hq_home = os.path.join(tmp, "hq")
        search_home = os.path.join(tmp, "searcher")
        os.makedirs(hq_home)
        os.makedirs(search_home)
        print(run([IPIN, "init", "hq-test"], env_for(hq_home)).stdout.strip())
        print(run([IPIN, "init", "searcher"],
                  env_for(search_home)).stdout.strip())
        # layered approval: pre-approve bridge identity (one seed
        # for coap/mqtt/ble) + the searcher identity
        seed = os.path.join(tmp, "bridge.seed")
        searcher_id = run([IPIN, "id"],
                          env_for(search_home)).stdout.split()[-1]
        hq_env = env_for(hq_home)
        hq_env["IPIN_JOIN_APPROVED_IDS"] = \
            B.Identity(seed).id + "," + searcher_id
        hq = subprocess.Popen([IPIN, "hq", str(HQ_PORT), "--role", "mid"],
                              env=hq_env,
                              stdout=open(os.path.join(tmp, "hq.log"), "w"),
                              stderr=subprocess.STDOUT)
        procs.append(hq)
        check("hq up", wait_port(HQ_PORT))

        def search(word):
            r = run([IPIN, "search", "127.0.0.1:%d" % HQ_PORT, word],
                    env_for(search_home))
            return r.stdout

        # identity cross-check: python bridge id == native id, same seed
        ident = B.Identity(seed)
        native_home = os.path.join(tmp, "native-id")
        os.makedirs(native_home)
        shutil.copy(seed, os.path.join(native_home, "seed"))
        out = run([IPIN, "id"], env_for(native_home)).stdout.split()
        check("bridge id == native id (same seed)",
              ident.id in out, ident.id)

        # ---------- CoAP ----------
        coap_log = open(os.path.join(tmp, "coap.log"), "w")
        procs.append(subprocess.Popen(
            [sys.executable, BRIDGES, "coap-serve", "--hq",
             "127.0.0.1:%d" % HQ_PORT, "--port", str(COAP_PORT),
             "--seed", seed, "--name", "coap-bridge",
             "--token", "sekret", "--run-seconds", "25"],
            stdout=coap_log, stderr=subprocess.STDOUT))
        check("coap bridge up", wait_port(COAP_PORT, udp=True))
        t0 = time.time()
        r = run([sys.executable, BRIDGES, "coap-send", "--to",
                 "127.0.0.1:%d" % COAP_PORT, "--device", "temp01",
                 "--text", "coapword temp=21.5", "--seq", "1",
                 "--token", "sekret", "--count", "3"])
        print(r.stdout.strip())
        check("coap-send x3 ok", r.returncode == 0
              and r.stdout.count("code=2.04") == 3,
              "wall_ms=%.0f" % ((time.time() - t0) * 1000))
        r = run([sys.executable, BRIDGES, "coap-send", "--to",
                 "127.0.0.1:%d" % COAP_PORT, "--device", "temp01",
                 "--text", "coapbadword temp=99", "--seq", "9",
                 "--token", "wrong"])
        print(r.stdout.strip())
        check("coap wrong token -> 4.01", "code=4.01" in r.stdout)
        # duplicate CON (same MID) must not double-forward
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.connect(("127.0.0.1", COAP_PORT))
        sock.settimeout(2)
        pkt = B.coap_build(
            B.COAP_CON, B.COAP_POST, 4242, b"dup",
            [(B.OPT_URI_PATH, b"r"), (B.OPT_URI_PATH, b"temp01"),
             (B.OPT_CONTENT_FORMAT, bytes([50]))],
            json.dumps({"text": "coapdupword temp=22", "seq": 50,
                        "k": "sekret"}).encode())
        sock.send(pkt)
        first = B.coap_parse(sock.recvfrom(2048)[0])
        sock.send(pkt)  # retransmit
        second = B.coap_parse(sock.recvfrom(2048)[0])
        check("coap duplicate CON acked twice",
              first["code"] == 68 and second["code"] == 68)
        time.sleep(0.5)
        out = search("coapword")
        print(out.strip())
        check("hq search coapword hits=3", "hits=3" in out)
        out = search("coapbadword")
        check("hq search rejected word hits=0", "hits=0" in out, out.strip())
        out = search("coapdupword")
        check("hq search dup word hits=1 (dedup)", "hits=1" in out,
              out.strip())

        # ---------- MQTT ----------
        mqtt_log = open(os.path.join(tmp, "mqtt-broker.log"), "w")
        procs.append(subprocess.Popen(
            [sys.executable, BRIDGES, "mqtt-broker", "--port",
             str(MQTT_PORT), "--run-seconds", "25"],
            stdout=mqtt_log, stderr=subprocess.STDOUT))
        check("mqtt broker up", wait_port(MQTT_PORT))
        bridge_log = open(os.path.join(tmp, "mqtt-bridge.log"), "w")
        procs.append(subprocess.Popen(
            [sys.executable, BRIDGES, "mqtt-bridge", "--hq",
             "127.0.0.1:%d" % HQ_PORT, "--broker",
             "127.0.0.1:%d" % MQTT_PORT, "--seed", seed,
             "--name", "mqtt-bridge", "--token", "sekret",
             "--run-seconds", "25"],
            stdout=bridge_log, stderr=subprocess.STDOUT))
        time.sleep(1.5)  # connect + subscribe
        t0 = time.time()
        r = run([sys.executable, BRIDGES, "mqtt-pub", "--broker",
                 "127.0.0.1:%d" % MQTT_PORT, "--device", "hum01",
                 "--text", "mqttword hum=48", "--seq", "1",
                 "--token", "sekret", "--qos", "1", "--count", "3"])
        print(r.stdout.strip())
        check("mqtt-pub qos1 x3 ok", r.returncode == 0,
              "wall_ms=%.0f" % ((time.time() - t0) * 1000))
        r = run([sys.executable, BRIDGES, "mqtt-pub", "--broker",
                 "127.0.0.1:%d" % MQTT_PORT, "--device", "hum01",
                 "--text", "mqttbadword hum=1", "--seq", "9",
                 "--token", "wrong", "--qos", "1"])
        print(r.stdout.strip())
        time.sleep(1)
        out = search("mqttword")
        print(out.strip())
        check("hq search mqttword hits=3", "hits=3" in out)
        out = search("mqttbadword")
        check("hq search mqtt rejected hits=0", "hits=0" in out,
              out.strip())
        # retained bridge status
        conn = B._mqtt_connect("127.0.0.1", MQTT_PORT, "status-check")
        conn.send(B._mqtt_packet(
            0x82, (1).to_bytes(2, "big")
            + B._mqtt_str("ipin/bridge/status") + bytes([0])))
        retained = None
        conn.sock.settimeout(3)
        try:
            for _ in range(4):
                head, body = conn.read_packet()
                if head >> 4 == 3:
                    topic, pos = B._mqtt_read_str(body, 0)
                    retained = body[pos:].decode()
                    break
        except (OSError, ConnectionError):
            pass
        check("mqtt retained bridge status", bool(retained)
              and "mqtt-bridge" in retained, str(retained))

        # ---------- burst throughput ----------
        t0 = time.time()
        r = run([sys.executable, BRIDGES, "coap-send", "--to",
                 "127.0.0.1:%d" % COAP_PORT, "--device", "temp01",
                 "--text", "coapburst temp=20", "--seq", "100",
                 "--token", "sekret", "--count", "20"])
        dt = time.time() - t0
        print("coap burst 20 in %.2fs = %.1f msg/s (incl. process start)"
              % (dt, 20 / dt))
        check("coap burst 20 ok", r.returncode == 0
              and r.stdout.count("code=2.04") == 20)
        t0 = time.time()
        r = run([sys.executable, BRIDGES, "mqtt-pub", "--broker",
                 "127.0.0.1:%d" % MQTT_PORT, "--device", "hum01",
                 "--text", "mqttburst hum=40", "--seq", "100",
                 "--token", "sekret", "--qos", "1", "--count", "50"])
        dt = time.time() - t0
        time.sleep(2)
        out = search("mqttburst")
        print("mqtt burst 50 published in %.2fs = %.1f msg/s; %s"
              % (dt, 50 / dt, out.splitlines()[0] if out else ""))
        check("mqtt burst 50 forwarded", "hits=50" in out)

        # ---------- BLE sim ----------
        for mtu, loss in ((23, "0.2"), (247, "0")):
            r = run([sys.executable, BRIDGES, "ble-sim", "--hq",
                     "127.0.0.1:%d" % HQ_PORT, "--seed", seed,
                     "--name", "ble-bridge", "--mtu", str(mtu),
                     "--loss", loss])
            print(r.stdout.strip())
            check("ble-sim mtu=%d loss=%s" % (mtu, loss),
                  r.returncode == 0 and "reassembled=True" in r.stdout
                  and "signature=True" in r.stdout)
        out = search("ble-sim")
        print(out.strip())
        check("hq search ble-sim hits=2", "hits=2" in out)
        r = run([sys.executable, BRIDGES, "ble-scan"])
        print(r.stdout.strip())
        check("ble-scan honest result (blocked here or present)",
              r.returncode in (0, 3))

        # ---------- OTA ----------
        pub_seed = os.path.join(tmp, "publisher.seed")
        r = run([sys.executable, OTA, "id", "--seed", pub_seed])
        publisher_id = r.stdout.strip()
        print("publisher %s" % publisher_id)
        pairs = [
            ("android", "shell/android/ipin-android",
             "shell/android/ipin-android-opt"),
            ("windows", "shell/windows/ipin.exe",
             "shell/windows/ipin-opt.exe"),
            ("linux-static", "shell/linux/ipin",
             "shell/linux/ipin-static"),
        ]
        for name, old_rel, new_rel in pairs:
            old_p, new_p = (os.path.join(ROOT, old_rel),
                            os.path.join(ROOT, new_rel))
            if not (os.path.exists(old_p) and os.path.exists(new_p)):
                check("ota %s binaries present" % name, False)
                continue
            patch = os.path.join(tmp, name + ".patch")
            r = run([sys.executable, OTA, "make-patch", old_p, new_p,
                     "--out", patch, "--seed", pub_seed,
                     "--version-from", name + "-old",
                     "--version-to", name + "-new"], timeout=120)
            print(r.stdout.strip())
            check("ota make-patch %s" % name, r.returncode == 0)
            target = os.path.join(tmp, name + ".bin")
            shutil.copy(old_p, target)
            r = run([sys.executable, OTA, "apply", patch, "--target",
                     target, "--publisher-id", publisher_id])
            print(r.stdout.strip())
            new_hash = hashlib.sha256(open(new_p, "rb").read()).hexdigest()
            got_hash = hashlib.sha256(open(target, "rb").read()).hexdigest()
            check("ota apply %s hash == new" % name,
                  r.returncode == 0 and got_hash == new_hash)
            r = run([sys.executable, OTA, "rollback", "--target", target])
            print(r.stdout.strip())
            old_hash = hashlib.sha256(open(old_p, "rb").read()).hexdigest()
            got_hash = hashlib.sha256(open(target, "rb").read()).hexdigest()
            check("ota rollback %s hash == old" % name,
                  r.returncode == 0 and got_hash == old_hash)
            if name == "linux-static":
                # rebuilt binary actually runs, then negative cases
                r = run([sys.executable, OTA, "apply", patch, "--target",
                         target, "--publisher-id", publisher_id])
                os.chmod(target, 0o755)
                r2 = run([target])
                check("ota rebuilt linux binary runs",
                      "ipin init" in r2.stdout, r2.stdout.strip()[:80])
                run([sys.executable, OTA, "rollback", "--target", target])
                before = hashlib.sha256(
                    open(target, "rb").read()).hexdigest()
                corrupt = os.path.join(tmp, "corrupt.patch")
                data = bytearray(open(patch, "rb").read())
                data[-1] ^= 0xFF
                open(corrupt, "wb").write(bytes(data))
                r = run([sys.executable, OTA, "apply", corrupt,
                         "--target", target,
                         "--publisher-id", publisher_id])
                after = hashlib.sha256(
                    open(target, "rb").read()).hexdigest()
                check("ota corrupt patch rejected, target untouched",
                      r.returncode != 0 and before == after,
                      r.stdout.strip())
                r = run([sys.executable, OTA, "apply", patch,
                         "--target", target,
                         "--publisher-id",
                         "ipin1" + "a" * 52])
                check("ota wrong publisher rejected", r.returncode != 0,
                      r.stdout.strip())
                r = run([sys.executable, OTA, "apply", patch,
                         "--target", target])
                check("ota unsigned apply refused by default",
                      r.returncode != 0, r.stdout.strip())
                wrong_base = os.path.join(tmp, "wrong-base.bin")
                shutil.copy(new_p, wrong_base)
                r = run([sys.executable, OTA, "apply", patch,
                         "--target", wrong_base,
                         "--publisher-id", publisher_id])
                check("ota wrong base rejected", r.returncode != 0,
                      r.stdout.strip())

        # stop bridge/broker processes first so their SIGTERM stats
        # lines land in the logs before we print the tails
        for proc in procs[1:]:
            try:
                proc.terminate()
            except OSError:
                pass
        for proc in procs[1:]:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
        time.sleep(0.3)
        for name in ("coap.log", "mqtt-bridge.log", "mqtt-broker.log",
                     "hq.log"):
            path = os.path.join(tmp, name)
            if os.path.exists(path):
                print("--- %s (tail) ---" % name)
                print("\n".join(open(path).read().splitlines()[-6:]))
    finally:
        for proc in procs:
            try:
                proc.terminate()
            except OSError:
                pass
        for proc in procs:
            try:
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                proc.kill()
    print("FAILURES=%d %s" % (len(FAILURES), FAILURES))
    return 1 if FAILURES else 0


if __name__ == "__main__":
    sys.exit(main())
