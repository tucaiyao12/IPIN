#!/usr/bin/env python3
"""IPIN node mesh multi-hop + broadcast-only discovery test (2026-12-26).
Chain: ai -- r1 -- r2 -- r3 -- sensor(ble,ir); caller hears only r1,
sensor hears only r3. Fetch must relay 4 hops each way, ciphertext
only. Separate pair alpha/beta: no seed peers at all, discovery can
only come from the UDP broadcast announce (shout).
Adjacency is simulated by --adjacent; transport is real TCP/UDP on
this host. Real radio / real LAN cross-device is tested separately.
"""
import os, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "ipin-mesh")
SECRET = "multihopsecret20261226q7"
fails = []
def check(name, cond, extra=""):
    print(("ok  " if cond else "FAIL"), name, extra)
    if not cond: fails.append(name)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

tmp = tempfile.mkdtemp(prefix="ipin-mesh-multihop-")
names = ["ai", "guest", "r1", "r2", "r3", "sensor", "alpha", "beta"]
ports = {n: free_port() for n in names}
ann = free_port()          # chain announce port
ann_pair = free_port()     # broadcast-only pair announce port
procs, logs = {}, {}

def seed(name): return os.path.join(tmp, name + ".seed")
def node_id(name):
    out = subprocess.run([BIN, "id", "--name", name,
                          "--seed-file", seed(name)],
                         capture_output=True, text=True)
    return out.stdout.strip()
ids = {n: node_id(n) for n in names}

data = os.path.join(tmp, "sensor.tsv")
with open(data, "w") as f:
    f.write("2\ttemperature\t%s\n" % SECRET)
grants = os.path.join(tmp, "grants.txt")
with open(grants, "w") as f:
    f.write("%s 1\n" % ids["guest"])

def start(name, adjacent, peers, announce_port, extra=None):
    log = open(os.path.join(tmp, name + ".log"), "w+")
    logs[name] = log
    cmd = [BIN, "node", "--name", name, "--seed-file", seed(name),
           "--port", str(ports[name]),
           "--announce-port", str(announce_port),
           "--adjacent", adjacent,
           "--stats-file", os.path.join(tmp, name + ".stats")]
    for p in peers:
        cmd += ["--peer", "127.0.0.1:%d" % ports[p]]
    if extra: cmd += extra
    procs[name] = subprocess.Popen(cmd, stdout=log,
                                   stderr=subprocess.STDOUT)
def read_log(name):
    logs[name].flush()
    with open(os.path.join(tmp, name + ".log")) as f: return f.read()

# chain, each node seeded only with its immediate neighbours
start("sensor", "r3", ["r3"], ann,
      ["--links", "ble,ir", "--caps", "sensor,ble,ir",
       "--data-file", data, "--grants-file", grants])
start("r3", "r2,sensor", ["r2", "sensor"], ann,
      ["--links", "wifi,ble,ir", "--caps", "relay"])
start("r2", "r1,r3", ["r1", "r3"], ann,
      ["--links", "wifi", "--caps", "relay"])
start("r1", "ai,guest,r2", ["r2"], ann,
      ["--links", "wifi", "--caps", "relay"])
# broadcast-only pair: NO peers, discovery only via UDP shout
# (or the loopback announce fallback where broadcast is refused)
start("alpha", "beta", [], ann_pair,
      ["--links", "wifi,ble,ir", "--caps", "probe,ble,ir"])
start("beta", "alpha", [], ann_pair,
      ["--links", "wifi", "--caps", "probe"])
time.sleep(3.5)

def fetch(name, tamper=False):
    cmd = [BIN, "fetch", "--name", name, "--seed-file", seed(name),
           "--port", str(ports[name]),
           "--announce-port", str(ann),
           "--adjacent", "r1",
           "--peer", "127.0.0.1:%d" % ports["r1"],
           "--via", "127.0.0.1:%d" % ports["r1"],
           "--target-id", ids["sensor"], "--op", "get",
           "--title", "temperature", "--timeout", "8"]
    if tamper: cmd.append("--tamper")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=40)
    return r.returncode, r.stdout + r.stderr

rc, out = fetch("ai")
check("level2 four-hop get ok", rc == 0 and SECRET in out,
      out.strip()[-140:])
check("caller discovered only r1 (presence)",
      "discovered name=r1" in out and "discovered name=sensor" not in out)
rc, out = fetch("guest")
check("level1 four-hop read denied", rc == 3 and "presence only" in out,
      out.strip()[-140:])
rc, out = fetch("ai", tamper=True)
check("tampered four-hop frame gets no data",
      rc == 1 and SECRET not in out)

time.sleep(1.5)
for relay in ["r1", "r2", "r3"]:
    log = read_log(relay)
    stats = open(os.path.join(tmp, relay + ".stats")).read()
    kv = dict(l.split("=", 1) for l in stats.strip().splitlines())
    check("%s relayed and metered" % relay,
          log.count("relayed src=") >= 4
          and int(kv["relay_count"]) >= 4
          and int(kv["relay_bytes"]) > 0,
          "relayed=%d count=%s bytes=%s" % (
              log.count("relayed src="), kv["relay_count"],
              kv["relay_bytes"]))
    check("%s log has no secret (ciphertext only)" % relay,
          SECRET not in log)
sensor_log = read_log("sensor")
check("sensor discovered only r3",
      "discovered name=r3" in sensor_log
      and "discovered name=ai" not in sensor_log
      and "discovered name=r1" not in sensor_log)
check("sensor rejected tampered frame",
      "reject inner frame" in sensor_log)

alpha_log, beta_log = read_log("alpha"), read_log("beta")
check("broadcast shout sent (alpha) or loopback fallback",
      "announce broadcast sent" in alpha_log
      or "loopback fallback" in alpha_log)
check("broadcast-only discovery alpha->beta",
      "discovered name=beta" in alpha_log)
check("broadcast-only discovery beta->alpha",
      "discovered name=alpha" in beta_log
      and "links=wifi,ble,ir" in beta_log)

for p in procs.values(): p.terminate()
for p in procs.values():
    try: p.wait(timeout=5)
    except Exception: p.kill()
print("tmp:", tmp)
print("FAILURES=%d" % len(fails), fails)
sys.exit(1 if fails else 0)
