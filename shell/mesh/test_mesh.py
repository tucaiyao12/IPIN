#!/usr/bin/env python3
"""IPIN node mesh test: announce/discover, two-hop encrypted relay,
three-level permission, relay metering, tamper rejection.
Topology (radio adjacency simulated by --adjacent):
  ai / owner / guest  --  relay  --  sensor (ble,ir only)
ai/owner/guest cannot hear sensor; sensor cannot hear them.
All fetch traffic must hop through relay, ciphertext only.
"""
import os, socket, subprocess, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
BIN = os.path.join(HERE, "ipin-mesh")
SECRET = "meshsecret20261226z9"
fails = []
def check(name, cond, extra=""):
    print(("ok  " if cond else "FAIL"), name, extra)
    if not cond: fails.append(name)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

tmp = tempfile.mkdtemp(prefix="ipin-mesh-test-")
ports = {n: free_port() for n in
         ["ai", "owner", "guest", "relay", "sensor"]}
announce_port = free_port()
procs, logs = {}, {}

def seed(name):
    return os.path.join(tmp, name + ".seed")
def node_id(name):
    out = subprocess.run([BIN, "id", "--name", name,
                          "--seed-file", seed(name)],
                         capture_output=True, text=True)
    return out.stdout.strip()
ids = {n: node_id(n) for n in ports}
check("ids are ipin1 57 chars",
      all(v.startswith("ipin1") and len(v) == 57 for v in ids.values()))

# sensor data + grants: ai=2 (default), owner=3, guest=1
data = os.path.join(tmp, "sensor.tsv")
with open(data, "w") as f:
    f.write("2\ttemperature\t%s\n" % SECRET)
    f.write("3\tcalibration\tlevel3-only-value\n")
grants = os.path.join(tmp, "grants.txt")
with open(grants, "w") as f:
    f.write("%s 3\n%s 1\n" % (ids["owner"], ids["guest"]))

def start(name, adjacent, peers, extra=None, env=None):
    log = open(os.path.join(tmp, name + ".log"), "a+")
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
                                   stderr=subprocess.STDOUT,
                                   env=dict(os.environ, **(env or {})))
def read_log(name):
    logs[name].flush()
    with open(os.path.join(tmp, name + ".log")) as f: return f.read()

start("sensor", "relay", ["relay"],
      ["--links", "ble,ir", "--caps", "sensor,ble,ir",
       "--data-file", data, "--grants-file", grants])
start("relay", "ai,owner,guest,sensor",
      ["sensor", "ai", "owner", "guest"],
      ["--links", "wifi,ble,ir", "--caps", "relay,wifi,ble,ir"])
time.sleep(2.5)

def fetch(name, op, title, tamper=False):
    cmd = [BIN, "fetch", "--name", name, "--seed-file", seed(name),
           "--port", str(ports[name]),
           "--announce-port", str(announce_port),
           "--adjacent", "relay",
           "--peer", "127.0.0.1:%d" % ports["relay"],
           "--via", "127.0.0.1:%d" % ports["relay"],
           "--target-id", ids["sensor"], "--op", op,
           "--title", title, "--timeout", "6"]
    if tamper: cmd.append("--tamper")
    r = subprocess.run(cmd, capture_output=True, text=True, timeout=30)
    return r.returncode, r.stdout + r.stderr

# 1. two-hop read at level 2 (default)
rc, out = fetch("ai", "get", "temperature")
check("level2 two-hop get ok", rc == 0 and SECRET in out, out.strip()[-120:])
# 2. level 1 presence only: discovered relay, read denied
rc, out = fetch("guest", "get", "temperature")
check("level1 read denied", rc == 3 and "presence only" in out,
      out.strip()[-120:])
check("level1 still discovers neighbour (presence)",
      "discovered name=relay" in out)
# 3. level 2 cannot read level-3 entry, cannot delete
rc, out = fetch("ai", "get", "calibration")
check("level2 cannot read level3 entry", rc == 3, out.strip()[-120:])
rc, out = fetch("ai", "delete", "temperature")
check("level2 delete denied", rc == 3 and "modify needs level 3" in out)
# 4. tampered ciphertext rejected at destination
rc, out = fetch("ai", "get", "temperature", tamper=True)
check("tampered relay frame gets no data", rc == 1 and SECRET not in out)
# 5. level 3 reads level-3 entry and deletes
rc, out = fetch("owner", "get", "calibration")
check("level3 reads level3 entry",
      rc == 0 and "level3-only-value" in out, out.strip()[-120:])
# level-3 delete default OFF even for level-3 grant
rc, out = fetch("owner", "delete", "calibration")
check("level3 delete default off denied", rc == 3
      and "switch off" in out, out.strip()[-120:])
# owner enables the exact item on the node, then delete works
procs["sensor"].terminate(); procs["sensor"].wait(timeout=5)
start("sensor", "relay", ["relay"],
      ["--links", "ble,ir", "--caps", "sensor,ble,ir",
       "--data-file", data, "--grants-file", grants],
      env={"IPIN_CAP_L3_ENABLED": "data.delete"})
time.sleep(2.5)
rc, out = fetch("owner", "delete", "calibration")
check("level3 delete ok after owner enable", rc == 0
      and "deleted calibration" in out, out.strip()[-120:])
rc, out = fetch("owner", "get", "calibration")
check("deleted entry gone", rc == 4 and "notfound" in out)

time.sleep(1.5)
relay_log, sensor_log = read_log("relay"), read_log("sensor")
check("relay discovered sensor (ble,ir)",
      "discovered name=sensor" in relay_log and "links=ble,ir" in relay_log)
check("sensor discovered only relay",
      "discovered name=relay" in sensor_log
      and "discovered name=ai" not in sensor_log)
check("announce carries no data (relay log has no secret)",
      SECRET not in relay_log and "level3-only-value" not in relay_log)
check("relay forwarded hops", relay_log.count("relayed src=") >= 6,
      "relayed=%d" % relay_log.count("relayed src="))
check("sensor rejected tampered frame",
      "reject inner frame" in sensor_log)
stats = open(os.path.join(tmp, "relay.stats")).read()
kv = dict(l.split("=", 1) for l in stats.strip().splitlines())
check("relay metering count/bytes",
      int(kv["relay_count"]) >= 6 and int(kv["relay_bytes"]) > 0, stats)
check("announce sent metered", int(kv["announce_sent"]) > 0)
with open(data) as f: remaining = f.read()
check("data file after delete keeps temperature only",
      SECRET in remaining and "calibration" not in remaining)

for p in procs.values(): p.terminate()
for p in procs.values():
    try: p.wait(timeout=5)
    except Exception: p.kill()
print("tmp:", tmp)
print("FAILURES=%d" % len(fails), fails)
sys.exit(1 if fails else 0)
