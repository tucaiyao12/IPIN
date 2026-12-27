#!/usr/bin/env python3
"""Isolated E2E: HQ private-store encryption at rest + persistent
anti-replay guard (2026-12-26, PARTIAL).

Builds the Linux shell from source into a temp dir, runs an HQ on
loopback with temp IPIN_HOMEs only. Never touches production.
Covers: legacy plaintext baseline -> store-migrate (backup, sealed
0600, no plaintext marker / no seed bytes on disk) -> HQ restart
recovery + new writes stay sealed -> wrong-seed and tampered
store.enc refuse to start, file untouched -> store-rollback
rehearsal -> migrate again -> captured AEAD relay frame replayed
to a fresh enc-listen process is rejected -> corrupt replay
state fails closed.
"""
import hashlib, os, shutil, socket, stat, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = []
total = 0

def check(name, cond, extra=""):
    global total
    total += 1
    print(("ok  " if cond else "FAIL"), name, extra)
    if not cond:
        fails.append(name)

def run(bin_, args, home, env_extra=None, timeout=20):
    env = dict(os.environ, IPIN_HOME=home)
    if env_extra:
        env.update(env_extra)
    return subprocess.run([bin_] + args, capture_output=True, text=True,
                          env=env, timeout=timeout)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

class HQ:
    def __init__(self, bin_, home, port, approved):
        env = dict(os.environ, IPIN_HOME=home,
                   IPIN_JOIN_APPROVED_IDS=",".join(approved))
        self.p = subprocess.Popen([bin_, "hq", str(port)], env=env,
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True)
        self.port = port
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), 0.3).close()
                return
            except OSError:
                if self.p.poll() is not None:
                    break
                time.sleep(0.1)
        raise RuntimeError("HQ did not start rc=%s" % self.p.poll())
    def stop(self):
        self.p.terminate()
        try:
            out, _ = self.p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill(); out, _ = self.p.communicate()
        return out

def main():
    tmp = tempfile.mkdtemp(prefix="ipin-fixA-")
    bin_ = os.path.join(tmp, "ipin")
    core = ["ipin_core", "ipin_proto", "ipin_keys", "ipin_store",
            "ipin_index", "ipin_cap", "ipin_join", "fe", "ge", "sc",
            "sha512", "verify", "sign", "keypair", "add_scalar",
            "key_exchange"]
    srcs = [os.path.join(ROOT, "shell/linux/ipin.c")] + \
           [os.path.join(ROOT, "core/%s.c" % c) for c in core] + \
           [os.path.join(ROOT, "shell/common/ipin_classify.c"),
            os.path.join(ROOT, "shell/common/ipin_backup.c")]
    r = subprocess.run(["gcc", "-O2", "-w", "-pthread", "-o", bin_] + srcs,
                       capture_output=True, text=True)
    check("build linux shell", r.returncode == 0, r.stderr[-300:])
    if r.returncode:
        return 1

    homes = {}
    ids = {}
    for name in ("hq", "node", "sender", "recipient", "stranger"):
        homes[name] = os.path.join(tmp, name)
        out = run(bin_, ["init", name], homes[name]).stdout
        ids[name] = [l.split()[1] for l in out.splitlines()
                     if l.startswith("id:")][0]
    approved = [ids["node"], ids["sender"], ids["recipient"]]
    port = free_port()
    addr = "127.0.0.1:%d" % port
    marker = "PRIVATE-MARKER-fixA-20261226"
    marker2 = "PRIVATE-MARKER2-fixA-20261226"
    data = os.path.join(tmp, "data"); os.makedirs(data)
    with open(os.path.join(data, "note.txt"), "w") as f:
        f.write(marker + " diary\n")

    # 1. legacy plaintext baseline
    hq = HQ(bin_, homes["hq"], port, approved)
    r = run(bin_, ["node", addr, data, "--once"], homes["node"])
    check("legacy node report", "ok reported" in r.stdout, r.stdout)
    r = run(bin_, ["search", addr, marker], homes["node"])
    check("legacy search hits", "hits=1" in r.stdout, r.stdout)
    log = hq.stop()
    check("legacy HQ warns plaintext", "legacy plaintext" in log)
    txt = os.path.join(homes["hq"], "store.txt")
    enc = os.path.join(homes["hq"], "store.enc")
    check("baseline store.txt has marker (plaintext)",
          marker.encode() in open(txt, "rb").read())

    # 2. migrate
    r = run(bin_, ["store-migrate"], homes["hq"])
    check("store-migrate rc0", r.returncode == 0, r.stdout)
    baks = [f for f in os.listdir(homes["hq"])
            if f.startswith("store.txt.bak-")]
    check("migration backup kept", len(baks) == 1, str(baks))
    check("store.txt removed after migrate", not os.path.exists(txt))
    raw = open(enc, "rb").read()
    seed = open(os.path.join(homes["hq"], "seed"), "rb").read()
    check("store.enc magic", raw[:16] == b"IPIN-STORE-ENC-1")
    check("store.enc has no plaintext marker", marker.encode() not in raw)
    check("store.enc has no seed bytes", seed not in raw)
    check("store.enc mode 0600",
          stat.S_IMODE(os.stat(enc).st_mode) == 0o600,
          oct(stat.S_IMODE(os.stat(enc).st_mode)))
    r = run(bin_, ["store-status"], homes["hq"])
    check("store-status readable encrypted",
          r.returncode == 0 and "encrypted_mode=1" in r.stdout, r.stdout)
    r = run(bin_, ["store-migrate"], homes["hq"])
    check("re-migrate is no-op rc0", r.returncode == 0
          and "already encrypted" in r.stdout, r.stdout)

    # 3. HQ restart recovery + new writes stay sealed
    with open(os.path.join(data, "note2.txt"), "w") as f:
        f.write(marker2 + " second\n")
    hq = HQ(bin_, homes["hq"], port, approved)
    r = run(bin_, ["search", addr, marker], homes["node"])
    check("encrypted restart: search old marker hits",
          "hits=1" in r.stdout, r.stdout)
    r = run(bin_, ["node", addr, data, "--once"], homes["node"])
    check("encrypted HQ node report", "ok reported" in r.stdout, r.stdout)
    log = hq.stop()
    check("HQ log says encrypted store loaded",
          "encrypted store.enc loaded" in log)
    raw = open(enc, "rb").read()
    check("after writes: no marker1/marker2 plaintext on disk",
          marker.encode() not in raw and marker2.encode() not in raw)
    check("after writes: no store.txt recreated", not os.path.exists(txt))

    # 4. wrong seed refuses, file untouched
    wrong = os.path.join(tmp, "wronghq")
    shutil.copytree(homes["hq"], wrong)
    shutil.copy(os.path.join(homes["stranger"], "seed"),
                os.path.join(wrong, "seed"))
    shutil.copy(os.path.join(homes["stranger"], "name"),
                os.path.join(wrong, "name"))
    before = hashlib.sha256(open(os.path.join(wrong, "store.enc"),
                                 "rb").read()).hexdigest()
    r = run(bin_, ["store-status"], wrong)
    check("wrong seed store-status rc2", r.returncode == 2, r.stdout)
    r = run(bin_, ["hq", str(free_port())], wrong,
            {"IPIN_JOIN_APPROVED_IDS": ""}, timeout=10)
    check("wrong seed HQ refuses to start rc2", r.returncode == 2,
          r.stdout)
    after = hashlib.sha256(open(os.path.join(wrong, "store.enc"),
                                "rb").read()).hexdigest()
    check("wrong seed: store.enc untouched", before == after)

    # 5. tampered store.enc refuses
    tamp = os.path.join(tmp, "tamphq")
    shutil.copytree(homes["hq"], tamp)
    p = os.path.join(tamp, "store.enc")
    b = bytearray(open(p, "rb").read()); b[-20] ^= 1
    open(p, "wb").write(b)
    r = run(bin_, ["store-status"], tamp)
    check("tampered store.enc rc2", r.returncode == 2, r.stdout)

    # 6. rollback rehearsal, then migrate again
    r = run(bin_, ["store-rollback"], homes["hq"])
    check("store-rollback rc0", r.returncode == 0, r.stdout)
    check("rollback restores plaintext store.txt with markers",
          marker.encode() in open(txt, "rb").read()
          and marker2.encode() in open(txt, "rb").read())
    check("rollback removes store.enc, keeps sealed backup",
          not os.path.exists(enc) and any(
              f.startswith("store.enc.bak-")
              for f in os.listdir(homes["hq"])))
    hq = HQ(bin_, homes["hq"], port, approved)
    r = run(bin_, ["search", addr, marker2], homes["node"])
    check("after rollback HQ search hits", "hits=1" in r.stdout, r.stdout)
    hq.stop()
    r = run(bin_, ["store-migrate"], homes["hq"])
    check("migrate again after rollback rc0", r.returncode == 0, r.stdout)
    check("re-migrated store.enc has no marker",
          marker.encode() not in open(enc, "rb").read())

    # 7. AEAD replay across enc-listen process restarts.
    # Capture one signed RELAY frame from enc-send via a listener,
    # then deliver the identical bytes to the HQ twice.
    hq = HQ(bin_, homes["hq"], port, approved)
    cap_port = free_port()
    ls = socket.socket(); ls.setsockopt(socket.SOL_SOCKET,
                                        socket.SO_REUSEADDR, 1)
    ls.bind(("127.0.0.1", cap_port)); ls.listen(1); ls.settimeout(10)
    proc = subprocess.Popen(
        [bin_, "enc-send", "127.0.0.1:%d" % cap_port, ids["recipient"],
         "replay-probe-fixA"],
        env=dict(os.environ, IPIN_HOME=homes["sender"]),
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    conn, _ = ls.accept(); conn.settimeout(5)
    captured = b""
    try:
        while True:
            chunk = conn.recv(65536)
            if not chunk:
                break
            captured += chunk
            if len(captured) > 67:
                plen = int.from_bytes(captured[63:67], "big")
                if len(captured) >= 67 + plen + 64:
                    captured = captured[:67 + plen + 64]
                    break
    except socket.timeout:
        pass
    conn.close(); ls.close(); proc.kill(); proc.wait()
    check("captured signed relay frame", len(captured) > 200,
          "bytes=%d" % len(captured))

    def deliver(frame):
        s = socket.create_connection(("127.0.0.1", port), 5)
        s.sendall(frame); time.sleep(0.4); s.close()

    deliver(captured)  # recipient offline: HQ queues it
    r = run(bin_, ["enc-listen", addr, "8"], homes["recipient"],
            timeout=15)
    check("first delivery decrypts rc0",
          r.returncode == 0 and "replay-probe-fixA" in r.stdout, r.stdout)
    state = os.path.join(homes["recipient"], "replay-enc.state")
    check("replay state persisted 0600",
          os.path.exists(state)
          and stat.S_IMODE(os.stat(state).st_mode) == 0o600)
    time.sleep(1)  # let HQ reap the first enc-listen connection
    deliver(captured)  # identical bytes replayed after restart
    r = run(bin_, ["enc-listen", addr, "8"], homes["recipient"],
            timeout=15)
    check("replay after restart rejected rc2",
          r.returncode == 2 and "ENC REJECT" in r.stdout, r.stdout)
    # corrupt replay state fails closed
    with open(state, "r+b") as f:
        f.write(b"X")
    r = run(bin_, ["enc-listen", addr, "3"], homes["recipient"],
            timeout=10)
    check("corrupt replay state fails closed rc2",
          r.returncode == 2 and "fail closed" in (r.stdout + r.stderr),
          r.stdout + r.stderr)
    print("HQ log tail:", hq.stop()[-1500:])

    print("RESULT: %d/%d ok, failures=%s"
          % (total - len(fails), total, fails))
    print("tmp kept for inspection:", tmp)
    return 1 if fails else 0

if __name__ == "__main__":
    sys.exit(main())
