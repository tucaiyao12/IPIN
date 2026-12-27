#!/usr/bin/env python3
"""Cross-device install test: scan (LAN shout/adb stub/ssh parse),
remote-install via stub adb against a local HQ. Layered approval:
the freshly installed node starts pending (verify fails), the HQ
owner approves its join, then re-install verifies three things
(real report / real store / real search). ESP32 unverified.
PARTIAL. Real tablet/server runs are in shell evidence logs."""
import importlib.util, os, shutil, socket, subprocess, sys
import tempfile, threading, time
os.environ["IPIN_COLLECT_URL"] = "off"  # tests never upload
here = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "ipin_tool", os.path.join(here, "ipin_tool.py"))
T = importlib.util.module_from_spec(spec); spec.loader.exec_module(T)
fails = []
def check(name, cond, extra=""):
    print(("OK  " if cond else "FAIL"), name, extra)
    if not cond: fails.append(name)

# ssh target parsing (key auth only, no password path)
check("ssh parse host", T.parse_ssh_target("ssh:root@1.2.3.4") ==
      ("root@1.2.3.4", None))
check("ssh parse port", T.parse_ssh_target("ssh:root@1.2.3.4:2222") ==
      ("root@1.2.3.4", 2222))

# ESP32: no board -> unverified, never installed
r = T.do_remote_install("esp32")
check("esp32 unverified", r["installed"] is False
      and "unverified" in r["esp32"] and "mini-riscv32" in r["payload"])

# LAN shout: signed type-23 announce heard by scan_lan, sig verified
tmp = tempfile.mkdtemp(prefix="ipin-remote-test-")
try:
    seed = os.path.join(tmp, "shout.seed")
    ident = T.G.Identity(seed)
    import struct
    payload = b"shout-test-node\nwifi,ble\nwifi\n4810"
    head = b"IPIN" + bytes([1, 23]) + ident.id.encode() \
        + struct.pack(">I", len(payload))
    frame = head + payload
    frame += ident.sign(frame)
    check("announce parse+sig", T.parse_announce(frame)["sig_ok"] is True)
    heard = {}
    th = threading.Thread(
        target=lambda: heard.update(T.scan_lan(4.0)), daemon=True)
    th.start(); time.sleep(0.5)
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    udp_blocked = False
    try:
        for _ in range(3):
            s.sendto(frame, ("127.0.0.1", T.ANNOUNCE_PORT))
            time.sleep(0.3)
    except PermissionError:
        udp_blocked = True  # this VM sandbox refuses UDP send;
        # real shout listen is measured on the Windows computer
    th.join(6)
    if udp_blocked:
        print("SKIP lan shout heard (sandbox UDP send blocked; "
              "parse+sig verified, listen path ran)")
    else:
        check("lan shout heard", any(
            h.get("name") == "shout-test-node" and h.get("sig_ok")
            for h in heard.get("heard", [])),
            str(heard.get("heard"))[:200])

    # stub adb: arm64 tablet shape, shell/push mapped to local fs
    stub = os.path.join(tmp, "adb")
    with open(stub, "w") as f:
        f.write("#!/bin/sh\n"
                "if [ \"$1\" = devices ]; then echo 'List of devices';"
                " echo 'stub1 device product:X model:StubPad'; exit 0; fi\n"
                "if [ \"$1\" = mdns ]; then echo 'adb-stub _adb._tcp"
                " 192.168.1.9:5555'; exit 0; fi\n"
                "shift 2\n"
                "if [ \"$1\" = push ]; then cp \"$2\" \"$3\"; exit 0; fi\n"
                "if [ \"$1\" = shell ]; then case \"$2\" in *getprop*)"
                " printf 'StubPad\\narm64-v8a\\n31\\naarch64\\n';;"
                " *) exec sh -c \"$2\";; esac; fi\n")
    os.chmod(stub, 0o755)
    os.environ["ADB"] = stub
    scan = T.do_scan(0, [], use_lan=False)
    t = scan["targets"][0] if scan["targets"] else {}
    check("adb scan finds tablet+payload",
          t.get("target") == "adb:stub1"
          and t.get("payload_key") == "android-arm64"
          and scan["installable"] == ["adb:stub1"], str(t)[:200])
    check("adb mdns listed", bool(scan["adb"]["mdns_discovered"]))

    # local HQ, then remote-install (linux build stands in for the
    # arm64 payload bytes; push/script/verify path is the real one)
    native = os.path.join(here, "..", "linux", "ipin")
    hq_home = os.path.join(tmp, "hq"); os.makedirs(hq_home)
    env = dict(os.environ, IPIN_HOME=hq_home)
    subprocess.run([native, "init", "remote-test-hq"], env=env,
                   capture_output=True)
    sk = socket.socket(); sk.bind(("127.0.0.1", 0))
    port = sk.getsockname()[1]; sk.close()
    hq = subprocess.Popen([native, "hq", str(port), "--role", "mid"],
                          env=env,
                          stdout=subprocess.PIPE,
                          stderr=subprocess.STDOUT, text=True)
    try:
        time.sleep(1)
        real_bytes = open(native, "rb").read()
        T._payload_bytes = lambda key: (real_bytes, "test-linux-build")
        T.payload_manifest = lambda: {}
        rdir = os.path.join(tmp, "remote")
        out = T.do_remote_install("adb:stub1", "stub-pad",
                                  f"127.0.0.1:{port}", rdir)
        v = out["verify_three"]
        # unapproved stranger: pending, verify must NOT pass yet
        check("remote pending before approval",
              not v["all_three"] and v["hits"] == 0
              and "pending join approval" in
              "\n".join(out["target_output_tail"]),
              str(v) + str(out["target_output_tail"]))
        check("remote identity ipin1",
              out["identity"].startswith("ipin1"), out["identity"])
        # owner approves the join (node requests, HQ identity decides)
        addr = f"127.0.0.1:{port}"
        rj = subprocess.run([native, "join", addr, "node", "mid",
                             "--id", "join-remote-test-1"],
                            env=dict(os.environ,
                                     IPIN_HOME=os.path.join(rdir, "home")),
                            capture_output=True, text=True, timeout=30)
        check("join request pending", rj.returncode == 3
              and "pending" in rj.stdout, rj.stdout + rj.stderr)
        ra = subprocess.run([native, "approve", addr,
                             "join-remote-test-1", out["identity"],
                             "node", "mid", "approve", "--yes"],
                            env=env, capture_output=True, text=True,
                            timeout=30)
        check("owner approve join", ra.returncode == 0
              and "ok join" in ra.stdout, ra.stdout + ra.stderr)
        # second install keeps identity, new marker now verifies
        out2 = T.do_remote_install("adb:stub1", "stub-pad",
                                   f"127.0.0.1:{port}", rdir)
        v = out2["verify_three"]
        check("remote report real", v["report_real"], str(v))
        check("remote store real", v["store_real"]
              and v["hq_total_after_report"] >= 1, str(v))
        check("remote search real", v["search_real"] and v["hits"] == 1)
        check("reinstall keeps identity + verifies",
              out2["identity"] == "existing (kept)"
              and out2["verify_three"]["all_three"])
    finally:
        hq.terminate()
    # bilingual menu item 12 present both languages
    items = {i[0]: i for i in T.ITEMS}
    check("menu 12 bilingual", "跨设备安装" in items["12"][1]
          and "Cross-device" in items["12"][2])
finally:
    shutil.rmtree(tmp, ignore_errors=True)
print("FAILURES", len(fails), fails)
sys.exit(1 if fails else 0)
