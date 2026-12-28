#!/usr/bin/env python3
"""IPIN deploy tool (zero third-party deps, stdlib only). PARTIAL / experimental.

Scope (2026-12-26, division C + silent supplement):
  probe    three-layer depth probe (firmware/system/app) + capability JSON
  sandbox  isolated identity init + report-to-local-HQ test + behaviour log,
           then promote (move to formal dir) or discard (delete clean)
  store    sealed local store: seed-derived keystream XOR + HMAC, file 0600
           (homebrew composition, NOT an audited AEAD -- experimental)
  guard    two workers mutually respawn each other (ordinary kill recovery).
           Owner-stoppable; NOT protection against owner/root/OS uninstall.
  uninstall owner-verified specialised uninstall only (seed-derived code).
           No generic uninstall path is provided by IPIN (see README).
  outbox   multi-signal relay queue: internet>cellular>wifi-direct>ble>lora
           (simulated links), store offline, flush on recovery, FIFO.
  silent   background, no window/popup, local log only; `status` keeps the
           owner able to see running/layer/permissions/last heartbeat.
           Silent for daily use, never hidden from the owner.
           `--adaptive` uses ipin_heartbeat.py: charging/active beats
           densely (15-30 s), locked/idle sparsely (120-300 s), with
           hysteresis; device state is read from <home>/device-state.json
           (platform shell must write it; no real-device wiring yet).
  heartbeat estimate|plan   adaptive-interval table / one-shot state plan.

Honesty rules baked in: closed devices are never claimed as firmware level;
simulated links / provisional ids are labelled; untested platforms stay
PARTIAL. Android/iOS/BLE are design-only here (see BLE-iOS.md, README.md).
"""
import argparse, hashlib, hmac, json, os, platform, shutil, signal, socket
import struct, subprocess, sys, threading, time

VERSION = "deploy-0.1-partial"
SIGNAL_CHAIN = ["internet", "cellular", "wifi-direct", "ble", "lora"]
# Simulated nominal rates (bytes/s) for queue estimates ONLY, not measured.
SIM_RATE = {"internet": 1_000_000, "cellular": 100_000,
            "wifi-direct": 500_000, "ble": 5_000, "lora": 200}

def now(): return int(time.time())
def jdump(obj): print(json.dumps(obj, ensure_ascii=False, indent=2))

# --- anti-popup / anti-explosion spawn rules (2026-12-28) ---
# Root cause of the terminal-popup storm: workers died, respawned each
# other with no limit/backoff, and every respawn on Windows opened a
# visible console (python.exe, no CREATE_NO_WINDOW). Rules now:
# hidden interpreter + CREATE_NO_WINDOW, single instance, respawn
# ledger capped at 5 per 600 s with 1/2/4/8/16 s backoff, then fuse
# (stop respawning, log it) until the owner explicitly restarts.
RESPAWN_MAX = 5
RESPAWN_WINDOW_S = 600
def _hidden_exe():
    """pythonw.exe on Windows (no console at all), else sys.executable."""
    exe = sys.executable or "python3"
    if os.name == "nt":
        cand = os.path.join(os.path.dirname(os.path.abspath(exe)),
                            "pythonw.exe")
        if os.path.isfile(cand): return cand
    return exe
def _spawn_kw():
    if os.name == "nt":
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW
        return {"creationflags": 0x00000008 | 0x00000200 | 0x08000000}
    return {"start_new_session": True}
def _respawn_ledger(gd, peer):
    """Timestamps of recent respawns of peer, pruned to the window."""
    p = os.path.join(gd, f"respawn-{peer}.json")
    try:
        ts = [float(t) for t in json.load(open(p))]
    except (OSError, ValueError, TypeError):
        ts = []
    cutoff = time.time() - RESPAWN_WINDOW_S
    return [t for t in ts if t >= cutoff]
def _respawn_record(gd, peer):
    ts = _respawn_ledger(gd, peer); ts.append(time.time())
    try:
        write_private(os.path.join(gd, f"respawn-{peer}.json"),
                      json.dumps(ts).encode())
    except OSError:
        pass
    return ts
def ensure_dir(p, mode=0o700):
    """Private dir: pre-existing loose dir owned by us is tightened;
    symlink / non-dir / foreign-owned is refused (fail closed)."""
    if os.path.islink(p):
        raise OSError(f"refuse: private dir is a symlink: {p}")
    os.makedirs(p, mode=mode, exist_ok=True)
    st = os.lstat(p)
    import stat as _stat
    if not _stat.S_ISDIR(st.st_mode):
        raise OSError(f"refuse: not a directory: {p}")
    if hasattr(os, "getuid") and st.st_uid != os.getuid():
        raise OSError(f"refuse: dir owned by uid {st.st_uid}, not us: {p}")
    if os.name != "nt":
        os.chmod(p, mode)
        if os.lstat(p).st_mode & 0o077:
            raise OSError(f"refuse: could not tighten dir perms: {p}")
    return p
def _fsync_dir(d):
    if os.name == "nt": return
    fd = os.open(d, os.O_RDONLY)
    try: os.fsync(fd)
    finally: os.close(fd)
def write_private(path, data: bytes):
    """Atomic private write: random-name O_EXCL|O_NOFOLLOW tmp in the
    same dir (pre-planted symlink at <path>.tmp cannot redirect),
    fsync file, rename, fsync parent dir. 0600."""
    d = ensure_dir(os.path.dirname(os.path.abspath(path)))
    import secrets
    for _ in range(16):
        tmp = os.path.join(
            d, ".%s.tmp-%s" % (os.path.basename(path),
                               secrets.token_hex(8)))
        try:
            fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                         | getattr(os, "O_NOFOLLOW", 0)
                         | getattr(os, "O_BINARY", 0), 0o600)
            break
        except FileExistsError:
            continue
    else:
        raise OSError("write_private: tmp name collision")
    try:
        view = memoryview(data)
        while view:
            view = view[os.write(fd, view):]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try: os.remove(tmp)
        except OSError: pass
        raise
    os.close(fd)
    try:
        os.replace(tmp, path)
    except BaseException:
        try: os.remove(tmp)
        except OSError: pass
        raise
    if os.name != "nt":
        os.chmod(path, 0o600)
    _fsync_dir(d)
SEED_DPAPI_MAGIC = b"IPINSEED-DPAPI1\x00"
def _dpapi(data, protect):
    """Windows DPAPI (current-user scope) via crypt32. The blob can
    only be unprotected by the same Windows user on this machine;
    copying the file elsewhere yields ciphertext, not the seed."""
    import ctypes
    from ctypes import wintypes
    class BLOB(ctypes.Structure):
        _fields_ = [("cbData", wintypes.DWORD),
                    ("pbData", ctypes.POINTER(ctypes.c_byte))]
    buf = ctypes.create_string_buffer(data, len(data))
    inp = BLOB(len(data), ctypes.cast(buf, ctypes.POINTER(ctypes.c_byte)))
    out = BLOB()
    fn = (ctypes.windll.crypt32.CryptProtectData if protect
          else ctypes.windll.crypt32.CryptUnprotectData)
    # Explicit signatures: without argtypes ctypes may truncate
    # pointers on 64-bit. Entropy is None BY DESIGN and must be
    # stated honestly: any process running as the same Windows
    # user can unprotect; DPAPI stops file-copy/other-user reads,
    # it is NOT a password. (Windows adaptation deferred beyond
    # this declaration fix, owner decision 2026-12-27.)
    fn.argtypes = [ctypes.POINTER(BLOB), wintypes.LPWSTR,
                   ctypes.POINTER(BLOB), ctypes.c_void_p,
                   ctypes.c_void_p, wintypes.DWORD,
                   ctypes.POINTER(BLOB)]
    fn.restype = wintypes.BOOL
    ctypes.windll.kernel32.LocalFree.argtypes = [ctypes.c_void_p]
    ctypes.windll.kernel32.LocalFree.restype = ctypes.c_void_p
    # CRYPTPROTECT_UI_FORBIDDEN=0x1: never pop UI from a daemon
    if not fn(ctypes.byref(inp), None, None, None, None, 0x1,
              ctypes.byref(out)):
        raise OSError("DPAPI %s failed" %
                      ("protect" if protect else "unprotect"))
    try:
        return ctypes.string_at(out.pbData, out.cbData)
    finally:
        ctypes.windll.kernel32.LocalFree(out.pbData)
SEED_FILE_MAX = 8192
def seed_custody(home, seed_file=None):
    """How the seed is kept: 'dpapi' | 'dpapi-invalid' |
    'dpapi-foreign' | 'plaintext' | 'missing' | 'unknown'.
    Magic alone is NOT proof: size must be plausible and, on
    Windows, the blob must actually unprotect to 32 bytes."""
    p = seed_file or os.path.join(home, "seed")
    try:
        if os.path.islink(p): return "unknown"
        size = os.path.getsize(p)
        with open(p, "rb") as f: head = f.read(len(SEED_DPAPI_MAGIC))
    except OSError:
        return "missing"
    if head == SEED_DPAPI_MAGIC:
        if not (len(SEED_DPAPI_MAGIC) < size <= SEED_FILE_MAX):
            return "dpapi-invalid"
        if os.name != "nt": return "dpapi-foreign"
        try:
            with open(p, "rb") as f: raw = f.read(SEED_FILE_MAX + 1)
            seed = _dpapi(raw[len(SEED_DPAPI_MAGIC):], protect=False)
        except Exception:
            return "dpapi-invalid"
        return "dpapi" if len(seed) == 32 else "dpapi-invalid"
    return "plaintext" if size == 32 else "unknown"
def host_trust(home):
    """Spec 23.3 declaration, self-reported/unverified: T2 only on
    verified DPAPI custody, T1 private-dir plaintext, else T0."""
    c = seed_custody(home)
    if c == "dpapi": return "T2"
    if c == "plaintext" and os.name != "nt":
        try:
            st = os.lstat(home)
            if not (st.st_mode & 0o077): return "T1"
        except OSError: pass
    return "T0"
def read_seed(home, seed_file=None):
    p = seed_file or os.path.join(home, "seed")
    fd = os.open(p, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0))
    try:
        import stat as _stat
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode):
            raise ValueError(f"seed is not a regular file: {p}")
        if hasattr(os, "getuid") and st.st_uid != os.getuid():
            raise ValueError(f"seed owned by another uid: {p}")
        if st.st_size > SEED_FILE_MAX:
            raise ValueError(f"seed file too large ({st.st_size}B): {p}")
        raw = b""
        while len(raw) <= SEED_FILE_MAX:
            chunk = os.read(fd, SEED_FILE_MAX + 1 - len(raw))
            if not chunk: break
            raw += chunk
    finally:
        os.close(fd)
    if len(raw) > SEED_FILE_MAX:
        raise ValueError(f"seed file too large: {p}")
    if raw.startswith(SEED_DPAPI_MAGIC):
        if os.name != "nt":
            raise ValueError("seed is DPAPI-protected (Windows user "
                             "key); restore from seed backup here")
        seed = _dpapi(raw[len(SEED_DPAPI_MAGIC):], protect=False)
    else:
        seed = raw
    if len(seed) != 32: raise ValueError(f"seed must be 32 bytes, got {len(seed)}: {p}")
    return seed
def protect_seed_file(home):
    """Migrate a plaintext seed file to DPAPI in place (Windows).
    DEFERRED (owner decision 2026-12-27): Windows adaptation is
    paused; this stays unreachable from the CLI and is never run
    automatically on a live seed. Shipped ipin.exe predates DPAPI
    seed write and must be treated as T0 plaintext until rebuilt
    and verified on Windows."""
    if os.name != "nt": raise OSError("DPAPI is Windows-only")
    p = os.path.join(home, "seed")
    if seed_custody(home) == "dpapi": return {"already": True}
    seed = read_seed(home)
    blob = SEED_DPAPI_MAGIC + _dpapi(seed, protect=True)
    write_private(p + ".tmp", blob)
    if read_seed(home, p + ".tmp") != seed:
        os.remove(p + ".tmp")
        raise OSError("DPAPI roundtrip mismatch; seed untouched")
    os.replace(p + ".tmp", p)
    return {"protected": True, "bytes": len(blob)}
def write_seed(home, seed):
    """Write seed with platform custody: Windows DPAPI blob,
    elsewhere 0600 plaintext (T1). Same magic/format as the
    native shell seed_file_write. PARTIAL: no auto-migration of
    live seeds until every reader is upgraded together."""
    if len(seed) != 32: raise ValueError("seed must be 32 bytes")
    p = os.path.join(home, "seed")
    if os.name == "nt":
        write_private(p, SEED_DPAPI_MAGIC + _dpapi(seed, protect=True))
    else:
        write_private(p, seed)
    if read_seed(home) != seed:
        raise OSError("seed write roundtrip mismatch")
    return {"custody": seed_custody(home)}
def fingerprint(seed):  # provisional only; real wire id = Ed25519 pubkey via C core
    return "fp-" + hashlib.sha256(b"ipin-deploy-fp\0" + seed).hexdigest()[:32]
def owner_code(seed):
    h = hmac.new(seed, b"ipin-uninstall-v1", hashlib.sha256).hexdigest()[:8].upper()
    return f"{h[:4]}-{h[4:]}"
def safe_delete_tree(path, marker):
    """Delete only a marked test/install tree; refuse broad paths."""
    if os.path.islink(path):
        raise SystemExit(f"refuse: delete target is a symlink: {path}")
    ap = os.path.realpath(path)
    forbidden = {"/", os.path.expanduser("~"), "/home", "/tmp", "/etc", "/usr"}
    if ap in forbidden or len(ap.split(os.sep)) < 3:
        raise SystemExit(f"refuse: path too broad: {ap}")
    if not os.path.isfile(os.path.join(ap, marker)) or \
            os.path.islink(os.path.join(ap, marker)):
        raise SystemExit(f"refuse: marker {marker} missing in {ap} (not an IPIN tree)")
    shutil.rmtree(ap)
    if os.path.exists(ap):
        raise SystemExit(f"delete failed, still present: {ap}")
    return ap
def pid_alive(pid):
    if not pid: return False
    if os.name == "nt":  # os.kill(pid,0) is not a probe on Windows
        try:
            import ctypes
            h = ctypes.windll.kernel32.OpenProcess(0x1000, False, int(pid))
            if not h: return False
            code = ctypes.c_ulong()
            ctypes.windll.kernel32.GetExitCodeProcess(h, ctypes.byref(code))
            ctypes.windll.kernel32.CloseHandle(h)
            return code.value == 259  # STILL_ACTIVE
        except Exception: return False
    try: os.kill(pid, 0)
    except PermissionError: return True
    except (OSError, ProcessLookupError): return False
    # A zombie child still answers kill(pid, 0) but is dead; without this
    # check the guard would never respawn a killed worker whose parent
    # has not reaped it yet.
    try:
        with open(f"/proc/{int(pid)}/stat") as f:
            if f.read().rsplit(")", 1)[-1].split()[0] == "Z": return False
    except (OSError, IndexError): pass
    return True

# ------------------------------------------------- device capability
# Presence-only identification (2026-12-26), mirrors the C shell
# `ipin caps`: sensors / battery / bluetooth / wifi / gps /
# microphone / camera existence. Sensitive data is never read by
# default: no GPS coordinates, no mic audio, no camera frames.
# Values: True present, False absent, None unknown (no
# permission-free probe on this platform). IPIN_DEVICE_CAPS env
# (dev2:... from a wrapper such as the Android APK) wins when set.
def _read_trim(path):
    try:
        with open(path) as f: return f.read().strip()
    except OSError: return None
def _linux_device():
    dev = {"battery": None, "battery_percent": None, "charging": None,
           "wifi": None, "wifi_on": None, "bluetooth": None,
           "bluetooth_on": None, "gps": None, "microphone": None,
           "camera": None, "sensors": None}
    try: ps = os.listdir("/sys/class/power_supply")
    except OSError: ps = None
    if ps is not None:
        dev["battery"] = False
        for name in ps:
            if _read_trim(f"/sys/class/power_supply/{name}/type") != "Battery":
                continue
            dev["battery"] = True
            cap = _read_trim(f"/sys/class/power_supply/{name}/capacity")
            if cap and cap.isdigit() and 0 <= int(cap) <= 100:
                dev["battery_percent"] = int(cap)
            st = _read_trim(f"/sys/class/power_supply/{name}/status")
            if st: dev["charging"] = st in ("Charging", "Full")
    try: nets = os.listdir("/sys/class/net")
    except OSError: nets = None
    if nets is not None:
        dev["wifi"] = False
        for name in nets:
            ue = _read_trim(f"/sys/class/net/{name}/uevent") or ""
            if os.path.isdir(f"/sys/class/net/{name}/wireless") \
                    or "DEVTYPE=wlan" in ue:
                dev["wifi"] = True
                op = _read_trim(f"/sys/class/net/{name}/operstate")
                if op: dev["wifi_on"] = (op == "up")
    try:
        dev["bluetooth"] = bool(os.listdir("/sys/class/bluetooth"))
    except OSError: pass
    try:
        for name in os.listdir("/sys/class/rfkill"):
            if _read_trim(f"/sys/class/rfkill/{name}/type") == "bluetooth":
                s = _read_trim(f"/sys/class/rfkill/{name}/state")
                if s is not None: dev["bluetooth_on"] = (s == "1")
    except OSError: pass
    try:
        dev["microphone"] = any(n.startswith("pcmC") and n.endswith("c")
                                for n in os.listdir("/dev/snd"))
    except OSError: pass
    try:
        dev["camera"] = any(n.startswith("video") for n in os.listdir("/dev"))
    except OSError: pass
    sens = []
    try:
        for name in os.listdir("/sys/bus/iio/devices"):
            nm = _read_trim(f"/sys/bus/iio/devices/{name}/name") or ""
            for key, code in (("accel", "acc"), ("gyro", "gyr"),
                              ("magn", "mag"), ("als", "lux"),
                              ("light", "lux"), ("prox", "prox"),
                              ("pressure", "press"), ("humidity", "hum"),
                              ("temp", "temp")):
                if key in nm and code not in sens: sens.append(code)
        dev["sensors"] = sens
    except OSError: pass
    return dev
def _windows_device():
    dev = {"battery": None, "battery_percent": None, "charging": None,
           "wifi": None, "wifi_on": None, "bluetooth": None,
           "bluetooth_on": None, "gps": None, "microphone": None,
           "camera": None, "sensors": None}
    try:
        import ctypes
        class SPS(ctypes.Structure):
            _fields_ = [("ACLineStatus", ctypes.c_ubyte),
                        ("BatteryFlag", ctypes.c_ubyte),
                        ("BatteryLifePercent", ctypes.c_ubyte),
                        ("SystemStatusFlag", ctypes.c_ubyte),
                        ("BatteryLifeTime", ctypes.c_ulong),
                        ("BatteryFullLifeTime", ctypes.c_ulong)]
        s = SPS()
        if ctypes.windll.kernel32.GetSystemPowerStatus(ctypes.byref(s)):
            if s.BatteryFlag == 128: dev["battery"] = False
            elif s.BatteryFlag != 255:
                dev["battery"] = True
                if s.BatteryLifePercent <= 100:
                    dev["battery_percent"] = int(s.BatteryLifePercent)
                if s.ACLineStatus != 255:
                    dev["charging"] = (s.ACLineStatus == 1)
    except Exception: pass
    return dev
def device_capability():
    """Static presence declaration for probe / deployment statement."""
    env = os.environ.get("IPIN_DEVICE_CAPS", "")
    if env:
        return {"source": "wrapper-env", "caps": env,
                "note": "declared by platform wrapper, presence only"}
    sysname = platform.system()
    if sysname == "Linux":
        dev = _linux_device()
        osname = "android" if os.path.exists("/system/build.prop") else "linux"
        if osname == "android":
            # SELinux hides sysfs from app/shell uids: no positive
            # evidence means unknown, never absent (Meizu 20 test).
            for k in ("battery", "bluetooth"):
                if dev.get(k) is False: dev[k] = None
            if dev.get("sensors") == []: dev["sensors"] = None
    elif sysname == "Windows":
        dev, osname = _windows_device(), "windows"
    elif sysname == "Darwin":
        dev, osname = _windows_device(), "macos"  # all unknown, honest
        dev = {k: None for k in dev}
    else:
        dev, osname = {}, sysname.lower()
    def tri(v): return "1" if v is True else "0" if v is False else "?"
    sens = dev.get("sensors")
    caps = ("dev2:os=%s,arch=%s,bat=%s,wifi=%s,bt=%s,gps=%s,mic=%s,"
            "cam=%s,sens=%s" % (
                osname, platform.machine(), tri(dev.get("battery")),
                tri(dev.get("wifi")), tri(dev.get("bluetooth")),
                tri(dev.get("gps")), tri(dev.get("microphone")),
                tri(dev.get("camera")),
                "+".join(sens) if sens else
                ("none" if sens == [] else "?")))
    return {"source": "probe", "caps": caps, **dev,
            "note": "presence only; sensitive data not read by default"}
def device_status():
    """Dynamic heartbeat status string st2:... (unknown fields omitted)."""
    sf = os.environ.get("IPIN_STATUS_FILE", "")
    if sf:
        v = _read_trim(sf)
        if v: return v if v.startswith("st2:") else "st2:" + v
    dev = device_capability()
    fields = []
    if dev.get("battery_percent") is not None:
        fields.append("bat=%d" % dev["battery_percent"])
    if dev.get("charging") is not None:
        fields.append("chg=%d" % (1 if dev["charging"] else 0))
    if dev.get("wifi_on") is not None:
        fields.append("wifi=%d" % (1 if dev["wifi_on"] else 0))
    if dev.get("bluetooth_on") is not None:
        fields.append("bt=%d" % (1 if dev["bluetooth_on"] else 0))
    return "st2:" + (",".join(fields) if fields else "unknown")

# ---------------------------------------------------------------- probe
def probe():
    sysname = platform.system()  # Linux / Darwin / Windows
    uid = os.getuid() if hasattr(os, "getuid") else None
    is_root = (uid == 0)
    home = os.path.expanduser("~")
    def writable(p): return os.path.isdir(p) and os.access(p, os.W_OK)
    def readable(p): return os.path.isdir(p) and os.access(p, os.R_OK)
    # firmware markers: only real embedded/flash evidence counts.
    fw_evidence = []
    for pat in ("/dev/mtd0", "/dev/mtdblock0"):
        if os.path.exists(pat): fw_evidence.append(pat)
    dt_model = ""
    try:
        with open("/proc/device-tree/model", "rb") as f:
            dt_model = f.read().decode("utf-8", "replace").strip("\0 \n")
    except (OSError, AttributeError): pass
    if dt_model: fw_evidence.append(f"device-tree model: {dt_model}")
    env_class = os.environ.get("IPIN_DEVICE_CLASS", "")
    if env_class: fw_evidence.append(f"IPIN_DEVICE_CLASS={env_class} (declared, unverified)")
    esp32_declared = env_class.lower() in ("esp32", "esp32-s3", "esp32-c3")
    # env declaration is unverified: it can never by itself raise
    # chosen_layer to firmware (audit low, probe env elevation)
    closed = sysname in ("Darwin",) or os.environ.get("ANDROID_ROOT") or \
        os.path.exists("/system/build.prop")
    # Firmware claim: embedded marker AND not a general-purpose OS install.
    # Root on a PC/VM/container is system level at most, never firmware.
    firmware_ok = bool(fw_evidence and dt_model) and not closed
    system_dirs = ["/usr/local/bin", "/etc/systemd/system", "/Library/LaunchDaemons"]
    system_writable = [d for d in system_dirs if writable(d)]
    systemd = os.path.isdir("/run/systemd/system")
    system_ok = bool(is_root or system_writable) and sysname in ("Linux", "Darwin")
    app_ok = writable(home) or writable(os.getcwd())
    if firmware_ok: layer = "firmware"
    elif system_ok: layer = "system"
    elif app_ok: layer = "app"
    else: layer = "none"
    try: free = shutil.disk_usage(home).free
    except OSError: free = None
    ifaces = []
    try: ifaces = sorted(os.listdir("/sys/class/net"))
    except (OSError, AttributeError): pass
    default_route = False
    try:
        with open("/proc/net/route") as f:
            default_route = any(l.split()[1] == "00000000" for l in f.readlines()[1:] if l.split())
    except (OSError, IndexError): pass
    readable_scope = [d for d in [home, os.getcwd()] if readable(d)]
    if is_root: readable_scope.append("/ (root: technically all; IPIN default scope stays home)")
    return {
        "tool": VERSION, "status": "PARTIAL",
        "platform": {"system": sysname, "release": platform.release(),
                     "machine": platform.machine(), "python": platform.python_version(),
                     "uid": uid, "root": is_root, "closed_device": bool(closed)},
        "layers": {
            "firmware": {"feasible": firmware_ok, "evidence": fw_evidence,
                         "note": "root on PC/VM is NOT firmware; closed devices never claimed firmware"},
            "system": {"feasible": system_ok, "writable_system_dirs": system_writable,
                       "systemd": systemd},
            "app": {"feasible": app_ok, "home_writable": writable(home)}},
        "chosen_layer": layer,
        "host_trust": {"declared": "T0",
                       "note": "probe has no home/seed; per-home "
                               "custody via status (T2=verified "
                               "DPAPI, T1=private-dir plaintext, "
                               "else T0); self-reported, unverified"},
        "capability": {  # simple deployment-permission declaration
            "layer": layer,
            "storage": {"home_free_bytes": free, "suggested_quota_bytes": 256 * 1024 * 1024},
            "compute": {"cpu_count": os.cpu_count(), "arch": platform.machine()},
            "network": {"interfaces": ifaces, "default_route": default_route,
                        "signal_chain": SIGNAL_CHAIN},
            "readable_scope": readable_scope,
            "device": device_capability(),
            "permissions": {"root": is_root, "system_write": bool(system_writable),
                            "background": "app-level unless system service installed"}},
        "unverified": ["firmware/ESP32 (no hardware here)", "Android", "iOS", "BLE/LoRa radios"],
    }

# ---------------------------------------------------------------- sealed store
# Format: magic(8) | nonce(16) | ct | mac(32). Keys: HMAC(seed, domain).
# Keystream block i = HMAC(enc_key, nonce||u64be(i)). Encrypt-then-MAC.
# Homebrew composition from stdlib primitives, NOT an audited AEAD.
MAGIC = b"IPINENC1"
def _keys(seed):
    enc = hmac.new(seed, b"ipin-store-enc-v1", hashlib.sha256).digest()
    mac = hmac.new(seed, b"ipin-store-mac-v1", hashlib.sha256).digest()
    return enc, mac
def seal(seed, plaintext: bytes) -> bytes:
    enc, mac = _keys(seed)
    nonce = os.urandom(16)
    ks = b""
    i = 0
    while len(ks) < len(plaintext):
        ks += hmac.new(enc, nonce + struct.pack(">Q", i), hashlib.sha256).digest(); i += 1
    ct = bytes(a ^ b for a, b in zip(plaintext, ks))
    body = MAGIC + nonce + ct
    tag = hmac.new(mac, body, hashlib.sha256).digest()
    return body + tag
def unseal(seed, blob: bytes) -> bytes:
    enc, mac = _keys(seed)
    if len(blob) < len(MAGIC) + 16 + 32 or not blob.startswith(MAGIC):
        raise ValueError("not a sealed IPIN store file")
    body, tag = blob[:-32], blob[-32:]
    expect = hmac.new(mac, body, hashlib.sha256).digest()
    if not hmac.compare_digest(tag, expect):
        raise ValueError("MAC mismatch: wrong key or tampered file; refusing")
    nonce, ct = body[len(MAGIC):len(MAGIC) + 16], body[len(MAGIC) + 16:]
    ks = b""; i = 0
    while len(ks) < len(ct):
        ks += hmac.new(enc, nonce + struct.pack(">Q", i), hashlib.sha256).digest(); i += 1
    return bytes(a ^ b for a, b in zip(ct, ks))
def store_path(home): return os.path.join(home, "store.enc")
def store_load(home, seed):
    p = store_path(home)
    if not os.path.exists(p): return {}
    return json.loads(unseal(seed, open(p, "rb").read()).decode())
def store_save(home, seed, data):
    write_private(store_path(home), seal(seed, json.dumps(data, ensure_ascii=False).encode()))

# ---------------------------------------------------------------- sandbox
def default_bin():
    p = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..", "linux", "ipin")
    p = os.path.normpath(p)
    return p if os.path.isfile(p) and os.access(p, os.X_OK) else None
def behaviour(sandbox, event, **kw):
    rec = {"ts": now(), "event": event, **kw}
    with open(os.path.join(sandbox, "behavior.log"), "a") as f:
        f.write(json.dumps(rec, ensure_ascii=False) + "\n")
    return rec
def sandbox_init(sandbox, name, binpath):
    if os.path.exists(os.path.join(sandbox, "seed")):
        raise SystemExit(f"sandbox already initialized: {sandbox}")
    ensure_dir(sandbox); ensure_dir(os.path.join(sandbox, "report"))
    write_private(os.path.join(sandbox, ".ipin-sandbox"), b"sandbox\n")
    wire_id, mode = None, "python-seed-only (provisional fingerprint, not wire id)"
    if binpath:
        env = dict(os.environ, IPIN_HOME=sandbox)
        r = subprocess.run([binpath, "init", name], env=env,
                           capture_output=True, text=True, timeout=20)
        if r.returncode != 0: raise SystemExit(f"C core init failed: {r.stdout}{r.stderr}")
        for line in r.stdout.splitlines():
            if line.startswith("id:"): wire_id = line.split(":", 1)[1].strip()
        mode = "C core binary (real Ed25519 wire id)"
    else:
        write_seed(sandbox, os.urandom(32))
        write_private(os.path.join(sandbox, "name"), (name + "\n").encode())
    seed = read_seed(sandbox)
    with open(os.path.join(sandbox, "report", "hello.txt"), "w") as f:
        f.write(f"sandbox report from {name}\n")
    state = {"name": name, "id": wire_id or fingerprint(seed), "id_mode": mode,
             "created": now(), "layer": probe()["chosen_layer"]}
    write_private(os.path.join(sandbox, "state.json"), json.dumps(state).encode())
    behaviour(sandbox, "init", name=name, id=state["id"], id_mode=mode,
              files_written=["seed(0600)", "name", "state.json", "report/hello.txt"])
    return state
class CountingProxy(threading.Thread):
    """TCP proxy that counts bytes both ways (behaviour evidence)."""
    def __init__(self, target_port):
        super().__init__(daemon=True); self.target = target_port
        self.c2s = self.s2c = 0; self.conns = 0
        self.sock = socket.socket(); self.sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.sock.bind(("127.0.0.1", 0)); self.sock.listen(5)
        self.port = self.sock.getsockname()[1]; self.stop_flag = False
    def run(self):
        self.sock.settimeout(0.5)
        while not self.stop_flag:
            try: cli, _ = self.sock.accept()
            except OSError: continue
            self.conns += 1
            srv = socket.create_connection(("127.0.0.1", self.target))
            def pump(src, dst, attr):
                try:
                    while True:
                        d = src.recv(65536)
                        if not d: break
                        setattr(self, attr, getattr(self, attr) + len(d)); dst.sendall(d)
                except (OSError, AttributeError): pass
                finally:
                    try: dst.shutdown(socket.SHUT_WR)
                    except (OSError, AttributeError): pass
            threading.Thread(target=pump, args=(cli, srv, "c2s"), daemon=True).start()
            threading.Thread(target=pump, args=(srv, cli, "s2c"), daemon=True).start()
def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); p = s.getsockname()[1]; s.close(); return p
def sandbox_test(sandbox, binpath):
    if not os.path.exists(os.path.join(sandbox, "seed")):
        raise SystemExit("sandbox not initialized")
    if not binpath:
        # Labelled simulation: JSON line to a throwaway local listener.
        state = json.load(open(os.path.join(sandbox, "state.json")))
        payload = json.dumps({"register": state["name"], "report": "hello.txt"}).encode()
        behaviour(sandbox, "report-simulated", sent_bytes=len(payload),
                  note="no C binary: simulation only, not wire protocol")
        return {"mode": "simulated", "sent_bytes": len(payload)}
    hq_home = ensure_dir(os.path.join(sandbox, "_hq_home"))
    hq_port = free_port()
    env = dict(os.environ, IPIN_HOME=hq_home)
    subprocess.run([binpath, "init", "sandbox-hq"], env=env, capture_output=True, timeout=20)
    # layered approval: pre-approve the sandbox node identity
    node_id = subprocess.run([binpath, "id"],
                             env=dict(os.environ, IPIN_HOME=sandbox),
                             capture_output=True, text=True,
                             timeout=20).stdout.split()
    if node_id:
        env["IPIN_JOIN_APPROVED_IDS"] = node_id[-1]
    hq = subprocess.Popen([binpath, "hq", str(hq_port), "--role", "mid"], env=env,
                          stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True,
                          **_spawn_kw())
    try:
        for _ in range(50):
            try: socket.create_connection(("127.0.0.1", hq_port), 0.2).close(); break
            except OSError: time.sleep(0.1)
        proxy = CountingProxy(hq_port); proxy.start()
        env2 = dict(os.environ, IPIN_HOME=sandbox)
        r = subprocess.run([binpath, "node", f"127.0.0.1:{proxy.port}",
                            os.path.join(sandbox, "report"), "--once"],
                           env=env2, capture_output=True, text=True, timeout=30)
        time.sleep(0.3); proxy.stop_flag = True
        rec = behaviour(sandbox, "report-to-local-hq", hq=f"127.0.0.1:{hq_port}",
                        via_proxy_port=proxy.port, connections=proxy.conns,
                        sent_bytes_c2s=proxy.c2s, recv_bytes_s2c=proxy.s2c,
                        node_stdout=r.stdout.strip().splitlines(),
                        note="REGISTER+REPORT+HEARTBEAT signed frames via counting proxy")
        if r.returncode != 0: raise SystemExit(f"node failed rc={r.returncode}: {r.stdout}{r.stderr}")
        return rec
    finally:
        hq.terminate()
        try: hq.wait(timeout=5)
        except subprocess.TimeoutExpired: hq.kill()

# ---------------------------------------------------------------- guard (mutual respawn)
def guard_dir(root): return ensure_dir(os.path.join(root, "guard"))
def _spawn_worker(root, name):
    log = open(os.path.join(guard_dir(root), f"{name}.log"), "ab")
    try:
        p = subprocess.Popen([_hidden_exe(), os.path.abspath(__file__),
                              "_guard-worker", "--root", root, "--name", name],
                             stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                             close_fds=True, **_spawn_kw())
    finally:
        log.close()
    return p.pid
def guard_worker(root, name):
    peer = "B" if name == "A" else "A"
    gd = guard_dir(root)
    # Single instance: a live pidfile for our own name means another
    # copy already guards; a duplicate must exit, never multiply.
    try:
        old = int(open(os.path.join(gd, f"{name}.pid")).read().strip())
    except (OSError, ValueError):
        old = 0
    if old and old != os.getpid() and pid_alive(old):
        print(f"{now()} {name} duplicate guard (pid {old} alive), exiting",
              flush=True)
        return
    write_private(os.path.join(gd, f"{name}.pid"), str(os.getpid()).encode())
    try: os.nice(10)
    except (OSError, AttributeError): pass
    fused_logged = False
    while not os.path.exists(os.path.join(gd, "stop")):
        # Heartbeat/marker writes must never crash the worker: on
        # Windows os.replace can raise PermissionError (WinError 5)
        # while the target is open; crashing here is what fed the
        # mutual-respawn loop. Skip this beat, retry next loop.
        try:
            write_private(os.path.join(gd, f"{name}.heartbeat"),
                          str(now()).encode())
            marker = os.path.join(root, ".ipin-install")
            if not os.path.exists(marker):
                write_private(marker, b"install\n")
        except OSError as e:
            print(f"{now()} {name} heartbeat write failed ({e}); "
                  "continuing, not crashing", flush=True)
        peer_pid = 0
        try: peer_pid = int(open(os.path.join(gd, f"{peer}.pid")).read().strip())
        except (OSError, ValueError): pass
        if peer_pid and not pid_alive(peer_pid) and \
                not os.path.exists(os.path.join(gd, "stop")):
            recent = _respawn_ledger(gd, peer)
            if len(recent) >= RESPAWN_MAX:
                # Fuse: peer keeps dying; stop respawning instead of
                # left-foot-right-foot escalation. Owner restarts via
                # guard_start, which resets the ledger.
                if not fused_logged:
                    print(f"{now()} {name} FUSED: peer {peer} respawned "
                          f"{len(recent)}x in {RESPAWN_WINDOW_S}s, "
                          "not respawning again until owner restart",
                          flush=True)
                    fused_logged = True
                    try:
                        write_private(os.path.join(gd, f"fused-{peer}"),
                                      str(now()).encode())
                    except OSError:
                        pass
                time.sleep(5.0)
                continue
            backoff = min(16.0, float(2 ** len(recent)))  # 1/2/4/8/16 s
            print(f"{now()} {name} respawns dead peer {peer} "
                  f"(old pid {peer_pid}, #{len(recent)+1}/"
                  f"{RESPAWN_MAX} in window, backoff {backoff:.0f}s)",
                  flush=True)
            _respawn_record(gd, peer)  # count even if spawn fails
            time.sleep(backoff)
            if os.path.exists(os.path.join(gd, "stop")):
                break
            try:
                _spawn_worker(root, peer)
            except OSError as e:
                print(f"{now()} {name} respawn spawn failed ({e})",
                      flush=True)
        time.sleep(0.5)
    print(f"{now()} {name} owner stop seen, exiting", flush=True)
def guard_start(root):
    ensure_dir(root); write_private(os.path.join(root, ".ipin-install"), b"install\n")
    gd = guard_dir(root)
    if os.path.exists(os.path.join(gd, "stop")): os.remove(os.path.join(gd, "stop"))
    # Explicit owner start resets the respawn fuse/ledger.
    for n in ("A", "B"):
        for f in (f"fused-{n}", f"respawn-{n}.json"):
            try: os.remove(os.path.join(gd, f))
            except OSError: pass
    # Single instance: keep a live worker, spawn only the missing one.
    pids = {}
    for n in ("A", "B"):
        try:
            pid = int(open(os.path.join(gd, f"{n}.pid")).read().strip())
        except (OSError, ValueError):
            pid = 0
        pids[n] = pid if (pid and pid_alive(pid)) else _spawn_worker(root, n)
    time.sleep(1.2)
    alive = {n: pid_alive(pid) for n, pid in pids.items()}
    return {"guard_pids": pids, "alive": alive,
            "running": all(alive.values()),
            "note": "owner stop: guard stop; not anti-owner/root"}
def guard_status(root):
    gd = os.path.join(root, "guard"); out = {}
    for n in ("A", "B"):
        pid = 0
        try: pid = int(open(os.path.join(gd, f"{n}.pid")).read().strip())
        except (OSError, ValueError): pass
        out[n] = {"pid": pid, "alive": pid_alive(pid)}
    out["stop_file"] = os.path.exists(os.path.join(gd, "stop"))
    return out
def _pid_is_ours(pid, marker):
    """Pidfile pid-reuse guard: only signal a process whose
    cmdline proves it is this tool's worker (POSIX /proc; on
    Windows unverifiable here, return False = do not kill)."""
    try:
        with open(f"/proc/{int(pid)}/cmdline", "rb") as f:
            cmd = f.read().decode("utf-8", "replace")
    except (OSError, ValueError):
        return False
    return "ipin_deploy" in cmd and marker in cmd
def _stop_pid(pid, marker, timeout=3.0):
    """TERM only a verified-ours pid; verify death. Returns
    'dead'|'not-ours'|'still-alive'."""
    if not pid or not pid_alive(pid): return "dead"
    if not _pid_is_ours(pid, marker): return "not-ours"
    try: os.kill(pid, signal.SIGTERM)
    except OSError: pass
    deadline = time.time() + timeout
    while time.time() < deadline:
        if not pid_alive(pid): return "dead"
        time.sleep(0.1)
    return "still-alive" if pid_alive(pid) else "dead"
def guard_stop(root):
    gd = guard_dir(root)
    write_private(os.path.join(gd, "stop"), b"stop\n")
    time.sleep(1.2)
    results = {}
    for n in ("A", "B"):
        try:
            pid = int(open(os.path.join(gd, f"{n}.pid")).read().strip())
        except (OSError, ValueError):
            pid = 0
        results[n] = _stop_pid(pid, "_guard-worker")
    st = guard_status(root)
    st["stop_results"] = results
    st["all_dead"] = all(v == "dead" for v in results.values())
    return st

# ---------------------------------------------------------------- specialised uninstall
def specialised_uninstall(root, code):
    """Clear firmware/system/app layer dirs under root, owner code required.
    Seed is read from root/app/seed BEFORE anything is deleted."""
    app = os.path.join(root, "app")
    seed = read_seed(app)
    if not code or not hmac.compare_digest(code.strip().upper(), owner_code(seed)):
        raise SystemExit("refuse: owner verification failed (missing/wrong code); nothing deleted")
    if os.path.isdir(os.path.join(root, "guard")): guard_stop(root)
    removed, residual = [], []
    for layer in ("firmware", "system", "app", "guard"):
        p = os.path.join(root, layer)
        if os.path.islink(p):
            # link/junction: remove the link only, never follow
            try: os.remove(p); removed.append(layer + " (link)")
            except OSError: residual.append(layer)
        elif os.path.isdir(p):
            errors = []
            shutil.rmtree(p, onerror=lambda fn, path, exc:
                          errors.append(path))
            if os.path.exists(p) or errors:
                residual.append(layer)
            else:
                removed.append(layer)
        elif os.path.exists(p):
            try: os.remove(p); removed.append(layer)
            except OSError: residual.append(layer)
    marker = os.path.join(root, ".ipin-install")
    if os.path.exists(marker) or os.path.islink(marker):
        try: os.remove(marker); removed.append(".ipin-install")
        except OSError: residual.append(".ipin-install")
    root_left = sorted(os.listdir(root)) if os.path.isdir(root) else None
    return {"uninstalled_layers": removed, "residual": residual,
            "wiped": not residual and not root_left,
            "root_left": root_left,
            "note": "wiped=false means residue remains; not a "
                    "successful uninstall"}

# ---------------------------------------------------------------- outbox relay queue
def outbox_load(home, seed):
    p = os.path.join(home, "outbox.enc")
    if not os.path.exists(p): return []
    return json.loads(unseal(seed, open(p, "rb").read()).decode())
def outbox_save(home, seed, q):
    write_private(os.path.join(home, "outbox.enc"),
                  seal(seed, json.dumps(q, ensure_ascii=False).encode()))
def outbox_enqueue(home, title, text):
    seed = read_seed(home); q = outbox_load(home, seed)
    item = {"id": hashlib.sha256(f"{now()}{title}{text}{len(q)}".encode()).hexdigest()[:12],
            "title": title, "text": text, "bytes": len(text.encode()),
            "queued_at": now(), "attempts": 0, "last_error": None}
    q.append(item); outbox_save(home, seed, q)
    return {"queued": item["id"], "depth": len(q)}
def outbox_flush(home, up_links):
    """Pick highest-priority up link; deliver FIFO to local sink log.
    Delivery here = local sink file (simulated transport, labelled).
    Slow is acceptable, connection must not silently drop items."""
    seed = read_seed(home); q = outbox_load(home, seed)
    up = [l for l in SIGNAL_CHAIN if l in up_links]
    if not q: return {"delivered": 0, "depth": 0, "link": up[0] if up else None}
    if not up:
        for it in q: it["attempts"] += 1; it["last_error"] = "no link up; kept queued"
        outbox_save(home, seed, q)
        return {"delivered": 0, "depth": len(q), "link": None,
                "note": "offline: stored locally, will resend on recovery"}
    link = up[0]; delivered = []
    sink = os.path.join(home, "delivered.log")
    for it in q:
        est = round(it["bytes"] / SIM_RATE[link], 4)
        # No plaintext title/body in the log: hash + size only.
        rec = {"ts": now(), "id": it["id"],
               "title_sha256": hashlib.sha256(
                   it["title"].encode()).hexdigest()[:16],
               "bytes": it["bytes"], "link": link, "sim_est_seconds": est,
               "attempts_before_success": it["attempts"],
               "transport": "simulated sink (not a real radio/network send)"}
        try:
            if os.path.getsize(sink) > 262144:
                os.replace(sink, sink + ".1")
        except OSError: pass
        with open(sink, "a") as f: f.write(json.dumps(rec, ensure_ascii=False) + "\n")
        delivered.append({**rec, "title": it["title"]})  # caller only, not logged
    outbox_save(home, seed, [])
    return {"delivered": len(delivered), "depth": 0, "link": link, "items": delivered}

# ---------------------------------------------------------------- silent mode + status
def _read_observation(home):
    """Device state written by the platform shell; defaults = active."""
    import ipin_heartbeat as hb
    try:
        d = json.load(open(os.path.join(home, "device-state.json")))
        return hb.Observation(
            charging=bool(d.get("charging")), screen_on=bool(d.get("screen_on")),
            seconds_since_activity=float(d.get("seconds_since_activity", 0)),
            seconds_screen_off=float(d.get("seconds_screen_off", 0)),
            battery_pct=d.get("battery_pct"),
            stationary=bool(d.get("stationary")))
    except (OSError, ValueError, TypeError):
        return hb.Observation(screen_on=True)
def silent_worker(home, interval, adaptive=False):
    ensure_dir(home)
    try: os.nice(10)
    except (OSError, AttributeError): pass
    p = probe()
    state = {"mode": "silent", "pid": os.getpid(), "started": now(),
             "layer": p["chosen_layer"], "permissions": p["capability"]["permissions"],
             "window": "none", "popup": "none", "log": "local file only",
             "owner_visible_via": "ipin_deploy.py status",
             "adaptive_heartbeat": bool(adaptive)}
    policy = None
    if adaptive:
        import ipin_heartbeat as hb
        policy = hb.AdaptiveHeartbeat()
        policy.prime(_read_observation(home))
    while not os.path.exists(os.path.join(home, "silent.stop")):
        wait = interval
        if policy is not None:
            st, wait = policy.update(_read_observation(home), time.monotonic())
            state["heartbeat_state"] = st
            state["heartbeat_interval_s"] = wait
        state["last_heartbeat"] = now()
        state["device_status"] = device_status()
        try:
            write_private(os.path.join(home, "status.json"),
                          json.dumps(state).encode())
        except OSError:
            pass  # a failed status write must not kill the worker
        # Sleep in 1 s chunks: stop file and a switch to a denser state
        # (user picked the device up) take effect promptly instead of
        # waiting out a sparse 120-300 s interval.
        deadline = time.monotonic() + wait
        while time.monotonic() < deadline and \
                not os.path.exists(os.path.join(home, "silent.stop")):
            time.sleep(min(1.0, max(0.0, deadline - time.monotonic())))
            if policy is not None:
                st, iv = policy.update(_read_observation(home), time.monotonic())
                if iv < wait:
                    state["heartbeat_state"] = st
                    state["heartbeat_interval_s"] = iv
                    break
    state["stopped"] = now()
    try:
        write_private(os.path.join(home, "status.json"),
                      json.dumps(state).encode())
    except OSError:
        pass
def silent_start(home, interval, adaptive=False):
    ensure_dir(home)
    stop = os.path.join(home, "silent.stop")
    if os.path.exists(stop): os.remove(stop)
    # Single instance: a live silent worker is reused, never doubled.
    try:
        st = json.load(open(os.path.join(home, "status.json")))
        if st.get("pid") and "stopped" not in st and pid_alive(st["pid"]):
            return {"silent_pid": st["pid"], "running": True,
                    "already_running": True, "window": "none",
                    "popup": "none", "adaptive_heartbeat": bool(adaptive),
                    "log": os.path.join(home, "silent.log"),
                    "note": "existing silent worker reused (single instance)"}
    except (OSError, ValueError):
        pass
    log = open(os.path.join(home, "silent.log"), "ab")
    cmd = [_hidden_exe(), os.path.abspath(__file__), "_silent-worker",
           "--home", home, "--interval", str(interval)]
    if adaptive: cmd.append("--adaptive")
    try:
        p = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=log,
                             stderr=log, close_fds=True, **_spawn_kw())
    finally:
        log.close()
    time.sleep(min(interval + 0.5, 3))
    return {"silent_pid": p.pid, "running": p.poll() is None,
            "exit": p.returncode, "window": "none", "popup": "none",
            "adaptive_heartbeat": bool(adaptive),
            "log": os.path.join(home, "silent.log"),
            "note": "background detached; owner checks with: status"}
def silent_stop(home):
    write_private(os.path.join(home, "silent.stop"), b"stop\n")
    time.sleep(1.0)
    st = status(home)
    result = "dead"
    if st.get("pid") and st.get("running"):
        result = _stop_pid(st["pid"], "_silent-worker")
    out = status(home)
    out["stop_result"] = result
    return out
def status(home, root=None):
    p = os.path.join(home, "status.json")
    custody = {"seed_custody": seed_custody(home),
               "host_trust": host_trust(home),
               "host_trust_note": "self-reported, unverified; "
                   "T2=verified DPAPI, T1=private-dir plaintext, "
                   "else T0"}
    if not os.path.exists(p):
        return {"running": False, **custody,
                "note": "no status.json (silent worker never started here)"}
    st = json.load(open(p))
    st["running"] = pid_alive(st.get("pid")) and "stopped" not in st
    if st.get("last_heartbeat"):
        st["heartbeat_age_seconds"] = now() - st["last_heartbeat"]
    if root: st["guard"] = guard_status(root)
    st["device_status"] = device_status()
    st.update(custody)
    st["owner_note"] = "silent for daily use, visible to owner here; not hidden from owner"
    return st

# ---------------------------------------------------------------- CLI
def main(argv=None):
    ap = argparse.ArgumentParser(prog="ipin_deploy", description=__doc__.splitlines()[0])
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("probe")
    s = sub.add_parser("sandbox"); ss = s.add_subparsers(dest="sub", required=True)
    for name in ("init", "test", "log", "promote", "discard"):
        p = ss.add_parser(name); p.add_argument("--sandbox", required=True)
        if name == "init": p.add_argument("--name", default="sandbox-node"); p.add_argument("--bin")
        if name == "test": p.add_argument("--bin")
        if name == "promote": p.add_argument("--to", required=True)
    s = sub.add_parser("store"); ss = s.add_subparsers(dest="sub", required=True)
    for name in ("put", "get", "list"):
        p = ss.add_parser(name); p.add_argument("--home", required=True)
        p.add_argument("--seed-file")
        if name in ("put", "get"): p.add_argument("--key", required=True)
        if name == "put": p.add_argument("--value", required=True)
    s = sub.add_parser("guard"); ss = s.add_subparsers(dest="sub", required=True)
    for name in ("start", "status", "stop"):
        p = ss.add_parser(name); p.add_argument("--root", required=True)
    p = sub.add_parser("owner-code"); p.add_argument("--home", required=True)
    p = sub.add_parser("uninstall"); p.add_argument("--root", required=True)
    p.add_argument("--code", default="")
    s = sub.add_parser("outbox"); ss = s.add_subparsers(dest="sub", required=True)
    p = ss.add_parser("enqueue"); p.add_argument("--home", required=True)
    p.add_argument("--title", required=True); p.add_argument("--text", required=True)
    p = ss.add_parser("flush"); p.add_argument("--home", required=True)
    p.add_argument("--up", default="", help="comma list, e.g. ble,lora (simulated links)")
    p = ss.add_parser("depth"); p.add_argument("--home", required=True)
    s = sub.add_parser("silent"); ss = s.add_subparsers(dest="sub", required=True)
    p = ss.add_parser("start"); p.add_argument("--home", required=True)
    p.add_argument("--interval", type=float, default=30)
    p.add_argument("--adaptive", action="store_true",
                   help="adaptive heartbeat interval (ipin_heartbeat.py)")
    p = ss.add_parser("stop"); p.add_argument("--home", required=True)
    p = sub.add_parser("status"); p.add_argument("--home", required=True)
    p.add_argument("--root")
    s = sub.add_parser("heartbeat"); ss = s.add_subparsers(dest="sub", required=True)
    ss.add_parser("estimate")
    p = ss.add_parser("plan")
    p.add_argument("--charging", action="store_true")
    p.add_argument("--screen-on", action="store_true")
    p.add_argument("--stationary", action="store_true")
    p.add_argument("--since-activity", type=float, default=0)
    p.add_argument("--screen-off", type=float, default=0)
    p.add_argument("--battery", type=float)
    p.add_argument("--nat-timeout", type=float)
    p = sub.add_parser("_guard-worker"); p.add_argument("--root", required=True)
    p.add_argument("--name", required=True)
    p = sub.add_parser("_silent-worker"); p.add_argument("--home", required=True)
    p.add_argument("--interval", type=float, default=30)
    p.add_argument("--adaptive", action="store_true")
    a = ap.parse_args(argv)
    try:
        if a.cmd == "probe": jdump(probe())
        elif a.cmd == "sandbox":
            binpath = getattr(a, "bin", None) or default_bin()
            if a.sub == "init": jdump(sandbox_init(a.sandbox, a.name, binpath))
            elif a.sub == "test": jdump(sandbox_test(a.sandbox, binpath))
            elif a.sub == "log":
                print(open(os.path.join(a.sandbox, "behavior.log")).read(), end="")
            elif a.sub == "promote":
                if os.path.exists(os.path.join(a.to, "seed")):
                    raise SystemExit(f"refuse: formal dir already has identity: {a.to}")
                behaviour(a.sandbox, "promote", to=os.path.abspath(a.to))
                ensure_dir(os.path.dirname(os.path.abspath(a.to)))
                if os.path.isdir(a.to) and not os.listdir(a.to): os.rmdir(a.to)
                shutil.move(a.sandbox, a.to)
                jdump({"promoted_to": os.path.abspath(a.to),
                       "sandbox_gone": not os.path.exists(a.sandbox)})
            elif a.sub == "discard":
                apth = safe_delete_tree(a.sandbox, ".ipin-sandbox")
                jdump({"discarded": apth, "gone": not os.path.exists(apth)})
        elif a.cmd == "store":
            seed = read_seed(a.home, a.seed_file)
            if a.sub == "put":
                d = store_load(a.home, seed); d[a.key] = a.value; store_save(a.home, seed, d)
                jdump({"stored": a.key, "file": store_path(a.home),
                       "mode": oct(os.stat(store_path(a.home)).st_mode & 0o777),
                       "note": "sealed; homebrew XOR+HMAC, NOT audited AEAD"})
            elif a.sub == "get":
                d = store_load(a.home, seed)
                if a.key not in d: raise SystemExit(f"key not found: {a.key}")
                print(d[a.key])
            else: jdump({"keys": sorted(store_load(a.home, seed))})
        elif a.cmd == "guard":
            jdump({"start": guard_start, "status": guard_status,
                   "stop": guard_stop}[a.sub](a.root))
        elif a.cmd == "owner-code":
            print(owner_code(read_seed(a.home)))
            print("# owner only: derived from seed; keep offline, do not send", file=sys.stderr)
        elif a.cmd == "uninstall": jdump(specialised_uninstall(a.root, a.code))
        elif a.cmd == "outbox":
            if a.sub == "enqueue": jdump(outbox_enqueue(a.home, a.title, a.text))
            elif a.sub == "flush":
                up = [x.strip() for x in a.up.split(",") if x.strip()]
                bad = [x for x in up if x not in SIGNAL_CHAIN]
                if bad: raise SystemExit(f"unknown links {bad}; chain={SIGNAL_CHAIN}")
                jdump(outbox_flush(a.home, up))
            else: jdump({"depth": len(outbox_load(a.home, read_seed(a.home)))})
        elif a.cmd == "silent":
            jdump(silent_start(a.home, a.interval, a.adaptive)
                  if a.sub == "start" else silent_stop(a.home))
        elif a.cmd == "status": jdump(status(a.home, a.root))
        elif a.cmd == "heartbeat":
            import ipin_heartbeat as hb
            if a.sub == "estimate":
                jdump({"status": "PARTIAL", "intervals_s": hb.INTERVALS,
                       "estimates": hb.estimate_all()})
            else:
                obs = hb.Observation(
                    charging=a.charging, screen_on=a.screen_on,
                    seconds_since_activity=a.since_activity,
                    seconds_screen_off=a.screen_off, battery_pct=a.battery,
                    stationary=a.stationary)
                pol = hb.AdaptiveHeartbeat(nat_timeout_s=a.nat_timeout)
                st = hb.raw_state(obs)
                jdump({"state": st, "interval_s": pol.interval_for(st),
                       "note": "stateless plan; hysteresis dwell applies "
                               "when moving to a sparser state at runtime"})
        elif a.cmd == "_guard-worker": guard_worker(a.root, a.name)
        elif a.cmd == "_silent-worker": silent_worker(a.home, a.interval, a.adaptive)
    except (ValueError, FileNotFoundError) as e:
        print(f"error: {e}", file=sys.stderr); return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
