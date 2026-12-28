#!/usr/bin/env python3
"""IPIN by Tu Caiyao Ciallo~(∠・ω< ). IPIN unified tool (bilingual zh/en): deploy (native, resident) / sandbox trial (optional) / status / permission /
Runtime form: after deployment IPIN runs natively and resident on
this machine - it is NOT a sandbox runtime. The sandbox is only an
optional tool trial, plus safe execution of untrusted shared code;
the owner's own code runs natively on the device after level-3
owner confirmation.
interfaces / identity / node mesh / mid-layer labels / device capability /
dual databases (private + public copy) / specialised uninstall. Tool may grow; the native base stays tiny and English.
Default flow is zero-password: install, system-unlock confirmation,
mark public in one step. The user remembers only the short IPIN
address (XXXXX-XXXXX-C) and, if they opt in to remote recovery
(menu 16), a password they set. Seed, owner code, internal name
and backup location are never shown. Users only mark an
item public / not public; the read-only public.db copy that
isolates it is internal.
PARTIAL / experimental. Stdlib only.

Ordinary-user form: double-click (no args) -> numbered menu.
Programmer form: subcommands (see --help).
Bundled single file: build_tool.py makes ipin-tool.pyz containing this file
+ ipin_deploy + ipin_gateway. Run: python3 ipin-tool.pyz [cmd]
Layout under --root (default ~/.ipin-tool or $IPIN_TOOL_ROOT):
  app/      formal identity home (seed 0600, state.json, silent status)
  sandbox/  optional trial identity only (not the runtime form)
  guard/    anti-delete mutual-respawn workers
  config.json  {perm:1|2|3 (default 2), iface:{native,mcp,api},
               cap_levels:{cap:level} owner-raised per capability/code,
               telemetry:true|false (default consent, menu 14)}
  public.db    internal read-only copy of items marked public
               (menu 11); default nothing public
  telemetry.jsonl  unsent queue, only deploy ok/fail + device system
               + survival; no content/account/location (menu 14).
               Consented rows upload to the collection endpoint
               (default https://ipin.yaoyaoai.top/collect,
               $IPIN_COLLECT_URL overrides, "off" disables upload)
Honesty: silent = no window/popup, owner sees status here; uninstall is
owner-verified specialised only; closed devices never claimed firmware.
"""
import argparse, base64, hashlib, hmac, json, os, platform, re, secrets, shutil, sqlite3, subprocess, sys, tempfile, threading, time, zipfile

def _load(name, *rel):
    try:
        return __import__(name)
    except ImportError:
        here = os.path.dirname(os.path.abspath(__file__))
        for r in rel:
            p = os.path.normpath(os.path.join(here, r))
            if os.path.isdir(p) and p not in sys.path: sys.path.insert(0, p)
        return __import__(name)

D = _load("ipin_deploy", "../deploy", "deploy")
try:
    G = _load("ipin_gateway", "../gateway", "gateway")
except ImportError:
    G = None
try:
    M = _load("ipin_midlayer", "../midlayer", "midlayer")
except Exception:
    M = None
try:
    GR = _load("ipin_grid", "../grid", "grid")
except Exception:
    GR = None

VERSION = "IPIN tool-0.2-partial by Tu Caiyao Ciallo~(∠・ω< )"
DEFAULT_CFG = {"perm": 2, "lang": "zh", "public": False,
               "telemetry": True, "telemetry_asked": False,
               "cap_levels": {}, "hq": "",
               "iface": {"native": True, "mcp": True, "api": True}}

# Per-capability / per-code grading, synced with core ipin_cap.c floors.
# Owner may raise an item's level, never lower it below the floor.
# Public marking (audit 2026-12-27, spec 25.3): public surface is
# level-1 discover / level-2 read ONLY. Level-3 capabilities
# (light.sim included), code execution, data modify/delete and
# permission changes can NEVER be marked public -- no whitelist,
# no rate-limit exception. Legacy pool/shared names are aliases.
CAP_DEFS = [
 ("code.list", 1, "code", "列共享代码文件与函数", "list shared code files/functions"),
 ("status", 2, "capability", "设备状态", "device status"),
 ("files.list", 2, "capability", "列共享文件名", "list shared file names"),
 ("code.read", 2, "code", "读一个共享代码文件", "read one shared code file"),
 ("light.sim", 3, "capability", "模拟灯开关", "simulated light on/off"),
 ("code.run", 3, "code", "运行共享代码（别人的代码在隔离区跑；你自己的代码经你确认后才在本机直接跑）",
  "run shared code (untrusted code sandboxed; owner's own code "
  "runs natively after level-3 confirmation)"),
 ("code.write", 3, "code", "改写共享代码", "modify shared code"),
]
CAP_FLOOR = {n: f for n, f, *_ in CAP_DEFS}
NEVER_POOL = {"code.run", "code.write", "data.write", "data.delete",
              "data.modify", "entry.write", "entry.delete",
              "perm.set", "permission.set", "pool.admin",
              "light.sim"}  # every level-3 cap is never-public

def root_of(a): return os.path.abspath(getattr(a, "root", None) or
                     os.environ.get("IPIN_TOOL_ROOT") or
                     os.path.join(os.path.expanduser("~"), ".ipin-tool"))
def app_dir(root): return os.path.join(root, "app")
def sb_dir(root): return os.path.join(root, "sandbox")
def cfg_path(root): return os.path.join(root, "config.json")
def load_cfg(root):
    cfg = json.loads(json.dumps(DEFAULT_CFG))
    if os.path.lexists(cfg_path(root)):
        try:
            # Audit R4 A-N9: a malformed config (cap_levels as a
            # list, "public": "false", oversized/directory/link)
            # must fall back to safe defaults, never crash and
            # never coerce a truthy string into an open switch.
            if os.path.islink(cfg_path(root)) or \
                    not os.path.isfile(cfg_path(root)) or \
                    os.path.getsize(cfg_path(root)) > 1024 * 1024:
                return cfg
            with open(cfg_path(root), encoding="utf-8") as f:
                saved = json.load(f)
            if not isinstance(saved, dict): saved = {}
            if isinstance(saved.get("perm"), int) and \
                    not isinstance(saved.get("perm"), bool) and \
                    saved["perm"] in (1, 2, 3):
                cfg["perm"] = saved["perm"]
            if saved.get("lang") in ("zh", "en"): cfg["lang"] = saved["lang"]
            if isinstance(saved.get("public"), bool):
                cfg["public"] = saved["public"]
            if isinstance(saved.get("telemetry"), bool):
                cfg["telemetry"] = saved["telemetry"]
            if isinstance(saved.get("telemetry_asked"), bool):
                cfg["telemetry_asked"] = saved["telemetry_asked"]
            if isinstance(saved.get("hq"), str) and \
                    len(saved["hq"]) <= 255:
                cfg["hq"] = saved["hq"]
            cap_levels_saved = saved.get("cap_levels")
            if isinstance(cap_levels_saved, dict):
                for n, v in cap_levels_saved.items():
                    if n in CAP_FLOOR and isinstance(v, int) \
                            and not isinstance(v, bool) \
                            and CAP_FLOOR[n] <= v <= 3:
                        cfg["cap_levels"][n] = v
            iface = saved.get("iface") if isinstance(
                saved.get("iface"), dict) else {}
            for k in cfg["iface"]:
                if isinstance(iface.get(k), bool):
                    cfg["iface"][k] = iface[k]
        except (OSError, ValueError): pass
    return cfg
def save_cfg(root, cfg):
    D.ensure_dir(root)
    D.write_private(cfg_path(root), json.dumps(cfg, ensure_ascii=False).encode())
    return cfg
def jdump(o): print(json.dumps(o, ensure_ascii=False, indent=2))

# ------------------------------------------- owner confirmation / switches
# Sensitive switch changes (open level 3, open any sharing, change a
# grading) require owner confirmation. Implemented here: owner code
# (made from the seed, not the seed itself)
# (works on every platform, offline). Platform differences, honestly:
# Android/iOS device-unlock/biometric belongs to the APK/app shell
# (not wired in this stdlib tool, unverified here); Windows Hello /
# macOS Touch ID are not wired in this tool; push approval needs an
# online approval channel this tool does not have. Turning things OFF
# (safe direction) and daily level-2 use need no repeated verification.
OWNER_CONFIRM_NOTE = {
 "zh": "大事用系统解锁确认（指纹/刷脸/PIN）；设了本机密码也可用密码确认（远程找回未接通）。",
 "en": "Big changes use system-unlock confirmation "
       "(fingerprint/face/PIN), or your local password if set "
       "(remote recovery not connected)."}

def _seed_state(root):
    """("ok", seed) | ("absent", None) | ("corrupt", None).

    A corrupt seed file (truncated, wrong size, unreadable,
    DPAPI blob on a non-Windows host) must never crash status /
    menu / wipe (audit R2): callers get an explicit state and a
    recovery path (wipe + reinstall, or recover) instead of a
    traceback with no way forward."""
    p = os.path.join(app_dir(root), "seed")
    if not os.path.lexists(p):
        return "absent", None
    try:
        return "ok", D.read_seed(app_dir(root))
    except Exception:
        return "corrupt", None

def _seed(root):
    return _seed_state(root)[1]

def _derived_identity_ids(seed):
    """IDs this seed can legitimately claim: the Ed25519 wire ID
    (gateway Identity) and the provisional deploy fingerprint.
    Anything else in a state/envelope/backup is a claim about a
    DIFFERENT identity (audit R4 A-N3)."""
    ids = {D.fingerprint(seed)}
    if G is not None:
        try:
            ids.add(G.Identity.from_seed(seed).id)
        except Exception:
            pass
    return ids

def _bound_identity_id(seed, claimed):
    """Claimed id if it is bound to this seed, the derived wire
    id when nothing was claimed, else None (refuse)."""
    ids = _derived_identity_ids(seed)
    if claimed:
        return claimed if claimed in ids else None
    wire = [i for i in ids if i.startswith("ipin1")]
    return wire[0] if wire else D.fingerprint(seed)

def short_address_path(root):
    return os.path.join(root, "short-address.json")

REMOTE_TRUTH = {
 "zh": "远程找回还没接通：现在设密码也只能在本机验证，换设备或抹除后"
       "不能靠IPIN地址+密码找回。备份只在本机同盘，抹除会一起删掉；"
       "10天是本机保存策略，过期真删。",
 "en": "Remote recovery is NOT connected yet: a password set now "
       "only verifies on this device; after wipe or on another "
       "device, IPIN address + password cannot recover anything. "
       "Backups live on this same disk and wipe deletes them; "
       "10 days is the local retention policy, then really deleted."}

def _envelope_state(root):
    """(state, envelope|None) for grid-envelope.json, verified
    against THIS identity (audit R2): a foreign, corrupt, weak
    or orphaned envelope is never reported as set up here.
    state: none|ok|foreign|corrupt|orphan|mismatch. "orphan" = shape is
    fine but there is no readable seed to bind it to."""
    ep = grid_envelope_path(root)
    if not os.path.lexists(ep):
        return "none", None
    if GR is None:
        return "corrupt", None
    try:
        env = json.load(open(ep, encoding="utf-8"))
    except Exception:
        return "corrupt", None
    if not GR.envelope_shape_ok(env):
        return "corrupt", None
    seed = _seed(root)
    if seed is None:
        return "orphan", env
    if env.get("fingerprint") != GR.identity_fingerprint(seed):
        return "foreign", env
    # Audit R3: the fingerprint field alone is unauthenticated.
    # A tool-bound envelope also carries this device's short
    # address as its name; an envelope whose short address
    # disagrees with this identity's short-address record (or
    # whose name is not that short address) is a mismatch to
    # repair, never reported as set up here.
    env_short = env.get("short_address", "")
    if env_short:
        if env.get("name") != env_short.lower():
            return "mismatch", env
        sp = short_address_path(root)
        if os.path.exists(sp):
            try:
                rec = json.load(open(sp, encoding="utf-8"))
                rec_short = rec.get("short_address", "")
                if rec_short and GR.format_short_address(
                        rec_short) != env_short and \
                        rec.get("fingerprint") in (
                            None, GR.identity_fingerprint(seed)):
                    return "mismatch", env
            except Exception:
                pass  # record state reported by short_address_info
    return "ok", env

def short_address_info(root):
    """Short-address state, honestly: locally allocated candidate,
    NOT registered with any HQ registry yet (PARTIAL), bound to
    this identity's fingerprint. A corrupt/mismatched record is
    reported as such -- never silently replaced with a new
    address (that would strand anyone who wrote the old one)."""
    info = {"short_address": "", "registered": False,
            "state": "none", "envelope_state": "none",
            "note_zh": "短地址未登记（本机候选），暂不能用于远程找回",
            "note_en": "short address unregistered (local candidate); "
                       "cannot be used for remote recovery yet"}
    seed_state, seed = _seed_state(root)
    info["identity_state"] = seed_state
    if GR is None or seed is None:
        info["envelope_state"] = _envelope_state(root)[0] \
            if GR is not None else "none"
        return info
    fp = GR.identity_fingerprint(seed)
    env_state, env = _envelope_state(root)
    info["envelope_state"] = env_state
    if env_state == "ok" and env.get("short_address"):
        # Only an envelope bound to THIS identity may speak for
        # this device's address (audit R2: foreign envelope
        # previously displayed its owner's short address here).
        info.update(
            short_address=GR.format_short_address(
                env["short_address"]),
            state="unregistered")
        return info
    # foreign/corrupt envelope: fall through to this identity's
    # own short-address record; envelope_state stays visible so
    # status/menu can offer the repair path (menu 16 reset).
    sp = short_address_path(root)
    if os.path.exists(sp):
        try:
            rec = json.load(open(sp, encoding="utf-8"))
            value = rec.get("short_address", "")
            if not value:
                info["state"] = "corrupt"; return info
            if rec.get("fingerprint") and rec["fingerprint"] != fp:
                info["state"] = "mismatch"; return info
            info.update(short_address=GR.format_short_address(value),
                        state="unregistered")
            if not rec.get("fingerprint"):
                # legacy record: bind it to this identity in place,
                # address itself unchanged
                try:
                    D.write_private(sp, json.dumps(
                        {"short_address": info["short_address"],
                         "registered": False,
                         "fingerprint": fp}).encode())
                except OSError:
                    pass
            return info
        except (OSError, ValueError, AttributeError):
            info["state"] = "corrupt"; return info
        except Exception:
            info["state"] = "corrupt"; return info
    short = GR.new_short_address()
    try:
        D.write_private(sp, json.dumps(
            {"short_address": short, "registered": False,
             "fingerprint": fp}).encode())
    except OSError:
        info["state"] = "unwritable"; return info
    info.update(short_address=short, state="unregistered")
    return info

def ensure_short_address(root):
    return short_address_info(root)["short_address"]

def _short_addr(addr):
    return addr if len(addr) <= 20 else addr[:10] + "…" + addr[-6:]

def space_paths(root):
    """Where the two spaces live on this device (paths only, never
    contents). Private space = app/ folder (seed + sealed store);
    public copy = public.db, separate read-only copy, no seed;
    shared_pool key is a legacy compatibility alias."""
    return {"private_dir": app_dir(root),
            "private_store": os.path.join(app_dir(root), "store.enc"),
            "public_copy": os.path.join(root, "public.db"),
            "shared_pool": os.path.join(root, "public.db"),
            "seed_file": os.path.join(app_dir(root), "seed")}

def apply_private_acl(root):
    """Windows: restrict the private-space folder to the current
    user only (drop inherited ACEs). Same-account/admin access is
    NOT removed -- that needs DPAPI/TPM -- but other local users
    and inherited broad grants are cut. Best effort, reported."""
    if os.name != "nt":
        return {"applied": False, "reason": "not windows"}
    user = os.environ.get("USERNAME") or ""
    target = app_dir(root)
    if not user or not os.path.isdir(target):
        return {"applied": False, "reason": "no user/dir"}
    try:
        r = subprocess.run(
            ["icacls", target, "/inheritance:r",
             "/grant:r", f"{user}:(OI)(CI)F"],
            capture_output=True, text=True, errors="replace",
            timeout=30, **no_window_kw())
        return {"applied": r.returncode == 0,
                "tail": ((r.stdout or "") + (r.stderr or "")).strip().splitlines()[-1:]}
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"applied": False, "reason": str(e)}

def _open_path(path):
    """Open a folder (or a file's folder) in the OS file manager.
    Returns True if the opener was launched."""
    target = path if os.path.isdir(path) else \
        os.path.dirname(os.path.abspath(path))
    if not os.path.isdir(target):
        return False
    try:
        if os.name == "nt":
            os.startfile(target)  # noqa: S606 - local folder, owner asked
        elif sys.platform == "darwin":
            subprocess.Popen(["open", target])
        else:
            subprocess.Popen(["xdg-open", target])
        return True
    except OSError:
        return False

def identity_card(root):
    """Plain-language identity card: name / IPIN address (short +
    full, copyable) / running / seed-backup state. Never reads or
    shows the seed itself. Backup state is only what this tool has
    recorded; unknown is said as unknown, not as 'not backed up'."""
    state = {}
    try: state = json.load(open(os.path.join(app_dir(root), "state.json")))
    except (OSError, ValueError): pass
    addr = str(state.get("id") or "")
    silent = D.status(app_dir(root), root)
    backed = {}
    try: backed = json.load(open(os.path.join(
        root, ".ipin-seed-backed-up")))
    except (OSError, ValueError): pass
    # Measured local backup state (never claim automatic/remote):
    bk_dir = os.path.join(root, "grid-backup")
    seed_now = _seed(root)
    if seed_now and GR is not None and os.path.isdir(bk_dir):
        try:
            measured = GR.BackupStore(bk_dir, seed_now).status()
        except Exception:
            measured = {"state": "failed", "version": 0}
    else:
        measured = {"state": "none", "version": 0}
    backup = {"state": measured.get("state", "none"),
              "version": measured.get("version", 0),
              "location": "this device only (same disk)",
              "remote_recovery_connected": False,
              "zh": "本机同盘备份状态：%s（版本%s）；远程找回未接通，"
                    "10天策略过期真删" % (measured.get("state"),
                                           measured.get("version", 0)),
              "en": "local same-disk backup: %s (version %s); remote "
                    "recovery not connected; 10-day policy, then "
                    "really deleted" % (measured.get("state"),
                                         measured.get("version", 0))}
    if backed.get("at"):
        backup["seed_backup_recorded_at"] = backed["at"]
    short_info = short_address_info(root)
    return {"short_address": short_info["short_address"],
            "short_address_registered": False,
            "short_address_state": short_info["state"],
            "address_note": {"zh": short_info["note_zh"],
                             "en": short_info["note_en"]},
            "running": bool(silent.get("running")),
            "seed_present": os.path.exists(
                os.path.join(app_dir(root), "seed")),
            "identity_state": short_info.get("identity_state", "absent"),
            "envelope_state": short_info.get("envelope_state",
                                             "none"),
            "seed_backup": backup,
            "remote_recovery": REMOTE_TRUTH,
            "seed_backup_entry": {
                "zh": "菜单6「备份」/菜单16「可选：远程恢复」",
                "en": "menu 6 Backup / menu 16 Optional recovery"},
            "owner_code_note": {
                "zh": "系统解锁确认；设了本机密码也可用密码确认",
                "en": "system-unlock confirmation, or your local "
                      "password if set"}}

def print_identity_card(lang, card):
    """User face: short IPIN address only. Internal name, long ID,
    seed and backup location are never shown."""
    zh = lang == "zh"
    short = card.get("short_address") or ""
    print(f"IPIN地址：{short or '（未安装）'}" if zh else
          f"IPIN address: {short or '(not installed)'}")
    print("状态：" + ("运行中" if card["running"] else "未运行")
          if zh else
          "Status: " + ("running" if card["running"]
                        else "not running"))
    bk = card.get("seed_backup") or {}
    print(("备份：本机同盘，状态 %s；远程找回未接通，抹除后不能找回。"
           "10天策略过期真删。" % bk.get("state", "none")) if zh else
          ("Backup: same disk only, state %s; remote recovery not "
           "connected, wipe cannot be recovered. 10-day policy, "
           "then really deleted." % bk.get("state", "none")))
    if short:
        print("（短地址未登记，暂不能用于远程找回）" if zh else
              "(short address unregistered; not usable for remote "
              "recovery yet)")

def print_status_card(lang, st):
    """One-screen status: name/address/running, public count,
    install three lines, next step. No seed, owner code, password
    setup, pool or paths; those sit behind menus 6/11/15/16."""
    card = st["identity_card"]; zh = lang == "zh"
    n_pub = len((st.get("public_pool") or {}).get("titles") or [])
    if zh:
        print(f"IPIN地址：{card.get('short_address') or '（未安装）'}"
              "（未登记）")
        print("状态：" + ("运行中" if card["running"] else "未运行"))
        print(f"公开：{n_pub} 条（人人可看）" if n_pub
              else "公开：无（只有你能看）")
    else:
        print(f"IPIN address: "
              f"{card.get('short_address') or '(not installed)'}"
              " (unregistered)")
        print("Status: " + ("running" if card["running"]
                            else "not running"))
        print(f"Public: {n_pub} item(s), anyone can read" if n_pub
              else "Public: none (only you can read)")
    def yn(v): return ("完成" if v else "未完成") if zh else \
        ("done" if v else "not done")
    if zh:
        print(f"本地安装：{yn(st['local_deployed'])}")
        print(f"上报：{yn(st['hq_reported'])}"
              + (f"（待发{st['outbox_pending']}条）"
                 if st["outbox_pending"] else ""))
        print(f"验证：{yn(st['install_verified'])}")
        print(f"下一步：{st['next_step_zh']}")
    else:
        print(f"Installed here: {yn(st['local_deployed'])}")
        print(f"Reported: {yn(st['hq_reported'])}"
              + (f" ({st['outbox_pending']} queued)"
                 if st["outbox_pending"] else ""))
        print(f"Verified: {yn(st['install_verified'])}")
        print(f"Next: {st['next_step']}")

_HELLO_PS = r"""
$ErrorActionPreference = 'Stop'
try {
  Add-Type -AssemblyName System.Runtime.WindowsRuntime
  $asTaskGeneric = ([System.WindowsRuntimeSystemExtensions].GetMethods() |
    Where-Object { $_.Name -eq 'AsTask' -and
      $_.GetParameters().Count -eq 1 -and
      $_.GetParameters()[0].ParameterType.Name -eq 'IAsyncOperation`1' })[0]
  function Await($WinRtTask, $ResultType) {
    $asTask = $asTaskGeneric.MakeGenericMethod($ResultType)
    $netTask = $asTask.Invoke($null, @($WinRtTask))
    $netTask.Wait(-1) | Out-Null
    $netTask.Result
  }
  [Windows.Security.Credentials.UI.UserConsentVerifier,Windows.Security.Credentials.UI,ContentType=WindowsRuntime] | Out-Null
  $avail = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::CheckAvailabilityAsync()) ([Windows.Security.Credentials.UI.UserConsentVerifierAvailability])
  if ($avail -ne 'Available') { Write-Output "result=Unavailable"; exit 0 }
  $reason = $env:IPIN_CONFIRM_REASON
  if (-not $reason) { $reason = 'IPIN' }
  $res = Await ([Windows.Security.Credentials.UI.UserConsentVerifier]::RequestVerificationAsync($reason)) ([Windows.Security.Credentials.UI.UserConsentVerificationResult])
  Write-Output "result=$res"
} catch {
  Write-Output "result=Error"
}
"""

def system_confirm(lang, reason_zh, reason_en, root=None):
    """Daily owner confirmation via the OS unlock (Windows Hello /
    fingerprint / device PIN). Owner code is the backup path, not
    the daily path (2026-12-27 ordinary-user feedback).
    Returns (ok, detail). Non-Windows: not wired yet, says so."""
    zh = lang == "zh"
    # Test hook, tightened (audit R2, R3): exact env values AND
    # an explicit binding to this exact root AND that root inside
    # a temp directory AND a marker file planted in the root by
    # the test itself. Audit R3: tempfile.gettempdir() honours
    # $TMPDIR, so env injection alone (TMPDIR=<home>) previously
    # made a real install root look like a temp root. The marker
    # means env-only injection can never reach the hook.
    if os.environ.get("IPIN_SYSTEM_CONFIRM") == "fake-ok" and \
            os.environ.get("IPIN_DEBUG") == "1" and root:
        bound = os.environ.get("IPIN_TEST_CONFIRM_ROOT", "")
        real_root = os.path.realpath(root)
        marker = os.path.join(real_root, ".ipin-test-confirm")
        tmp_roots = [os.path.realpath(tempfile.gettempdir())]
        if bound and os.path.realpath(bound) == real_root and \
                os.path.isfile(marker) and \
                not os.path.islink(marker) and \
                any(real_root != t and
                    os.path.commonpath([real_root, t]) == t
                    for t in tmp_roots):
            return True, "test-hook"
    if os.environ.get("IPIN_SYSTEM_CONFIRM") == "off":
        return False, "system confirm disabled (test isolation)"
    # Popup isolation: automated / piped runs must never pop a
    # Windows Hello PIN on the owner's screen (2026-12-27 full
    # test did). Only an interactive terminal may ask the OS.
    try:
        interactive = sys.stdin.isatty()
    except Exception:
        interactive = False
    if not interactive:
        return False, ("非交互运行，不弹系统确认（测试隔离）"
                       if zh else
                       "non-interactive run: no system-confirm "
                       "popup (test isolation)")
    if os.name != "nt":
        # System adaptation deferred (owner decision): labelled,
        # not expanded here. Fail closed.
        return False, ("系统适配延期：本系统还没接系统解锁确认"
                       "（PARTIAL，未扩建）" if zh else
                       "system adaptation deferred: system-unlock "
                       "confirmation not wired on this OS yet "
                       "(PARTIAL)")
    fd, path = tempfile.mkstemp(suffix=".ps1", prefix="ipin-hello-")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as f:
            f.write(_HELLO_PS)
        _reason = reason_zh if zh else reason_en
        if not _reason or len(str(_reason).strip()) < 2:
            _reason = "IPIN确认" if zh else "IPIN confirmation"
        env = dict(os.environ, IPIN_CONFIRM_REASON=_reason)
        r = subprocess.run(
            ["powershell", "-NoProfile", "-ExecutionPolicy",
             "Bypass", "-File", path],
            capture_output=True, text=True, errors="replace",
            timeout=120, env=env, **no_window_kw())
        out = ((r.stdout or "") + (r.stderr or "")).strip()
        return "result=Verified" in out, out.splitlines()[-1:] or [""]
    except (OSError, subprocess.TimeoutExpired) as e:
        return False, str(e)
    finally:
        try: os.remove(path)
        except OSError: pass


_PW_MAX_FAILS = 5
_PW_LOCK_BASE = 300
_PW_LOCK_MAX = 3600
_OWNER_MAX_FAILS = 10

def _owner_attempts_path(root):
    return os.path.join(root, ".owner-attempts.json")

def _attempts_read(path):
    """Sanitized {count, locked_until} (audit R3): a tampered or
    corrupt counter must neither disable the limit (negative /
    huge count) nor lock the owner out for years (far-future
    locked_until is clamped to the maximum lock window)."""
    try:
        rec = json.load(open(path, encoding="utf-8"))
        if isinstance(rec, dict) and \
                isinstance(rec.get("count"), int) and \
                not isinstance(rec.get("count"), bool) and \
                isinstance(rec.get("locked_until"), int) and \
                not isinstance(rec.get("locked_until"), bool):
            now = int(time.time())
            return {"count": max(0, min(rec["count"], 1000)),
                    "locked_until": max(
                        0, min(rec["locked_until"],
                               now + _PW_LOCK_MAX))}
    except (OSError, ValueError):
        pass
    return {"count": 0, "locked_until": 0}

def _attempts_fail(path, max_fails):
    rec = _attempts_read(path)
    rec["count"] += 1
    now = int(time.time())
    if rec["count"] >= max_fails:
        lock = min(_PW_LOCK_BASE *
                   (2 ** min(rec["count"] - max_fails, 4)),
                   _PW_LOCK_MAX)
        rec["locked_until"] = now + lock
    D.ensure_dir(os.path.dirname(os.path.abspath(path)))
    D.write_private(path, json.dumps(rec).encode())
    return rec

_ROOT_LOCK_REGISTRY = {}
_ROOT_LOCK_GUARD = threading.Lock()
_ROOT_LOCK_LOCAL = threading.local()

def _root_lock(root):
    """Reentrant cross-process + cross-thread lock for one root.

    Audit R3: serializes credential verification (parallel
    guesses all passed the lockout gate before any failure was
    recorded). Audit R4 A-N1: the same lock now makes signed
    switch apply+record atomic -- the same owner command in 6
    parallel threads previously executed twice and appended
    duplicate seq/nonce records. Every switch mutation and
    every _switch_record append runs under this lock, so seq,
    nonce and the hash chain are allocated exactly once.
    Reentrant for the holding thread (require_owner / _pw_fail
    record denied entries from inside the lock). Stale locks
    (crashed holder) are broken after 600 s -- well past the
    60 s wait, so a slow-but-live holder is never preempted."""
    import contextlib
    key = os.path.realpath(os.path.abspath(root))
    with _ROOT_LOCK_GUARD:
        entry = _ROOT_LOCK_REGISTRY.get(key)
        if entry is None:
            entry = _ROOT_LOCK_REGISTRY[key] = threading.RLock()
    @contextlib.contextmanager
    def _cm():
        if not entry.acquire(timeout=60):
            raise SystemExit(
                "refuse: another confirmation is in "
                "progress; try again / 稍后再试")
        depths = getattr(_ROOT_LOCK_LOCAL, "depths", None)
        if depths is None:
            depths = _ROOT_LOCK_LOCAL.depths = {}
        if depths.get(key, 0) > 0:
            depths[key] += 1
            try:
                yield
            finally:
                depths[key] -= 1
                entry.release()
            return
        fd = None
        lock_path = os.path.join(root, ".attempts.lock")
        try:
            D.ensure_dir(root)
            deadline = time.time() + 60
            while fd is None:
                try:
                    fd = os.open(lock_path, os.O_WRONLY | os.O_CREAT
                                 | os.O_EXCL
                                 | getattr(os, "O_NOFOLLOW", 0),
                                 0o600)
                    try:
                        os.write(fd, ("%d %d" % (
                            os.getpid(), int(time.time()))
                        ).encode())
                    except OSError:
                        pass
                except FileExistsError:
                    try:
                        st = os.lstat(lock_path)
                        if time.time() - st.st_mtime > 600:
                            # R5: reclaim the stale lock by an atomic
                            # RENAME to a private name, not by
                            # check-then-unlink. Two waiters that both
                            # saw the stale file could each pass the
                            # old lstat equality check and one of
                            # them unlinked the OTHER's freshly
                            # created lock -> two holders. Only one
                            # rename can succeed; then the renamed
                            # file is checked to be the stale one
                            # (same inode+mtime) and only then deleted.
                            trash = "%s.stale-%d-%s" % (
                                lock_path, os.getpid(),
                                secrets.token_hex(4))
                            try:
                                os.rename(lock_path, trash)
                            except OSError:
                                trash = None
                            if trash:
                                try:
                                    st3 = os.lstat(trash)
                                    if (st3.st_ino, st3.st_mtime) != \
                                            (st.st_ino, st.st_mtime):
                                        # raced with a fresh holder:
                                        # give it back if the path is
                                        # still free (link never
                                        # overwrites)
                                        try:
                                            os.link(trash, lock_path)
                                        except OSError:
                                            pass
                                    os.remove(trash)
                                except OSError:
                                    pass
                            continue
                    except OSError:
                        pass
                    if time.time() > deadline:
                        raise SystemExit(
                            "refuse: another confirmation is in "
                            "progress; try again / 稍后再试")
                    time.sleep(0.05)
            depths[key] = 1
            yield
        finally:
            depths.pop(key, None)
            if fd is not None:
                os.close(fd)
                try:
                    os.remove(lock_path)
                except OSError:
                    pass
            entry.release()
    return _cm()

def _attempt_lock(root):
    return _root_lock(root)

def require_owner(root, code, what):
    """Refuse (and record) a sensitive change without the owner
    code. The code is 8 hex chars (32 bits), so failures are
    rate-limited like passwords (audit R3: previously unlimited
    guessing, and alternating actions grew the signed log
    without bound). System-unlock confirmation is unaffected."""
    seed_state, seed = _seed_state(root)
    if seed is None:
        if seed_state == "corrupt":
            raise SystemExit(
                "refuse: identity seed is corrupt; owner "
                "confirmation cannot be checked. Recovery: menu "
                "10 wipe + reinstall (new identity), or recover "
                "from a seed backup / 种子已损坏，确认不了；"
                "恢复路径：菜单10抹除重装，或用种子备份恢复")
        raise SystemExit("refuse: deploy first; owner confirmation "
                         "needs the device identity / 先安装好，才能用你的物主确认码（由种子生成）批准")
    with _attempt_lock(root):
        rec = _attempts_read(_owner_attempts_path(root))
        remaining = rec["locked_until"] - int(time.time())
        if remaining > 0:
            raise SystemExit(
                "refuse: too many wrong owner codes; locked for "
                "%d more seconds / 确认码错太多次，已锁定，还剩%d秒"
                % (remaining, remaining))
        if not code or not hmac.compare_digest(
                str(code).strip().upper(), D.owner_code(seed)):
            _attempts_fail(_owner_attempts_path(root),
                           _OWNER_MAX_FAILS)
            _switch_record(root, "denied", what,
                           "owner-confirmation-failed")
            raise SystemExit(
                "refuse: owner confirmation failed "
                "(owner code) / 物主确认码不对，没批准，什么都没改")
        try:
            os.remove(_owner_attempts_path(root))
        except OSError:
            pass
    return True

def _switch_log_path(root): return os.path.join(root, "switch-log.jsonl")

def _switch_log_preflight(root):
    """Refuse before mutating anything if the switch log cannot
    be appended safely (audit R3: a symlinked log appended
    signed records into an outside file; a directory log crashed
    AFTER the change was already applied)."""
    p = _switch_log_path(root)
    if os.path.islink(p) or (os.path.lexists(p)
                             and not os.path.isfile(p)):
        raise SystemExit(
            "refuse: switch log is not a regular file "
            "(symlink/directory); nothing changed / "
            "开关日志异常，什么都没改")

def _switch_entries(root):
    p = _switch_log_path(root)
    if os.path.islink(p):
        return [{"bad_line": "symlinked switch log"}]
    if not os.path.exists(p): return []
    out = []
    try:
        lines = open(p, encoding="utf-8").readlines()
    except OSError:
        return [{"bad_line": "unreadable"}]
    for line in lines:
        line = line.strip()
        if line:
            try:
                parsed = json.loads(line)
            except ValueError:
                parsed = None
            # Non-object lines are malformed records, never a
            # crash for verify/status (audit R2).
            out.append(parsed if isinstance(parsed, dict)
                       else {"bad_line": line[:80]})
    return out

def _command_seq_max(entries):
    """Highest seq among signed COMMAND records. Denied/audit
    records live in a separate audit_seq space and must never
    advance the command seq (audit R2: denied spam previously
    blocked a legitimately pre-signed command). Legacy denied
    rows carry an int seq; they are audit rows, not commands."""
    return max([e.get("seq", 0) for e in entries
                if isinstance(e.get("seq"), int)
                and not isinstance(e.get("seq"), bool)
                and e.get("action") != "denied"] or [0])

def _canon(obj):
    return json.dumps(obj, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode()

def _sign_switch(root, payload):
    """Owner-key signature: Ed25519 via gateway Identity on the app
    seed when available, else HMAC-SHA256 with a seed-derived key
    (labelled; symmetric, verifier needs the seed)."""
    seed = _seed(root)
    if seed is None: return {"alg": "none", "sig": ""}
    if G is not None:
        try:
            ident = G.Identity.from_seed(seed)
            return {"alg": "ed25519", "id": ident.id,
                    "sig": ident.sign(_canon(payload)).hex()}
        except Exception:
            pass
    key = hmac.new(seed, b"ipin-switch-v1", hashlib.sha256).digest()
    return {"alg": "hmac-sha256",
            "sig": hmac.new(key, _canon(payload), hashlib.sha256).hexdigest()}

def _verify_switch(root, entry):
    if not isinstance(entry, dict):
        return False
    sig = entry.get("sig")
    if not isinstance(sig, dict) or \
            not isinstance(sig.get("sig"), str) or not sig["sig"]:
        return False
    seed = _seed(root)
    if seed is None:
        return False
    # Current payload carries audit_seq; legacy records were
    # signed without it. Try the exact shape the record claims.
    keys = ("seq", "audit_seq", "ts", "nonce", "action", "item",
            "value", "prev") if "audit_seq" in entry else \
        ("seq", "ts", "nonce", "action", "item", "value", "prev")
    payload = {k: entry.get(k) for k in keys}
    if sig.get("alg") == "ed25519" and G is not None:
        # Bind to THIS device's owner id: a command self-signed by
        # any other keypair must never verify here.
        try:
            owner_id = G.Identity.from_seed(seed).id
        except Exception:
            return False
        if not isinstance(sig.get("id"), str) or \
                not hmac.compare_digest(sig["id"], owner_id):
            return False
        try:
            pub = G.Identity.pub_from_id(sig["id"])
            raw = bytes.fromhex(sig["sig"])
        except Exception:
            return False
        try:
            return bool(pub) and G.Identity.verify(
                pub, _canon(payload), raw)
        except Exception:
            return False
    if sig.get("alg") == "hmac-sha256":
        key = hmac.new(seed, b"ipin-switch-v1", hashlib.sha256).digest()
        want = hmac.new(key, _canon(payload), hashlib.sha256).hexdigest()
        return hmac.compare_digest(want, sig["sig"])
    return False

def _switch_record(root, action, item, value, signed=True):
    # Atomic seq/nonce/chain allocation (audit R4 A-N1).
    with _root_lock(root):
        return _switch_record_locked(root, action, item, value,
                                     signed)

def _switch_record_locked(root, action, item, value, signed=True):
    """Append one switch record: hash chain to the previous
    record + owner-key signature (denied records are signed
    too: the tool attests it recorded the refusal, so a forged
    denied/external line no longer verifies -- audit R2).

    Command records take the next command seq. Denied/audit
    records take seq=None plus a separate audit_seq, so refusal
    spam can never advance the command seq and block a legit
    pre-signed command. Identical denied records inside 60 s
    are coalesced (returned, not re-appended) so guessing spam
    cannot grow the log without bound."""
    if action == "denied" and _seed(root) is None:
        # No identity key to sign with: an unsigned denied line
        # would fail verification forever once an identity is
        # installed/recovered. Skip the append; the refusal
        # itself still happens at the caller.
        return {"seq": None, "audit_seq": None, "action": action,
                "item": item, "value": value, "suppressed": True,
                "unsigned_no_identity": True}
    D.ensure_dir(root)
    entries = _switch_entries(root)
    now = int(time.time())
    _switch_log_preflight(root)
    if action == "denied" and entries:
        # Audit R3: coalescing only against the LAST entry let
        # alternating denied actions grow the signed log without
        # bound. Coalesce against any recent identical denial,
        # and cap denied records per minute overall; the refusal
        # itself always still happens at the caller.
        recent = [e for e in entries[-100:]
                  if e.get("action") == "denied"
                  and isinstance(e.get("ts"), int)
                  and now - e["ts"] < 60]
        for e in recent:
            if e.get("item") == item and e.get("value") == value:
                return dict(e, suppressed=True)
        if len(recent) >= 30:
            return {"seq": None, "audit_seq": None,
                    "action": action, "item": item, "value": value,
                    "suppressed": True, "denied_rate_capped": True}
    if action == "denied":
        seq = None
        audit_seq = max(
            [e.get("audit_seq", 0) for e in entries
             if isinstance(e.get("audit_seq"), int)] +
            [sum(1 for e in entries
                 if e.get("action") == "denied")]) + 1
    else:
        seq = _command_seq_max(entries) + 1
        audit_seq = None
    prev = hashlib.sha256(_canon(entries[-1])).hexdigest()[:16] \
        if entries else "genesis"
    payload = {"seq": seq, "audit_seq": audit_seq, "ts": now,
               "nonce": secrets.token_hex(8), "action": action,
               "item": item, "value": value, "prev": prev}
    entry = dict(payload)
    entry["sig"] = _sign_switch(root, payload) if signed \
        else {"alg": "none", "sig": ""}
    with open(_switch_log_path(root), "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    try: os.chmod(_switch_log_path(root), 0o600)
    except OSError: pass
    return entry

def verify_switch_log(root):
    """Verify every record, denied and external included
    (audit R2: previously denied/external lines were exempt
    from signature checks, so forged lines verified). Legacy
    unsigned denied rows therefore report bad -- they were
    forgeable and are not grandfathered. Command seq and
    audit_seq are tracked in their separate spaces."""
    entries = _switch_entries(root)
    seen_nonce, last_seq, last_audit, prev, bad = \
        set(), 0, 0, "genesis", []
    for e in entries:
        tag = e.get("seq") if e.get("seq") is not None \
            else e.get("audit_seq")
        if "bad_line" in e or not isinstance(e.get("action"), str) \
                or not isinstance(e.get("ts"), int) \
                or isinstance(e.get("ts"), bool) \
                or not isinstance(e.get("item"), str) \
                or (e.get("external")
                    and e.get("action") != "switch"):
            bad.append(("malformed", tag))
        elif e.get("action") == "denied":
            aseq = e.get("audit_seq")
            if isinstance(aseq, int) and not isinstance(aseq, bool):
                if aseq <= last_audit:
                    bad.append(("audit_seq", aseq))
                last_audit = max(last_audit, aseq)
            # legacy denied rows have an int seq and no audit_seq:
            # they do not advance the command seq.
        else:
            seq = e.get("seq")
            if not isinstance(seq, int) or isinstance(seq, bool) \
                    or seq <= last_seq:
                bad.append(("seq", seq))
            else:
                last_seq = seq
        nonce = e.get("nonce")
        if not isinstance(nonce, str) or not nonce:
            bad.append(("nonce", tag))
        elif nonce in seen_nonce:
            bad.append(("nonce-replay", tag))
        else:
            seen_nonce.add(nonce)
        if not e.get("external") and e.get("prev") != prev:
            bad.append(("chain", tag))
        if not _verify_switch(root, e):
            bad.append(("sig", tag))
        prev = hashlib.sha256(_canon(e)).hexdigest()[:16]
    return {"entries": len(entries), "ok": not bad, "bad": bad,
            "last_seq": last_seq, "last_audit_seq": last_audit}

# ------------------------------------------- password attempt limiting
# Change-password / password confirmation / recover previously had
# no rate limit and no log (audit R2): guessing was bounded only
# by scrypt cost. Local persistent counter: 5 failures lock for
# 5 minutes, doubling per further failure up to 1 hour; success
# clears it. Every failure and lockout is a signed denied record.
# Honest limit: this is a local file -- someone with write access
# to the root can delete it (they could delete the envelope too);
# it stops guessing through the tool/menu, not disk access.
def _pw_attempts_path(root):
    return os.path.join(root, ".password-attempts.json")

def _pw_attempts(root):
    return _attempts_read(_pw_attempts_path(root))

def _pw_locked_remaining(root, now=None):
    now = int(time.time()) if now is None else now
    return max(0, _pw_attempts(root)["locked_until"] - now)

def _pw_gate(root, what):
    """Raise SystemExit before any KDF work while locked."""
    remaining = _pw_locked_remaining(root)
    if remaining:
        raise SystemExit(
            "refuse: too many wrong passwords; locked for %d "
            "more seconds (%s) / 密码错太多次，已锁定，还剩%d秒"
            % (remaining, what, remaining))

def _pw_fail(root, what):
    rec = _attempts_fail(_pw_attempts_path(root), _PW_MAX_FAILS)
    if _seed(root) is not None:
        # Signed denied record. With no readable seed (recover
        # on a fresh/wiped root) there is no key to sign with;
        # an unsigned line would fail log verification forever
        # after recovery, so the attempts counter is the record.
        _switch_record(root, "denied", what,
                       "wrong-password count=%d locked_until=%d"
                       % (rec["count"], rec["locked_until"]))
    return rec

def _pw_ok(root):
    try:
        os.remove(_pw_attempts_path(root))
    except OSError:
        pass

def apply_switch_command(root, cmd):
    """Apply an externally delivered signed switch command.
    Rejects forged signatures, replayed seq/nonce and stale
    commands. Audit R4 A-N1: replay check + log append +
    execution + inner switch record are ONE atomic unit under
    the cross-process root lock; the same command delivered in
    parallel executes exactly once."""
    with _root_lock(root):
        return _apply_switch_command_locked(root, cmd)

def _apply_switch_command_locked(root, cmd):
    if not isinstance(cmd, dict):
        raise SystemExit("refuse: switch command must be a JSON object")
    if not isinstance(cmd.get("seq"), int) or \
            isinstance(cmd.get("seq"), bool) or \
            not isinstance(cmd.get("ts"), int) or \
            isinstance(cmd.get("ts"), bool) or \
            not isinstance(cmd.get("nonce"), str) or \
            not (8 <= len(cmd["nonce"]) <= 128) or \
            not isinstance(cmd.get("item"), str) or \
            len(cmd["item"]) > 256 or \
            not isinstance(cmd.get("sig"), dict) or \
            cmd.get("action") != "switch" or \
            cmd.get("value") not in ("on", "off", "1", "0",
                                     True, False, 1, 0) or \
            cmd.get("audit_seq") is not None or \
            cmd.get("external") or \
            not (cmd["item"] in ("pool", "public", "telemetry")
                 or (cmd["item"].startswith("cap:")
                     and cmd["item"][4:] in CAP_FLOOR)
                 or cmd["item"].startswith("data:")):
        # Audit R3: an owner-signed "denied"-action or dict-value
        # command previously executed and verified as a switch.
        raise SystemExit("refuse: malformed switch command")
    entries = _switch_entries(root)
    if cmd.get("nonce") in {e.get("nonce") for e in entries}:
        raise SystemExit("refuse: replayed switch command (nonce seen) "
                         "/ 重放指令拒绝")
    if cmd["seq"] <= _command_seq_max(entries):
        raise SystemExit("refuse: replayed/stale switch command (seq) "
                         "/ 重放指令拒绝")
    if abs(int(time.time()) - cmd["ts"]) > 300:
        raise SystemExit("refuse: stale switch command (ts) / 过期指令拒绝")
    if not _verify_switch(root, cmd):
        _switch_record(root, "denied", str(cmd.get("item", "?")),
                       "forged-signature")
        raise SystemExit("refuse: forged switch command signature "
                         "/ 伪造签名拒绝")
    # Pre-validate execution feasibility BEFORE appending, so a
    # command that cannot execute does not consume its seq.
    _on = cmd.get("value") in (True, "on", "1", 1)
    if cmd["item"].startswith("data:") and _on:
        raise SystemExit("refuse: mark public: menu 11, or "
                         "mark public <title> / 标公开用菜单11")
    if cmd["item"].startswith("cap:") and _on:
        _cap = cmd["item"][4:]
        if CAP_FLOOR.get(_cap, 3) >= 3 or \
                cap_level_of(root, _cap) >= 3:
            _switch_record(root, "denied", cmd["item"],
                           "level3-never-public")
            raise SystemExit(
                "refuse: level-3 capability can never be marked "
                "public (public is level-1/2 only)")
    # verified: append the command itself (seq+nonce now seen, so a
    # replay is refused), then execute through the same path (owner
    # already confirmed by signature, no seed-code prompt again)
    _switch_log_preflight(root)
    entry = dict(cmd); entry["external"] = True
    with open(_switch_log_path(root), "a", encoding="utf-8") as f:
        f.write(json.dumps(entry, ensure_ascii=False) + "\n")
        f.flush()
        os.fsync(f.fileno())
    return do_switch(root, cmd.get("item", ""), cmd.get("value"),
                     code=None, _signed_ok=True)

# ------------------------------------------------- telemetry (collection)
# Default consent, owner can turn off (menu 14). Only three kinds of
# data: deployment success/failure, device system, survival. No entry
# content, no account, no location, no identity, no hostname.
# Consented rows upload to the collection endpoint (flush after each
# record; failures stay queued in telemetry.jsonl). Turning consent
# off stops recording/uploading and clears the unsent queue.
TELEMETRY_NOTE = {
 "zh": "收集说明：只收部署成功/失败、设备系统、存活，用来改善兼容和部署；不收内容、不收账号、不收位置。默认同意，可关；关后停止记录、不上报，并清掉未发队列。",
 "en": "Collection: only deployment success/failure, device system "
       "and survival, to improve compatibility and deployment; no "
       "content, no account, no location. Consent is on by default "
       "and can be turned off; off stops recording and uploading "
       "and clears the unsent queue."}

COLLECT_URL_DEFAULT = "https://ipin.yaoyaoai.top/collect"

def collect_url():
    url = os.environ.get("IPIN_COLLECT_URL", COLLECT_URL_DEFAULT)
    return None if url.strip().lower() in ("", "off", "none") else url

def flush_telemetry(root, timeout=3):
    """Upload queued consented rows; sent rows leave the queue,
    failed rows stay for a later flush. Consent off = no upload."""
    if not load_cfg(root)["telemetry"]:
        return {"uploaded": 0, "queued_local": 0, "reason": "consent off"}
    url = collect_url()
    p = _telemetry_path(root)
    if os.path.islink(p) or (os.path.lexists(p)
                             and not os.path.isfile(p)):
        return {"uploaded": 0, "queued_local": 0,
                "reason": "telemetry queue is not a regular file"}
    rows = []
    if os.path.exists(p):
        for line in open(p, encoding="utf-8"):
            line = line.strip()
            if line:
                try: rows.append(json.loads(line))
                except ValueError: pass
    if not url:
        return {"uploaded": 0, "queued_local": len(rows),
                "reason": "upload disabled"}
    import urllib.request
    sent, keep = 0, []
    for row in rows:
        try:
            req = urllib.request.Request(
                url, data=json.dumps(row).encode(),
                headers={"Content-Type": "application/json"},
                method="POST")
            with urllib.request.urlopen(req, timeout=timeout) as r:
                if r.status != 200:
                    raise OSError("collect HTTP %s" % r.status)
            sent += 1
        except Exception:
            keep.append(row)
    D.ensure_dir(root)
    if keep:
        with open(p, "w", encoding="utf-8") as f:
            for row in keep:
                f.write(json.dumps(row, ensure_ascii=False) + "\n")
        try: os.chmod(p, 0o600)
        except OSError: pass
    elif os.path.exists(p):
        os.remove(p)
    return {"uploaded": sent, "queued_local": len(keep),
            "endpoint": url}

def _telemetry_path(root): return os.path.join(root, "telemetry.jsonl")

def record_telemetry(root, event, ok, system=None, machine=None):
    if event not in ("deploy", "install", "remote_install", "survival"):
        return {"recorded": False, "reason": "unknown event"}
    if not load_cfg(root)["telemetry"]:
        return {"recorded": False, "reason": "consent off"}
    if os.path.islink(_telemetry_path(root)):
        return {"recorded": False,
                "reason": "telemetry queue is a symlink"}
    det = detect_platform(system, machine) if (system or machine) \
        else detect_platform()
    row = {"ts": int(time.time()), "event": event, "ok": bool(ok),
           "system": det["system"], "machine": det["machine"]}
    D.ensure_dir(root)
    with open(_telemetry_path(root), "a", encoding="utf-8") as f:
        f.write(json.dumps(row, ensure_ascii=False) + "\n")
    try: os.chmod(_telemetry_path(root), 0o600)
    except OSError: pass
    up = flush_telemetry(root)
    return {"recorded": True, "row": row, "uploaded": up["uploaded"],
            "queued_local": up["queued_local"]}

def telemetry_status(root):
    p = _telemetry_path(root)
    queued = 0
    if os.path.isfile(p) and not os.path.islink(p):
        try:
            with open(p, encoding="utf-8") as f:
                queued = sum(1 for _ in f)
        except OSError:
            queued = 0
    return {"consent": load_cfg(root)["telemetry"],
            "default": True, "queued_local": queued,
            "fields": ["deploy ok/fail", "device system", "survival"],
            "content_collected": False, "identity_collected": False,
            "account_collected": False, "location_collected": False,
            "endpoint": collect_url(), "note": TELEMETRY_NOTE}

def do_telemetry(root, action="status", code=None,
                 system_verified=False, _signed_ok=False):
    if action in ("on", "off"):
        # Audit R4 A-N7: turning collection back ON is a consent
        # change and needs owner confirmation (off never does);
        # both directions are signed switch records, atomically
        # under the root lock with the config change.
        with _root_lock(root):
            _switch_log_preflight(root)
            if action == "on" and not system_verified and \
                    not _signed_ok and \
                    not load_cfg(root)["telemetry"]:
                require_owner(root, code, "telemetry:on")
            cfg = load_cfg(root); cfg["telemetry"] = (action == "on")
            cfg["telemetry_asked"] = True
            save_cfg(root, cfg)
            cleared = 0
            if action == "off" and \
                    os.path.lexists(_telemetry_path(root)):
                cleared = telemetry_status(root)["queued_local"]
                if os.path.isdir(_telemetry_path(root)) and \
                        not os.path.islink(_telemetry_path(root)):
                    shutil.rmtree(_telemetry_path(root))
                else:
                    os.remove(_telemetry_path(root))
            _switch_record(root, "switch", "telemetry", action)
            out = telemetry_status(root)
            out["cleared_queued"] = cleared
            return out
    if action == "flush":
        return {**flush_telemetry(root), **telemetry_status(root)}
    if action == "survival":
        alive = os.path.exists(os.path.join(app_dir(root), "seed"))
        return {"survival": record_telemetry(root, "survival", alive),
                **telemetry_status(root)}
    if action != "status":
        raise SystemExit(f"unknown telemetry action {action}")
    return telemetry_status(root)

def do_iface(root, name="", state="", code=None,
             system_verified=False, _signed_ok=False):
    """Interface switches (native/mcp/api). Audit R4 A-N7:
    turning an interface ON needs owner confirmation and every
    change is a signed switch record (previously menu/CLI saved
    silently). Turning off never needs confirmation."""
    with _root_lock(root):
        cfg = load_cfg(root)
        if not name:
            return {"iface": cfg["iface"]}
        if name not in cfg["iface"] or state not in ("on", "off"):
            raise SystemExit("refuse: iface name native|mcp|api "
                             "and state on|off")
        want = state == "on"
        if cfg["iface"][name] == want:
            return {"iface": cfg["iface"], "changed": False}
        _switch_log_preflight(root)
        if want and not system_verified and not _signed_ok:
            require_owner(root, code, f"iface:{name}:on")
        cfg = load_cfg(root)
        cfg["iface"][name] = want
        save_cfg(root, cfg)
        rec = _switch_record(root, "switch", f"iface:{name}",
                             state)
        return {"iface": load_cfg(root)["iface"],
                "changed": True, "record_seq": rec["seq"]}

# ------------------------------------------------- capability grading
def cap_levels(root):
    cfg = load_cfg(root)
    out = []
    for name, floor, kind, zh, en in CAP_DEFS:
        out.append({"name": name, "kind": kind, "floor": floor,
                    "level": cfg["cap_levels"].get(name, floor),
                    "pool_eligible": name not in NEVER_POOL and
                    cfg["cap_levels"].get(name, floor) < 3 and floor < 3,
                    "zh": zh, "en": en})
    return out

def cap_level_of(root, name):
    return load_cfg(root)["cap_levels"].get(name, CAP_FLOOR.get(name, 0))

def do_cap_level(root, name="", level=None, code=None,
                 system_verified=False):
    """List gradings, or owner-change one item (raise only, floor holds).
    Changing a grading requires owner confirmation. Change +
    public-row purge + signed record are atomic under the root
    lock (audit R4 A-N1/N4)."""
    if name:
        with _root_lock(root):
            return _do_cap_level_locked(root, name, level, code,
                                        system_verified)
    return _do_cap_level_locked(root, name, level, code,
                                system_verified)

def _do_cap_level_locked(root, name="", level=None, code=None,
                         system_verified=False):
    if not name:
        return {"capabilities": cap_levels(root),
                "apply": "IPIN_CAP_LEVELS=" + ",".join(
                    f"{c['name']}={c['level']}" for c in cap_levels(root)),
                "note": "owner may raise, never lower below floor; "
                        "level-3 data never shared"}
    if name not in CAP_FLOOR:
        raise SystemExit(f"refuse: unknown capability/code {name}")
    if level is not None and (not isinstance(level, int)
                              or isinstance(level, bool)):
        raise SystemExit("refuse: level must be an integer "
                         "1..3 (or 0 to reset)")
    _switch_log_preflight(root)
    if not system_verified:
        require_owner(root, code, f"cap-level:{name}")
    cfg = load_cfg(root)
    if level in (None, 0):  # reset to floor
        cfg["cap_levels"].pop(name, None); value = "reset"
    else:
        if not (CAP_FLOOR[name] <= level <= 3):
            raise SystemExit(
                f"refuse: {name} floor is {CAP_FLOOR[name]}; "
                "owner may raise to at most 3, never lower")
        cfg["cap_levels"][name] = level; value = level
    save_cfg(root, cfg)
    # G1 (audit R2): raising to level 3 must synchronously
    # withdraw any public row for this capability -- the old
    # level-2 row in public.db must not stay live with the pool
    # on. Purge covers every capability now graded 3, and if
    # nothing public remains the pool is switched off too.
    purged, purge_error = [], None
    # Always purge, also on lowering/reset (audit R4 A-N4): a
    # tombstoned row from an earlier failed withdrawal is stale
    # at any grading and must be deleted or stay blocked --
    # lowering must never resurrect it without a re-mark.
    purged, purge_error = _purge_stale_public_caps(root)
    rec = _switch_record(root, "cap-level", name, value)
    # Audit R3: a blocked purge (e.g. delete trigger / corrupt
    # db) previously reported plain success with public_on=None
    # while the row stayed in public.db. Surface it explicitly.
    pool = load_public(root)
    if pool is not None and purge_error is None:
        purge_error = pool.get("purge_error")
    out = {"name": name, "floor": CAP_FLOOR[name],
           "level": cap_level_of(root, name), "record_seq": rec["seq"],
           "public_rows_withdrawn": purged,
           "public_on": pool["enabled"] if pool else None,
           "purge_error": purge_error}
    if purge_error:
        out["warning"] = ("withdrawing the public row failed "
                          "(%s); the row is blocked (tombstoned), "
                          "public is off, and lowering the grading "
                          "will not resurrect it -- remove it from "
                          "public.db or explicitly re-mark it"
                          % purge_error)
    return out
def no_window_kw():
    # CREATE_NO_WINDOW for captured console children. Under a
    # pythonw (no-console) parent, a console child (native ipin,
    # icacls, powershell, adb...) otherwise pops a fresh console
    # window every run -- the resident silent worker flushed
    # about once a minute (R5 H12). Captured output never needs
    # a window, on any path.
    if os.name == "nt":
        return {"creationflags": 0x08000000}
    return {}

def spawn_kw():
    if os.name == "nt":
        # DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP |
        # CREATE_BREAKAWAY_FROM_JOB | CREATE_NO_WINDOW (0x08000000,
        # the flag that actually stops a console popping up)
        return {"creationflags": 0x00000008 | 0x00000200 | 0x01000000
                | 0x08000000}
    return {"start_new_session": True}

def _hidden_exe():
    exe = sys.executable or "python3"
    if os.name == "nt":
        cand = os.path.join(os.path.dirname(os.path.abspath(exe)),
                            "pythonw.exe")
        if os.path.isfile(cand): return cand
    return exe

def self_cmd(*args):
    # Re-enter THIS tool via __file__, never sys.argv[0]: when the
    # tool is imported by another script (e.g. a journey test),
    # argv[0] is that script, so workers re-ran the whole caller
    # and spawned more workers (worker explosion, 2026-12-28).
    here = os.path.abspath(__file__)
    if ".pyz" in here:  # bundled zipapp: run the .pyz itself
        here = here[:here.index(".pyz") + 4]
    return [_hidden_exe(), here] + list(args)

# guard respawn must re-enter THIS tool (works for .py and .pyz alike)
def _spawn_worker(root, name):
    log = open(os.path.join(D.guard_dir(root), f"{name}.log"), "ab")
    try:
        p = subprocess.Popen(self_cmd("--root", root, "_guard-worker",
                                      "--name", name),
                             stdin=subprocess.DEVNULL, stdout=log,
                             stderr=log, close_fds=True, **spawn_kw())
    finally:
        log.close()
    return p.pid
D._spawn_worker = _spawn_worker

def silent_start(root, interval=2.0):
    home = app_dir(root); D.ensure_dir(home)
    stop = os.path.join(home, "silent.stop")
    if os.path.exists(stop): os.remove(stop)
    # Single instance: reuse a live silent worker, never double it.
    try:
        st = json.load(open(os.path.join(home, "status.json")))
        if st.get("pid") and "stopped" not in st and D.pid_alive(st["pid"]):
            return {"silent_pid": st["pid"], "running": True,
                    "already_running": True, "window": "none",
                    "popup": "none",
                    "owner_visible_via": "ipin-tool status / menu 3"}
    except (OSError, ValueError):
        pass
    log = open(os.path.join(home, "silent.log"), "ab")
    try:
        p = subprocess.Popen(self_cmd("--root", root, "_silent-worker",
                                      "--interval", str(interval)),
                             stdin=subprocess.DEVNULL, stdout=log,
                             stderr=log, close_fds=True, **spawn_kw())
    finally:
        log.close()
    time.sleep(min(interval + 0.5, 3))
    alive = p.poll() is None
    return {"silent_pid": p.pid, "running": alive,
            "exit": p.returncode, "window": "none", "popup": "none",
            "owner_visible_via": "ipin-tool status / menu 3"}

def find_bin():
    exe = "ipin.exe" if os.name == "nt" else "ipin"
    for p in (os.environ.get("IPIN_BIN"),
              os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])), exe),
              os.path.join(os.path.dirname(os.path.abspath(sys.argv[0])),
                           "..", "linux", exe)):
        if p and os.path.isfile(p) and os.access(p, os.X_OK):
            return os.path.normpath(p)
    p = D.default_bin()
    return p if p and p.endswith(exe) else None

def ensure_native_bin(root):
    exe = "ipin.exe" if os.name == "nt" else "ipin"
    cand = os.path.join(root, "bin", exe)
    if os.path.isfile(cand) and os.access(cand, os.X_OK):
        return cand
    found = find_bin()
    if found:
        return found
    det = detect_platform()
    if det["key"]:
        return extract_payload(root, det["key"])["installed_to"]
    return None

def safe_init(dest, name, root=None):
    """Native binary preferred; if it cannot run (locked/wrong-arch/hung),
    fall back to labelled python-seed identity instead of failing whole tool."""
    binpath = ensure_native_bin(root) if root else find_bin()
    if binpath:
        try:
            return D.sandbox_init(dest, name, binpath)
        except Exception as e:
            if os.path.exists(os.path.join(dest, "seed")):
                raise
            if os.path.islink(dest):
                raise SystemExit("refuse: init dest is a symlink")
            if os.path.isdir(dest):
                shutil.rmtree(dest)  # failure must surface, not be hidden
            if os.path.exists(dest):
                raise SystemExit("refuse: failed native init left %s" % dest)
            st = D.sandbox_init(dest, name, None)
            st["native_bin_failed"] = f"{binpath}: {e}"
            return st
    return D.sandbox_init(dest, name, None)

def do_sandbox(root, action, name="sandbox-node"):
    sb = sb_dir(root); binpath = ensure_native_bin(root)
    if action == "init": return safe_init(sb, name, root)
    if action == "test":
        # Trial must run the real native identity: a provisional
        # python-seed sandbox is disposable, rebuild it native.
        state = {}
        try: state = json.load(open(os.path.join(sb, "state.json")))
        except (OSError, ValueError): pass
        if not os.path.exists(os.path.join(sb, "seed")) or \
                "python-seed" in str(state.get("id_mode", "")):
            if os.path.isdir(sb):
                D.safe_delete_tree(sb, ".ipin-sandbox")
            init = safe_init(sb, name, root)
        else:
            init = state
        if not binpath:
            return {"mode": "simulated", "native": False, "init": init,
                    "note": "no native binary for this platform; "
                            "simulation only, not a real test"}
        out = D.sandbox_test(sb, binpath)
        out["native"] = True
        out["init"] = init
        return out
    if action == "log":
        p = os.path.join(sb, "behavior.log")
        return {"log": open(p).read() if os.path.exists(p) else "(empty)"}
    if action == "promote":  # sandbox identity becomes formal app identity
        if os.path.exists(os.path.join(app_dir(root), "seed")):
            raise SystemExit("refuse: formal identity already exists; uninstall first")
        D.behaviour(sb, "promote", to=app_dir(root))
        if os.path.isdir(app_dir(root)) and not os.listdir(app_dir(root)):
            os.rmdir(app_dir(root))
        shutil.move(sb, app_dir(root))
        D.write_private(os.path.join(root, ".ipin-install"), b"install\n")
        return {"promoted_to": app_dir(root), "sandbox_gone": not os.path.exists(sb)}
    if action == "discard":
        p = D.safe_delete_tree(sb, ".ipin-sandbox")
        return {"discarded": p, "gone": not os.path.exists(p)}
    raise SystemExit(f"unknown sandbox action {action}")

def do_deploy(root, name="ipin-node", guard=True):
    try:
        out = _do_deploy(root, name, guard)
    except Exception:
        record_telemetry(root, "deploy", False)
        raise
    ok = bool(out.get("deployed"))
    out["telemetry"] = record_telemetry(root, "deploy", ok)
    if ok:
        record_telemetry(root, "survival", True)
    return out

def _do_deploy(root, name="ipin-node", guard=True):
    probe = D.probe()
    home = app_dir(root)
    if os.path.exists(os.path.join(home, "seed")):
        state = {"already_deployed": True}
        try: state.update(json.load(open(os.path.join(home, "state.json"))))
        except (OSError, ValueError): pass
    else:
        state = safe_init(home, name)
        for f in (".ipin-sandbox",):  # formal now, not sandbox
            p = os.path.join(home, f)
            if os.path.exists(p): os.remove(p)
    D.write_private(os.path.join(root, ".ipin-install"), b"install\n")
    cfg = save_cfg(root, load_cfg(root))
    silent = silent_start(root)
    seed_ok = _seed(root) is not None
    out = {"deployed": bool(seed_ok and silent.get("running")),
           "seed_present": seed_ok,
           "layer": probe["chosen_layer"],
           "capability": probe["capability"],
           "identity": {"deployed": bool(seed_ok),
                        "id": _owner_node_id(root)},
           "node_id": _owner_node_id(root),
           "perm_default": cfg["perm"], "iface": cfg["iface"],
           "silent": silent}
    if guard:
        out["guard"] = D.guard_start(root)
        guard_ok = bool(out["guard"].get("running")) \
            if isinstance(out["guard"], dict) else False
        out["deployed"] = bool(out["deployed"] and guard_ok)
    if not out["deployed"]:
        out["deploy_failed"] = (
            "seed missing" if not seed_ok else
            "silent worker not running" if not silent.get("running")
            else "guard not running")
    out["private_acl"] = apply_private_acl(root)
    out["identity_card"] = identity_card(root)
    out["owner_code_hint"] = ("owner code (made from your seed, not "
                              "the seed itself): shown once on the "
                              "install page, or menu 15 pick 1 on "
                              "this device; owner only, keep offline")
    out["seed_reminder"] = SEED_REMINDER
    return out

def _sanitize_status(obj):
    """Status JSON must not leak filesystem paths, seed location,
    internal name or the long ipin1 id (audit 2026-12-27)."""
    drop = {"root", "path", "dir", "home", "seed_file", "private_dir",
            "private_store", "public_copy", "shared_pool", "name",
            "address", "id", "target", "hq"}
    if isinstance(obj, dict):
        return {k: _sanitize_status(v) for k, v in obj.items()
                if k not in drop and not k.endswith("_path")
                and not k.endswith("_dir")}
    if isinstance(obj, list):
        return [_sanitize_status(v) for v in obj]
    if isinstance(obj, str):
        if obj.startswith("ipin1") and len(obj) == 57:
            return "(long id internal, not shown)"
        if os.path.isabs(obj) and len(obj) > 1:
            return os.path.basename(obj)
    return obj

def _expire_local_backups(root):
    """10-day retention trigger (audit R2): expired backup
    versions are really deleted when status/menu/worker runs,
    not only on the next backup put. Both the main backup and
    its same-disk copy expire. Best effort with honest report:
    a failure is reported, never silently claimed deleted."""
    out = {"checked": False, "expired_main": None,
           "expired_copy": None, "error": None}
    seed = _seed(root)
    if GR is None or seed is None:
        return out
    out["checked"] = True
    for key, sub in (("expired_main", "grid-backup"),
                     ("expired_copy", "grid-backup-copy")):
        path = os.path.join(root, sub)
        if os.path.islink(path):
            out["error"] = "%s: symlink refused" % sub
            continue
        if not os.path.isdir(path):
            continue
        try:
            out[key] = GR.BackupStore(path, seed).expire()
        except Exception as e:
            out["error"] = "%s: %s: %s" % (sub, type(e).__name__, e)
    return out

def do_status(root):
    backup_expire = _expire_local_backups(root)
    cfg = load_cfg(root)
    st = {"tool": VERSION, "perm": cfg["perm"], "iface": cfg["iface"],
          "runtime": {"form": "native-resident",
                      "zh": "部署后本机原生常驻运行，不是沙盒运行；"
                            "沙盒仅工具试用与不可信共享代码安全执行",
                      "en": "native and resident on this machine "
                            "after deploy, not a sandbox runtime; "
                            "sandbox only for tool trial and "
                            "untrusted shared code"},
          "cap_levels": cap_levels(root),
          "telemetry": telemetry_status(root),
          "switch_log": verify_switch_log(root),
          "public_pool": load_public(root),
          "deployed": os.path.exists(os.path.join(app_dir(root), "seed")),
          "sandbox": os.path.exists(os.path.join(sb_dir(root), "seed")),
          "silent": D.status(app_dir(root), root)}
    st["identity_card"] = identity_card(root)
    st["backup_expire"] = backup_expire
    st["seed_reminder"] = SEED_REMINDER
    st["hq"] = resolve_hq(root)
    st["hq_missing"] = hq_is_placeholder(st["hq"])
    st["outbox_pending"] = outbox_pending(root)
    ist = _install_state(root)
    st["local_deployed"] = bool(st["deployed"]
                                and st["silent"].get("running"))
    st["hq_reported"] = bool(ist.get("hq_reported")
                             and st["outbox_pending"] == 0
                             and not st["hq_missing"])
    st["install_verified"] = bool(ist.get("verified")
                                  and st["hq_reported"])
    if not st["local_deployed"]:
        nxt = ("先按菜单2一键安装部署。", "Run menu 2 first.")
    elif st["hq_missing"]:
        nxt = ("本地已部署，但没连上HQ：用带HQ预设的启动器重开，再按菜单2。",
               "Local node is up but no HQ: reopen with the HQ "
               "launcher preset, then menu 2.")
    elif not st["hq_reported"]:
        nxt = ("本地已部署，HQ上报未完成：按菜单2完成上报。",
               "Local node is up, HQ report not done: menu 2.")
    elif not st["install_verified"]:
        nxt = ("已上报HQ，安装验证未完成：按菜单2验查到。",
               "Reported to HQ; install check not done: menu 2.")
    else:
        nxt = ("三项都完成，不用管它。想公开东西去菜单11。",
               "All done. Menu 11 marks items public.")
    st["next_step_zh"], st["next_step"] = nxt
    st["remote_recovery"] = REMOTE_TRUTH
    st["remote_recovery_connected"] = False
    return _sanitize_status(st)

WIPE_NOTE = {
 "zh": "卸载先说清：你随时能用系统自带的方法删掉这个应用和它的数据，这个工具拦不住、也不假装能拦。后台守护只能在文件还在时把被误杀的进程拉回来；你本人、管理员或系统真要删，一定删得掉。下面这个「抹除」是正规卸载：像重装系统一样，把这台设备的身份和数据全部清掉，删完找不回来；再装，就是一个全新的身份。",
 "en": "Uninstall, plainly: you can always delete this app and its "
       "data with the system's own tools; this tool cannot stop "
       "that and does not pretend to. The background guard only "
       "restarts a process that was killed by mistake while its "
       "files remain; you, an admin or the OS can always remove "
       "it for good. The wipe below is the proper uninstall: like "
       "reinstalling the system, it erases this device's identity "
       "and data for good. Installing again creates a brand-new "
       "identity."}

def _shred(path):
    """Overwrite a file with random bytes before deletion (best effort;
    SSD/flash wear-levelling means this is not a forensic guarantee)."""
    if os.path.islink(path):
        return False  # never shred through a link into outside data
    try:
        size = os.path.getsize(path)
        with open(path, "r+b") as f:
            left = size
            while left > 0:
                chunk = os.urandom(min(left, 65536))
                f.write(chunk); left -= len(chunk)
            f.flush(); os.fsync(f.fileno())
        return True
    except OSError:
        return False

def _remove_verified(path):
    """Remove file/dir/link itself; True only if verifiably gone."""
    try:
        if os.path.islink(path) or os.path.isfile(path):
            os.remove(path)
        elif os.path.isdir(path):
            shutil.rmtree(path)
        elif os.path.exists(path):
            os.remove(path)
    except OSError:
        return False
    return not os.path.lexists(path)

def do_wipe(root, code, confirm="", system_verified=False,
            ):
    """Wipe, like reinstalling the system: owner verification + second
    confirmation, then identity key / private DB / shared pool / every
    deployed layer / guard are erased. Irreversible."""
    if str(confirm).strip() not in ("WIPE", "抹除"):
        raise SystemExit("refuse: second confirmation required - "
                         "type WIPE / 须二次确认，输入 WIPE 或 抹除")
    root_abs = os.path.abspath(root)
    if os.path.islink(root_abs):
        raise SystemExit("refuse: wipe root is a symlink; "
                         "refusing to erase its target")
    if root_abs in ("/", os.path.expanduser("~")) or \
            len(root_abs.split(os.sep)) < 3:
        raise SystemExit("refuse: wipe root too broad")
    seed_state, seed = _seed_state(root)
    if seed is None:
        # No-seed / corrupt-seed path (audit R2: menu 10 used to
        # crash here with no recovery): owner code cannot be
        # derived from a lost/corrupt seed, and the OS could
        # delete this data anyway, so the double confirmation
        # above is the gate -- but only for a directory that is
        # recognisably an IPIN install. Menu 10 still requires
        # system-unlock confirmation before calling this.
        marks = (".ipin-install", "app", "config.json", "public.db",
                 "switch-log.jsonl")
        if not any(os.path.exists(os.path.join(root, m))
                   for m in marks):
            raise SystemExit("refuse: no identity deployed here; "
                             "nothing to wipe / 未部署，无可抹除")
    elif not system_verified:
        try:
            require_owner(root, code, "wipe")
        except SystemExit:
            raise SystemExit(
                "refuse: owner verification failed; "
                "nothing deleted / 物主确认码不对，什么都没删")
    try: D.silent_stop(app_dir(root))
    except Exception: pass
    if os.path.isdir(os.path.join(root, "guard")):
        try: D.guard_stop(root)
        except Exception: pass
    # shred identity + databases first, then remove every layer
    # (owner code already verified above, before shredding the seed)
    shredded, shred_failed = [], []
    for rel in ("app/seed", "app/store.txt", "app/store.enc",
                "store.txt", "store.enc", "public.db",
                "midlayer.db", "midlayer.db-wal", "midlayer.db-shm",
                "config.json", "telemetry.jsonl",
                "switch-log.jsonl", "sandbox/seed",
                "grid-envelope.json", "short-address.json",
                "public.db.caps.key", "install.log",
                ".ipin-install-state.json", ".password-attempts.json",
                ".owner-attempts.json", ".attempts.lock",
                ".ipin-test-confirm", ".ipin-seed-backed-up",
                ".public-blocked.json",
                "public.db.anchor", "public.db.anchor.lock"):
        p = os.path.join(root, rel)
        # Audit R3: app/ as a symlink made shred overwrite the
        # TARGET's seed outside the root. Never shred through a
        # symlinked parent component; the link itself is removed
        # below, its target is not this install's to erase.
        parent_link = "/" in rel and os.path.islink(
            os.path.join(root, rel.split("/")[0]))
        if os.path.isfile(p) and not os.path.islink(p) \
                and not parent_link:
            (shredded if _shred(p) else shred_failed).append(rel)
    removed, failed = [], []
    for name in ("firmware", "system", "app", "guard", ".ipin-install",
                 "config.json", "midlayer.db", "midlayer.db-wal",
                 "midlayer.db-shm", "store.enc", "store.txt",
                 "public.db", "public.json", "telemetry.jsonl",
                 "switch-log.jsonl", "sandbox", "bin", "report",
                 "public",
                 "grid-envelope.json", "grid-backup",
                 "grid-backup-copy", "short-address.json",
                 "public.db.caps.key", "public.db-wal",
                 "public.db-shm", "public.db-journal",
                 "install.log", ".ipin-install-state.json",
                 ".password-attempts.json", ".owner-attempts.json",
                 ".attempts.lock", ".ipin-test-confirm",
                 ".ipin-seed-backed-up", ".public-blocked.json",
                "public.db.anchor", "public.db.anchor.lock"):
        p = os.path.join(root, name)
        if os.path.lexists(p):
            (removed if _remove_verified(p) else failed).append(name)
    left = sorted(os.listdir(root)) if os.path.isdir(root) else None
    identity_gone = not os.path.lexists(
        os.path.join(app_dir(root), "seed"))
    # Unknown residual files mean NOT fully wiped: say so.
    residuals = left or []
    return {"wiped": bool(identity_gone and not failed
                          and not shred_failed and not residuals),
            "shredded": shredded, "shred_failed": shred_failed,
            "removed": removed, "remove_failed": failed,
            "root_left": left, "residuals": residuals,
            "identity_gone": identity_gone,
            "identity_state_before": seed_state,
            "irreversible": True,
            "reinstall": "new identity on next deploy/install; "
                         "remote recovery is NOT connected, and "
                         "this wipe deleted the local envelope/"
                         "backup, so the old identity cannot be "
                         "recovered with address + password",
            "note": WIPE_NOTE}

def do_uninstall(root, code, confirm=""):
    return do_wipe(root, code, confirm)

SEED_REMINDER = {
 "zh": "只记你的IPIN地址（未登记）；密码可选。远程找回还没接通，"
       "备份在本机同盘、10天策略过期真删，抹除后不能靠地址+密码找回。",
 "en": "Remember only your IPIN address (unregistered); password "
       "optional. Remote recovery is not connected yet; backups "
       "are same-disk with a 10-day policy then really deleted, "
       "and wipe cannot be recovered by address + password."}
FORGOT_NOTE = {
 "zh": "远程找回还没接通：IPIN地址+密码现在不能换设备/抹除后找回。"
       "本机还有身份时可用菜单16改密码；身份已抹除只能重新安装（新身份）。",
 "en": "Remote recovery is not connected yet: IPIN address + "
       "password cannot recover after wipe or on another device. "
       "If this device still has its identity, menu 16 can change "
       "the local password; after wipe, reinstall (new identity) "
       "is the only path."}

def do_forgot(root, backup="", force=False, confirm=""):
    """Forgot password/seed: restore from backup if given, else state
    the paths honestly. No backdoor is offered or implied."""
    if backup:
        out = do_restore(root, backup, force, confirm=confirm)
        return {"path": "restore-from-seed-backup", **out,
                "note": FORGOT_NOTE, "seed_reminder": SEED_REMINDER}
    return {"path": "explain-only",
            "identity_on_device": _seed(root) is not None,
            "backdoor": False,
            "options": ["remote recovery not connected yet",
                        "wipe + reinstall new identity"],
            "note": FORGOT_NOTE, "seed_reminder": SEED_REMINDER}

def do_backup(root, dest, code=None, system_verified=False,
              confirm_export=""):
    """Exporting a plaintext-seed backup file needs explicit
    confirmation (typed EXPORT-SEED) plus owner confirmation.
    No silent CLI export (audit 2026-12-27)."""
    if confirm_export != "EXPORT-SEED":
        raise SystemExit(
            "refuse: seed backup export needs explicit confirmation "
            "--confirm-export EXPORT-SEED (file contains the seed)")
    if not system_verified:
        require_owner(root, code, "backup:export-seed")
    seed = _seed(root)
    if seed is None:
        raise SystemExit("refuse: identity seed %s; cannot export "
                         "a backup. Recovery: menu 10 wipe + "
                         "reinstall, or restore a seed backup"
                         % _seed_state(root)[0])
    state = {}
    try: state = json.load(open(os.path.join(app_dir(root), "state.json")))
    except (OSError, ValueError): pass
    blob = {"format": "ipin-identity-backup-v1", "seed_b64": base64.b64encode(seed).decode(),
            "state": state, "config": load_cfg(root), "created": D.now()}
    D.write_private(os.path.abspath(dest), json.dumps(blob).encode())
    try:
        D.write_private(os.path.join(root, ".ipin-seed-backed-up"),
                        json.dumps({"at": D.now()}).encode())
    except OSError: pass
    return {"backup_file": os.path.basename(os.path.abspath(dest)),
            "mode": oct(os.stat(dest).st_mode & 0o777),
            "warning": {
                "zh": "备份文件含种子（同一颗种子的副本，不是两颗种子），像身份证+钥匙：离线保管，不要发给任何人；丢了又没备份，没有后门",
                "en": "this file contains your seed (a copy of the "
                      "same seed, not two seeds), like an ID card "
                      "plus a key: keep it offline, never send it "
                      "to anyone; lose it with no backup and there "
                      "is no backdoor"},
            "identity_card": identity_card(root)}

def do_restore(root, src, force=False, confirm=""):
    """Restore a seed backup (audit R4 A-N3).

    Identity binding: a state id claiming a different identity
    than the seed derives is refused, never written. Overwriting
    a DIFFERENT (or corrupt) existing identity needs --force
    AND the typed confirmation RESTORE; --force alone is not
    confirmation. Restored config is sanitized: perm capped at
    2, public off, telemetry consent NOT re-enabled by restore,
    hq only if well-formed, iface booleans only -- and what was
    restored is reported, not silent."""
    with _root_lock(root):
        return _do_restore_locked(root, src, force, confirm)

def _do_restore_locked(root, src, force=False, confirm=""):
    try:
        if not os.path.isfile(src) or \
                os.path.getsize(src) > 1024 * 1024:
            raise SystemExit("refuse: unreadable backup "
                             "(not a regular file or oversized)")
        with open(src, encoding="utf-8") as f:
            blob = json.load(f)
    except SystemExit:
        raise
    except (OSError, ValueError) as e:
        raise SystemExit(f"refuse: unreadable backup ({e})")
    if not isinstance(blob, dict) or \
            blob.get("format") != "ipin-identity-backup-v1":
        raise SystemExit("refuse: not an ipin identity backup")
    try:
        seed = base64.b64decode(blob.get("seed_b64", ""), validate=True)
    except (ValueError, TypeError):
        raise SystemExit("refuse: backup seed is not valid base64")
    if len(seed) != 32: raise SystemExit("refuse: seed must be 32 bytes")
    home = app_dir(root)
    if os.path.islink(home):
        raise SystemExit("refuse: app dir is a symlink; "
                         "restore would write outside the root")
    state_in = blob.get("state") if isinstance(
        blob.get("state"), dict) else {}
    claimed_id = state_in.get("id") or ""
    if not isinstance(claimed_id, str):
        raise SystemExit("refuse: backup state id is malformed; "
                         "nothing restored")
    bound_id = _bound_identity_id(seed, claimed_id)
    if bound_id is None:
        raise SystemExit(
            "refuse: backup state id does not belong to this "
            "seed (identity binding mismatch); nothing restored")
    existing_state, existing_seed = _seed_state(root)
    overwriting = existing_state != "absent" and \
        existing_seed != seed
    if existing_state != "absent" and not force:
        raise SystemExit("refuse: identity exists; use --force "
                         "--confirm-restore RESTORE to overwrite")
    if overwriting and str(confirm).strip() not in ("RESTORE", "恢复"):
        raise SystemExit(
            "refuse: overwriting the existing identity needs "
            "typed confirmation RESTORE (--confirm-restore "
            "RESTORE); --force alone is not confirmation, "
            "nothing restored")
    name = state_in.get("name")
    state = {"name": name if isinstance(name, str)
             and 0 < len(name) <= 64 else "ipin-node",
             "id": bound_id}
    if isinstance(state_in.get("id_mode"), str) and \
            len(state_in["id_mode"]) <= 128:
        state["id_mode"] = state_in["id_mode"]
    cfg = json.loads(json.dumps(DEFAULT_CFG))
    cfg["public"] = False
    cfg["telemetry"] = False
    restored_cfg = {"perm": cfg["perm"], "public": False,
                    "telemetry": False, "hq": "",
                    "iface": dict(cfg["iface"])}
    saved = blob.get("config")
    if isinstance(saved, dict):
        if saved.get("lang") in ("zh", "en"):
            cfg["lang"] = saved["lang"]
        if isinstance(saved.get("perm"), int) and \
                not isinstance(saved.get("perm"), bool) and \
                saved["perm"] in (1, 2, 3):
            cfg["perm"] = min(saved["perm"], 2)
        # hq is never restored from a backup file: a supplied
        # backup must not silently point reporting at someone
        # else's HQ. The owner re-sets it via install --hq or
        # the launcher preset (reported in restored_config).
        cap_saved = saved.get("cap_levels")
        if isinstance(cap_saved, dict):
            for n, v in cap_saved.items():
                if n in CAP_FLOOR and isinstance(v, int) and \
                        not isinstance(v, bool) and \
                        CAP_FLOOR[n] <= v <= 3:
                    cfg["cap_levels"][n] = v
        iface = saved.get("iface") if isinstance(
            saved.get("iface"), dict) else {}
        for k in cfg["iface"]:
            if isinstance(iface.get(k), bool):
                cfg["iface"][k] = iface[k]
        restored_cfg = {"perm": cfg["perm"], "public": False,
                        "telemetry": False, "hq": cfg["hq"],
                        "iface": dict(cfg["iface"]),
                        "cap_levels": dict(cfg["cap_levels"])}
    D.ensure_dir(home)
    D.write_seed(home, seed)
    D.write_private(os.path.join(home, "state.json"),
                    json.dumps(state).encode())
    save_cfg(root, cfg)
    # A restored identity never inherits an open public pool.
    public_disabled = None
    if G is not None and os.path.isfile(public_path(root)) and \
            not os.path.islink(public_path(root)):
        try:
            _public_db(root).set_enabled(False)
            public_disabled = True
        except Exception:
            public_disabled = False
    D.write_private(os.path.join(root, ".ipin-install"), b"install\n")
    acl = apply_private_acl(root)
    return {"restored": home, "private_acl": acl,
            "fingerprint": D.fingerprint(seed),
            "identity_id_bound": True,
            "overwrote_existing_identity": bool(overwriting),
            "restored_config": restored_cfg,
            "public_disabled": public_disabled,
            "note": {"zh": "同一个种子=同一个身份；种子像身份证+钥匙，备份文件不要发给任何人。恢复不会打开公开/收集，权限最高二级，要开三级重新确认。",
                     "en": "same seed = same identity; the seed is "
                           "like an ID card plus a key, never send "
                           "the backup file to anyone. Restore "
                           "does not open public/telemetry; perm "
                           "is capped at 2, level 3 needs fresh "
                           "confirmation"},
            "identity_card": identity_card(root)}



# ------------------------------------------------- one-click install
# Tool bundles mini + common device/system native builds (payload/).
# No GUI: detect system/arch -> pick matching build -> install ->
# deploy -> report -> search-verify. Menu 2 / CLI `install`.
# No author HQ is baked in (anti-abuse): set IPIN_HQ=host:port or
# pass --hq host:port for your own HQ. Placeholder never resolves.
DEFAULT_HQ = os.environ.get("IPIN_HQ", "hq.example.com:8093")
PLACEHOLDER_HQ = "hq.example.com:8093"
def _launcher_hq():
    """HQ preset sitting next to the launcher (ipin-tool.local.json
    {"hq": "host:port"}). Local validation builds ship this file;
    the open-source package does not, so it keeps the placeholder.
    Double-clicking the .pyz/.bat must not depend on the user
    setting environment variables (2026-12-27 feedback)."""
    # Only next to the launcher itself. NEVER the current working
    # directory: a planted ipin-tool.local.json in cwd must not
    # redirect reports to an attacker's HQ (audit 2026-12-27).
    for base in (os.path.dirname(os.path.abspath(sys.argv[0])),):
        try:
            with open(os.path.join(base, "ipin-tool.local.json")) as f:
                v = json.load(f).get("hq") or ""
            if v: return v
        except (OSError, ValueError):
            pass
    return ""
def _valid_hq(hq):
    if not isinstance(hq, str) or len(hq) > 255 or \
            any(c.isspace() for c in hq) or "://" in hq or "/" in hq:
        return False
    host, sep, port = hq.rpartition(":")
    return bool(sep and host and port.isdigit()
                and 1 <= int(port) <= 65535
                and re.fullmatch(r"[A-Za-z0-9._-]+", host))

def resolve_hq(root, hq=None):
    """HQ for install/report: explicit arg > $IPIN_HQ > launcher
    local preset > config.json (persisted) > placeholder. A real
    HQ found any way is persisted to config.json at once, so later
    launches (even without the preset) keep working."""
    found = hq or os.environ.get("IPIN_HQ") or _launcher_hq() \
        or load_cfg(root).get("hq") or ""
    if found and not _valid_hq(found):
        found = ""  # malformed/planted value: never persist/use
    if found and not hq_is_placeholder(found):
        cfg = load_cfg(root)
        if cfg.get("hq") != found:
            cfg["hq"] = found; save_cfg(root, cfg)
        return found
    return PLACEHOLDER_HQ
def hq_is_placeholder(hq):
    return not hq or hq == PLACEHOLDER_HQ \
        or hq.split(":")[0].endswith(".example.com")
def outbox_pending(root):
    d = os.path.join(app_dir(root), "outbox")
    try:
        return sum(1 for f in os.listdir(d) if f.endswith(".txt"))
    except OSError:
        return 0
def _install_state(root):
    try:
        return json.load(open(os.path.join(
            root, ".ipin-install-state.json")))
    except (OSError, ValueError):
        return {}
def _save_install_state(root, **kw):
    st = _install_state(root); st.update(kw); st["at"] = int(time.time())
    try:
        D.write_private(os.path.join(root, ".ipin-install-state.json"),
                        json.dumps(st).encode())
    except OSError:
        pass
    return st
def install_log(root, text):
    try:
        D.ensure_dir(root)
        with open(os.path.join(root, "install.log"), "a",
                  encoding="utf-8") as f:
            f.write(text + "\n")
    except OSError:
        pass
# key -> source path relative to shell/ (dev .py run; pyz uses payload/)
PAYLOAD_SRC = {
 "windows-x86_64": "windows/ipin.exe",
 "linux-x86_64": "linux/ipin-static-opt",
 "linux-aarch64": "mini/build/ipin-mini-aarch64-linux-musl",
 "linux-arm": "mini/build/ipin-mini-arm-linux-musleabihf",
 "linux-riscv64": "mini/build/ipin-mini-riscv64-linux-musl",
 "macos-arm64": "macos/ipin-aarch64-macos-opt",
 "macos-x86_64": "macos/ipin-x86_64-macos-opt",
 "android-arm64": "android/ipin-android-opt",
 "android-apk": "apk/ipin.apk",
 "wasm": "wasm/ipin.wasm",
}
ARCH_ALIAS = {"amd64": "x86_64", "x64": "x86_64", "arm64": "aarch64",
              "armv7l": "arm", "armv6l": "arm", "armhf": "arm"}

def detect_platform(system=None, machine=None):
    """Return payload key for this device, or None (mini fallback)."""
    system = (system or platform.system()).lower()
    machine = (machine or platform.machine()).lower()
    machine = ARCH_ALIAS.get(machine, machine)
    if os.environ.get("ANDROID_ROOT") and system == "linux":
        system = "android"
    table = {("windows", "x86_64"): "windows-x86_64",
             ("linux", "x86_64"): "linux-x86_64",
             ("linux", "aarch64"): "linux-aarch64",
             ("linux", "arm"): "linux-arm",
             ("linux", "riscv64"): "linux-riscv64",
             ("darwin", "aarch64"): "macos-arm64",
             ("darwin", "x86_64"): "macos-x86_64",
             ("android", "aarch64"): "android-arm64"}
    return {"system": system, "machine": machine,
            "key": table.get((system, machine))}

def _payload_bytes(key):
    """Bytes from bundled payload/ in the .pyz, else dev source tree."""
    arc = "payload/" + key
    if zipfile.is_zipfile(sys.argv[0]):
        with zipfile.ZipFile(sys.argv[0]) as z:
            if arc in z.namelist():
                return z.read(arc), "bundled"
    here = os.path.dirname(os.path.abspath(__file__))
    rel = PAYLOAD_SRC.get(key)
    cands = []
    if rel:
        cands.append(os.path.normpath(os.path.join(here, "..", rel)))
    if key == "windows-x86_64":
        cands += [os.path.join(here, "ipin.exe"),
                  os.path.normpath(os.path.join(
                      here, "..", "windows", "ipin-opt.exe"))]
    if key == "linux-x86_64":
        cands.append(os.path.normpath(os.path.join(
            here, "..", "linux", "ipin")))
    for p in cands:
        if os.path.isfile(p):
            return open(p, "rb").read(), p
    return None, None

def payload_manifest():
    if zipfile.is_zipfile(sys.argv[0]):
        with zipfile.ZipFile(sys.argv[0]) as z:
            if "payload/manifest.json" in z.namelist():
                return json.loads(z.read("payload/manifest.json"))
    return {k: {"file": v} for k, v in PAYLOAD_SRC.items()}

def extract_payload(root, key):
    data, src = _payload_bytes(key)
    if data is None:
        raise SystemExit(f"no bundled build for {key}; "
                         "use mini objects/source in payload list")
    man = payload_manifest().get(key, {})
    sha = hashlib.sha256(data).hexdigest()
    if man.get("sha256") and man["sha256"] != sha:
        raise SystemExit(f"payload {key} sha256 mismatch; refuse install")
    bindir = os.path.join(root, "bin"); D.ensure_dir(bindir)
    exe = "ipin.exe" if key.startswith("windows") else "ipin"
    dest = os.path.join(bindir, exe)
    # Atomic, symlink-safe install: never write through a symlink
    # at bin/ or bin/ipin (a planted link must not redirect the
    # payload onto another file), write a fresh temp file in the
    # same directory with O_EXCL|O_NOFOLLOW, fsync, then rename
    # over the destination in one step.
    if os.path.islink(bindir) or os.path.islink(dest):
        raise SystemExit(
            "refuse payload install: %s is a symlink"
            % (bindir if os.path.islink(bindir) else dest))
    tmp = None
    try:
        for _ in range(16):
            candidate = os.path.join(
                bindir, ".ipin-payload-%s.tmp"
                % hashlib.sha256(os.urandom(16)).hexdigest()[:16])
            try:
                fd = os.open(candidate,
                             os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_NOFOLLOW", 0), 0o700)
                tmp = candidate
                break
            except FileExistsError:
                continue
        if tmp is None:
            raise SystemExit("refuse payload install: cannot "
                             "create temp file in %s" % bindir)
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, 0o755)
        os.replace(tmp, dest)
        tmp = None
        try:  # durability of the rename itself, best effort
            dfd = os.open(bindir, os.O_RDONLY)
            try:
                os.fsync(dfd)
            finally:
                os.close(dfd)
        except OSError:
            pass
    finally:
        if tmp is not None:
            try:
                os.unlink(tmp)
            except OSError:
                pass
    return {"key": key, "installed_to": dest, "bytes": len(data),
            "sha256": sha, "source": src}

def do_install(root, name="ipin-node", hq=None, report=True):
    """One click: detect -> matching native build -> deploy -> report
    a unique marker -> search it back. Three checks: real report,
    real store entry, real search hit."""
    det = detect_platform()
    if not det["key"]:
        return {"installed": False, "detect": det,
                "fallback": "mini (payload mini-thumb/mini-arm/"
                            "mini-riscv32 objects + mini-src for "
                            "ESP32/low-end chips; flash per board)",
                "payload": sorted(payload_manifest())}
    inst = extract_payload(root, det["key"])
    os.environ["IPIN_BIN"] = inst["installed_to"]
    # installed stays False until report+search verify below;
    # deploy alone (or --no-report) is never an install success.
    out = {"installed": False, "verified": False, "detect": det,
           "payload": inst, "deploy": do_deploy(root, name)}
    if report:
        hq = resolve_hq(root, hq)
        out["hq"] = hq
        if hq_is_placeholder(hq):
            # No real HQ configured: reporting to the placeholder
            # can never register; say so plainly instead of a
            # buried connect failure with a stuck outbox.
            out["installed"] = False
            out["hq_missing"] = True
            out["next_step"] = (
                "no HQ address configured: set IPIN_HQ=host:port "
                "(or pass --hq host:port) for your network owner, "
                "then rerun install. Nothing was reported.")
            out["next_step_zh"] = (
                "还没装好能用：没有配置 HQ 地址，什么都没上报。"
                "请用带 HQ 地址的启动方式，或设置 "
                "IPIN_HQ=地址:端口 后再运行一次安装。")
            out["outbox_pending"] = outbox_pending(root)
            install_log(root, "install hq_missing placeholder=%s "
                        "outbox_pending=%d" % (hq, out["outbox_pending"]))
            _save_install_state(root, hq_reported=False,
                                verified=False, reason="hq_missing")
            out["telemetry"] = record_telemetry(root, "install", False)
            return out
        cfg = load_cfg(root); cfg["hq"] = hq; save_cfg(root, cfg)
        marker = "ipin-install-" + hashlib.sha256(
            (name + str(time.time())).encode()).hexdigest()[:12]
        rdir = os.path.join(root, "report"); D.ensure_dir(rdir)
        with open(os.path.join(rdir, "install-check.txt"), "w") as f:
            f.write(marker + " one-click install check\n")
        env = dict(os.environ, IPIN_HOME=app_dir(root))
        r = subprocess.run([inst["installed_to"], "node", hq, rdir,
                            "--once"], env=env, capture_output=True,
                           text=True, timeout=60, **no_window_kw())
        out["report"] = {"hq": hq, "marker": marker,
                         "exit": r.returncode,
                         "tail": ((r.stdout or "") + (r.stderr or "")).strip()
                                 .splitlines()[-4:]}
        out["outbox_pending"] = outbox_pending(root)
        install_log(root, "install hq=%s marker=%s exit=%d "
                    "outbox_pending=%d\n%s" % (
                        hq, marker, r.returncode,
                        out["outbox_pending"],
                        ((r.stdout or "") + (r.stderr or "")).strip()))
        if r.returncode == 0:
            r2 = subprocess.run([inst["installed_to"], "search", hq,
                                 marker], env=env, capture_output=True,
                                text=True, timeout=60, **no_window_kw())
            m = re.search(r"hits=(\d+)", r2.stdout)
            out["search"] = {"exit": r2.returncode,
                             "hits": bool(r2.returncode == 0 and m
                                          and int(m.group(1)) >= 1
                                          and marker in r2.stdout),
                             "tail": ((r2.stdout or "") + (r2.stderr or "")).strip()
                                     .splitlines()[:4]}
        if "pending join approval" in ((r.stdout or "") + (r.stderr or "")):
            # Layered approval: node installed but layer owner has
            # not approved it yet; not a success, say the next step.
            rid = subprocess.run([inst["installed_to"], "id"], env=env,
                                 capture_output=True, text=True,
                                 **no_window_kw())
            node_id = rid.stdout.strip().split()[-1] if rid.stdout.strip() else ""
            # Not installed yet in any usable sense: the node is
            # waiting for layer-owner approval. Reporting
            # installed=True here would be a false success.
            out["installed"] = False
            out["pending_approval"] = True
            out["next_step"] = (
                "not usable yet: the owner of the network must "
                "approve this device first. Owner runs: ipin "
                "approve %s <join_id> %s node mid approve --yes "
                "(join_id from: ipin join %s node mid), then rerun "
                "install to verify" % (hq, node_id, hq))
            out["next_step_zh"] = (
                "还没装好能用：新设备要先经网络主人批准才能加入。"
                "请主人在他那台机器上运行上面 next_step 里的 "
                "approve 命令，批准后再运行一次安装验证。")
    if report:
        # Install success means deploy + HQ report + search hit all
        # verified; pending approval / no hit is not installed.
        out["verified"] = bool(
            out["deploy"].get("deployed")
            and out.get("report", {}).get("exit") == 0
            and out.get("search", {}).get("hits")
            and not out.get("pending_approval"))
        out["installed"] = out["verified"]
        if not out["installed"] and not out.get("pending_approval"):
            out["install_failed"] = (
                "deploy not verified" if not out["deploy"].get("deployed")
                else "report failed" if out.get("report", {}).get("exit")
                else "search did not hit marker")
        _save_install_state(
            root, hq=out.get("hq", ""),
            hq_reported=bool(out.get("report", {}).get("exit") == 0
                             and out.get("outbox_pending", 1) == 0),
            verified=out["verified"],
            pending_approval=bool(out.get("pending_approval")))
        out["telemetry"] = record_telemetry(
            root, "install", out["installed"])
    else:
        # --no-report: deploy ran locally but install was never
        # verified against HQ, so record no install success (and
        # no install row at all -- unverified is not a failure).
        out["telemetry"] = {"recorded": False,
                            "reason": "no-report: install unverified"}
    return out


# ------------------------------------------------- cross-device install
# Installer host (computer) discovers targets, pushes the matching
# payload build, installs there, then verifies three things on the
# target itself: (1) real report ack from HQ, (2) the unique marker
# entry really stored at HQ, (3) search on the target finds it.
# Channels: adb (Android), ssh/scp (Linux/macOS, key auth only,
# BatchMode - never a password prompt), LAN shout listen (UDP 4799
# type-23 announce, identity+caps only; a device with no IPIN node
# cannot answer a shout, so LAN alone is presence, not an install
# channel). ESP32/low-end: mini objects+source in payload, flashing
# needs a board + serial; no board = unverified, never claimed.
import glob as _glob, re as _re, socket as _socket, struct as _struct
import tempfile as _tempfile

ANNOUNCE_PORT = 4799
_SAFE = _re.compile(r"^[A-Za-z0-9._~/-]+$")

def _run(cmd, timeout=60):
    r = subprocess.run(cmd, capture_output=True, text=True,
                       errors="replace", timeout=timeout,
                       **no_window_kw())
    return r.returncode, (r.stdout or "") + (r.stderr or "")

def find_adb():
    for p in (os.environ.get("ADB"), shutil.which("adb"),
              os.path.expanduser("~/workspace/tools/platform-tools/adb"),
              os.path.join(os.environ.get("ANDROID_HOME", ""),
                           "platform-tools", "adb")):
        if p and os.path.isfile(p):
            return p
    if os.name == "nt":
        for pat in (r"%LOCALAPPDATA%\Microsoft\WinGet\Packages\*"
                    r"\platform-tools\adb.exe",):
            hits = _glob.glob(os.path.expandvars(pat))
            if hits:
                return hits[0]
    return None

def _payload_key(system, machine):
    return detect_platform(system, machine)["key"]

def scan_adb():
    adb = find_adb()
    if not adb:
        return {"adb": None, "targets": [], "mdns_discovered": [],
                "note": "adb not found on installer host"}
    targets, mdns = [], []
    try:
        _, out = _run([adb, "devices", "-l"], 30)
        for line in out.splitlines()[1:]:
            parts = line.split()
            if len(parts) < 2 or parts[1] != "device":
                continue
            serial = parts[0]
            _, props = _run([adb, "-s", serial, "shell",
                             "getprop ro.product.model; "
                             "getprop ro.product.cpu.abi; "
                             "getprop ro.build.version.sdk; uname -m"], 30)
            vals = [v.strip() for v in props.strip().splitlines()]
            model = vals[0] if vals else ""
            abi = vals[1] if len(vals) > 1 else ""
            machine = {"arm64-v8a": "aarch64", "armeabi-v7a": "arm",
                       "x86_64": "x86_64"}.get(abi, abi)
            targets.append({
                "via": "adb", "target": "adb:" + serial, "id": serial,
                "name": model, "system": "android", "machine": machine,
                "abi": abi, "sdk": vals[2] if len(vals) > 2 else "",
                "payload_key": _payload_key("android", machine),
                "installable": bool(_payload_key("android", machine))})
        _, out = _run([adb, "mdns", "services"], 30)
        for line in out.splitlines():
            if "_adb" in line:
                mdns.append(line.strip())
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"adb": adb, "targets": targets,
                    "mdns_discovered": mdns, "error": str(e)}
    return {"adb": adb, "targets": targets, "mdns_discovered": mdns}

def parse_ssh_target(spec):
    """ssh:[user@]host[:port] -> (userhost, port). No passwords."""
    if not isinstance(spec, str):
        raise ValueError("bad ssh target")
    s = spec[4:] if spec.startswith("ssh:") else spec
    port = None
    if s.count(":") == 1:
        host, _, p = s.rpartition(":")
        if p.isdigit():
            s, port = host, int(p)
    # R5: option injection. ssh parses a leading "-" argument as an
    # option (ssh: -oProxyCommand=... ran a local command), and the
    # old parser passed any string through. User/host are limited to
    # safe characters, no component may start with "-", and the port
    # must be a real port.
    if not re.fullmatch(r"[A-Za-z0-9._@-]{1,255}", s) \
            or any(part == "" or part.startswith("-")
                   for part in s.split("@")):
        raise ValueError("bad ssh target: %r" % (spec,))
    if port is not None and not 0 < port < 65536:
        raise ValueError("bad ssh port: %r" % (spec,))
    return s, port

def _identity_args():
    key = os.path.expanduser("~/.ssh/id_ed25519")
    return ["-i", key] if os.path.isfile(key) else []

def _ssh_cmd(spec, remote, timeout=60):
    host, port = parse_ssh_target(spec)
    cmd = ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=10",
           "-o", "StrictHostKeyChecking=accept-new"] + _identity_args()
    if port:
        cmd += ["-p", str(port)]
    # R5: -- terminates option parsing so a hostile spec can never
    # be read as an ssh option
    return _run(cmd + ["--", host, remote], timeout)

def scan_ssh(specs):
    targets = []
    for spec in specs:
        t = {"via": "ssh", "target": "ssh:" + spec, "installable": False}
        try:
            rc, out = _ssh_cmd(spec, "uname -s; uname -m; hostname", 30)
            vals = [v.strip() for v in out.strip().splitlines() if v.strip()]
            if rc == 0 and len(vals) >= 2:
                t.update({"system": vals[0].lower(), "machine": vals[1],
                          "name": vals[2] if len(vals) > 2 else spec,
                          "payload_key": _payload_key(vals[0], vals[1])})
                t["installable"] = bool(t["payload_key"])
            else:
                t["error"] = out.strip().splitlines()[-1:] or ["ssh failed"]
        except (OSError, subprocess.TimeoutExpired) as e:
            t["error"] = str(e)
        targets.append(t)
    return targets

def parse_announce(frame):
    """Type-23 LAN shout frame -> dict or None (sig checked if able)."""
    head = 4 + 1 + 1 + 57 + 4
    if len(frame) < head + 64 or frame[:4] != b"IPIN" or frame[5] != 23:
        return None
    sender = frame[6:63].decode("ascii", "replace")
    plen = _struct.unpack(">I", frame[63:67])[0]
    if len(frame) != head + plen + 64:
        return None
    payload = frame[head:head + plen].decode("utf-8", "replace")
    sig_ok = None
    if G is not None:
        try:
            pub = G.Identity.pub_from_id(sender)
            sig_ok = bool(pub) and G.Identity.verify(
                pub, frame[:-64], frame[-64:])
        except Exception:
            sig_ok = False
    lines = payload.splitlines()
    return {"id": sender, "name": lines[0] if lines else "",
            "caps": lines[1] if len(lines) > 1 else "",
            "links": lines[2] if len(lines) > 2 else "",
            "sig_ok": sig_ok}

def scan_lan(sec=3.0):
    """Listen for LAN shouts + list ARP neighbours (presence only)."""
    heard = []
    if sec and sec > 0:
        s = _socket.socket(_socket.AF_INET, _socket.SOCK_DGRAM)
        try:
            s.setsockopt(_socket.SOL_SOCKET, _socket.SO_REUSEADDR, 1)
            s.bind(("", ANNOUNCE_PORT))
            s.settimeout(0.5)
            end = time.time() + sec
            while time.time() < end:
                try:
                    data, addr = s.recvfrom(65536)
                except _socket.timeout:
                    continue
                p = parse_announce(data)
                if p:
                    p.update({"via": "lan-shout", "from": addr[0],
                              "installable": False,
                              "note": "already a node; install needs "
                                      "adb/ssh channel"})
                    if p not in heard:
                        heard.append(p)
        except OSError as e:
            heard.append({"via": "lan-shout", "error": str(e)})
        finally:
            s.close()
    neighbours = set()
    for cmd in (["ip", "neigh"], ["arp", "-a"]):
        try:
            rc, out = _run(cmd, 15)
        except (OSError, subprocess.TimeoutExpired):
            continue
        if rc == 0:
            for ip in _re.findall(r"\b(?:\d{1,3}\.){3}\d{1,3}\b", out):
                if ip.split(".")[0] in ("10", "172", "192"):
                    neighbours.add(ip)
            break
    nb = sorted(ip for ip in neighbours
                if not ip.endswith((".0", ".255")))
    return {"shout_port": ANNOUNCE_PORT, "heard": heard,
            "neighbours_count": len(nb),
            "neighbours_presence_only": nb[:64]}

def scan_serial():
    ports = sorted(_glob.glob("/dev/ttyUSB*") + _glob.glob("/dev/ttyACM*"))
    if os.name == "nt":
        try:
            _, out = _run(["mode"], 15)
            ports = sorted(set(_re.findall(r"COM\d+", out)))
        except (OSError, subprocess.TimeoutExpired):
            ports = []
    return {"serial_ports": ports,
            "esp32": "unverified: no ESP32 board tested; payload has "
                     "mini-riscv32/mini-thumb objects + mini-src "
                     "(example_esp32.c), flash per board when present"}

def do_scan(lan_sec=3.0, ssh_specs=(), use_adb=True, use_lan=True):
    adb = scan_adb() if use_adb else {"adb": None, "targets": []}
    ssh_specs = list(ssh_specs) or [
        s for s in os.environ.get("IPIN_SSH_TARGETS", "").split(",") if s]
    ssh = scan_ssh(ssh_specs)
    lan = scan_lan(lan_sec) if use_lan else {"heard": []}
    targets = adb["targets"] + ssh
    return {"targets": targets, "adb": adb, "ssh": ssh, "lan": lan,
            "serial": scan_serial(),
            "installable": [t["target"] for t in targets
                            if t.get("installable")]}

def _remote_script(rdir, name, hq, marker):
    """POSIX sh run ON the target: init if needed, report marker,
    search it back. Echoes parseable IPIN_* lines."""
    return (
        f"mkdir -p {rdir}/home {rdir}/share && chmod 755 {rdir}/ipin && "
        f"if [ -f {rdir}/home/seed ]; then echo IPIN_IDENTITY=existing; "
        f"else IPIN_HOME={rdir}/home {rdir}/ipin init {name}; fi; "
        f"printf '%s remote-install check\\n' {marker} "
        f"> {rdir}/share/install-check.txt; "
        f"echo IPIN_REPORT_BEGIN; "
        f"IPIN_HOME={rdir}/home {rdir}/ipin node {hq} {rdir}/share "
        f"--once; echo IPIN_REPORT_EXIT=$?; "
        f"echo IPIN_SEARCH_BEGIN; "
        f"IPIN_HOME={rdir}/home {rdir}/ipin search {hq} {marker}; "
        f"echo IPIN_SEARCH_EXIT=$?")

def _verify_three(out, marker):
    report_ok = "IPIN_REPORT_EXIT=0" in out and "ok reported" in out
    m = _re.search(r"hits=(\d+)", out)
    hits = int(m.group(1)) if m else 0
    search_ok = "IPIN_SEARCH_EXIT=0" in out and hits >= 1
    store_ok = search_ok and marker in out
    total = _re.search(r"ok reported .*total=(\d+)", out)
    return {"report_real": report_ok,
            "store_real": store_ok,
            "search_real": search_ok,
            "hits": hits,
            "hq_total_after_report": int(total.group(1)) if total else None,
            "all_three": report_ok and store_ok and search_ok}

def do_remote_install(target, name="ipin-node", hq=None, rdir=None):
    """Push matching payload to adb/ssh target, install, verify 3."""
    hq = hq or DEFAULT_HQ
    if not _SAFE.match(name) or not _re.match(r"^[A-Za-z0-9._-]+:\d+$", hq):
        raise SystemExit("refuse: bad name/hq characters")
    if target.startswith("esp32"):
        return {"installed": False, "target": target,
                "esp32": scan_serial()["esp32"],
                "payload": sorted({k for k in payload_manifest()
                                   if k.startswith("mini")}
                                  | {"mini-thumb", "mini-arm",
                                     "mini-riscv32", "mini-src"})}
    marker = "ipin-remote-" + hashlib.sha256(
        (target + name + str(time.time())).encode()).hexdigest()[:12]
    if target.startswith("adb:"):
        serial = target[4:]
        found = [t for t in scan_adb()["targets"] if t["id"] == serial]
        if not found:
            raise SystemExit(f"adb target not connected: {serial} "
                             "(run scan first)")
        info, adb = found[0], find_adb()
        rdir = rdir or "/data/local/tmp/ipin-remote"
        if not _SAFE.match(rdir):
            raise SystemExit("refuse: bad remote dir")
        key = info["payload_key"]
        data, src = _payload_bytes(key)
        if data is None:
            raise SystemExit(f"no bundled build for {key}")
        man = payload_manifest().get(key, {})
        sha = hashlib.sha256(data).hexdigest()
        if man.get("sha256") and man["sha256"] != sha:
            raise SystemExit(f"payload {key} sha256 mismatch; refuse")
        with _tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data); tmp = f.name
        try:
            _run([adb, "-s", serial, "shell", f"mkdir -p {rdir}"], 30)
            rc, out = _run([adb, "-s", serial, "push", tmp,
                            rdir + "/ipin"], 120)
            if rc != 0:
                raise SystemExit("adb push failed: " + out.strip()[-300:])
        finally:
            os.unlink(tmp)
        rc, out = _run([adb, "-s", serial, "shell",
                        _remote_script(rdir, name, hq, marker)], 180)
    elif target.startswith("ssh:"):
        spec = target[4:]
        found = scan_ssh([spec])
        info = found[0]
        if not info.get("installable"):
            raise SystemExit("ssh target not reachable/installable: "
                             + json.dumps(info, ensure_ascii=False))
        rdir = rdir or "ipin-remote"
        if not _SAFE.match(rdir) or rdir.startswith("/opt"):
            raise SystemExit("refuse: bad/protected remote dir")
        key = info["payload_key"]
        data, src = _payload_bytes(key)
        if data is None:
            raise SystemExit(f"no bundled build for {key}")
        man = payload_manifest().get(key, {})
        sha = hashlib.sha256(data).hexdigest()
        if man.get("sha256") and man["sha256"] != sha:
            raise SystemExit(f"payload {key} sha256 mismatch; refuse")
        host, port = parse_ssh_target(spec)
        _ssh_cmd(spec, f"mkdir -p {rdir}", 30)
        with _tempfile.NamedTemporaryFile(delete=False) as f:
            f.write(data); tmp = f.name
        try:
            cmd = ["scp", "-o", "BatchMode=yes",
                   "-o", "ConnectTimeout=10",
                   "-o", "StrictHostKeyChecking=accept-new"] \
                + _identity_args()
            if port:
                cmd += ["-P", str(port)]
            rc, out = _run(cmd + [tmp, f"{host}:{rdir}/ipin"], 120)
            if rc != 0:
                raise SystemExit("scp failed: " + out.strip()[-300:])
        finally:
            os.unlink(tmp)
        rc, out = _ssh_cmd(spec, _remote_script(rdir, name, hq, marker),
                           180)
    else:
        raise SystemExit("target must be adb:<serial>, ssh:[user@]host"
                         "[:port] or esp32 (see scan)")
    verify = _verify_three(out, marker)
    ident = _re.search(r"\bid: (ipin1\w+)", out)
    return {"installed": verify["all_three"], "target": target,
            "device": info, "payload_key": key,
            "payload_bytes": len(data), "payload_sha256": sha,
            "remote_dir": rdir, "name": name, "hq": hq,
            "marker": marker,
            "identity": ident.group(1) if ident else "existing (kept)",
            "verify_three": verify,
            "target_output_tail": out.strip().splitlines()[-12:]}


# ------------------------------------------------- caps / mesh / mid
def do_caps(root):
    """Device capability: presence only, sensitive data never read.
    Also carries the graded capability list (status/files/code/
    light.sim ...) so menu 9 can show names + levels, not just
    a bare result line (2026-12-27 ordinary-user feedback)."""
    cap = D.device_capability()
    return {"capability": cap, "status": D.device_status(),
            "capabilities": cap_levels(root),
            "note": "1=present 0=absent ?=unknown; mic/cam/gps presence "
                    "only, content is never read by default"}

# ------------------------------------------------- dual databases
def public_path(root): return os.path.join(root, "public.db")

def _public_db(root, private_store=""):
    if G is None:
        raise SystemExit("gateway module missing in this bundle")
    return G.PublicDB(public_path(root),
                      private_path=private_store or None)

def _shared_caps(root):
    """Owner-selected shared capability/code items (visible to the
    owner even while the pool master switch is off)."""
    p = public_path(root)
    if not os.path.exists(p) or os.path.islink(p): return []
    try:
        from urllib.parse import quote as _quote
        con = sqlite3.connect("file:%s?mode=ro" % _quote(p), uri=True)
        try:
            rows = con.execute(
                "SELECT target,capability,level FROM public_caps "
                "ORDER BY target,capability").fetchall()
        finally:
            con.close()
    except sqlite3.Error:
        return []
    return [{"target": r[0], "capability": r[1], "level": r[2]}
            for r in rows]

def _blocked_caps_path(root):
    return os.path.join(root, ".public-blocked.json")

def _blocked_caps(root):
    """Tombstones for public cap rows whose withdrawal FAILED
    (audit R4 A-N4). Returns a set of (target, capability), or
    None when the tombstone file exists but is corrupt -- then
    every cap row is treated as blocked (fail closed)."""
    p = _blocked_caps_path(root)
    if not os.path.lexists(p):
        return set()
    if os.path.islink(p) or not os.path.isfile(p):
        return None
    try:
        with open(p, encoding="utf-8") as f:
            rec = json.load(f)
        rows = rec.get("caps") if isinstance(rec, dict) else None
        if not isinstance(rows, list):
            return None
        out = set()
        for r in rows:
            if not (isinstance(r, list) and len(r) == 2 and
                    all(isinstance(x, str) for x in r)):
                return None
            out.add((r[0], r[1]))
        return out
    except (OSError, ValueError):
        return None

def _set_blocked_caps(root, rows):
    rows = sorted(rows)
    p = _blocked_caps_path(root)
    if not rows:
        try:
            os.remove(p)
        except OSError:
            pass
        return
    D.write_private(p, json.dumps(
        {"caps": [list(r) for r in rows]}).encode())

def _cap_row_live(root, c):
    """A public cap row is live only if it is level-1/2 by row,
    by floor AND by the owner's CURRENT grading (audit R2 G1:
    a row marked at level 2 whose capability was later raised
    to level 3 is not live, whatever the row says), and it is
    not tombstoned by a failed withdrawal (audit R4 A-N4:
    lowering the grading again must not resurrect the old row;
    only an explicit owner re-mark clears the tombstone)."""
    cap = c.get("capability")
    if cap not in CAP_FLOOR or cap in NEVER_POOL:
        return False
    blocked = _blocked_caps(root)
    if blocked is None or (c.get("target"), cap) in blocked:
        return False
    return isinstance(c.get("level"), int) and \
        not isinstance(c.get("level"), bool) and \
        CAP_FLOOR[cap] < 3 and c["level"] < 3 and \
        cap_level_of(root, cap) < 3

def _purge_stale_public_caps(root):
    """Delete public cap rows that are no longer public-eligible
    under the current grading (stock level-3 rows included),
    and switch the pool off if that leaves nothing public.
    Returns (purged_rows, error|None). Deleting the row is what
    disables it for every reader of public.db, not just this
    status view. A pool the owner turned on while empty is NOT
    touched: disabling happens only when rows were purged."""
    if os.path.islink(public_path(root)):
        return [], "public.db is a symlink; refusing to follow it"
    if G is None or not os.path.exists(public_path(root)):
        return [], None
    stale = [c for c in _shared_caps(root)
             if not _cap_row_live(root, c)]
    if not stale:
        return [], None
    purged, error = [], None
    db = None
    try:
        db = _public_db(root)
        for c in stale:
            db.remove_cap(c.get("target", ""),
                          c.get("capability", ""))
    except Exception as e:
        error = type(e).__name__
    # Verify by re-reading: a row still present was NOT purged,
    # whatever remove_cap returned (audit R4 A-N4).
    present = {(c.get("target"), c.get("capability"))
               for c in _shared_caps(root)}
    failed = [c for c in stale
              if (c.get("target"), c.get("capability")) in present]
    purged = [c for c in stale if c not in failed]
    blocked = _blocked_caps(root) or set()
    for c in purged:
        blocked.discard((c.get("target"), c.get("capability")))
    for c in failed:
        blocked.add((c.get("target", ""), c.get("capability", "")))
    try:
        _set_blocked_caps(root, blocked)
    except OSError as e:
        error = error or type(e).__name__
    if failed:
        error = error or "purge incomplete"
        # Fail closed: while a withdrawn row still sits in
        # public.db, the pool is switched OFF so no reader of
        # the DB can serve it, and the tombstone above keeps it
        # non-live even if the grading is lowered again. The
        # owner re-marks explicitly (cap-add) once the DB is
        # writable; that is the only way back.
        try:
            if db is None:
                db = _public_db(root)
            db.set_enabled(False)
            cfg = load_cfg(root)
            cfg["public"] = False
            save_cfg(root, cfg)
        except Exception as e:
            error = error or type(e).__name__
    elif purged and db is not None:
        try:
            st = db.status()
            remaining = [c for c in _shared_caps(root)
                         if _cap_row_live(root, c)]
            if st["enabled"] and not remaining and \
                    not db.titles() and not st["devices"]:
                db.set_enabled(False)
                cfg = load_cfg(root)
                cfg["public"] = False
                save_cfg(root, cfg)
        except Exception as e:
            error = error or type(e).__name__
    return purged, error

def load_public(root):
    """Public-marking status; missing DB = nothing public (default).
    Legacy keys (enabled/titles/shared_caps) kept for compatibility.
    Rows are re-checked against the CURRENT grading and stale
    level-3 rows are purged, not merely hidden (audit R2 G1)."""
    if G is None:
        return {"enabled": False, "public_on": False, "entries": 0,
                "devices": 0, "titles": [], "marked_public": [],
                "caps": False, "shared_caps": [], "level": 2}
    purged, purge_error = _purge_stale_public_caps(root)
    if os.path.islink(public_path(root)):
        return {"enabled": False, "public_on": False, "entries": 0,
                "devices": 0, "titles": [], "marked_public": [],
                "caps": False, "shared_caps": [],
                "blocked_legacy_level3_caps": [],
                "purged_stale_level3_caps": [],
                "purge_error": purge_error, "level": 2,
                "database": "public.db (symlink refused)",
                "private_access": False,
                "rules": "public.db symlink refused; nothing "
                         "read or written through it"}
    db = _public_db(root)
    st = db.status()
    titles = db.titles()
    all_caps = _shared_caps(root)
    live_caps = [c for c in all_caps if _cap_row_live(root, c)]
    blocked = purged + [c for c in all_caps if c not in live_caps]
    return {"enabled": st["enabled"], "public_on": st["enabled"],
            "entries": st["entries"],
            "devices": st["devices"], "titles": titles,
            "marked_public": titles,
            "caps": bool(live_caps), "shared_caps": live_caps,
            "blocked_legacy_level3_caps": blocked,
            "blocked_public_caps": [
                {"target": t, "capability": c}
                for t, c in sorted(_blocked_caps(root) or set())],
            "purged_stale_level3_caps": purged,
            "purge_error": purge_error,
            "level": 2, "database": "public.db (separate copy)",
            "private_access": False,
            "rules": "default nothing public; owner marks items "
                     "public one by one (internal read-only copy); "
                     "public is level-1/2 only: level-3 caps "
                     "(incl. light.sim), level-3 data / code.run / "
                     "code.write / permission changes never public; "
                     "raising a capability to level 3 withdraws "
                     "its public row at once"}

def _store_kind(path):
    """'enc' for a sealed HQ store.enc, 'deploy-sealed' for the
    deploy-tool IPINENC1 format, else 'txt'. Sniffs magic bytes so
    ciphertext is never parsed as store.txt whatever the name."""
    try:
        with open(path, "rb") as f:
            head = f.read(16)
    except OSError:
        head = b""
    if head[:16] == b"IPIN-STORE-ENC-1" or str(path).endswith(".enc"):
        return "enc"
    if head[:8] == b"IPINENC1":
        return "deploy-sealed"
    return "txt"

def find_private_store(root, explicit=""):
    """Locate the private HQ store for an owner copy operation.

    store.enc is recognised (and, per HQ rules, authoritative over
    a store.txt in the same directory); it is returned as-is and
    read via _read_private_store, never parsed as text. An
    explicit/env path that does not exist is an explicit error,
    not a silent fall-through to some other store."""
    for c in (explicit, os.environ.get("IPIN_PRIVATE_STORE"),
              os.environ.get("IPIN_STORE")):
        if c:
            if os.path.isfile(c):
                return os.path.abspath(c)
            raise SystemExit(
                "private store not found at %s; refusing to fall "
                "back to another store (nothing was copied)" % c)
    for d in (root, app_dir(root),
              os.path.join(os.path.expanduser("~"), ".ipin")):
        for name in ("store.enc", "store.txt"):
            c = os.path.join(d, name)
            if os.path.isfile(c):
                return os.path.abspath(c)
    raise SystemExit(
        "private store not found; pass --store <private "
        "store.txt|store.enc> (default is private, nothing copied)")

def _hq_frame_query(root, hq, title):
    """Read one entry from a live HQ over a signed IPIN frame
    (type 4 QUERY, same path as `ipin search`). Used when the
    private store is sealed store.enc and the owner prefers the
    HQ frame path over local seed decryption. Reply lines are
    '[node] title: text (score N)'; only exact-title lines are
    accepted, anything else is an explicit error."""
    if G is None or M is None:
        raise SystemExit("gateway/midlayer module missing in bundle")
    seed_path = os.path.join(app_dir(root), "seed")
    if not os.path.isfile(seed_path):
        raise SystemExit(
            "HQ frame query needs the deployed identity seed; "
            "deploy first or pass --seed-file to decrypt store.enc")
    host, _, port = hq.rpartition(":")
    if not host or not port.isdigit():
        raise SystemExit("--hq must be HOST:PORT, got %r" % hq)
    ident = G.Identity.from_seed(D.read_seed(app_dir(root)))
    try:
        with _socket.create_connection((host, int(port)), timeout=10) as s:
            s.sendall(M.pack_raw_frame(ident, 4, title))
            _mtype, _sender, obj = M.recv_frame(s)
    except (OSError, ConnectionError) as e:
        raise SystemExit(
            "HQ frame query to %s failed (%s); nothing copied. "
            "Check the HQ is running, or decrypt store.enc with "
            "--seed-file <owner seed>" % (hq, e))
    reply = obj.get("_raw", "") if isinstance(obj, dict) else ""
    lines = reply.splitlines()
    if not lines or not lines[0].startswith("hits="):
        raise SystemExit(
            "HQ frame query refused: %s (nothing copied; the tool "
            "identity may need join approval at that HQ, or use "
            "--seed-file to decrypt store.enc)"
            % (lines[0] if lines else "empty reply"))
    entries, nodes = [], []
    for line in lines[1:]:
        m = _re.match(r"^\[(?P<name>[^\]]*)\] (?P<rest>.*) "
                      r"\(score -?\d+\)$", line)
        if not m:
            raise SystemExit(
                "HQ frame reply line not parseable exactly: %r; "
                "refusing to copy a guessed entry" % line[:120])
        rest = m.group("rest")
        if not rest.startswith(title + ": "):
            continue
        entries.append({"node_id": "", "title": title,
                        "text": rest[len(title) + 2:]})
        nodes.append({"id": "", "name": m.group("name")})
    return nodes, entries

def _read_private_store(root, path, title="", hq="", seed_file=""):
    """(nodes, entries, kind) for public add / caps-on.

    store.txt: parsed as before. store.enc: NEVER parsed as text.
    With --hq HOST:PORT the entry is read from the live HQ over a
    signed frame; otherwise it is decrypted in memory with the
    owner seed (--seed-file, else this tool's deployed seed),
    reusing the midlayer store.enc reader (same format/key
    derivation as the C HQ). No seed and no HQ = explicit error
    naming both options; wrong seed = explicit error."""
    kind = _store_kind(path)
    if kind == "deploy-sealed":
        raise SystemExit(
            "%s is the deploy-tool sealed format (IPINENC1), not "
            "an HQ private store; refusing to parse it" % path)
    if kind == "txt":
        nodes, entries = G.Store(path).load()
        return nodes, entries, "store.txt"
    if hq:
        if not title:
            raise SystemExit(
                "HQ frame query reads one titled entry; caps-on "
                "needs the node list, so decrypt store.enc with "
                "--seed-file <owner seed> instead")
        nodes, entries = _hq_frame_query(root, hq, title)
        return nodes, entries, "store.enc via HQ frame query"
    if M is None:
        raise SystemExit("midlayer module missing in this bundle; "
                         "cannot decrypt store.enc")
    seed = None
    if seed_file:
        try:
            seed = D.read_seed(None, seed_file)
        except OSError as e:
            raise SystemExit("cannot read --seed-file: %s" % e)
    else:
        seed = _seed(root)
    if seed is None:
        raise SystemExit(
            "%s is a sealed store.enc; ciphertext is not parsed "
            "as text. Either pass --hq HOST:PORT to read the entry "
            "from the live HQ over an IPIN frame, or --seed-file "
            "<owner seed> to decrypt it locally (nothing copied)"
            % path)
    owner_id = _owner_node_id(root)
    if not (owner_id.startswith("ipin1") and len(owner_id) == 57):
        owner_id = None  # derive from seed (gateway Identity path)
    try:
        nodes, entries = M.read_store(path, seed=seed,
                                      owner_id=owner_id)
    except ValueError as e:
        raise SystemExit(
            "%s (nothing copied; check the owner seed, or use "
            "--hq HOST:PORT for the HQ frame path)" % e)
    return nodes, entries, "store.enc decrypted with owner seed"


def _owner_node_id(root):
    try:
        return str(json.load(open(os.path.join(
            app_dir(root), "state.json"))).get("id") or "")
    except (OSError, ValueError):
        return ""

def list_own_entries(root):
    """Entries the owner can mark public, auto-located: private
    store (store.enc/txt) if present, else this device's local
    report files (ordinary node: entries live at HQ, local copies
    under report/). Returns [{title,text,source}]. Never raises
    'private store not found' -- empty list means nothing yet."""
    owner = _owner_node_id(root)
    try:
        store = find_private_store(root)
    except SystemExit:
        store = ""
    if store:
        try:
            _nodes, entries, _kind = _read_private_store(root, store)
            return [{"title": e["title"], "text": e.get("text", ""),
                     "source": os.path.basename(store)}
                    for e in entries
                    if not owner or e.get("node_id") in ("", owner)]
        except SystemExit:
            pass
    out, seen = [], set()
    for d in (os.path.join(root, "public"),
              os.path.join(root, "report"),
              os.path.join(app_dir(root), "report"),
              os.path.join(os.path.expanduser("~"), ".ipin", "report")):
        if not os.path.isdir(d):
            continue
        for name in sorted(os.listdir(d)):
            fp = os.path.join(d, name)
            if name in seen or not os.path.isfile(fp) or \
                    os.path.islink(fp):
                continue
            try:
                text = open(fp, encoding="utf-8",
                            errors="replace").read(65536)
            except OSError:
                continue
            seen.add(name)
            out.append({"title": name,
                        "text": " ".join(text.split())[:4096],
                        "source": os.path.basename(d) + "/" + name})
    return out


def _sync_public_to_hq(root, title, text):
    """Report a just-marked-public entry to HQ so OTHER identities
    can search it (2026-12-27 bug: menu 11 only copied into the
    local public/ folder + public.db; HQ entries never grew and
    another identity hit 0 -- local 'public' was a false success).

    Same signed-frame path as install: write the entry under
    root/report/ and run native `node <hq> report --once`, then
    search HQ back for the title. Returns a status dict; never
    raises -- synced=False means local-only, caller must say so."""
    name = os.path.basename((title or "").strip())
    if not name or name in (".", ".."):
        return {"synced": False, "reason": "bad title"}
    hq = resolve_hq(root)
    if hq_is_placeholder(hq):
        return {"synced": False, "reason": "no HQ configured",
                "hq": hq}
    exe = "ipin.exe" if os.name == "nt" else "ipin"
    binpath = os.path.join(root, "bin", exe)
    if not os.path.isfile(binpath):
        return {"synced": False, "hq": hq,
                "reason": "native binary not installed (menu 2 first)"}
    rdir = os.path.join(root, "report")
    try:
        D.ensure_dir(rdir)
        with open(os.path.join(rdir, name), "w",
                  encoding="utf-8") as f:
            f.write((text or "") + "\n")
    except OSError as e:
        return {"synced": False, "hq": hq,
                "reason": "write report file failed: %s" % e}
    env = dict(os.environ, IPIN_HOME=app_dir(root))
    try:
        r = subprocess.run([binpath, "node", hq, rdir, "--once"],
                           env=env, capture_output=True, text=True,
                           errors="replace", timeout=60,
                           **no_window_kw())
    except (OSError, subprocess.TimeoutExpired) as e:
        return {"synced": False, "hq": hq,
                "reason": "report run failed: %s" % e}
    tail = ((r.stdout or "") + (r.stderr or "")).strip().splitlines()
    if r.returncode != 0 or "ok reported" not in (r.stdout or ""):
        return {"synced": False, "hq": hq, "exit": r.returncode,
                "reason": "HQ report not acked",
                "tail": tail[-3:],
                "outbox_pending": outbox_pending(root)}
    stem = re.sub(r"\.[A-Za-z0-9]{1,8}$", "", name)
    hits, note, counts = _hq_search(root, stem or name)
    hit = any(h.get("title") == name for h in hits)
    return {"synced": bool(hit), "hq": hq, "exit": 0,
            "search_hits": len(hits), "hq_counts": counts,
            "reason": "" if hit else
                      "reported but HQ search did not hit title yet",
            "tail": tail[-3:]}

def do_public(root, action="status", title="", node_id="", store="",
              code=None, target="", capability="", rate_limit=30,
              window_sec=60, ttl_sec=0, _signed_ok=False, hq="",
              seed_file="", system_verified=False, source_text=None):
    # Mutation + signed record atomic under the root lock
    # (audit R4 A-N1); status also purges stale rows.
    with _root_lock(root):
        return _do_public_locked(
            root, action, title, node_id, store, code, target,
            capability, rate_limit, window_sec, ttl_sec,
            _signed_ok, hq, seed_file, system_verified,
            source_text=source_text)

def _do_public_locked(root, action="status", title="", node_id="",
                      store="", code=None, target="",
                      capability="", rate_limit=30,
                      window_sec=60, ttl_sec=0, _signed_ok=False,
                      hq="", seed_file="",
                      system_verified=False, source_text=None):
    # rate_limit/window/ttl are per-device safety settings
    # (configurable), not protocol scale limits.
    """Mark public / unmark (menu 11, `mark public <title>`).

    One step: mark copies the entry into the internal read-only
    public.db and enables public reads; unmark deletes the copy.
    Users never manage a pool. Legacy actions (on/off/add/remove/
    cap-*/caps-*) stay compatible but are not the main entry.
    Marking needs owner confirmation (system unlock, or backup
    owner code); unmarking needs none. Level-3 data, code
    execution, data modification and permission changes can never
    be marked public. Every change is a signed switch record."""
    for _name, _val, _lo, _hi in (("rate_limit", rate_limit, 1, 10000),
                                  ("window_sec", window_sec, 1, 86400),
                                  ("ttl_sec", ttl_sec, 0, 31536000)):
        if not isinstance(_val, int) or isinstance(_val, bool) \
                or not _lo <= _val <= _hi:
            raise SystemExit(
                "%s must be %d..%d, got %r; refusing (not clamping)"
                % (_name, _lo, _hi, _val))
    if len(title or "") > 4096:
        raise SystemExit("title over limit 4096 chars; refusing")
    if action not in ("status", "cap-list"):
        _switch_log_preflight(root)
    db = _public_db(root, store)
    copied = removed = 0
    sync_text = None
    private_store = ""
    private_store_kind = None
    opening = action in ("on", "add", "caps-on", "cap-add", "mark")
    if opening and not _signed_ok and not system_verified:
        require_owner(root, code, f"public:{action}")
    if action in ("on", "mark"):
        # Enabling public reads while a withdrawn row still sits
        # in public.db would serve it again (audit R4 A-N4):
        # purge first, refuse to enable while purge is blocked.
        _purged, _perr = _purge_stale_public_caps(root)
        if _perr:
            raise SystemExit(
                "refuse: a withdrawn public row could not be "
                "removed from public.db (%s); public stays off "
                "until it is removed / 撤回行删不掉，公开保持关闭"
                % _perr)
    if action == "on":
        db.set_enabled(True)
    elif action == "off":
        db.set_enabled(False)
    elif action == "cap-add":
        if not target or not capability:
            raise SystemExit("cap-add needs --target <node> "
                             "--capability <name>")
        if capability in NEVER_POOL or capability.startswith(
                ("data.", "perm")):
            _switch_record(root, "denied", f"cap:{capability}",
                           "never-pool")
            raise SystemExit(
                "refuse: can never be marked public (execute code / "
                "modify or delete data / change permissions; "
                "level-3 data is never public) / 永不公开：执行代码/"
                "改删数据/改权限，三级数据不公开")
        if capability not in CAP_FLOOR:
            raise SystemExit(f"refuse: unknown capability/code {capability}")
        if CAP_FLOOR[capability] >= 3 or \
                cap_level_of(root, capability) >= 3:
            _switch_record(root, "denied", f"cap:{capability}",
                           "level3-never-public")
            raise SystemExit(
                "refuse: level-3 capability can never be marked "
                "public (public is level-1/2 only) / "
                "三级能力永不公开")
        if target not in (_node_name(root), _owner_node_id(root)):
            raise SystemExit(
                "refuse: can only mark this device's own "
                "capabilities public / 只能公开本机能力")
        try:
            copied = db.add_cap(target, capability,
                                cap_level_of(root, capability),
                                rate_limit, window_sec, ttl_sec,
                                l3_enabled=False)
        except PermissionError as e:
            raise SystemExit("refuse: " + str(e))
        # Explicit owner re-mark is the ONLY way a tombstoned
        # row (failed withdrawal, audit R4 A-N4) becomes live.
        blocked = _blocked_caps(root)
        if blocked:
            blocked.discard((target, capability))
            _set_blocked_caps(root, blocked)
    elif action == "cap-remove":
        if not target or not capability:
            raise SystemExit("cap-remove needs --target <node> "
                             "--capability <name>")
        removed = db.remove_cap(target, capability)
        if (target, capability) not in {
                (c.get("target"), c.get("capability"))
                for c in _shared_caps(root)}:
            blocked = _blocked_caps(root)
            if blocked:
                blocked.discard((target, capability))
                _set_blocked_caps(root, blocked)
    elif action == "cap-list":
        pass
    elif action in ("add", "mark"):
        if not title:
            raise SystemExit("title required: public add <title> --store <private store.txt|store.enc>")
        if source_text is not None:
            # Public-folder file (menu 11): the owner picked this
            # exact file and it was copied into root/public/.
            # Mark THAT copy directly; never dead-end on a
            # private HQ store lookup (2026-12-27 ordinary user:
            # "private store not found" on a plain node).
            owner_id = _owner_node_id(root)
            if not owner_id:
                raise SystemExit("还没安装，先菜单2安装 / install first")
            copied = db.copy_entries(
                [{"node_id": owner_id, "title": title,
                  "text": source_text}],
                {owner_id: _node_name(root)})
            private_store_kind = "public folder file"
            sync_text = source_text
            if action == "mark":
                if copied < 1:
                    raise SystemExit("mark public copied nothing")
                db.set_enabled(True)
        else:
          try:
            private_store = find_private_store(root, store)
          except SystemExit:
              if store:
                  raise
              private_store = ""
          if not private_store:
              # Ordinary node: no local HQ store. Copy from this
              # device's own local entries instead of dead-ending.
              local = [e for e in list_own_entries(root)
                       if e["title"] == title]
              if not local:
                  raise SystemExit(
                      "没找到这条（本地条目里没有）；先在菜单11看可公开列表"
                      " / entry not found locally; see menu 11 list")
              owner_id = _owner_node_id(root)
              if not owner_id:
                  raise SystemExit("还没安装，先菜单2安装 / install first")
              copied = db.copy_entries(
                  [{"node_id": owner_id, "title": e["title"],
                    "text": e["text"]} for e in local],
                  {owner_id: _node_name(root)})
              private_store_kind = "local report files"
              sync_text = local[0].get("text", "")
              if action == "mark":
                  if copied < 1:
                      raise SystemExit("mark public copied nothing")
                  db.set_enabled(True)
          else:
            db = _public_db(root, private_store)
            nodes, entries, private_store_kind = _read_private_store(
              root, private_store, title=title, hq=hq,
              seed_file=seed_file)
            if node_id:
                for e in entries:
                    if not e["node_id"]:
                        e["node_id"] = node_id
                for n in nodes:
                    if not n["id"]:
                        n["id"] = node_id
            chosen = [e for e in entries if e["title"] == title
                      and (not node_id or e["node_id"] == node_id)]
            if not chosen:
                raise SystemExit("entry not found in private store; nothing copied")
            if any(not e["node_id"] for e in chosen):
                raise SystemExit(
                    "HQ frame reply carries the node name only; pass "
                    "--node-id <id> so the public copy is attributed "
                    "exactly (nothing copied)")
            owners = sorted({e["node_id"] for e in chosen})
            if len(owners) > 1 and not node_id:
                raise SystemExit(
                    "same title on several nodes; pass --node-id to choose one")
            owner_id = _owner_node_id(root)
            if not owner_id or owners != [owner_id]:
                raise SystemExit(
                    "refuse: entry does not belong to this device's "
                    "identity; only your own items can be marked "
                    "public / 只能标公开自己的条目，什么都没复制")
            for e in chosen:
                lv = e.get("level", e.get("min_level", 2))
                if isinstance(lv, int) and lv >= 3:
                    raise SystemExit(
                        "refuse: level-3 data can never be marked "
                        "public / 三级数据永不公开")
            copied = db.copy_entries(
                chosen, {n["id"]: n["name"] for n in nodes})
            sync_text = chosen[0].get("text", "") if chosen else None
            if action == "mark":
                # copy first, then enable: a failed copy never turns
                # public reads on, and the copy alone is not visible
                # until enabled (gateway gates on meta.enabled).
                if copied < 1:
                    raise SystemExit("mark public copied nothing; "
                                     "not marked")
                db.set_enabled(True)
    elif action in ("remove", "unmark"):
        if not title:
            raise SystemExit("title required: unmark <title>")
        if action == "unmark" and title not in load_public(root)["titles"]:
            raise SystemExit("not marked public; nothing changed / "
                             "这条没标公开，什么都没改")
        removed = db.remove_entries(title, node_id)
        if action == "unmark" and removed < 1:
            raise SystemExit("unmark removed nothing; still public")
    elif action == "caps-on":
        private_store = find_private_store(root, store)
        db = _public_db(root, private_store)
        nodes, _entries, private_store_kind = _read_private_store(
            root, private_store, hq=hq, seed_file=seed_file)
        want = node_id or _owner_node_id(root)
        if want != _owner_node_id(root) or not want:
            raise SystemExit(
                "refuse: can only share this device's own "
                "capability list / 只能公开本机")
        chosen = [n for n in nodes if n["id"] == want]
        if not chosen:
            raise SystemExit(
                "device not identified; pass --node-id <id> --store <private store.txt|store.enc>")
        copied = db.copy_devices(chosen)
    elif action == "caps-off":
        removed = db.remove_devices(node_id)
    elif action != "status":
        raise SystemExit(f"unknown public action {action}")
    pool = load_public(root)
    cfg = load_cfg(root); cfg["public"] = pool["enabled"]; save_cfg(root, cfg)
    hq_sync = None
    if action in ("mark", "add") and copied >= 1 and \
            sync_text is not None:
        # Local copy alone is NOT public: report to HQ and search
        # it back; synced=False must be surfaced, never hidden.
        hq_sync = _sync_public_to_hq(root, title, sync_text)
    elif action in ("unmark", "remove") and removed >= 1:
        # Stop re-reporting locally. The HQ copy itself has no
        # delete frame yet (PARTIAL): say so, don't claim gone.
        _rp = os.path.join(root, "report",
                           os.path.basename(title or ""))
        _gone = False
        try:
            if os.path.isfile(_rp):
                os.remove(_rp); _gone = True
        except OSError:
            pass
        hq_sync = {"synced": False, "unmark_local_report_removed":
                   _gone, "hq_entry_removed": False,
                   "reason": "HQ entry delete not implemented "
                             "(PARTIAL); local public copy deleted"}
    rec = None
    if action not in ("status", "cap-list"):
        item = {"on": "pool", "off": "pool", "add": f"data:{title}",
                "mark": f"data:{title}", "unmark": f"data:{title}",
                "remove": f"data:{title}", "caps-on": "devices",
                "caps-off": "devices",
                "cap-add": f"cap:{target}/{capability}",
                "cap-remove": f"cap:{target}/{capability}"}[action]
        rec = _switch_record(root, "public:" + action, item,
                             "on" if opening else "off")
    return {"public_pool": pool, "public": pool,
            "marked_public": pool["titles"],
            "public_on": pool["enabled"],
            "public_db": "public.db",
            "private_store": (os.path.basename(private_store)
                              if private_store else None),
            "private_store_kind": private_store_kind,
            "copied": copied, "removed": removed,
            "hq_sync": hq_sync,
            "level": 2, "token_required": False,
            "record_seq": rec["seq"] if rec else None,
            "note": "default nothing public; mark public = anyone "
                    "can read (internal read-only copy); unmark "
                    "deletes the copy at once; public path cannot "
                    "read the private store"}

def public_folder(root):
    """Owner-visible public folder: files copied here are the
    public ones (2026-12-27 design). Created on demand."""
    d = os.path.join(root, "public")
    os.makedirs(d, exist_ok=True)
    return d

def do_public_folder(root, action="list", path="", title="",
                     system_verified=False, code=None):
    """Public folder flow: pick a file path -> copy into
    root/public/ -> mark that copy public. Remove deletes the
    public-folder copy and unmarks. Original file untouched."""
    import shutil as _sh
    d = public_folder(root)
    if action == "list":
        files = sorted(f for f in os.listdir(d)
                       if os.path.isfile(os.path.join(d, f)))
        return {"public_folder": d, "files": files,
                "marked_public": load_public(root)["titles"]}
    if action == "add":
        src = os.path.expanduser((path or "").strip().strip('"'))
        if not src or not os.path.isfile(src) or os.path.islink(src):
            raise SystemExit("文件不存在，检查路径 / file not found: %s" % path)
        if os.path.getsize(src) > 16 * 1024 * 1024:
            raise SystemExit("文件太大（上限16MB）/ file too large")
        # Basename only: a title/path must never escape the
        # public folder (../ traversal).
        name = os.path.basename(title or src)
        if not name or name in (".", ".."):
            raise SystemExit("文件名不对 / bad file name")
        dest = os.path.join(d, name)
        existed = os.path.isfile(dest)
        if os.path.abspath(src) != os.path.abspath(dest):
            _sh.copyfile(src, dest)
        try:
            with open(dest, encoding="utf-8",
                      errors="replace") as f:
                text = " ".join(f.read(65536).split())[:4096]
            out = do_mark(root, "public", name,
                          system_verified=system_verified,
                          code=code, source_text=text)
        except BaseException:
            # Marking failed: do not leave an unmarked copy
            # sitting in the public folder pretending to be
            # public. A pre-existing copy is left alone.
            if not existed and \
                    os.path.abspath(src) != os.path.abspath(dest):
                try: os.remove(dest)
                except OSError: pass
            raise
        out["public_folder"] = d
        out["copied_to"] = dest
        return out
    if action == "remove":
        name = os.path.basename(title or path or "")
        fp = os.path.join(d, name)
        if os.path.isfile(fp):
            os.remove(fp)
        try:
            out = do_mark(root, "unmark", name)
        except SystemExit:
            out = {"marked_public": load_public(root)["titles"]}
        out["public_folder"] = d
        out["removed_file"] = name
        return out
    raise SystemExit("public folder action: list|add|remove")


def do_mark(root, action, title="", **kw):
    """One-key public marking: action public|unmark|list."""
    if action == "list":
        pool = load_public(root)
        return {"marked_public": pool["titles"],
                "available": [e["title"]
                              for e in list_own_entries(root)],
                "public_on": pool["enabled"], "public": pool}
    if action == "public":
        return do_public(root, "mark", title=title, **kw)
    if action == "unmark":
        return do_public(root, "unmark", title=title, **kw)
    raise SystemExit("mark action: public|unmark|list")

# ------------------------------------------------- one-page switches
def _node_name(root):
    try:
        return str(json.load(open(os.path.join(
            app_dir(root), "state.json"))).get("name") or "ipin-node")
    except (OSError, ValueError):
        return "ipin-node"

def switches_page(root, target=""):
    """One page, every switch item by item: data / capability / code /
    shared pool / sharing levels 1-3 / telemetry. Default safe off
    (telemetry consent is the one default-on, per owner decision)."""
    target = target or _node_name(root)
    pool = load_public(root)
    shared = {(c["target"], c["capability"]) for c in pool["shared_caps"]}
    items = [{"id": "pool", "kind": "pool", "on": pool["enabled"],
              "zh": "公开（人人可看）", "en": "public (anyone can read)"},
             {"id": "telemetry", "kind": "telemetry",
              "on": load_cfg(root)["telemetry"],
              "zh": "收集同意（部署成败/系统/存活）",
              "en": "collection consent (deploy/system/survival)"}]
    for c in cap_levels(root):
        items.append({
            "id": "cap:" + c["name"], "kind": c["kind"],
            "level": c["level"], "floor": c["floor"],
            "share_level": c["level"],
            "on": (target, c["name"]) in shared,
            "pool_eligible": c["pool_eligible"],
            "zh": c["zh"], "en": c["en"]})
    for title in pool["titles"]:
        items.append({"id": "data:" + title, "kind": "data", "on": True,
                      "share_level": 2, "zh": "已公开",
                      "en": "marked public"})
    by_level = {str(lv): [i["id"] for i in items
                          if i.get("share_level") == lv and i["on"]]
                for lv in (1, 2, 3)}
    return {"target": target, "pool_on": pool["enabled"],
            "public_on": pool["enabled"],
            "marked_public": pool["titles"],
            "items": items, "shared_by_level": by_level,
            "data_level3_shared": False,
            "daily_level2": "no repeated verification / 日常二级不反复验证",
            "owner_confirm": OWNER_CONFIRM_NOTE,
            "switch_log": verify_switch_log(root)}

def do_switch(root, item, value, code=None, target="",
              _signed_ok=False, system_verified=False):
    """Toggle one switch item. Opening pool/sharing/level-3 needs
    owner confirmation; closing anything needs none."""
    with _root_lock(root):
        return _do_switch_locked(root, item, value, code, target,
                                 _signed_ok, system_verified)

def _do_switch_locked(root, item, value, code=None, target="",
                      _signed_ok=False, system_verified=False):
    # R5: a typo used to count as OFF (anything not on -> off) and
    # silently CLOSED the switch. Only explicit on/off values are
    # accepted; anything else is refused with nothing changed.
    if value in (True, "on", "1", 1):
        on = True
    elif value in (False, "off", "0", 0):
        on = False
    else:
        raise SystemExit(
            "refuse: switch value must be on or off (got %r); "
            "nothing changed / 输入无效，开关未动" % (value,))
    target = target or _node_name(root)
    if item in ("pool", "public"):
        return do_public(root, "on" if on else "off", code=code,
                         _signed_ok=_signed_ok,
                         system_verified=system_verified)
    if item == "telemetry":
        return do_telemetry(root, "on" if on else "off", code=code,
                            system_verified=system_verified,
                            _signed_ok=_signed_ok)
    if item.startswith("cap:"):
        name = item[4:]
        return do_public(root, "cap-add" if on else "cap-remove",
                         code=code, target=target, capability=name,
                         _signed_ok=_signed_ok,
                         system_verified=system_verified)
    if item.startswith("data:"):
        if on:
            raise SystemExit("mark public: menu 11, or "
                             "mark public <title> / 标公开用菜单11")
        return do_public(root, "remove", title=item[5:])
    raise SystemExit(f"unknown switch item {item} "
                     "(public|telemetry|cap:<name>|data:<title>)")

def find_mesh():
    exe = "ipin-mesh.exe" if os.name == "nt" else "ipin-mesh"
    here = os.path.dirname(os.path.abspath(sys.argv[0]))
    for p in (os.environ.get("IPIN_MESH_BIN"), os.path.join(here, exe),
              os.path.join(here, "..", "mesh", exe),
              os.path.join(here, "mesh", exe)):
        if p and os.path.isfile(p) and os.access(p, os.X_OK):
            return os.path.normpath(p)
    return None

def do_mesh(root, action="status"):
    """Node mesh: announce/discover neighbours, encrypted relay hops.
    status = binary + relay metering; demo = local two-hop relay test
    (simulated adjacency, labelled; real radio unverified)."""
    binpath = find_mesh()
    stats = {}
    for name in ("relay.stats", "mesh.stats"):
        for base in (root,):
            p = os.path.join(base, name)
            if os.path.exists(p):
                stats[name] = open(p).read().strip()
    # Real device list, not just rules (2026-12-27 feedback):
    # this device + HQ node/entry counts + devices actually seen
    # in HQ hits + LAN shouts heard in a short listen. Seen
    # devices are labelled partial: HQ search hits are not a
    # complete roster, and that is said, not hidden.
    card = identity_card(root)
    hq_hits, hq_note, hq_counts = _hq_search(root, "install-check")
    seen_devices = sorted({h["node"] for h in hq_hits if h["node"]})
    try:
        lan = scan_lan(1.0)
    except Exception as e:
        lan = {"heard": [], "error": str(e)}
    out = {"mesh_binary": binpath, "relay_metering": stats or None,
           "this_device": {
               "name": _node_name(root),
               "short_address": card.get("short_address"),
               "running": card.get("running"),
               "capabilities": cap_levels(root)},
           "hq": {"note": hq_note, "nodes": hq_counts.get("nodes"),
                  "entries": hq_counts.get("entries"),
                  "seen_devices": seen_devices,
                  "seen_devices_partial": True},
           "lan_heard": lan.get("heard", []),
           "lan_neighbours_count": lan.get("neighbours_count"),
           "device_count": hq_counts.get("nodes"),
           "rules": "announce identity+capability only, never data; "
                    "level1 discover, level2 read, level3 modify; "
                    "relay forwards ciphertext only"}
    if action == "demo":
        here = os.path.dirname(os.path.abspath(sys.argv[0]))
        test = None
        for p in (os.path.join(here, "..", "mesh", "test_mesh.py"),
                  os.path.join(here, "mesh", "test_mesh.py")):
            if os.path.exists(p): test = os.path.normpath(p)
        if not binpath or not test:
            out["demo"] = "unavailable: ipin-mesh binary/test not next to tool"
            return out
        r = subprocess.run([sys.executable, test], capture_output=True,
                           text=True, timeout=120,
                           cwd=os.path.dirname(test), **no_window_kw())
        out["demo"] = {"exit": r.returncode,
                       "tail": ((r.stdout or "") + (r.stderr or "")).strip().splitlines()[-3:],
                       "adjacency": "simulated (--adjacent); real "
                                    "BLE/IR/LoRa radio unverified"}
    return out

def _mid(root):
    if M is None:
        raise SystemExit("mid-layer module missing in this bundle")
    D.ensure_dir(root)
    return M.MidLayer(os.path.join(root, "midlayer.db"))

def _hq_search(root, query):
    """Search the HQ this node reported to, via the native binary
    (same signed-frame path as install verification). Returns
    (hits, note). Ordinary nodes keep entries at HQ, so menu 8
    querying only the local label catalog always hit 0 even when
    HQ had the entry (2026-12-27). Title and label/tag terms
    both match: the raw query and a separator-normalised variant
    (install-check -> install check) are tried and merged."""
    hq = resolve_hq(root)
    if hq_is_placeholder(hq):
        return [], "no HQ configured", {}
    exe = "ipin.exe" if os.name == "nt" else "ipin"
    binpath = os.path.join(root, "bin", exe)
    if not os.path.isfile(binpath):
        return [], "native binary not installed yet (menu 2 first)", {}
    env = dict(os.environ, IPIN_HOME=app_dir(root))
    variants = [query]
    norm = re.sub(r"[-_.]+", " ", query).strip()
    if norm and norm != query:
        variants.append(norm)
    hits, seen, note, counts = [], set(), "", {}
    for q in variants:
        try:
            r = subprocess.run([binpath, "search", hq, q], env=env,
                               capture_output=True, text=True,
                               errors="replace", timeout=30,
                               **no_window_kw())
        except (OSError, subprocess.TimeoutExpired) as e:
            note = "HQ search failed: %s" % e
            continue
        out = (r.stdout or "") + (r.stderr or "")
        hm = re.search(r"hits=(\d+)\s+nodes=(\d+)\s+entries=(\d+)",
                       out)
        if hm:
            counts = {"hits": int(hm.group(1)),
                      "nodes": int(hm.group(2)),
                      "entries": int(hm.group(3))}
        for line in out.splitlines():
            m = re.match(r"^\[(?P<node>[^\]]*)\] (?P<rest>.*) "
                         r"\(score -?\d+\)$", line.strip())
            if not m:
                continue
            rest = m.group("rest")
            title, sep, text = rest.partition(": ")
            key = (m.group("node"), title)
            if key in seen:
                continue
            seen.add(key)
            hits.append({"node": m.group("node"), "title": title,
                         "text": text if sep else "",
                         "source": "hq"})
        if hits:
            break
    return hits, note or ("hq %s" % hq), counts

def do_mid(root, action="stats", query="", level=2):
    """Mid-layer label catalog: data never passes the middle layer,
    it only attaches labels; originals stay on nodes."""
    if action == "demo":
        # Demo runs in a throwaway temp catalog only: it must never
        # write into (or delete from) the real install root.
        if M is None:
            raise SystemExit("mid-layer module missing in this bundle")
        tmp = tempfile.mkdtemp(prefix="ipin-tool-demo-")
        try:
            mid = M.MidLayer(os.path.join(tmp, "midlayer.db"))
            samples = [("english exam notes", "study english exam words math"),
                       ("heart sleep record", "health heart sleep doctor"),
                       ("phone battery server", "device phone battery server"),
                       ("file backup photo", "file document photo backup")]
            pkts = []
            for t, x in samples:
                pkt = M.make_label_packet(mid, "ipin1demo-node", "demo-node",
                                          "owner", t, x)
                pkt["node_id"] = "ipin1demo-node"
                pkts.append(pkt)
            out = mid.sync_packets(pkts, level=3, source="tool-demo")
            out["note"] = ("demo labels only in temp catalog; real root "
                           "untouched; no title/body stored in catalog")
            out["real_root_touched"] = False
            return out
        finally:
            shutil.rmtree(tmp, ignore_errors=True)
    mid = _mid(root)
    if action == "query":
        # Merge three sources, dedupe by (node,title):
        # 1) local label catalog (tags), 2) HQ entries (title +
        # label terms), 3) this device's own local entries
        # (title/text terms). Any one source missing is noted,
        # never silently reported as "0 hits everywhere".
        local = mid.query(query, level=level)
        hits, seen = [], set()
        for h in local.get("hits", []) if isinstance(local, dict) else []:
            title = h.get("title", "") if isinstance(h, dict) else ""
            node = h.get("node", "") if isinstance(h, dict) else ""
            if (node, title) in seen:
                continue
            seen.add((node, title))
            hits.append(dict(h, source=h.get("source", "local-catalog"))
                        if isinstance(h, dict) else
                        {"title": str(h), "source": "local-catalog"})
        hq_hits, hq_note, hq_counts = _hq_search(root, query)
        for h in hq_hits:
            if (h["node"], h["title"]) in seen:
                continue
            seen.add((h["node"], h["title"]))
            hits.append(h)
        terms = [t for t in re.split(r"[\s\-_.]+", query.lower())
                 if t]
        for e in list_own_entries(root):
            hay = (e["title"] + " " + e.get("text", "")).lower()
            if terms and all(t in hay for t in terms):
                key = (_node_name(root), e["title"])
                if key in seen or \
                        any(h.get("title") == e["title"]
                            for h in hits):
                    continue
                seen.add(key)
                hits.append({"node": _node_name(root),
                             "title": e["title"],
                             "text": e.get("text", "")[:200],
                             "source": "local-entry"})
        return {"query": query, "hits": hits, "hit_count": len(hits),
                "hq": hq_note, "hq_counts": hq_counts,
                "note": "title and label/tag terms both match; "
                        "originals stay on nodes"}
    return mid.stats(level=max(level, 2))

# ---------------------------------------------------------------- Grid
# IPIN Grid optional remote recovery (2026-12-27, PARTIAL).
# Default flow never asks for a password. Name+password appears
# only when the user opts in here (menu 16); each host chooses its
# own authenticator, Grid does not force one. PAKE remote login
# is NOT connected yet (see shell/grid/ipin_grid.py labels).
def grid_envelope_path(root):
    return os.path.join(root, "grid-envelope.json")

def _write_exclusive(path, data):
    """Atomic create-or-refuse (O_EXCL): first-come binding of a
    password envelope must never overwrite/race an existing one."""
    parent = os.path.dirname(os.path.abspath(path))
    if os.path.islink(parent):
        raise OSError("refusing to write through symlinked directory")
    D.ensure_dir(parent)
    if os.path.islink(parent):
        raise OSError("refusing to write through symlinked directory")
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                 | getattr(os, "O_NOFOLLOW", 0)
                 | getattr(os, "O_BINARY", 0), 0o600)
    try:
        view = memoryview(data)
        while view:
            w = os.write(fd, view)
            if w <= 0:
                raise OSError("short write")
            view = view[w:]
        os.fsync(fd)
    except BaseException:
        os.close(fd)
        try:
            os.remove(path)
        except OSError:
            pass
        raise
    os.close(fd)

def do_grid(root, action="status", *args, **kwargs):
    # Envelope/backup mutations are atomic under the root lock
    # (audit R4: setup/reset/change/recover races).
    with _root_lock(root):
        return _do_grid_locked(root, action, *args, **kwargs)

def _do_grid_locked(root, action="status", name="", password="",
            new_password="", address="", envelope=None,
            code=None, system_verified=False, confirm=""):
    if GR is None:
        raise SystemExit("grid module missing in this bundle")
    ep = grid_envelope_path(root)
    if action == "status":
        # Expire first (10-day real deletion trigger), then
        # measure. Envelope is verified against THIS identity:
        # foreign/corrupt/orphan is reported as such with a
        # repair path, never as password_set (audit R2).
        backup_expire = _expire_local_backups(root)
        short_info = short_address_info(root)
        env_state, _env = _envelope_state(root)
        out = {"grid": "PARTIAL",
               "password_set": env_state == "ok",
               "envelope_state": env_state,
               "identity_state": short_info.get("identity_state", "absent"),
               "password_required": False,
               "auth": getattr(GR, "AUTH", {}),
               "remote_recovery": "not_connected",
               "remote_recovery_connected": False,
               "remote_recovery_truth": REMOTE_TRUTH,
               "envelope_location": "this device only (same disk)",
               "short_address_registered": False,
               "short_address_state": short_info["state"],
               "short_address": short_info["short_address"],
               "backup_expire": backup_expire,
               "password_locked_remaining_sec":
                   _pw_locked_remaining(root),
               "pake": "not_connected"}
        if env_state in ("foreign", "corrupt", "orphan", "mismatch"):
            out["envelope_repair"] = (
                "menu 16 pick 6 resets the broken/foreign "
                "password envelope (identity untouched), then "
                "pick 1 sets a new local password; remote "
                "recovery is still not connected")
        bk = os.path.join(root, "grid-backup")
        seed = _seed(root)
        if os.path.islink(bk):
            out["backup"] = {"state": "failed", "version": 0,
                             "retention_days": 10,
                             "location": "this device only "
                                         "(same disk)",
                             "error": "grid-backup is a symlink; "
                                      "refusing to follow it"}
        elif seed and os.path.isdir(bk):
            try:
                out["backup"] = GR.BackupStore(bk, seed).status()
            except Exception:
                out["backup"] = {"state": "failed", "version": 0,
                                 "retention_days": 10,
                                 "location": "this device only "
                                             "(same disk)"}
        else:
            out["backup"] = {"state": "none", "version": 0,
                             "retention_days": 10,
                             "location": "this device only (same disk)"}
        out["backup_retention_days"] = 10
        out["backup_same_disk"] = True
        return out
    if action == "reset-envelope":
        # Repair path for a foreign/corrupt/orphan envelope:
        # delete ONLY the envelope file (identity, data and
        # short-address record untouched) so a new local
        # password can be bound. With a readable seed this
        # needs owner confirmation; without one (orphan) the
        # explicit RESET confirmation is the gate, same basis
        # as the no-seed wipe path.
        if str(confirm).strip() not in ("RESET", "重置"):
            raise SystemExit(
                "refuse: resetting the password envelope needs "
                "explicit confirmation RESET / 须输入 RESET 确认")
        env_state, _env = _envelope_state(root)
        if env_state == "none":
            raise SystemExit("no password envelope here; "
                             "nothing to reset")
        if _seed(root) is not None and not system_verified:
            require_owner(root, code, "grid:reset-envelope")
        try:
            os.remove(ep)
        except OSError as e:
            raise SystemExit("envelope reset failed: %s" % e)
        _pw_ok(root)
        if _seed(root) is not None:
            _switch_record(root, "grid:reset-envelope",
                           "envelope", env_state)
        return {"envelope_reset": True,
                "previous_envelope_state": env_state,
                "identity": "unchanged",
                "password_set": False,
                "remote_recovery_connected": False,
                "note": "only the local password envelope was "
                        "deleted; set a new local password in "
                        "menu 16 pick 1. Remote recovery is "
                        "not connected (PARTIAL)"}
    if action == "setup":
        seed = _seed(root)
        if not seed:
            raise SystemExit("install first (menu 2); password is "
                             "optional afterwards")
        # Owner/system confirmation BEFORE binding a password:
        # whoever reaches an unlocked device first must not be
        # able to bind recovery rights to their password.
        if not system_verified:
            require_owner(root, code, "grid:setup-password")
        if os.path.lexists(ep):
            env_state = _envelope_state(root)[0]
            if env_state == "ok":
                raise SystemExit("Grid password already set; use "
                                 "change-password with the old password "
                                 "(setup never overwrites an envelope)")
            raise SystemExit(
                "existing password envelope is %s (not bound to "
                "this identity); reset it first (menu 16 pick 6), "
                "then set a password. Nothing overwritten"
                % env_state)
        if not password:
            raise SystemExit("password required")
        short_info = short_address_info(root)
        short = short_info["short_address"]
        if not short:
            raise SystemExit(
                "short address record is %s; refusing to silently "
                "allocate a different address" % short_info["state"])
        # Internal name is the short address; users never pick or
        # see a name. They remember short address + password.
        # Envelope address must be bound to this seed (audit R4
        # A-N3): a fake state id is replaced by the derived id,
        # never sealed into the envelope as a claim.
        bound_id = _bound_identity_id(seed, _owner_node_id(root))
        if bound_id is None or not bound_id.startswith("ipin1"):
            bound_id = _bound_identity_id(seed, "")
            if not bound_id.startswith("ipin1"):
                bound_id = ""
        try:
            env = GR.wrap_seed(short.lower(), password, seed,
                               bound_id,
                               short_address=short)
        except Exception as e:
            raise SystemExit("password refused: %s" % e)
        try:
            _write_exclusive(ep, json.dumps(env).encode())
        except FileExistsError:
            raise SystemExit("Grid password already set (race); "
                             "nothing overwritten")
        # Read back and verify it is bound to THIS identity.
        try:
            back = json.load(open(ep, encoding="utf-8"))
            ok = back.get("fingerprint") == \
                GR.identity_fingerprint(seed) and \
                GR.format_short_address(back.get("short_address", "")) == short
        except Exception:
            ok = False
        if not ok:
            try:
                os.remove(ep)
            except OSError:
                pass
            raise SystemExit("envelope read-back verification "
                             "failed; password not set")
        return {"grid_password": "set_local_only",
                "short_address": short,
                "short_address_registered": False,
                "password_required": False,
                "remote_recovery_connected": False,
                "note": REMOTE_TRUTH["en"]}
    if action == "change-password":
        env_state, env = _envelope_state(root)
        if env_state == "none":
            raise SystemExit("no Grid password yet (menu 16, pick 1)")
        if env_state != "ok":
            raise SystemExit(
                "password envelope is %s (not bound to this "
                "device identity); nothing changed. Repair: "
                "menu 16 pick 6 reset, then pick 1" % env_state)
        seed = _seed(root)
        # Rate limit + log (audit R2). New-password strength is
        # checked first so a weak new password is not counted
        # as a wrong-old-password failure.
        try:
            GR.check_password_strength(
                new_password, env.get("name", ""),
                env.get("short_address", ""))
        except Exception as e:
            raise SystemExit("change-password refused: %s" % e)
        with _attempt_lock(root):
            # Reload inside the lock: a parallel change must not
            # be overwritten by this call's stale envelope copy.
            env_state, env = _envelope_state(root)
            if env_state != "ok":
                raise SystemExit(
                    "password envelope changed concurrently; "
                    "nothing changed")
            _pw_gate(root, "grid:change-password")
            try:
                env = GR.change_password(env, password,
                                         new_password)
            except Exception:
                rec = _pw_fail(root, "grid:change-password")
                raise SystemExit(
                    "change-password refused: wrong old password "
                    "(failures=%d%s) / 旧密码不对"
                    % (rec["count"],
                       "; locked" if rec["locked_until"] > time.time()
                       else ""))
            _pw_ok(root)
            # Write + read-back + record inside the lock (audit
            # R4): parallel changes previously both verified
            # the old password, then raced writes outside the
            # lock and one new password silently lost.
            D.write_private(ep, json.dumps(env).encode())
            back_state, back = _envelope_state(root)
            if back_state != "ok":
                raise SystemExit("envelope read-back mismatch")
            _switch_record(root, "grid:change-password",
                           "envelope", "changed")
        return {"grid_password": "changed",
                "short_address": env.get("short_address", ""),
                "identity": "unchanged",
                "remote_recovery_connected": False,
                "note": REMOTE_TRUTH["en"]}
    if action == "backup-now":
        seed = _seed(root)
        if not seed:
            raise SystemExit("install first (menu 2)")
        files = {}
        for fn in ("store.enc", "config.json"):
            for base in (app_dir(root), root):
                fp = os.path.join(base, fn)
                if os.path.isfile(fp):
                    files[fn] = open(fp, "rb").read()
                    break
        if not files:
            raise SystemExit("nothing to back up yet")
        try:
            store = GR.BackupStore(
                os.path.join(root, "grid-backup"), seed)
        except Exception as e:
            raise SystemExit("backup refused: %s" % e)
        store.mark_pending("changed")
        version, new_chunks = store.put(files)
        state = store.sync_to(os.path.join(root, "grid-backup-copy"))
        return {"backup_version": version, "new_chunks": new_chunks,
                "state": state, "backed_up": state == "backed_up",
                "retention_days": 10, "same_disk": True,
                "remote_recovery_connected": False,
                "measured": store.status(),
                "note": "encrypted backup on THIS disk only "
                        "(copy is same disk); 10-day policy then "
                        "really deleted; remote/offsite copy and "
                        "remote recovery not connected"}
    if action == "recover":
        # Short address + password only. Envelope must come from
        # the registry; transport is PARTIAL, so a caller-supplied
        # envelope (registry fetch / isolated test) is required.
        if envelope is None:
            if os.path.exists(ep):
                try:
                    envelope = json.load(open(ep, encoding="utf-8"))
                except Exception:
                    raise SystemExit(
                        "local password envelope corrupt; "
                        "recovery refused, nothing changed. "
                        "Repair: menu 16 pick 6 reset (identity "
                        "untouched)")
            else:
                raise SystemExit(
                    "remote recovery registry not connected yet "
                    "(PARTIAL); no local copy to recover from")
        # Audit R3: a malformed address / mismatched envelope
        # does no KDF work and must not count toward lockout
        # (anyone could otherwise lock the owner out with junk).
        try:
            want = GR.normalize_short_address(address)
            have = envelope.get("short_address", "") if isinstance(
                envelope, dict) else ""
            if not have or GR.normalize_short_address(have) != want \
                    or not GR.envelope_shape_ok(envelope):
                raise ValueError("mismatch")
        except Exception:
            raise SystemExit("recovery refused: invalid address, "
                             "password or envelope")
        with _attempt_lock(root):
            _pw_gate(root, "grid:recover")
            try:
                seed = GR.recover_seed(envelope, address, password)
            except Exception:
                _pw_fail(root, "grid:recover")
                raise SystemExit(
                    "recovery refused: invalid address, "
                    "password or envelope")
            # Audit R4 A-N3: the envelope's long address is a
            # CLAIM, not proof. It must be the ID this seed
            # derives; a fake long address is refused and never
            # written into state. (Password was right, so this
            # is not counted as a password failure.)
            bound_id = _bound_identity_id(
                seed, envelope.get("address", "") or "")
            if bound_id is None:
                raise SystemExit(
                    "recovery refused: envelope address does not "
                    "belong to this identity; nothing changed")
            _pw_ok(root)
            existing = _seed(root)
            if existing is not None and existing != seed:
                raise SystemExit("another identity is installed "
                                 "here; wipe first (menu 10), "
                                 "then recover")
            if os.path.islink(app_dir(root)):
                raise SystemExit("refuse: app dir is a symlink; "
                                 "recover would write outside "
                                 "the root")
            D.ensure_dir(app_dir(root))
            D.write_seed(app_dir(root), seed)
            short = GR.format_short_address(address)
            state = {"name": "ipin-node", "id": bound_id,
                     "short_address": short}
            D.write_private(os.path.join(app_dir(root),
                                         "state.json"),
                            json.dumps(state).encode())
            D.write_private(ep, json.dumps(envelope).encode())
            D.write_private(short_address_path(root), json.dumps(
                {"short_address": short, "registered": False,
                 "fingerprint": GR.identity_fingerprint(seed)}
            ).encode())
            # R5 A-H2: a recovered identity must NOT inherit the
            # previous identity's local policy. Before this, the
            # old config.json stayed in place: perm=3, the open
            # "public" flag, cap_levels and the old hq carried
            # over to whoever was recovered, and the old public
            # pool files (public.db + key + anchor) stayed live
            # beside the new identity. Reset config to safe
            # defaults (keep only the UI language) and remove the
            # old public-pool / switch-log state.
            try:
                old_cfg = load_cfg(root)
                fresh_cfg = json.loads(json.dumps(DEFAULT_CFG))
                if old_cfg.get("lang") in ("zh", "en"):
                    fresh_cfg["lang"] = old_cfg["lang"]
                save_cfg(root, fresh_cfg)
            except Exception:
                pass
            for _rel in ("public.db", "public.db-wal",
                         "public.db-shm", "public.db-journal",
                         "public.db.caps.key", "public.db.anchor",
                         "public.db.anchor.lock", "public.json",
                         "switch-log.jsonl"):
                _p = os.path.join(root, _rel)
                try:
                    if os.path.islink(_p) or os.path.isfile(_p):
                        os.remove(_p)
                    elif os.path.isdir(_p):
                        shutil.rmtree(_p)
                except OSError:
                    pass
        return {"recovered": True, "short_address": short,
                "identity": "unchanged",
                "backup_retention_days": 10,
                "remote_recovery_connected": False,
                "note": "recovered from a locally supplied envelope "
                        "only; registry/remote recovery not "
                        "connected (PARTIAL)"}
    raise SystemExit("grid action: status|setup|change-password|"
                     "backup-now|recover|reset-envelope")


# ---------------------------------------------------------------- menu
# Bilingual menu: press L to switch zh/en (saved in config.json).
# Every item: one sentence what it does. Every result: one sentence
# first, details after. Base/protocol surface stays English; only
# this tool (outside the base system) is bilingual.
ITEMS = [
 ("1", "试用", "Sandbox",
  "隔离区试手感，不碰正式数据。", "Practice area; real data untouched."),
 ("2", "安装", "Install",
  "第一次用选这个，自动装好。", "Install, report to HQ, verify."),
 ("3", "状态", "Status",
  "看装好没、地址多少。", "IPIN address, public, install."),
 ("4", "权限", "Permission",
  "别人能看还是能改，默认只看。", "1 presence, 2 read-only, 3 change."),
 ("5", "接口", "Interfaces",
  "原生帧/MCP/HTTP API开关，不懂保持默认。", "Native/MCP/HTTP doors; keep defaults."),
 ("6", "备份", "Backup",
  "看备份有没有。", "Same-disk backup state, 10-day policy."),
 ("7", "设备互联", "Mesh",
  "附近设备互相发现、转发密文。", "Nearby devices discover and relay ciphertext."),
 ("8", "查数据", "Find data",
  "找东西在哪台设备。", "Label catalog only; originals stay on nodes."),
 ("9", "设备能力", "Capabilities",
  "传感器/蓝牙/电量等有没有。", "Sensors/Bluetooth/battery presence."),
 ("10", "卸载抹除", "Uninstall / Wipe",
  "删掉这台的IPIN，找不回来。", "Erase this device; gone for good."),
 ("11", "公开", "Public",
  "选文件复制到公开文件夹，人人可看。", "Mark public = anyone can read."),
 ("12", "跨设备安装（半成品）", "Cross-device install (half-finished)",
  "半成品：把IPIN装到另一台设备，还没做完。", "Half-finished: install on another device."),
 ("13", "一页开关（半成品）", "Switches (half-finished)",
  "半成品：所有开关一页看全，还没做完。", "Half-finished: all switches on one page."),
 ("14", "收集同意（半成品）", "Collection (half-finished)",
  "半成品：只收装成没/系统/存活，还没做完。", "Half-finished: install/system/alive only."),
 ("15", "恢复帮助（半成品）", "Recovery help (half-finished)",
  "半成品：进不去时看，还没做完。", "Half-finished: only if locked out."),
 ("16", "可选：远程恢复（半成品）", "Optional: remote recovery (half-finished)",
  "半成品：不用也行；远程找回未接通。", "Half-finished: optional; remote recovery not connected."),
]
T = {
 "zh": {"title": "IPIN 工具（PARTIAL，未发布）", "root": "目录",
        "pick": "输入编号（A 半成品12-16，L English，0 退出）：",
        "exit": "退出。", "none": "没有这个编号。",
        "refused": "拒绝：", "error": "出错：", "result": "结果：",
        "lang": "已切换中文。"},
 "en": {"title": "IPIN tool (PARTIAL, not released)", "root": "root",
        "pick": "Pick a number (A half-finished 12-16, L Chinese, 0 exit): ",
        "exit": "Exit.", "none": "No such number.",
        "refused": "Refused: ", "error": "Error: ", "result": "Result: ",
        "lang": "Switched to English."},
}

def ask(prompt, default=""):
    try: v = input(prompt).strip()
    except EOFError: return None
    return v or default



DEBUG = bool(os.environ.get("IPIN_DEBUG"))
def show(lang, summary, detail=None):
    """Plain result only. JSON detail is debug output: menu key D
    or IPIN_DEBUG=1 (2026-12-27: ordinary users cannot read the
    JSON process dump)."""
    print(T[lang]["result"] + summary)
    if detail is not None and DEBUG: jdump(detail)

def _menu_owner_confirm(lang, root, reason_zh, reason_en):
    """System unlock first; if remote recovery is on, the user's
    own password also confirms. No seed/owner-code/name is shown.
    Returns True only on a real confirmation."""
    import getpass
    zh = lang == "zh"
    ok, _detail = system_confirm(lang, reason_zh, reason_en, root=root)
    if ok:
        return True
    if GR is not None:
        env_state, env = _envelope_state(root)
        if env_state == "ok":
            remaining = _pw_locked_remaining(root)
            if remaining:
                print("密码错太多次，已锁定，还剩%d秒，什么都没改。"
                      % remaining if zh else
                      "Too many wrong passwords; locked for %d "
                      "more seconds, nothing changed." % remaining)
                return False
            pw = getpass.getpass("你的密码：" if zh
                                 else "Your password: ")
            with _attempt_lock(root):
                # Audit R4 A-N2: verify against the envelope as
                # it is NOW, inside the lock -- not the copy read
                # before the prompt. If the password was changed
                # while the prompt sat open, the old password no
                # longer authorizes anything.
                fresh_state, fresh_env = _envelope_state(root)
                if _pw_locked_remaining(root) or \
                        fresh_state != "ok":
                    ok_pw = False
                else:
                    try:
                        seed_now = _seed(root)
                        ok_pw = seed_now is not None and \
                            GR.unwrap_seed(fresh_env, pw) == seed_now
                    except Exception:
                        ok_pw = False
                    if ok_pw:
                        _pw_ok(root)
                    else:
                        _pw_fail(root, "menu:password-confirm")
            if ok_pw:
                return True
            print("密码不对，什么都没改。" if zh else
                  "Wrong password; nothing changed.")
            return False
        if env_state in ("foreign", "corrupt", "orphan", "mismatch"):
            print("本机密码信封已损坏或不属于这台设备，密码确认"
                  "用不了。去菜单16选6重置信封（不删身份），"
                  "再选1重设密码。什么都没改。" if zh else
                  "The local password envelope is broken or "
                  "belongs to another identity. Menu 16 pick 6 "
                  "resets it (identity untouched), then pick 1 "
                  "sets a new password. Nothing changed.")
            return False
    if _seed_state(root)[0] == "corrupt":
        print("身份种子已损坏，确认不了。恢复路径：菜单10抹除"
              "重装（新身份），或用种子备份恢复。" if zh else
              "Identity seed is corrupt; confirmation is "
              "impossible. Recovery: menu 10 wipe + reinstall "
              "(new identity), or restore a seed backup.")
        return False
    print("系统适配延期：这台设备还没接系统解锁确认，这个操作"
          "暂时做不了（PARTIAL，未扩建）。设了本机密码可用密码确认。"
          if zh else
          "System adaptation deferred: system-unlock "
          "confirmation is not wired on this OS yet (PARTIAL). "
          "A local password, if set, can confirm instead.")
    return False

def _public_done_msg(zh, out, name):
    """Honest menu-11 result: 'public' only when HQ sync verified
    by search-back; local-only marking is said plainly."""
    sync = (out or {}).get("hq_sync") or {}
    if sync.get("synced"):
        return (f"已公开并上报HQ：{name}（别人能查到）" if zh
                else f"Public + reported to HQ: {name}")
    return (f"本机已标公开，但没上报HQ成功：{name}"
            f"（{sync.get('reason') or '未同步'}；别人还查不到）"
            if zh else
            f"Marked locally only, HQ sync failed: {name} "
            f"({sync.get('reason') or 'not synced'})")

def menu(root):
    _expire_local_backups(root)  # 10-day real deletion on startup
    cfg = load_cfg(root); lang = cfg["lang"]
    # Collection consent first (owner decision 2026-12-27): ask once
    # at the top on first entry, otherwise no data ever arrives.
    # Only deploy ok/fail + system + survival; menu 14 can turn off.
    if not cfg.get("telemetry_asked") and \
            (sys.stdin.isatty() or
             os.environ.get("IPIN_ASK_CONSENT") == "1"):
        zh0 = lang == "zh"
        print("\n为了改进IPIN，只报装成功没、系统、存活；"
              "不报内容，随时可关（菜单14）。"
              if zh0 else
              "\nTo improve IPIN: only install ok/fail, system, "
              "survival. No content. Turn off anytime (menu 14).")
        a = ask("回车开，n不开：" if zh0 else
                "Enter=on, n=off: ")
        if a is not None:
            cfg["telemetry"] = a.lower() not in ("n", "no", "off")
            cfg["telemetry_asked"] = True
            save_cfg(root, cfg)
            print("已同意上报，菜单14可关。" if cfg["telemetry"]
                  and zh0 else
                  "已不同意，不上报，菜单14可改。" if zh0 else
                  "Saved; menu 14 can change it.")
    # 1-11 are the basic tool (2026-12-27 owner decision);
    # 12+ stay visible only behind A, labelled half-finished.
    MAIN = tuple(str(i) for i in range(1, 12))
    show_adv = False
    while True:
        t = T[lang]
        print(f"\n{t['title']}" +
              (f"  {t['root']}={root}" if DEBUG else ""))
        _items = sorted(ITEMS, key=lambda x: MAIN.index(x[0])
                        if x[0] in MAIN else 99)
        for num, zh, en, dzh, den in _items:
            if not show_adv and num not in MAIN:
                continue
            if show_adv and num in MAIN:
                continue
            name, desc = (zh, dzh) if lang == "zh" else (en, den)
            print(f" {num:>2} {name} - {desc}")
        if not show_adv:
            print("  A 半成品（12-16，还没做完，平时不用管）"
                  if lang == "zh" else
                  "  A Half-finished (12-16, not done yet)")
        c = ask(t["pick"])
        if c and c.lower() == "a":
            show_adv = not show_adv
            continue
        if c is None or c == "0": print(t["exit"]); return 0
        if c.lower() == "d":
            globals()["DEBUG"] = not DEBUG
            print(("详情已开：菜单说明和结果详情。" if DEBUG else "详情已关。")
                  if lang == "zh" else
                  ("Details on: menu descriptions and result details." if DEBUG else "Details off."))
            continue
        if c.lower() == "l":
            lang = "en" if lang == "zh" else "zh"
            cfg = load_cfg(root); cfg["lang"] = lang; save_cfg(root, cfg)
            print(T[lang]["lang"]); continue
        zh = lang == "zh"
        if c in ("12", "13", "14", "15", "16"):
            print("这是半成品，还没做完，可能不好用。" if zh else
                  "Half-finished: not done yet, may not work well.")
        try:
            if c == "1":
                a = ask("试用 test=真跑测试 init=只建 log=看记录 "
                        "discard=删试用 [test]：" if zh else
                        "Trial test/init/log/discard [test]: ",
                        "test")
                out = do_sandbox(root, a)
                if a == "test" and out.get("native"):
                    print("试用真跑完成：原生身份已向本地HQ上报，"
                          "不碰正式数据。" if zh else
                          "Trial done: native identity reported to "
                          "local HQ; formal data untouched.")
                elif a == "test":
                    print("试用没真跑：本机无原生程序，只是模拟，"
                          "不能算通过。" if zh else
                          "Trial NOT really run: no native binary, "
                          "simulation only.")
                show(lang, "沙盒操作完成。" if zh else "Sandbox done.",
                     out)
            elif c == "2":
                out = do_install(root, "ipin-node")
                print_status_card(lang, do_status(root))
                if DEBUG: jdump(out)
            elif c == "3":
                out = do_status(root)
                print_status_card(lang, out)
                if DEBUG: jdump(out)
            elif c == "4":
                cfg = load_cfg(root)
                print(("当前权限 " if zh else "Current level ")
                      + str(cfg["perm"]),
                      ("（日常二级不反复验证）" if zh else
                       "(daily level 2: no repeated verification)"))
                for cap in cap_levels(root):
                    print(f"  {cap['name']} "
                          f"{'能力' if cap['kind']=='capability' else '代码'}"
                          f"/{cap['kind']} "
                          f"{cap['zh'] if zh else cap['en']} "
                          f"level={cap['level']} floor={cap['floor']} "
                          f"public={'yes' if cap['pool_eligible'] else 'never'}")
                print(OWNER_CONFIRM_NOTE[lang])
                v = ask("设总权限 1/2/3，或定级 能力名=级别（回车不变）："
                        if zh else
                        "Set level 1/2/3, or grade name=level "
                        "(Enter = keep): ")
                if v in ("1", "2", "3"):
                    if v == "3" and not _menu_owner_confirm(
                            lang, root, "确认开最高权限",
                            "Confirm top-level access"):
                        v = ""
                    if v:
                        with _root_lock(root):
                            _switch_log_preflight(root)
                            cfg = load_cfg(root)
                            cfg["perm"] = int(v); save_cfg(root, cfg)
                            _switch_record(root, "perm", "perm",
                                           int(v))
                elif "=" in v:
                    nm, _, lv_s = v.partition("=")
                    if _menu_owner_confirm(lang, root, "确认改定级",
                                           "Confirm grading change"):
                        out = do_cap_level(
                            root, nm.strip(),
                            int(lv_s) if lv_s.strip().isdigit() else None,
                            system_verified=True)
                        show(lang, "定级已改。" if zh else
                             "Grading changed.", out)
                lv = load_cfg(root)["perm"]
                show(lang, f"权限 {lv} 级。" if zh else f"Level {lv}.",
                     {"perm": lv, "capabilities": cap_levels(root)})
            elif c == "5":
                cfg = load_cfg(root)
                print(("当前接口 " if zh else "Current interfaces "),
                      cfg["iface"])
                wanted = {}
                for k in ("native", "mcp", "api"):
                    v = ask(f"{k} on/off（回车不变）：" if zh
                            else f"{k} on/off (Enter = keep): ").lower()
                    if v in ("on", "off") and \
                            cfg["iface"][k] != (v == "on"):
                        wanted[k] = v
                # Opening an interface needs owner confirmation
                # (audit R4 A-N7); closing never does. One
                # confirmation covers the batch; if it fails,
                # nothing in the batch changes.
                if any(v == "on" for v in wanted.values()) and \
                        not _menu_owner_confirm(
                            lang, root, "确认打开接口",
                            "Confirm opening an interface"):
                    print("确认没通过，什么都没改。" if zh else
                          "Confirmation failed; nothing changed.")
                else:
                    out = cfg["iface"]
                    for k, v in wanted.items():
                        out = do_iface(root, k, v,
                                       system_verified=True)["iface"]
                    show(lang, "接口开关已保存。" if zh
                         else "Interface switches saved.",
                         {"iface": out})
            elif c == "6":
                out = do_grid(root, "status")
                bk = out.get("backup") or {}
                st = bk.get("state", "none")
                if zh:
                    print("本机备份：%s（只在这台电脑同一块盘，"
                          "10天过期真删）" %
                          ("有，版本%s" % bk.get("version", 0)
                           if st not in ("none", "failed")
                           else "无" if st == "none" else "失败"))
                    print("远程备份：未接通。抹除或电脑坏了，"
                          "不能靠地址+密码找回。")
                    print("这不是远程备份成功，只是本机状态。")
                else:
                    print("Local backup: %s (same disk only, "
                          "10-day policy)" % st)
                    print("Remote backup: not connected; wipe or "
                          "disk loss cannot be recovered.")
                if DEBUG: jdump(out)
            elif c == "7":
                a = ask("看状态还是跑演示？status=状态 demo=演示 [status]："
                        if zh else "status/demo [status]: ", "status")
                out = do_mesh(root, a if a in ("status", "demo") else "status")
                td = out.get("this_device") or {}
                hq = out.get("hq") or {}
                if zh:
                    print(f"本机：{td.get('name')} "
                          f"{td.get('short_address') or '（未安装）'} "
                          f"{'运行中' if td.get('running') else '未运行'}")
                    caps = "、".join(
                        f"{c['name']}({c['level']}级)"
                        for c in td.get("capabilities") or [])
                    print(f"本机能力：{caps}")
                    if hq.get("nodes") is not None:
                        print(f"HQ节点：{hq['nodes']} 台，"
                              f"条目 {hq.get('entries')} 条")
                        seen = hq.get("seen_devices") or []
                        print("HQ已见设备（部分，不是全部名单）："
                              + ("、".join(seen) if seen else "无"))
                    else:
                        print(f"HQ：{hq.get('note')}")
                    heard = out.get("lan_heard") or []
                    print(f"局域网听到：{len(heard)} 台"
                          + (f"，附近设备 {out.get('lan_neighbours_count')} 个"
                             if out.get("lan_neighbours_count") is not None
                             else ""))
                    for h in heard:
                        if isinstance(h, dict):
                            print("  " + str(h.get("name") or
                                             h.get("from") or h))
                else:
                    print(f"This device: {td.get('name')} "
                          f"{td.get('short_address') or '(not installed)'} "
                          f"{'running' if td.get('running') else 'not running'}")
                    print("Capabilities: " + ", ".join(
                        f"{c['name']}(L{c['level']})"
                        for c in td.get("capabilities") or []))
                    if hq.get("nodes") is not None:
                        print(f"HQ nodes: {hq['nodes']}, "
                              f"entries {hq.get('entries')}")
                        print("Seen on HQ (partial, not full roster): "
                              + (", ".join(hq.get("seen_devices") or [])
                                 or "none"))
                    else:
                        print(f"HQ: {hq.get('note')}")
                    print(f"LAN heard: {len(out.get('lan_heard') or [])}")
                show(lang, "设备互联：只报自己是谁、有什么能力，转发只转加密内容。"
                     if zh else
                     "Mesh: devices announce who they are; relays "
                     "forward only encrypted content they cannot read.",
                     out)
            elif c == "8":
                a = ask("看目录/放演示标签/查东西？stats=目录 demo=演示 query=查 [stats]："
                        if zh else "stats/demo/query [stats]: ", "stats")
                if a == "query":
                    q = ask("查什么：" if zh else "Query: ")
                    out = do_mid(root, "query", q, load_cfg(root)["perm"])
                    hits = out.get("hits", []) if isinstance(out, dict) else []
                    for h in hits:
                        if isinstance(h, dict):
                            print(f"  [{h.get('node') or '?'}] "
                                  f"{h.get('title') or ''}"
                                  + (f"：{h['text'][:80]}"
                                     if h.get("text") else ""))
                    show(lang, f"命中 {len(hits)} 条（标题/标签都能查），原文在节点现取。"
                         if zh else
                         f"{len(hits)} hits (title/label); originals fetched from nodes.", out)
                elif a == "demo":
                    show(lang, "演示标签已入目录（无正文）。" if zh
                         else "Demo labels catalogued (no bodies).",
                         do_mid(root, "demo"))
                else:
                    show(lang, "数据目录状态如下（目录里没有原文）。" if zh
                         else "Catalog status (no originals in the catalog).", do_mid(root))
            elif c == "9":
                out = do_caps(root)
                for cap in out.get("capabilities") or []:
                    print(f"  {cap['name']} "
                          f"{cap['zh'] if zh else cap['en']} "
                          f"{'等级' if zh else 'level'}={cap['level']}"
                          f"（{'最低' if zh else 'floor'} {cap['floor']}）")
                dev = out.get("capability") or {}
                if isinstance(dev, dict) and dev:
                    print(("设备硬件：" if zh else "Hardware: ")
                          + "、".join(f"{k}={v}" for k, v in
                                      sorted(dev.items())
                                      if not isinstance(v, (dict, list))))
                show(lang, "设备能力如上（只报有没有，不读敏感内容）。"
                     if zh else
                     "Capabilities above (presence only, nothing sensitive read).",
                     out)
            elif c == "10":
                print("抹除这台设备上的全部IPIN数据，删完找不回来。"
                      "远程找回还没接通，抹除会删本机备份，之后"
                      "不能靠地址+密码找回。" if zh else
                      "Erase all IPIN data on this device for good. "
                      "Remote recovery is not connected; wipe "
                      "deletes the local backup and cannot be "
                      "recovered by address + password.")
                seed_state = _seed_state(root)[0]
                if seed_state != "ok":
                    # Corrupt/absent seed recovery path (audit
                    # R2): owner confirmation cannot be derived,
                    # so the typed WIPE second confirmation below
                    # is the gate (same basis as do_wipe). This
                    # does not expand non-Windows system confirm,
                    # which stays deferred.
                    print("身份种子%s，物主确认不了。抹除是恢复"
                          "路径：下面输入 WIPE 才会删，删完重装是"
                          "新身份。" % ("已损坏" if seed_state ==
                                        "corrupt" else "不存在")
                          if zh else
                          "Identity seed is %s; owner confirmation "
                          "cannot be derived. Wipe is the recovery "
                          "path: typing WIPE below is the gate; "
                          "reinstall creates a new identity."
                          % seed_state)
                    confirmed = True
                else:
                    confirmed = _menu_owner_confirm(
                        lang, root, "确认卸载抹除", "Confirm wipe")
                if not confirmed:
                    print("确认没通过，什么都没删。" if zh else
                          "Confirmation failed; nothing deleted.")
                else:
                    confirm = ask("二次确认：输入 WIPE（或 抹除）："
                                  if zh else
                                  "Second confirmation: type WIPE: ")
                    out = do_wipe(root, None, confirm,
                                  system_verified=True)
                    if out.get("wiped"):
                        show(lang, "已抹除。" if zh else "Wiped.", out)
                    else:
                        show(lang,
                             ("没完全抹除，残留：%s" %
                              ",".join(out.get("residuals") or
                                       out.get("remove_failed") or []))
                             if zh else
                             ("Not fully wiped; residuals: %s" %
                              ",".join(out.get("residuals") or
                                       out.get("remove_failed") or [])),
                             out)
            elif c == "11":
                pool = load_public(root)
                titles = pool.get("titles") or []
                if zh:
                    print(f"公开文件夹：{public_folder(root)}")
                    print(f"已公开 {len(titles)} 条（人人可看）；"
                          "没标的只有你能看。")
                    for t_ in titles: print("  " + t_)
                    for line in ("1 选文件公开（复制到公开文件夹）", "2 取消公开",
                                 "3 看已公开", "4 更多（能力公开）",
                                 "0 返回"):
                        print(" " + line)
                else:
                    print(f"Public: {len(titles)} item(s), anyone "
                          "can read; unmarked stays yours only.")
                    for t_ in titles: print("  " + t_)
                    for line in ("1 Mark public", "2 Unmark",
                                 "3 List public",
                                 "4 More (capabilities)", "0 Back"):
                        print(" " + line)
                pick = (ask("输入编号 [0]：" if zh else
                            "Pick a number [0]: ", "0") or "").strip()
                if pick == "1":
                    fpath = ask("要公开的文件路径（直接回车选已有条目）："
                                if zh else
                                "File path to publish (Enter = pick entry): ")
                    if fpath:
                        _fp = os.path.expanduser(
                            fpath.strip().strip('"'))
                        _is_entry = not os.path.isfile(_fp) and any(
                            e["title"] == fpath.strip()
                            for e in list_own_entries(root))
                        if _menu_owner_confirm(lang, root, "确认公开文件",
                                               "Confirm publish file"):
                            if _is_entry:
                                # Typed an existing entry title,
                                # not a path: mark that entry.
                                out = do_mark(
                                    root, "public", fpath.strip(),
                                    system_verified=True)
                                show(lang, _public_done_msg(
                                    zh, out, fpath.strip()), out)
                            else:
                                out = do_public_folder(
                                    root, "add", path=fpath,
                                    system_verified=True)
                                show(lang, _public_done_msg(
                                    zh, out, os.path.basename(
                                        fpath.strip().strip('"'))), out)
                        else:
                            print("确认没通过，什么都没公开。" if zh else
                                  "Confirmation failed; nothing published.")
                        avail = None
                    else:
                        avail = list_own_entries(root)
                    if avail is None:
                        title = ""
                    elif not avail:
                        print("还没有可公开的条目，先安装/上报生成条目。"
                              if zh else
                              "No entries yet; install/report first.")
                        title = ""
                    else:
                        for i, e in enumerate(avail, 1):
                            mark = "（已公开）" if e["title"] in titles else ""
                            print(f" {i} {e['title']}{mark}")
                        sel = ask("选编号公开 [0返回]：" if zh else
                                  "Pick number [0 back]: ", "0")
                        title = (avail[int(sel) - 1]["title"]
                                 if sel and sel.isdigit() and
                                 1 <= int(sel) <= len(avail) else "")
                    if title:
                        if _menu_owner_confirm(lang, root, "确认标公开",
                                               "Confirm mark public"):
                            out = do_mark(root, "public", title,
                                          system_verified=True)
                            show(lang, _public_done_msg(
                                zh, out, title), out)
                elif pick == "2":
                    for i, t_ in enumerate(titles, 1):
                        print(f" {i} {t_}")
                    sel = ask("选编号取消 [0返回]：" if zh else
                              "Pick number [0 back]: ", "0")
                    title = (titles[int(sel) - 1]
                             if sel and sel.isdigit() and
                             1 <= int(sel) <= len(titles)
                             else sel if sel in titles else "")
                    if title:
                        out = do_public_folder(root, "remove", title=title)
                        show(lang, f"已取消公开：{title}" if zh
                             else f"No longer public: {title}", out)
                elif pick == "3":
                    out = do_mark(root, "list")
                    show(lang, "已公开：" + ("、".join(
                        out["marked_public"]) or "无") if zh else
                        "Public: " + (", ".join(
                            out["marked_public"]) or "none"), out)
                elif pick == "4":
                    # Legacy capability sharing, not the main entry.
                    print("能力公开：只限一/二级，逐项开，可撤回。"
                          "三级能力/执行代码/改删数据/改权限永不公开。"
                          if zh else
                          "Capabilities: level-1/2 only, one by one; "
                          "level-3 / code exec / data change / "
                          "permission change never.")
                    for line in (("1 开一项能力", "2 撤回一项能力",
                                  "3 看已公开能力", "0 返回") if zh
                                 else ("1 Mark a capability",
                                       "2 Unmark a capability",
                                       "3 List public capabilities",
                                       "0 Back")):
                        print(" " + line)
                    sub = (ask("输入编号 [0]：" if zh else
                               "Pick a number [0]: ", "0")
                           or "").strip()
                    if sub in ("1", "2"):
                        target = ask("节点名：" if zh else "Node: ",
                                     _node_name(root))
                        capability = ask(
                            "能力名（如 status）：" if zh else
                            "Capability (e.g. status): ")
                        verified = sub == "2" or _menu_owner_confirm(
                            lang, root, "确认公开能力",
                            "Confirm public capability")
                        if verified:
                            out = do_public(
                                root, "cap-add" if sub == "1"
                                else "cap-remove", target=target,
                                capability=capability,
                                system_verified=True)
                            show(lang, "已更新。" if zh else
                                 "Updated.", out)
                    elif sub == "3":
                        out = do_public(root, "cap-list")
                        caps = out["public"]["shared_caps"]
                        show(lang, "已公开能力：" + ("、".join(
                            x["capability"] for x in caps) or "无")
                            if zh else "Public capabilities: " +
                            (", ".join(x["capability"] for x in caps)
                             or "none"), out)
                elif pick != "0":
                    print("选错了：只能输上面编号。" if zh else
                          "Wrong pick.")
            elif c == "12":
                ssh_in = ask("ssh 目标 user@host（可空，逗号分隔）："
                             if zh else
                             "ssh targets user@host (optional, comma): ")
                out = do_scan(3.0, [x.strip() for x in ssh_in.split(",")
                                    if x.strip()])
                print(("发现目标：" if zh else "Targets found:"),
                      json.dumps(out["targets"], ensure_ascii=False))
                print(("局域网里听到的设备：" if zh else "LAN shout heard:"),
                      json.dumps(out["lan"].get("heard", []),
                                 ensure_ascii=False),
                      "| ESP32:", out["serial"]["esp32"])
                pick = ask("装到哪个（编号或 adb:/ssh: 目标，回车取消）："
                           if zh else
                           "Install to (number or adb:/ssh: target, "
                           "Enter = cancel): ")
                if pick:
                    if pick.isdigit() and 1 <= int(pick) <= len(out["targets"]):
                        pick = out["targets"][int(pick) - 1]["target"]
                    r = do_remote_install(pick, "ipin-node")
                    v = r.get("verify_three", {})
                    show(lang, ("跨设备安装完成：真上报、真建库、真查到。"
                                if v.get("all_three") else
                                "跨设备安装未全过，见详情。") if zh else
                         ("Cross-device install done: reported, stored, "
                          "found." if v.get("all_three") else
                          "Cross-device install incomplete; see detail."),
                         r)
            elif c == "13":
                page = switches_page(root)
                kind_zh = {"pool": "公开", "telemetry": "收集",
                           "capability": "能力", "code": "代码",
                           "data": "数据"}
                for i in page["items"]:
                    lv = f" L{i['level']}" if "level" in i else ""
                    print(f"  [{'开' if i['on'] else '关'}"
                          f"/{'on' if i['on'] else 'off'}] {i['id']} "
                          f"{kind_zh.get(i['kind'], i['kind'])}/"
                          f"{i['kind']}{lv} "
                          f"{i['zh'] if zh else i['en']}")
                print(("公开分级（一/二/三级已开项）：" if zh else
                       "Public by level (open items):"),
                      page["shared_by_level"])
                print(("三级能力/数据公开：永不。日常二级不反复验证。" if zh
                       else "Level-3 caps/data public: never. Daily "
                            "level 2: no repeated verification."))
                print(OWNER_CONFIRM_NOTE[lang])
                pick = ask("切换哪项（id，如 public / cap:status，"
                           "回车只看）：" if zh else
                           "Toggle which item (id, e.g. public / "
                           "cap:status, Enter = view only): ")
                if pick:
                    val = ask("on/off：" if zh else "on/off: ").lower()
                    if val not in ("on", "off"):
                        # R5: unknown input is not off; change nothing
                        print("输入无效，没改任何开关。" if zh else
                              "Invalid input; nothing changed.")
                        continue
                    verified = val != "on" or _menu_owner_confirm(
                        lang, root, "确认打开开关",
                        "Confirm switch on")
                    if verified:
                        out = do_switch(root, pick, val,
                                        system_verified=True)
                        show(lang, "开关已切换。" if zh else
                             "Switch changed.", out)
            elif c == "14":
                print(TELEMETRY_NOTE[lang])
                a = ask("status=看状态 on=开 off=关 flush=发送 survival=报存活 [status]："
                        if zh else
                        "status/on/off/flush/survival [status]: ", "status")
                if a == "on" and not load_cfg(root)["telemetry"] \
                        and not _menu_owner_confirm(
                            lang, root, "确认打开收集同意",
                            "Confirm collection consent on"):
                    print("确认没通过，什么都没改。" if zh else
                          "Confirmation failed; nothing changed.")
                    continue
                out = do_telemetry(root, a, system_verified=True)
                show(lang, ("收集同意：开（默认）。" if out["consent"]
                            else "收集同意：关，已停记录。") if zh else
                     ("Collection consent: on (default)."
                      if out["consent"] else
                      "Collection consent: off, recording stopped."),
                     out)
            elif c == "15":
                print_identity_card(lang, identity_card(root))
                print(FORGOT_NOTE[lang])
            elif c == "16":
                import getpass
                print("可选，不用也行。平时零密码、系统解锁确认。"
                      + REMOTE_TRUTH["zh"] if zh else
                      "Optional. Zero-password day to day. "
                      + REMOTE_TRUTH["en"])
                while True:
                    print("1 设本机密码（只设密码，远程找回未接通）"
                          if zh else
                          "1 Set local password (remote recovery "
                          "not connected)")
                    print("2 改密码" if zh else "2 Change password")
                    print("3 立即备份（本机同盘，10天策略）" if zh else
                          "3 Backup now (same disk, 10-day policy)")
                    print("4 看状态" if zh else "4 Status")
                    print("5 找回（远程未接通，本机信封才行）" if zh else
                          "5 Recover (remote not connected; local "
                          "envelope only)")
                    print("6 修复：重置坏掉/别人的密码信封（不删身份）"
                          if zh else
                          "6 Repair: reset broken/foreign password "
                          "envelope (identity untouched)")
                    print("0 返回" if zh else "0 Back")
                    pick = (ask("输入编号 [0]：" if zh else
                                "Pick a number [0]: ", "0") or "").strip()
                    if pick == "0":
                        break
                    if pick == "1":
                        if not _menu_owner_confirm(
                                lang, root, "确认设本机密码",
                                "Confirm setting local password"):
                            break
                        pw = getpass.getpass("设密码：" if zh else
                                             "Set password: ")
                        pw2 = getpass.getpass("再输一次：" if zh else
                                              "Again: ")
                        if pw != pw2:
                            print("两次不一样，没设置。" if zh else
                                  "Mismatch; not set.")
                            break
                        out = do_grid(root, "setup", "", pw,
                                      system_verified=True)
                        show(lang, "本机密码已设（远程找回未接通，"
                             "不能换设备找回）。IPIN地址（未登记）："
                             + out["short_address"] if zh else
                             "Local password set (remote recovery "
                             "not connected). IPIN address "
                             "(unregistered): "
                             + out["short_address"], out)
                        break
                    if pick == "2":
                        old = getpass.getpass("旧密码：" if zh else
                                              "Old password: ")
                        new = getpass.getpass("新密码：" if zh else
                                              "New password: ")
                        out = do_grid(root, "change-password",
                                      password=old, new_password=new)
                        show(lang, "密码已改。IPIN地址："
                             + out["short_address"] if zh else
                             "Password changed. IPIN address: "
                             + out["short_address"], out)
                        break
                    if pick == "3":
                        out = do_grid(root, "backup-now")
                        show(lang, "本机同盘备份状态："
                             + out["state"]
                             + "；10天策略，远程未接通" if zh else
                             "Same-disk backup state: "
                             + out["state"]
                             + "; 10-day policy, remote not "
                               "connected", out)
                        break
                    if pick == "4":
                        out = do_grid(root, "status")
                        pw_label = ("已设" if out["password_set"]
                                    else "信封损坏/不属于本机，选6修复"
                                    if out["envelope_state"] in
                                    ("foreign", "corrupt", "orphan")
                                    else "未设") if zh else \
                            ("set" if out["password_set"]
                             else "envelope broken/foreign, pick 6 "
                                  "to repair"
                             if out["envelope_state"] in
                             ("foreign", "corrupt", "orphan")
                             else "not set")
                        show(lang, "IPIN地址（未登记）："
                             + out["short_address"]
                             + "，本机密码："
                             + pw_label
                             + "，远程找回未接通，备份本机同盘10天策略"
                             if zh else
                             "IPIN address (unregistered): "
                             + out["short_address"]
                             + ", local password: "
                             + pw_label
                             + ", remote recovery not connected, "
                               "same-disk 10-day backup", out)
                        break
                    if pick == "5":
                        addr = ask("IPIN地址：" if zh else
                                   "IPIN address: ")
                        pw = getpass.getpass("密码：" if zh else
                                             "Password: ")
                        out = do_grid(root, "recover", password=pw,
                                      address=addr)
                        show(lang, "已找回。IPIN地址："
                             + out["short_address"] if zh else
                             "Recovered. IPIN address: "
                             + out["short_address"], out)
                        break
                    if pick == "6":
                        env_state = _envelope_state(root)[0]
                        if env_state == "none":
                            print("没有密码信封，不用修复。" if zh
                                  else "No password envelope; "
                                       "nothing to repair.")
                            break
                        # No password/system confirmation here:
                        # the envelope being repaired may be the
                        # very thing confirmation depends on
                        # (foreign/corrupt/forgotten). Typed
                        # RESET in this local menu is the gate;
                        # binding a NEW password (pick 1) still
                        # needs owner confirmation, and the CLI
                        # path still needs the owner code.
                        confirm = ask(
                            "只删密码信封，不删身份。输入 RESET 确认："
                            if zh else
                            "Deletes only the password envelope, "
                            "not the identity. Type RESET: ")
                        out = do_grid(root, "reset-envelope",
                                      confirm=confirm or "",
                                      system_verified=True)
                        show(lang, "信封已重置，身份没动。再选1设新密码。"
                             if zh else
                             "Envelope reset, identity untouched. "
                             "Pick 1 to set a new password.", out)
                        break
                    print("选错了：只能输 1、2、3、4、5、6 或 0。" if zh else
                          "Wrong pick: 1, 2, 3, 4, 5, 6 or 0.")
            else:
                print(t["none"])
        except SystemExit as e:
            print(t["refused"] + str(e))
        except Exception as e:
            print(t["error"] + (str(e) if DEBUG else
                  ("操作失败，什么都没改（详情开 D 看）" if zh else
                   "failed; nothing changed (D for detail)")))

# ---------------------------------------------------------------- CLI
def tool_silent_worker(root, interval=2.0):
    """Resident worker: local status heartbeat (deploy module) plus
    outbox auto-flush. After the owner approves a pending join,
    queued reports must flush by themselves -- an ordinary user
    should not have to rerun install to discover approval landed
    (2026-12-27). Flush at most every 60 s, only with a real HQ
    in config/env, only when the outbox is non-empty; a lock file
    keeps duplicate workers from flushing at the same time."""
    import threading
    # Startup triggers (audit R2): 10-day backup expiry really
    # deletes, and stock level-3 public rows are purged, even
    # if nobody opens status/menu.
    try:
        _expire_local_backups(root)
        _purge_stale_public_caps(root)
    except Exception:
        pass
    last_housekeeping = time.time()
    t = threading.Thread(target=D.silent_worker,
                         args=(app_dir(root), interval), daemon=True)
    t.start()
    lock = os.path.join(app_dir(root), "flush.lock")
    while not os.path.exists(os.path.join(app_dir(root),
                                           "silent.stop")):
        time.sleep(15)
        if time.time() - last_housekeeping >= 3600:
            last_housekeeping = time.time()
            try:
                _expire_local_backups(root)
                _purge_stale_public_caps(root)
            except Exception:
                pass
        try:
            hq = resolve_hq(root)
            if hq_is_placeholder(hq) or not outbox_pending(root):
                continue
            exe = "ipin.exe" if os.name == "nt" else "ipin"
            binpath = os.path.join(root, "bin", exe)
            if not os.path.isfile(binpath):
                continue
            try:
                if time.time() - os.path.getmtime(lock) < 55:
                    continue
            except OSError:
                pass
            D.ensure_dir(app_dir(root))
            with open(lock, "w") as f:
                f.write(str(os.getpid()))
            rdir = os.path.join(root, "report"); D.ensure_dir(rdir)
            env = dict(os.environ, IPIN_HOME=app_dir(root))
            r = subprocess.run([binpath, "node", hq, rdir, "--once"],
                               env=env, capture_output=True,
                               text=True, timeout=90, **no_window_kw())
            install_log(root, "auto-flush hq=%s exit=%d "
                        "outbox_pending=%d\n%s" % (
                            hq, r.returncode, outbox_pending(root),
                            ((r.stdout or "") + (r.stderr or "")).strip()))
        except Exception as e:  # worker must never die on flush
            install_log(root, "auto-flush error %r" % (e,))
    return 0

def main(argv=None):
    ap = argparse.ArgumentParser(prog="ipin-tool", description=__doc__.splitlines()[0])
    ap.add_argument("--root")
    ap.add_argument("--lang", choices=["zh", "en"],
                    help="tool language (saved; base stays English)")
    sub = ap.add_subparsers(dest="cmd")
    sub.add_parser("menu")
    p = sub.add_parser("sandbox"); p.add_argument("action",
        choices=["init", "test", "log", "promote", "discard"])
    p.add_argument("--name", default="sandbox-node")
    p = sub.add_parser("deploy"); p.add_argument("--name", default="ipin-node")
    p.add_argument("--no-guard", action="store_true")
    p = sub.add_parser("install", help="one-click: detect+install+deploy+report+search")
    p.add_argument("--name", default="ipin-node")
    p.add_argument("--hq", default=None)
    p.add_argument("--no-report", action="store_true")
    sub.add_parser("detect", help="detect system/arch and matching build")
    sub.add_parser("payload", help="list bundled builds (mini + common)")
    p = sub.add_parser("scan", help="discover targets: LAN shout/adb/ssh")
    p.add_argument("--lan-sec", type=float, default=3.0)
    p.add_argument("--ssh", action="append", default=[],
                   help="[user@]host[:port], repeatable, key auth only")
    p.add_argument("--no-adb", action="store_true")
    p.add_argument("--no-lan", action="store_true")
    p = sub.add_parser("remote-install",
                       help="push matching build to adb/ssh target, "
                            "verify report/store/search")
    p.add_argument("--target", required=True,
                   help="adb:<serial> | ssh:[user@]host[:port] | esp32")
    p.add_argument("--name", default="ipin-node")
    p.add_argument("--hq", default=None)
    p.add_argument("--dir", default=None, help="remote install dir")
    sub.add_parser("status"); sub.add_parser("probe")
    p = sub.add_parser("owner-code",
                       help="show owner code (explicit confirm required)")
    p.add_argument("--confirm-export", default="",
                   help="type OWNER-CODE to confirm showing it")
    p = sub.add_parser("perm"); p.add_argument("level", nargs="?", type=int, choices=[1, 2, 3])
    p.add_argument("--code", default="", help="owner code, made from your seed (open level 3)")
    p = sub.add_parser("cap-levels", help="per capability/code grading (menu 4)")
    p.add_argument("name", nargs="?", default="")
    p.add_argument("level", nargs="?", type=int, choices=[0, 1, 2, 3],
                   help="raise only; 0 = reset to floor")
    p.add_argument("--code", default="", help="owner code, made from your seed")
    p = sub.add_parser("switches", help="one-page switches (menu 13)")
    p.add_argument("--target", default="")
    p = sub.add_parser("switch", help="toggle one switch item")
    p.add_argument("item", help="public|telemetry|cap:<name>|data:<title>")
    p.add_argument("value", choices=["on", "off"])
    p.add_argument("--code", default="", help="owner code, made from your seed, to open")
    p.add_argument("--target", default="")
    p = sub.add_parser("switch-apply",
                       help="apply signed switch command JSON "
                            "(anti-replay, forged refused)")
    p.add_argument("command")
    sub.add_parser("switch-log", help="verify signed switch record chain")
    p = sub.add_parser("telemetry", help="collection consent (menu 14)")
    p.add_argument("action", nargs="?", default="status",
                   choices=["status", "on", "off", "flush", "survival"])
    p.add_argument("--code", default="",
                   help="owner code (required to turn collection on)")
    p = sub.add_parser("iface"); p.add_argument("name", nargs="?",
        choices=["native", "mcp", "api"]); p.add_argument("state", nargs="?",
        choices=["on", "off"])
    p.add_argument("--code", default="",
                   help="owner code (required to turn an interface on)")
    p = sub.add_parser("grid", help="optional local password (menu 16, PARTIAL; remote recovery not connected); no password by default")
    p.add_argument("action", nargs="?", default="status",
                   choices=["status", "setup", "change-password",
                            "backup-now", "recover",
                            "reset-envelope"])
    p.add_argument("--name", default="",
                   help="legacy internal name; users set password only")
    p.add_argument("--address", default="",
                   help="short IPIN address (recover)")
    p.add_argument("--envelope-file", default="",
                   help="local envelope file (recover; registry "
                        "not connected)")
    p.add_argument("--code", default="",
                   help="owner code (required to set password)")
    p.add_argument("--confirm", default="",
                   help="type RESET (reset-envelope repair only)")
    p = sub.add_parser("forgot", help="forgot owner code / seed (menu 15)")
    p.add_argument("--backup", default="")
    p.add_argument("--force", action="store_true")
    p.add_argument("--confirm-restore", default="",
                   help="type RESTORE to overwrite a different "
                        "existing identity")
    p = sub.add_parser("backup", help="seed backup; file contains the seed (menu 6)")
    p.add_argument("dest")
    p.add_argument("--code", default="", help="owner code")
    p.add_argument("--confirm-export", default="",
                   help="type EXPORT-SEED to confirm")
    p = sub.add_parser("restore", help="restore from seed backup file (menu 6)")
    p.add_argument("src")
    p.add_argument("--force", action="store_true")
    p.add_argument("--confirm-restore", default="",
                   help="type RESTORE to overwrite a different "
                        "existing identity")
    p = sub.add_parser("wipe", help="wipe like reinstalling (menu 10)")
    p.add_argument("--code", default="", help="owner code, made from your seed")
    p.add_argument("--confirm", default="",
                   help="second confirmation: WIPE")
    p = sub.add_parser("uninstall", help="alias of wipe; no ordinary uninstall")
    p.add_argument("--code", default=""); p.add_argument("--confirm", default="")
    p = sub.add_parser("lang"); p.add_argument("lang", nargs="?",
                                               choices=["zh", "en"])
    sub.add_parser("caps", help="device capability (presence only)")
    p = sub.add_parser("mark", help="mark public / unmark (menu 11): mark public <title>")
    p.add_argument("action", choices=["public", "unmark", "list"])
    p.add_argument("title", nargs="?", default="")
    p.add_argument("--node-id", default="")
    p.add_argument("--store", default="",
                   help="private store.txt/store.enc (auto-found if omitted)")
    p.add_argument("--hq", default="")
    p.add_argument("--seed-file", default="")
    p.add_argument("--code", default="",
                   help="backup owner code (system unlock in menu)")
    p = sub.add_parser("unmark", help="cancel public marking: unmark <title>")
    p.add_argument("title")
    p.add_argument("--node-id", default="")
    p = sub.add_parser("public", help="legacy pool/shared commands (compat; prefer mark public)")
    p.add_argument("action", nargs="?", default="status",
                   choices=["status", "on", "off", "add", "remove",
                            "cap-add", "cap-remove", "cap-list",
                            "caps-on", "caps-off", "mark", "unmark"])
    p.add_argument("title", nargs="?", default="")
    p.add_argument("--node-id", default="")
    p.add_argument("--store", default="",
                   help="private store.txt/store.enc to copy from (add/caps-on)")
    p.add_argument("--hq", default="",
                   help="live HQ HOST:PORT: read sealed store.enc entry via IPIN frame query")
    p.add_argument("--seed-file", default="",
                   help="owner seed file to decrypt store.enc")
    p.add_argument("--code", default="",
                   help="owner code, made from your seed (opening sharing)")
    p.add_argument("--target", default="", help="node name (cap-add)")
    p.add_argument("--capability", default="")
    p.add_argument("--rate-limit", type=int, default=30)
    p.add_argument("--window-sec", type=int, default=60)
    p.add_argument("--ttl-sec", type=int, default=0)
    p = sub.add_parser("mesh", help="node mesh discover/relay")
    p.add_argument("action", nargs="?", default="status",
                   choices=["status", "demo"])
    p = sub.add_parser("mid", help="mid-layer label catalog")
    p.add_argument("action", nargs="?", default="stats",
                   choices=["stats", "demo", "query"])
    p.add_argument("query", nargs="?", default="")
    p.add_argument("--level", type=int, default=2, choices=[1, 2, 3])
    p = sub.add_parser("serve", help="HTTP API gateway (iface api must be on)")
    p.add_argument("--host", default="127.0.0.1"); p.add_argument("--port", type=int, default=8443)
    p.add_argument("--store", required=True); p.add_argument("--tokens", default="tokens.json")
    p.add_argument("--allow-anonymous-level2", action="store_true",
                   help="EXPLICIT OPT-IN: no-token callers get level-2 private read (default: level 1)")
    p.add_argument("--trusted-proxy", action="append", default=None,
                   help="peer allowed to assert X-Real-IP for /collect")
    p.add_argument("--proof-seed", default=None,
                   help="owner/proof seed file (0600) for cap proofs")
    p = sub.add_parser("mcp", help="MCP stdio server (iface mcp must be on)")
    p.add_argument("--store", required=True); p.add_argument("--tokens", default="tokens.json")
    p.add_argument("--allow-anonymous-level2", action="store_true",
                   help="EXPLICIT OPT-IN: no-token callers get level-2 private read (default: level 1)")
    p.add_argument("--proof-seed", default=None,
                   help="owner/proof seed file (0600) for cap proofs")
    p.add_argument("--token", default=os.environ.get("IPIN_TOKEN"))
    p = sub.add_parser("_silent-worker"); p.add_argument("--interval", type=float, default=2)
    p = sub.add_parser("_guard-worker"); p.add_argument("--name", required=True)
    a = ap.parse_args(argv)
    root = root_of(a)
    if getattr(a, "lang", None) and a.cmd != "lang":
        cfg = load_cfg(root); cfg["lang"] = a.lang; save_cfg(root, cfg)
    try:
        if a.cmd in (None, "menu"): return menu(root)
        if a.cmd == "_silent-worker": return tool_silent_worker(root, a.interval)
        if a.cmd == "_guard-worker": D.guard_worker(root, a.name); return 0
        if a.cmd == "sandbox": jdump(do_sandbox(root, a.action, a.name))
        elif a.cmd == "deploy": jdump(do_deploy(root, a.name, guard=not a.no_guard))
        elif a.cmd == "install":
            jdump(do_install(root, a.name, a.hq, report=not a.no_report))
        elif a.cmd == "detect": jdump(detect_platform())
        elif a.cmd == "payload": jdump(payload_manifest())
        elif a.cmd == "scan":
            jdump(do_scan(a.lan_sec, a.ssh, use_adb=not a.no_adb,
                          use_lan=not a.no_lan))
        elif a.cmd == "remote-install":
            jdump(do_remote_install(a.target, a.name, a.hq, a.dir))
        elif a.cmd == "status": jdump(do_status(root))
        elif a.cmd == "probe": jdump(D.probe())
        elif a.cmd == "owner-code":
            if getattr(a, "confirm_export", "") != "OWNER-CODE":
                raise SystemExit(
                    "refuse: showing the owner code needs "
                    "--confirm-export OWNER-CODE")
            _seed_now = _seed(root)
            if _seed_now is None:
                raise SystemExit(
                    "refuse: identity seed %s; no owner code. "
                    "Recovery: menu 10 wipe + reinstall, or "
                    "restore a seed backup" % _seed_state(root)[0])
            # Audit R4 A-N7: showing the owner code is itself a
            # signed switch-log event (the code is never logged).
            # If the log cannot be written, the code is not shown.
            with _root_lock(root):
                _switch_log_preflight(root)
                _switch_record(root, "owner-code:shown",
                               "owner-code", "shown")
            print(D.owner_code(_seed_now))
            print("# owner only; keep offline", file=sys.stderr)
        elif a.cmd == "perm":
            cfg = load_cfg(root)
            if a.level:
                with _root_lock(root):
                    _switch_log_preflight(root)
                    if a.level == 3:
                        require_owner(root, a.code, "perm:3")
                    cfg = load_cfg(root)
                    cfg["perm"] = a.level; save_cfg(root, cfg)
                    _switch_record(root, "perm", "perm", a.level)
            jdump({"perm": cfg["perm"], "meaning": {1: "presence", 2: "read-only (default, no repeated verification)",
                                                    3: "modify (owner confirmation to open)"}[cfg["perm"]],
                   "capabilities": cap_levels(root)})
        elif a.cmd == "cap-levels":
            jdump(do_cap_level(root, a.name, a.level, code=a.code))
        elif a.cmd == "switches":
            jdump(switches_page(root, a.target))
        elif a.cmd == "switch":
            jdump(do_switch(root, a.item, a.value, code=a.code,
                            target=a.target))
        elif a.cmd == "switch-apply":
            try:
                cmd_obj = json.loads(a.command)
            except ValueError:
                raise SystemExit("refuse: switch command is not "
                                 "valid JSON")
            jdump(apply_switch_command(root, cmd_obj))
        elif a.cmd == "switch-log":
            jdump(verify_switch_log(root))
        elif a.cmd == "telemetry":
            jdump(do_telemetry(root, a.action, code=a.code))
        elif a.cmd == "iface":
            jdump(do_iface(root, a.name or "", a.state or "",
                           code=a.code))
        elif a.cmd == "grid":
            if os.environ.get("IPIN_GRID_PASSWORD"):
                print("warning: password via environment variable "
                      "is visible to other processes; prefer menu 16",
                      file=sys.stderr)
            envelope = None
            if getattr(a, "envelope_file", ""):
                envelope = json.load(open(a.envelope_file,
                                          encoding="utf-8"))
            jdump(do_grid(root, a.action, a.name,
                          os.environ.get("IPIN_GRID_PASSWORD", ""),
                          os.environ.get("IPIN_GRID_NEW_PASSWORD", ""),
                          address=a.address, envelope=envelope,
                          code=getattr(a, "code", ""),
                          confirm=getattr(a, "confirm", "")))
        elif a.cmd == "forgot":
            jdump(do_forgot(root, a.backup, a.force,
                            confirm=a.confirm_restore))
        elif a.cmd == "backup":
            jdump(do_backup(root, a.dest, code=a.code,
                            confirm_export=a.confirm_export))
        elif a.cmd == "restore":
            jdump(do_restore(root, a.src, a.force,
                             confirm=a.confirm_restore))
        elif a.cmd in ("wipe", "uninstall"):
            jdump(do_wipe(root, a.code, a.confirm))
        elif a.cmd == "lang":
            cfg = load_cfg(root)
            if a.lang: cfg["lang"] = a.lang; save_cfg(root, cfg)
            jdump({"lang": cfg["lang"]})
        elif a.cmd == "caps": jdump(do_caps(root))
        elif a.cmd == "mark":
            jdump(do_mark(root, a.action, a.title, node_id=a.node_id,
                          store=a.store, code=a.code, hq=a.hq,
                          seed_file=a.seed_file))
        elif a.cmd == "unmark":
            jdump(do_mark(root, "unmark", a.title, node_id=a.node_id))
        elif a.cmd == "public":
            jdump(do_public(root, a.action, a.title, a.node_id, a.store,
                            code=a.code, target=a.target,
                            capability=a.capability,
                            rate_limit=a.rate_limit,
                            window_sec=a.window_sec, ttl_sec=a.ttl_sec,
                            hq=a.hq, seed_file=a.seed_file))
        elif a.cmd == "mesh": jdump(do_mesh(root, a.action))
        elif a.cmd == "mid": jdump(do_mid(root, a.action, a.query, a.level))
        elif a.cmd in ("serve", "mcp"):
            if G is None: raise SystemExit("gateway module missing in this bundle")
            if not load_cfg(root)["iface"]["api" if a.cmd == "serve" else "mcp"]:
                raise SystemExit(f"refuse: iface {a.cmd} is off (ipin-tool iface)")
            args = [a.cmd, "--store", a.store, "--tokens", a.tokens,
                    "--public", public_path(root)]
            if a.cmd == "serve":
                args += ["--host", a.host, "--port", str(a.port)]
                for proxy in (getattr(a, "trusted_proxy", None) or []):
                    args += ["--trusted-proxy", proxy]
            elif getattr(a, "token", None): args += ["--token", a.token]
            if getattr(a, "allow_anonymous_level2", False):
                args += ["--allow-anonymous-level2"]
            if getattr(a, "proof_seed", None):
                args += ["--proof-seed", a.proof_seed]
            return G.main(args)
    except SystemExit as e:
        if isinstance(e.code, str): print("Refused:", e.code, file=sys.stderr); return 2
        raise
    except (ValueError, FileNotFoundError, KeyError, TypeError) as e:
        # No internal paths/detail in CLI errors.
        print("error: %s (nothing changed)" % type(e).__name__,
              file=sys.stderr); return 2
    return 0

if __name__ == "__main__":
    sys.exit(main())
