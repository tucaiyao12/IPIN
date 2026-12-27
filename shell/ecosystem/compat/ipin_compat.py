#!/usr/bin/env python3
"""IPIN compatibility self-check and opt-in report.

Checks this device: OS/arch, Python, loopback TCP/UDP, writable data
dir, free disk, clock, and (if --gateway URL is given) gateway health
and public-pool search. Prints a JSON report. Nothing is uploaded
unless --report-url is given explicitly; the report contains no
hostname, username, IP address, token, or entry content.

  python3 ipin_compat.py [--gateway http://127.0.0.1:18443]
                         [--data-dir DIR] [--report-url URL] [--out FILE]
Python 3 standard library only. PARTIAL, not released.
"""
import argparse, json, os, platform, shutil, socket, sys, tempfile
import time, urllib.request

def check(name, fn):
    try:
        return {"name": name, "ok": True, "detail": fn()}
    except Exception as e:  # report, never crash the whole check
        return {"name": name, "ok": False, "detail": "%s: %s" % (type(e).__name__, e)}

def loopback_tcp():
    s = socket.socket(); s.bind(("127.0.0.1", 0)); s.listen(1)
    port = s.getsockname()[1]
    c = socket.create_connection(("127.0.0.1", port), timeout=5)
    conn, _ = s.accept(); c.sendall(b"ipin"); data = conn.recv(4)
    c.close(); conn.close(); s.close()
    assert data == b"ipin"
    return "tcp loopback ok"

def loopback_udp():
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
    c = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    c.settimeout(5); c.sendto(b"ipin", ("127.0.0.1", port))
    data, _ = s.recvfrom(16); c.close(); s.close()
    assert data == b"ipin"
    return "udp loopback ok"

def writable(data_dir):
    os.makedirs(data_dir, exist_ok=True)
    fd, path = tempfile.mkstemp(dir=data_dir, prefix=".ipin-compat-")
    os.write(fd, b"ok"); os.close(fd); os.unlink(path)
    return "writable: %s" % os.path.basename(os.path.abspath(data_dir))

def gateway_health(base):
    with urllib.request.urlopen(base.rstrip("/") + "/health", timeout=5) as r:
        body = json.loads(r.read())
    # No token = level 1: counts are not disclosed, that is fine.
    return "health level=%s status=%s" % (
        body.get("level"), body.get("status"))

def public_search(base):
    url = base.rstrip("/") + "/public/search?q=ipin-compat-probe"
    with urllib.request.urlopen(url, timeout=5) as r:
        body = json.loads(r.read())
    assert body.get("level") == 2 and body.get("public") is True
    return "public pool level 2, count=%s" % body.get("count")

def build_report(gateway=None, data_dir=None):
    data_dir = data_dir or tempfile.gettempdir()
    checks = [
        check("os", lambda: "%s %s" % (platform.system(), platform.release())),
        check("arch", lambda: platform.machine() or "unknown"),
        check("python", lambda: platform.python_version()),
        check("loopback-tcp", loopback_tcp),
        check("loopback-udp", loopback_udp),
        check("data-dir-writable", lambda: writable(data_dir)),
        check("free-disk-mb", lambda: str(shutil.disk_usage(data_dir).free // (1024 * 1024))),
        check("clock-utc", lambda: time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())),
    ]
    if gateway:
        checks.append(check("gateway-health", lambda: gateway_health(gateway)))
        checks.append(check("public-pool", lambda: public_search(gateway)))
    return {
        "schema": "ipin-compat/1",
        "generated_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "system": platform.system(), "arch": platform.machine(),
        "python": platform.python_version(),
        "checks": checks,
        "passed": sum(1 for c in checks if c["ok"]),
        "total": len(checks),
        "privacy": "no hostname/username/IP/token/content included",
    }

def upload(report, url):
    req = urllib.request.Request(
        url, data=json.dumps(report).encode(),
        headers={"Content-Type": "application/json"}, method="POST")
    with urllib.request.urlopen(req, timeout=10) as r:
        return r.status

def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--gateway", default=None, help="gateway base URL to probe")
    p.add_argument("--data-dir", default=None)
    p.add_argument("--report-url", default=None,
                   help="OPT-IN: POST the JSON report to this URL")
    p.add_argument("--out", default=None, help="also write report JSON to FILE")
    a = p.parse_args(argv)
    report = build_report(a.gateway, a.data_dir)
    text = json.dumps(report, indent=2)
    print(text)
    if a.out:
        with open(a.out, "w", encoding="utf-8") as f:
            f.write(text + "\n")
    if a.report_url:
        print("uploaded report, HTTP", upload(report, a.report_url), file=sys.stderr)
    else:
        print("not uploaded (pass --report-url URL to opt in)", file=sys.stderr)
    return 0 if report["passed"] == report["total"] else 1

if __name__ == "__main__":
    raise SystemExit(main())
