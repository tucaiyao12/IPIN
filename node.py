#!/usr/bin/env python3
"""Device node: report device info + folder file list with text summaries, heartbeat.
Stdlib only. Run: python3 node.py --hq http://127.0.0.1:8765 --dir ./sample [--id my-pc] [--once]
"""
import argparse, json, os, platform, socket, time, urllib.request

TEXT_EXTS = {".txt", ".md", ".py", ".js", ".json", ".csv", ".html", ".log"}

def summarize(path):
    if os.path.splitext(path)[1].lower() not in TEXT_EXTS:
        return ""
    try:
        with open(path, encoding="utf-8", errors="ignore") as f:
            return f.read(500).replace("\n", " ").strip()
    except Exception:
        return ""

def scan(folder):
    files = []
    for root, _dirs, names in os.walk(folder):
        for name in names:
            p = os.path.join(root, name)
            try:
                files.append({"name": os.path.relpath(p, folder),
                              "size": os.path.getsize(p),
                              "summary": summarize(p)})
            except OSError:
                pass
    return files

def post(url, payload):
    req = urllib.request.Request(
        url, data=json.dumps(payload).encode(),
        headers={"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--hq", default="http://127.0.0.1:8765")
    ap.add_argument("--dir", default=".")
    ap.add_argument("--id", default=socket.gethostname())
    ap.add_argument("--interval", type=int, default=30)
    ap.add_argument("--once", action="store_true")
    args = ap.parse_args()

    payload = {
        "node_id": args.id,
        "device": {"hostname": socket.gethostname(),
                   "os": platform.system() + " " + platform.release(),
                   "python": platform.python_version()},
        "files": scan(args.dir),
    }
    print("report:", post(args.hq + "/report", payload), flush=True)
    if args.once:
        print("heartbeat:", post(args.hq + "/heartbeat", {"node_id": args.id}))
        return
    while True:
        time.sleep(args.interval)
        try:
            print("heartbeat:", post(args.hq + "/heartbeat", {"node_id": args.id}), flush=True)
        except Exception as e:
            print("heartbeat failed:", e, flush=True)

if __name__ == "__main__":
    main()
