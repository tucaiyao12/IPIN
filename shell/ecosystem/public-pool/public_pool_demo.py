#!/usr/bin/env python3
"""IPIN public-pool demo: owner copies one entry, AI reads it token-free.

Self-contained local demo (temp dir, loopback only):
  1. private store with one public candidate + one private diary entry
  2. owner copies only the candidate into the separate public.db
  3. no-token GET /public/search finds the copy, never the diary
  4. public write is refused (fixed level 2); revoke deletes the copy
Run: python3 public_pool_demo.py   (exit 0 = all demo checks passed)
Python 3 standard library only. PARTIAL, not released.
"""
import json, os, sys, tempfile, threading, urllib.error, urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, os.path.normpath(os.path.join(HERE, "..", "..", "gateway")))
import ipin_gateway as G  # noqa: E402

def req(base, path, method="GET", body=None):
    r = urllib.request.Request(base + path, method=method, data=body)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read() or b"{}")

def main():
    tmp = tempfile.mkdtemp(prefix="ipin-public-demo-")
    store = os.path.join(tmp, "store.txt")
    with open(store, "w", encoding="utf-8") as f:
        f.write("N\tdemo-pc\tipin1demodevice\t127.0.0.1\tserver,sensor\t9999999999\n")
        f.write("E\tipin1demodevice\troom weather\troom temperature 21C shared\n")
        f.write("E\tipin1demodevice\tprivate diary\tsecret shared diary\n")
    gw = G.Gateway(store, os.path.join(tmp, "tokens.json"),
                   public_path=os.path.join(tmp, "public.db"), ranker="rule")
    srv = G._Server(("127.0.0.1", 0), G.make_handler(gw))
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    base = "http://127.0.0.1:%d" % srv.server_address[1]
    checks = []
    def check(name, cond):
        checks.append(bool(cond)); print(("OK  " if cond else "FAIL"), name)

    code, r = req(base, "/public/search?q=shared")
    check("default off: nothing public", code == 200 and r["count"] == 0)

    nodes, entries = G.Store(store).load()
    chosen = [e for e in entries if e["title"] == "room weather"]
    gw.public.copy_entries(chosen, {n["id"]: n["name"] for n in nodes})
    gw.public.copy_devices(nodes)
    gw.public.set_enabled(True)

    code, r = req(base, "/public/search?q=shared")
    check("no-token search finds copy only (level 2)",
          code == 200 and r["count"] == 1 and r["level"] == 2
          and "secret" not in json.dumps(r))
    code, r = req(base, "/public/devices")
    check("public device capability readable", code == 200 and r["count"] == 1)
    code, _ = req(base, "/public/entry?title=private%20diary")
    check("private entry refused on public surface", code == 403)
    code, _ = req(base, "/public/entry?title=room%20weather",
                  method="DELETE")
    check("public delete refused (fixed level 2)", code == 403)

    # per-item capability sharing: L3 item may be put in one by one,
    # code.run never; listing only while pool enabled
    try:
        gw.public.add_cap("demo-pc", "code.run", 3)
        never = False
    except PermissionError:
        never = True
    check("pool never code.run", never)
    gw.public.add_cap("demo-pc", "light.sim", 3, rate_limit=30,
                      window_sec=60, ttl_sec=3600, l3_enabled=True)
    code, r = req(base, "/public/capabilities")
    check("owner-shared L3 item listed",
          code == 200 and r["count"] == 1
          and r["capabilities"][0]["capability"] == "light.sim")
    gw.public.remove_cap("demo-pc", "light.sim")
    code, r = req(base, "/public/capabilities")
    check("revoked item gone immediately", code == 200 and r["count"] == 0)

    gw.public.remove_entries("room weather")
    code, r = req(base, "/public/search?q=shared")
    check("revoke deletes the public copy", code == 200 and r["count"] == 0)
    srv.shutdown()
    print("public-pool demo: %d/%d" % (sum(checks), len(checks)))
    return 0 if all(checks) else 1

if __name__ == "__main__":
    raise SystemExit(main())
