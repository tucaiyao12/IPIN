import json, os, sys, time, urllib.request, urllib.parse
BASE = os.path.dirname(os.path.abspath(__file__))
CLIENT = "178c6fc778ccc68e1d6a"  # gh CLI public client id
def post(url, data):
    req = urllib.request.Request(url, data=urllib.parse.urlencode(data).encode(),
        headers={"Accept": "application/json", "User-Agent": "ipin-setup"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return json.load(r)
if sys.argv[1] == "start":
    d = post("https://github.com/login/device/code",
             {"client_id": CLIENT, "scope": "repo workflow"})
    json.dump(d, open(os.path.join(BASE, "device.json"), "w"))
    os.chmod(os.path.join(BASE, "device.json"), 0o600)
    print("user_code", d["user_code"])
    print("url", d["verification_uri"])
    print("expires_in", d["expires_in"], "interval", d["interval"])
elif sys.argv[1] == "poll":
    d = json.load(open(os.path.join(BASE, "device.json")))
    deadline = time.time() + d["expires_in"]
    interval = d["interval"]
    while time.time() < deadline:
        time.sleep(interval)
        r = post("https://github.com/login/oauth/access_token",
                 {"client_id": CLIENT, "device_code": d["device_code"],
                  "grant_type": "urn:ietf:params:oauth:grant-type:device_code"})
        if "access_token" in r:
            p = os.path.join(BASE, "gh-token.txt")
            open(p, "w").write(r["access_token"])
            os.chmod(p, 0o600)
            print("authorized scope", r.get("scope"))
            break
        err = r.get("error")
        print("waiting", err, flush=True)
        if err == "slow_down":
            interval += 5
        elif err not in ("authorization_pending",):
            print("failed", err); sys.exit(1)
    else:
        print("expired"); sys.exit(1)
