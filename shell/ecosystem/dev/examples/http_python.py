#!/usr/bin/env python3
"""IPIN HTTP API example (Python, stdlib only).

  IPIN_BASE=http://127.0.0.1:18443 IPIN_TOKEN=<level2> \
      python3 http_python.py keyword
No token = level 1 presence only (private search refused 403);
set IPIN_TOKEN to a level-2 reader token to search. Writes need a
level-3 token.
"""
import json, os, sys, urllib.error, urllib.parse, urllib.request

BASE = os.environ.get("IPIN_BASE", "http://127.0.0.1:18443")
TOKEN = os.environ.get("IPIN_TOKEN", "")

def call(path, method="GET", body=None):
    req = urllib.request.Request(BASE + path, method=method,
        data=json.dumps(body).encode() if body else None,
        headers={"Content-Type": "application/json",
                 **({"Authorization": "Bearer " + TOKEN} if TOKEN else {})})
    with urllib.request.urlopen(req, timeout=10) as r:
        return json.loads(r.read())

if __name__ == "__main__":
    q = sys.argv[1] if len(sys.argv) > 1 else "sample"
    print("health:", call("/health"))
    print("devices:", call("/devices"))
    try:
        print("search:", call("/search?q=" + urllib.parse.quote(q)))
    except urllib.error.HTTPError as e:
        print("search: refused HTTP %d (set IPIN_TOKEN to a "
              "level-2 reader token)" % e.code)
    print("public (no token):",
          call("/public/search?q=" + urllib.parse.quote(q)))
