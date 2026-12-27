import base64, json, os, sys, urllib.request
BASE = os.path.dirname(os.path.abspath(__file__))
NOTES = os.path.dirname(BASE)
REPO = "tucaiyao12/ipin-private-ci"
token = open(os.path.join(BASE, "gh-token.txt")).read().strip()
def api(method, path, body=None):
    req = urllib.request.Request("https://api.github.com" + path, method=method,
        data=json.dumps(body).encode() if body is not None else None,
        headers={"Authorization": "Bearer " + token, "Accept": "application/vnd.github+json",
                 "User-Agent": "ipin-setup", "Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=30) as r:
        return r.status, (json.load(r) if r.length else None)
from nacl import public, encoding
_, key = api("GET", f"/repos/{REPO}/actions/secrets/public-key")
pk = public.PublicKey(key["key"].encode(), encoding.Base64Encoder)
for name, fn in [("IPIN_RELAY_TOKEN", "relay-token.txt"),
                 ("IPIN_SHARD_SECRET", "shard-secret.txt"),
                 ("IPIN_HIGH_ID", "high-id.txt")]:
    val = open(os.path.join(NOTES, fn)).read().strip()
    sealed = public.SealedBox(pk).encrypt(val.encode())
    st, _ = api("PUT", f"/repos/{REPO}/actions/secrets/{name}",
                {"encrypted_value": base64.b64encode(sealed).decode(),
                 "key_id": key["key_id"]})
    print(name, st)
_, lst = api("GET", f"/repos/{REPO}/actions/secrets")
print("secrets", [s["name"] for s in lst["secrets"]])
if len(sys.argv) > 1 and sys.argv[1] == "trigger":
    st, _ = api("POST", f"/repos/{REPO}/actions/workflows/federation-relay.yml/dispatches",
                {"ref": "main", "inputs": {"relay": "hq.example.com:8092"}})
    print("dispatch", st)
