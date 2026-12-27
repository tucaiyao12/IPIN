import subprocess, sys, os
repo = "tucaiyao12/ipin-private-ci"
base = os.path.dirname(os.path.abspath(__file__))
for name, fn in [("IPIN_RELAY_TOKEN", "relay-token.txt"),
                 ("IPIN_SHARD_SECRET", "shard-secret.txt"),
                 ("IPIN_HIGH_ID", "high-id.txt")]:
    val = open(os.path.join(base, fn)).read().strip()
    r = subprocess.run(["gh", "secret", "set", name, "--repo", repo],
                       input=val, text=True, capture_output=True)
    print(name, "rc", r.returncode, r.stderr.strip()[:200], flush=True)
    if r.returncode:
        sys.exit(1)
r = subprocess.run(["gh", "secret", "list", "--repo", repo],
                   capture_output=True, text=True)
print(r.stdout)
