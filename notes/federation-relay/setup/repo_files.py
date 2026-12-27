import json,os,urllib.request,hashlib
BASE=os.path.dirname(os.path.abspath(__file__))
token=open(os.path.join(BASE,'gh-token.txt')).read().strip()
def api(path):
    req=urllib.request.Request('https://api.github.com'+path,headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup'})
    with urllib.request.urlopen(req,timeout=30) as r: return json.load(r)
for f in ['shell/relay/runner_shard.py','shell/relay/ipin_relay.py','shell/midlayer/ipin_midlayer.py','shell/highlayer/ipin_federation.py','.github/workflows/federation-relay.yml']:
    try:
        d=api('/repos/tucaiyao12/ipin-private-ci/contents/'+f)
        print(f,d['size'],d['sha'][:12])
    except Exception as e: print(f,'ERR',e)
