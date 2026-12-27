import json,os,urllib.request,base64
BASE=os.path.dirname(os.path.abspath(__file__))
token=open(os.path.join(BASE,'gh-token.txt')).read().strip()
req=urllib.request.Request('https://api.github.com/repos/tucaiyao12/ipin-private-ci/contents/shell/relay/runner_shard.py',headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup'})
d=json.load(urllib.request.urlopen(req,timeout=30))
src=base64.b64decode(d['content']).decode()
open(os.path.join(BASE,'runner_shard_repo.py'),'w').write(src)
for i,l in enumerate(src.splitlines(),1):
    if any(k in l for k in ('topic','seed','mid','AGENT','REPORTED','levels','owners','approved','shard')):
        print(i,l)
