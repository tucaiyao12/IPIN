import json,os,urllib.request,base64
BASE=os.path.dirname(os.path.abspath(__file__))
token=open(os.path.join(BASE,'gh-token.txt')).read().strip()
def api(method,path,body=None):
    req=urllib.request.Request('https://api.github.com'+path,method=method,
        data=json.dumps(body).encode() if body else None,
        headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup','Content-Type':'application/json'})
    with urllib.request.urlopen(req,timeout=30) as r:
        d=r.read(); return r.status,json.loads(d) if d else None
for path in ['shell/midlayer/ipin_midlayer.py','shell/relay/runner_shard.py']:
    _,cur=api('GET','/repos/tucaiyao12/ipin-private-ci/contents/'+path)
    src=open(os.path.expanduser('~/workspace/device-server/'+path),'rb').read()
    st,out=api('PUT','/repos/tucaiyao12/ipin-private-ci/contents/'+path,
     {'message':'mid: max-conns above node count (high query refused at 256)','content':base64.b64encode(src).decode(),'sha':cur['sha']})
    print(path,'push',st,out['commit']['sha'][:12])
_,runs=api('GET','/repos/tucaiyao12/ipin-private-ci/actions/workflows/federation-relay.yml/runs?per_page=1')
r=runs['workflow_runs'][0]; print('old',r['id'],r['status'])
if r['status'] in ('in_progress','queued'):
    print('cancel',api('POST',f"/repos/tucaiyao12/ipin-private-ci/actions/runs/{r['id']}/cancel")[0])
print('dispatch',api('POST','/repos/tucaiyao12/ipin-private-ci/actions/workflows/federation-relay.yml/dispatches',
 {'ref':'main','inputs':{'relay':'hq.example.com:8092','minutes':'20'}})[0])
