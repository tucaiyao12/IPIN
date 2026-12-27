import json,os,sys,urllib.request
BASE=os.path.dirname(os.path.abspath(__file__))
token=open(os.path.join(BASE,'gh-token.txt')).read().strip()
def api(path,raw=False):
    req=urllib.request.Request('https://api.github.com'+path,headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup'})
    with urllib.request.urlopen(req,timeout=30) as r:
        d=r.read()
        return d.decode(errors='replace') if raw else json.loads(d)
run=51941308837
jobs=api(f'/repos/tucaiyao12/ipin-private-ci/actions/runs/{run}/jobs?per_page=100')['jobs']
j=jobs[0]
print(j['name'],j['status'],j['started_at'])
try:
    log=api(f"/repos/tucaiyao12/ipin-private-ci/actions/jobs/{j['id']}/logs",raw=True)
    print('\n'.join(log.splitlines()[-30:]))
except Exception as e:
    print('log err',e)
