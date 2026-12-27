import json,os,urllib.request
BASE=os.path.dirname(os.path.abspath(__file__))
token=open(os.path.join(BASE,'gh-token.txt')).read().strip()
def api(path):
    req=urllib.request.Request('https://api.github.com'+path,headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup'})
    with urllib.request.urlopen(req,timeout=30) as r: return json.load(r)
jobs=api('/repos/tucaiyao12/ipin-private-ci/actions/runs/51943174308/jobs?per_page=100')['jobs']
for j in jobs[:3]: print(j['name'],j['status'],j['started_at'],j['id'])
j=[x for x in jobs if '(7)' in x['name']][0]
class NoRedir(urllib.request.HTTPRedirectHandler):
    def redirect_request(self,*a,**k): return None
op=urllib.request.build_opener(NoRedir)
req=urllib.request.Request(f"https://api.github.com/repos/tucaiyao12/ipin-private-ci/actions/jobs/{j['id']}/logs",
 headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup'})
try:
    r=op.open(req,timeout=30); print(r.status, r.read()[:200])
except urllib.error.HTTPError as e:
    print('status',e.code,'loc',bool(e.headers.get('Location')))
    if e.headers.get('Location'):
        with urllib.request.urlopen(e.headers['Location'],timeout=30) as r:
            log=r.read().decode(errors='replace')
        print('\n'.join(log.splitlines()[-40:]))
