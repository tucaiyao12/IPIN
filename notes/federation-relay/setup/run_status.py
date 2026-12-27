import json,os,urllib.request
BASE=os.path.dirname(os.path.abspath(__file__))
token=open(os.path.join(BASE,'gh-token.txt')).read().strip()
def api(path):
    req=urllib.request.Request('https://api.github.com'+path,headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup'})
    with urllib.request.urlopen(req,timeout=30) as r: return json.load(r)
runs=api('/repos/tucaiyao12/ipin-private-ci/actions/workflows/federation-relay.yml/runs?per_page=3')['workflow_runs']
for r in runs: print(r['id'],r['run_number'],r['status'],r['conclusion'],r['created_at'],r['html_url'])
if runs:
    jobs=api(f"/repos/tucaiyao12/ipin-private-ci/actions/runs/{runs[0]['id']}/jobs?per_page=100")['jobs']
    from collections import Counter
    print('jobs',Counter((j['status'],j['conclusion']) for j in jobs))
