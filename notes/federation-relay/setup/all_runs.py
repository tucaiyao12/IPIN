import json,os,urllib.request
BASE=os.path.dirname(os.path.abspath(__file__))
token=open(os.path.join(BASE,'gh-token.txt')).read().strip()
req=urllib.request.Request('https://api.github.com/repos/tucaiyao12/ipin-private-ci/actions/runs?per_page=10',headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup'})
runs=json.load(urllib.request.urlopen(req,timeout=30))['workflow_runs']
for r in runs: print(r['name'],r['run_number'],r['status'],r['conclusion'],r['created_at'])
