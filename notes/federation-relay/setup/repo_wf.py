import json,os,urllib.request,base64
BASE=os.path.dirname(os.path.abspath(__file__))
token=open(os.path.join(BASE,'gh-token.txt')).read().strip()
req=urllib.request.Request('https://api.github.com/repos/tucaiyao12/ipin-private-ci/contents/.github/workflows/federation-relay.yml',headers={'Authorization':'Bearer '+token,'Accept':'application/vnd.github+json','User-Agent':'ipin-setup'})
d=json.load(urllib.request.urlopen(req,timeout=30))
print(base64.b64decode(d['content']).decode())
