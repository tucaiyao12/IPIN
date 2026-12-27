import sys,os,threading,time,json
BASE=os.path.expanduser('~/workspace/device-server')
sys.path.insert(0,BASE+'/shell/relay'); sys.path.insert(0,BASE+'/shell/midlayer'); sys.path.insert(0,BASE+'/shell/gateway')
import ipin_relay as R, ipin_midlayer as M
from ipin_gateway import Identity
fed=BASE+'/notes/federation-relay'
token=open(fed+'/relay-token.txt').read().strip()
proxy=R.Proxy(18207,'hq.example.com',8092,'shard7',token)
threading.Thread(target=proxy.serve_forever,daemon=True).start()
time.sleep(1)
c=M.MidClient('127.0.0.1',18207,Identity(fed+'/high.seed'))
print('query',json.dumps(c.label_query('sharduniqaaah',limit=3))[:600])
