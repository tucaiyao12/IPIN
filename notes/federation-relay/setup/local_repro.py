import subprocess,sys,os,time,threading,json,hashlib,tempfile
BASE=os.path.expanduser('~/workspace/device-server')
sys.path.insert(0,BASE+'/shell/relay');sys.path.insert(0,BASE+'/shell/midlayer');sys.path.insert(0,BASE+'/shell/gateway')
import ipin_relay as R, ipin_midlayer as M
from ipin_gateway import Identity
relay=R.Relay('127.0.0.1',0,'tok')
threading.Thread(target=relay.serve_forever,daemon=True).start()
tmp=tempfile.mkdtemp(); sp=os.path.join(tmp,'high.seed')
open(sp,'wb').write(hashlib.sha256(b'high-repro').digest())
high=Identity(sp)
p=subprocess.Popen([sys.executable,BASE+'/shell/relay/runner_shard.py','--shard','7','--secret','s3cret','--relay','127.0.0.1:%d'%relay.port,'--token','tok','--high-id',high.id,'--nodes','256','--entries','16','--minutes','2'],
 stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
for line in p.stdout:
    print(line.rstrip(),flush=True)
    if 'AGENT UP' in line: break
proxy=R.Proxy(18217,'127.0.0.1',relay.port,'shard7','tok')
threading.Thread(target=proxy.serve_forever,daemon=True).start()
time.sleep(1)
c=M.MidClient('127.0.0.1',18217,high)
print('QUERY',json.dumps(c.label_query('sharduniqaaah',limit=3))[:500])
p.terminate()
