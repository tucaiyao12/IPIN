import subprocess, sys, time, os, json, hashlib, tempfile
IPIN = r'E:\yaoyao-work\projects\IPIN'
FED = r'E:\yaoyao-work\ipin-fed'
sys.path.insert(0, os.path.join(IPIN, 'shell', 'highlayer'))
sys.path.insert(0, os.path.join(IPIN, 'shell', 'midlayer'))
sys.path.insert(0, os.path.join(IPIN, 'shell', 'gateway'))
from ipin_federation import FedClient
from ipin_gateway import Identity

p = subprocess.Popen([sys.executable, os.path.join(FED, 'high_start.py')],
                     stdout=open(os.path.join(FED, 'high2.log'), 'a'),
                     stderr=subprocess.STDOUT)
time.sleep(6)
ai = FedClient('127.0.0.1', 18097, Identity(os.path.join(FED, 'ai.seed')))
owner = FedClient('127.0.0.1', 18097, Identity(os.path.join(FED, 'owner.seed')))
tmp = tempfile.mkdtemp()
sp = os.path.join(tmp, 'stranger.seed')
open(sp, 'wb').write(hashlib.sha256(b'stranger-verify').digest())
stranger = FedClient('127.0.0.1', 18097, Identity(sp))

def q(client, query, limit=5):
    return client.query(query, limit=limit)

deadline = time.time() + 900
r = None
while time.time() < deadline:
    r = q(ai, 'sharduniqaaah')
    print('unique try count', r.get('count'), 'queried', r.get('shards_queried'),
          'failed', len(r.get('shards_failed', [])), flush=True)
    if r.get('count'):
        break
    time.sleep(20)
print('UNIQUE', json.dumps({k: r.get(k) for k in
      ('ok', 'count', 'shards_queried', 'shards_total', 'latency_ms')}))
print('UNIQUE failed', [f['shard'] for f in r.get('shards_failed', [])])
if r.get('hits'):
    print('HIT0', json.dumps(r['hits'][0])[:400])
    eid = r['hits'][0]['eid']
    f = ai.fetch(eid)
    print('FETCH', json.dumps(f)[:500])
c = q(ai, 'english exam study')
print('COMMON', json.dumps({k: c.get(k) for k in
      ('ok', 'count', 'shards_queried', 'shards_total', 'latency_ms')}))
print('COMMON failed', [x['shard'] for x in c.get('shards_failed', [])])
s = q(stranger, 'english exam study')
print('STRANGER', json.dumps(s)[:300])
# capnode shard7 node0 id derived like runner
secret = open(os.path.join(FED, 'shard-secret.txt')).read().strip()
seed = hashlib.sha256((secret + ':n7-0').encode()).digest()
cp = os.path.join(tmp, 'cap.seed'); open(cp, 'wb').write(seed)
cap_id = Identity(cp).id
print('CAPNODE7', cap_id)
# ensure node->shard learned: query unique already; cap status level2
print('CAP status ai', json.dumps(ai.cap_call('v1', cap_id, 'status'))[:300])
print('CAP light ai confirm', json.dumps(ai.cap_call('v2', cap_id, 'light.sim', confirm=1, args='on'))[:300])
print('CAP light owner noconfirm', json.dumps(owner.cap_call('v3', cap_id, 'light.sim', confirm=0, args='on'))[:300])
print('CAP light owner confirm', json.dumps(owner.cap_call('v4', cap_id, 'light.sim', confirm=1, args='on'))[:300])
print('VERIFY DONE', flush=True)
time.sleep(5)
