import socket,os,time
fed=os.path.expanduser('~/workspace/device-server/notes/federation-relay')
token=open(fed+'/relay-token.txt').read().strip()
s=socket.create_connection(('hq.example.com',8092),timeout=10)
s.sendall(('DIAL shard7 '+token+'\n').encode())
print('reply',s.recv(100))
s.settimeout(5)
t=time.time()
try:
    print('recv',s.recv(100),'after',round(time.time()-t,2))
except Exception as e:
    print('timeout/err',e,'after',round(time.time()-t,2))
