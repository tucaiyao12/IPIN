import os, socket, subprocess, time, pathlib, shutil, sys
BIN=os.path.expanduser("~/workspace/device-server/shell/linux/ipin")
ROOT=pathlib.Path.home()/"workspace/device-server/shell/.scratch-persist/run"
shutil.rmtree(ROOT,ignore_errors=True)
hq=ROOT/"hq"; node=ROOT/"node"; data=ROOT/"data"
for d in (hq,node,data): d.mkdir(parents=True)
(data/"a.txt").write_text("hello persist marker\n")
def run(args,home,env=None):
 e=dict(os.environ,IPIN_HOME=str(home)); e.update(env or {})
 r=subprocess.run([BIN]+args,capture_output=True,text=True,env=e,timeout=20)
 print(args,r.returncode,r.stdout.strip(),r.stderr.strip()); return r
run(["init","hq"],hq); run(["init","node1"],node)
nid=run(["id"],node).stdout.strip().split()[-1]
print("node id",nid)
s=socket.socket();s.bind(("127.0.0.1",0));port=s.getsockname()[1];s.close()
env=dict(os.environ,IPIN_HOME=str(hq),IPIN_JOIN_APPROVED_IDS=nid)
p=subprocess.Popen([BIN,"hq",str(port)],env=env,stdout=subprocess.PIPE,stderr=subprocess.STDOUT,text=True)
time.sleep(1)
try:
 r1=run(["node",f"127.0.0.1:{port}",str(data),"--once"],node)
 print("normal node rc",r1.returncode)
 # block atomic tmp path with a directory -> fopen fails even as root
 for name in ("store.txt.tmp","store.enc.tmp"):
  d=hq/name
  if d.is_file(): d.unlink()
  d.mkdir(exist_ok=True)
 (data/"b.txt").write_text("second marker should not ok\n")
 r2=run(["node",f"127.0.0.1:{port}",str(data),"--once"],node)
 print("blocked node rc",r2.returncode)
 r3=run(["search",f"127.0.0.1:{port}","persist"],node)
 print("search",r3.stdout)
finally:
 p.terminate()
 try: out=p.communicate(timeout=5)[0]
 except: p.kill(); out=p.communicate()[0]
 print("HQLOG\n",out)
print("store exists",[(x.name,x.stat().st_size) for x in hq.iterdir()])
