#!/usr/bin/env python3
"""F1 regression: SYNC authorization, REGISTER replay, L3/pool proof,
join reject-approved, call_id persistence, payload truncation.
Run: python3 test_f1.py   (expects ./ipin built; PARTIAL shell test)
"""
import os, socket, subprocess, sys, tempfile, time, shutil

HERE = os.path.dirname(os.path.abspath(__file__))
IPIN = os.path.join(HERE, "ipin")
CORE = os.path.join(HERE, "..", "..", "core")
PORT = 14711
fails = total = 0

def check(name, cond, extra=""):
    global fails, total
    total += 1
    print(("ok   " if cond else "FAIL ") + name + ("" if cond else f"  {extra}"))
    if not cond:
        fails += 1

HELPER_C = r"""
#include "ipin_core.h"
#include "ipin_proto.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
int main(int argc,char**argv){ /* helper seedfile type < payload > frame */
  unsigned char seed[32],payload[65536],out[65536]; size_t n;
  ipin_identity me; FILE*f=fopen(argv[1],"rb");
  if(!f||fread(seed,1,32,f)!=32) return 1; fclose(f);
  ipin_identity_from_seed(seed,&me);
  n=fread(payload,1,sizeof payload,stdin);
  n=ipin_pack(&me,atoi(argv[2]),payload,n,out,sizeof out);
  if(!n) return 1;
  fwrite(out,1,n,stdout); return 0;
}
"""

def run(home, args, env=None, inp=None):
    e = dict(os.environ, IPIN_HOME=home)
    if env: e.update(env)
    r = subprocess.run([IPIN] + args, capture_output=True, text=True,
                       env=e, input=inp, timeout=20)
    return r.returncode, r.stdout + r.stderr

def init_id(home, name):
    os.makedirs(home, exist_ok=True)
    rc, out = run(home, ["init", name])
    for line in out.splitlines():
        if line.startswith("id: "):
            return line[4:].strip()
    raise RuntimeError(out)

def main():
    tmp = tempfile.mkdtemp(prefix="ipin-f1-")
    procs = []
    try:
        helper_c = os.path.join(tmp, "helper.c")
        helper = os.path.join(tmp, "helper")
        open(helper_c, "w").write(HELPER_C)
        core_srcs = ["ipin_core.c","ipin_proto.c","fe.c","ge.c","sc.c",
                     "sha512.c","verify.c","sign.c","keypair.c",
                     "add_scalar.c","key_exchange.c"]
        subprocess.run(["gcc","-O1","-I",CORE,"-o",helper,helper_c] +
                       [os.path.join(CORE,c) for c in core_srcs],
                       check=True, capture_output=True)

        homes = {k: os.path.join(tmp,k) for k in
                 ("hq","node","stranger","reggy")}
        ids = {k: init_id(homes[k], k) for k in homes}
        shared = os.path.join(tmp,"shared"); os.makedirs(shared)
        open(os.path.join(shared,"a.py"),"w").write("print('pool-hello')\n")

        def frame(home, typ, payload: bytes) -> bytes:
            r = subprocess.run([helper, os.path.join(home,"seed"), str(typ)],
                               input=payload, capture_output=True, check=True)
            return r.stdout

        def send_recv(fr: bytes, keep=False):
            s = socket.create_connection(("127.0.0.1",PORT), timeout=10)
            s.sendall(fr)
            head = b""
            while len(head) < 67:
                d = s.recv(67-len(head))
                if not d: break
                head += d
            if len(head) < 67:
                s.close(); return "", s if keep else None
            plen = int.from_bytes(head[63:67],"big")
            body = b""
            while len(body) < plen+64:
                d = s.recv(plen+64-len(body))
                if not d: break
                body += d
            payload = body[:plen].decode(errors="replace")
            if not keep: s.close()
            return payload, s if keep else None

        hq_env = dict(os.environ, IPIN_HOME=homes["hq"],
                      IPIN_JOIN_APPROVED_IDS=ids["node"]+","+ids["reggy"],
                      IPIN_CAP_OWNER_IDS=ids["node"],
                      IPIN_CAP_LEVEL3_IDS=ids["stranger"])
        hq = subprocess.Popen([IPIN,"hq",str(PORT)], env=hq_env,
                              stdout=open(os.path.join(tmp,"hq.log"),"w"),
                              stderr=subprocess.STDOUT)
        procs.append(hq); time.sleep(1.0)

        node_env = dict(os.environ, IPIN_HOME=homes["node"],
                        IPIN_CAP_L3_ENABLED="light.sim",
                        IPIN_CAP_LEVEL3_IDS=ids["stranger"])
        def start_node():
            p = subprocess.Popen([IPIN,"node",f"127.0.0.1:{PORT}",shared],
                                 env=node_env,
                                 stdout=open(os.path.join(tmp,"node.log"),"a"),
                                 stderr=subprocess.STDOUT)
            procs.append(p); time.sleep(1.5); return p
        node = start_node()

        # H3 pool: stranger confirm=2, not pooled -> denied
        rc,out = run(homes["stranger"],
                     ["call",f"127.0.0.1:{PORT}","node","code.read","a.py","--pool"])
        check("pool stranger not-pooled denied", rc!=0 and "error" in out, out)
        # owner pool-on (node-local pool state)
        rc,out = run(homes["node"],
                     ["switch",f"127.0.0.1:{PORT}","node","pool-on","code.read","--yes"])
        check("owner pool-on applied", rc==0 and "ok" in out, out)
        # merged stricter join gate: pooled item alone does not
        # exempt an unapproved stranger at HQ; owner/HQ pool proof
        # for this exact call does (node still re-checks pool-on)
        rc,out = run(homes["stranger"],
                     ["call",f"127.0.0.1:{PORT}","node","code.read","a.py","--pool"])
        check("pool stranger no-proof pending at HQ",
              rc!=0 and "pending join approval" in out, out)
        rc,proof = run(homes["node"],
                       ["cap-proof","2","call-poolproof1","node","code.read",
                        ids["stranger"],"a.py"])
        proof = proof.strip()
        check("owner pool cap-proof issued",
              rc==0 and proof.startswith("proof1:"), proof)
        rc,out = run(homes["stranger"],
                     ["call",f"127.0.0.1:{PORT}","node","code.read","a.py",
                      "--pool","--id","call-poolproof1","--proof",proof])
        check("pool stranger L2 pooled+proof open",
              rc==0 and "pool-hello" in out, out)
        # allowlisted non-owner confirm=2 on non-pooled cap -> no bypass
        rc,out = run(homes["stranger"],
                     ["call",f"127.0.0.1:{PORT}","node","status","--pool"])
        check("pool whitelist not-pooled no bypass", rc!=0 and "error" in out, out)

        # approve stranger as member (pool tests above were pre-approval)
        dec = frame(homes["hq"],31,
                    f"join-approvestr1\n{ids['stranger']}\nnode\nmid\napprove\n1".encode())
        out,_ = send_recv(dec)
        check("approve stranger member", "ok join approve" in out, out)
        # H3 L3: allowlisted stranger self-confirm proof (signer!=owner)
        rc,out = run(homes["stranger"],
                     ["call",f"127.0.0.1:{PORT}","node","light.sim","on",
                      "--confirm","--yes"])
        check("L3 stranger self-proof denied", rc!=0 and "error" in out, out)
        # owner proof out of band for stranger caller, fixed call id
        rc,proof = run(homes["node"],
                       ["cap-proof","1","call-ownerproof1","node","light.sim",
                        ids["stranger"],"on"])
        proof = proof.strip()
        check("owner cap-proof issued", rc==0 and proof.startswith("proof1:"), proof)
        rc,out = run(homes["stranger"],
                     ["call",f"127.0.0.1:{PORT}","node","light.sim","on",
                      "--confirm","--yes","--id","call-ownerproof1",
                      "--proof",proof])
        check("L3 owner proof accepted", rc==0 and "light.sim=on" in out, out)
        # M5 duplicate call_id, then after node restart (persisted)
        rc,out = run(homes["stranger"],
                     ["call",f"127.0.0.1:{PORT}","node","light.sim","on",
                      "--confirm","--yes","--id","call-ownerproof1",
                      "--proof",proof])
        check("duplicate call_id denied", rc!=0 and "duplicate" in out, out)
        node.terminate(); node.wait(timeout=10); procs.remove(node)
        node = start_node()
        rc,out = run(homes["node"],
                     ["call",f"127.0.0.1:{PORT}","node","light.sim","off",
                      "--confirm","--yes","--id","call-ownerproof1"])
        check("duplicate call_id denied after restart",
              rc!=0 and "duplicate" in out, out)

        # H1 SYNC: node (approved, not authorized) empty + snapshot
        out,_ = send_recv(frame(homes["node"],11,b""))
        check("SYNC empty from node denied", "sync_unauthorized" in out, out)
        snap = f"N\tevil\t{ids['stranger']}\tx\tc\t1\n".encode()
        out,_ = send_recv(frame(homes["node"],11,snap))
        check("SYNC snapshot from node denied", "sync_unauthorized" in out, out)
        out,_ = send_recv(frame(homes["hq"],11,b""))
        check("SYNC empty from HQ denied", "sync_unauthorized" in out, out)
        out,_ = send_recv(frame(homes["hq"],11,b"N\tn\tid1\ta\tc\t1"))
        check("SYNC truncated from HQ denied", "sync_invalid" in out, out)

        # H2 REGISTER freshness + legacy route protection
        ts = int(time.time())
        reg = frame(homes["reggy"],1,
                    f"reggy\n127.0.0.1\nstore\n{ts}\n0123456789abcdef0123456789abcdef".encode())
        out,conn = send_recv(reg, keep=True)
        check("REGISTER ts+nonce ok", "ok registered" in out, out)
        out2,_ = send_recv(reg)
        check("REGISTER replay same nonce denied", "register_replay" in out2, out2)
        legacy = frame(homes["reggy"],1,b"reggy\n127.0.0.1\nstore")
        out3,_ = send_recv(legacy)
        check("legacy REGISTER cannot steal online route",
              "register_legacy_route_held" in out3, out3)
        stale = frame(homes["reggy"],1,
                      f"reggy\n127.0.0.1\nstore\n{ts-10000}\n"
                      "fedcba9876543210fedcba9876543210".encode())
        out4,_ = send_recv(stale)
        check("REGISTER stale ts denied", "register_replay" in out4, out4)
        conn.close(); time.sleep(0.5)

        # M1 join decision: bad subject, reject-approved needs confirm
        dec = frame(homes["hq"],31,
                    b"join-badsubj1\nbogus\nnode\nmid\nreject\n1")
        out,_ = send_recv(dec)
        check("join decision bad subject denied", "denied" in out, out)
        dec = frame(homes["hq"],31,
                    f"join-rejapproved1\n{ids['reggy']}\nnode\nmid\nreject\n0".encode())
        out,_ = send_recv(dec)
        check("reject approved without confirm denied", "denied" in out, out)
        dec = frame(homes["hq"],31,
                    f"join-rejapproved1\n{ids['reggy']}\nnode\nmid\nreject\n1".encode())
        out,_ = send_recv(dec)
        check("reject approved with confirm ok", "ok join reject" in out, out)

        # M7 payload NUL in text frame
        out,_ = send_recv(frame(homes["node"],27,
                                b"call-nul12345\tnode\tstatus\x000\n"))
        check("CAP_CALL NUL payload denied", "malformed" in out, out)

        print(f"test_f1: {total-fails}/{total} ok")
        return 1 if fails else 0
    finally:
        for p in procs:
            try: p.terminate()
            except Exception: pass
        for p in procs:
            try: p.wait(timeout=5)
            except Exception: p.kill()
        shutil.rmtree(tmp, ignore_errors=True)

if __name__ == "__main__":
    sys.exit(main())
