#!/usr/bin/env python3
"""Isolated E2E: store/join overflow honesty + forward-secrecy shell
wiring (2026-12-26, PARTIAL).

Builds the Linux shell + a raw-frame helper into a temp dir, runs
HQs on loopback with temp IPIN_HOMEs only. Never touches production.
Covers: REGISTER at 256 nodes (existing update ok, new node
err store_full, name conflict err, nothing persisted), REPORT at
4096 entries (partial +1/rejected=1, rejected eid NOT in seen.txt,
true dedup ok), seen table full (ok + seen_full=1, entry stored),
join table 512 full (REGISTER/JOIN_REQUEST/JOIN_DECISION explicit
err join_table_full), store_load refusing over-cap / >8MiB /
corrupt store.txt and over-cap store.enc with files untouched,
SYNC from an unauthorized node refused first
(sync_unauthorized), authorized over-cap snapshot refused
(sync_invalid), both keeping the live store, and FS:
fs.state 0600 with non-identity session seed, type33 preferred via
imported and HQ-cached announces, old-epoch ciphertext rejected
after rotation, announce rollback refused (local + HQ), legacy
type25 still decrypts, auto rotation (enc-listen + HQ thread,
IPIN_FS_ROTATE_SEC), epoch not rolling back across restart, node
announce, corrupt fs.state failing closed.
"""
import hashlib, os, shutil, socket, stat, subprocess, sys, tempfile, time

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
fails = []
total = 0

def check(name, cond, extra=""):
    global total
    total += 1
    print(("ok  " if cond else "FAIL"), name, str(extra)[:220])
    if not cond:
        fails.append(name)

def run(bin_, args, home, env_extra=None, timeout=25):
    env = dict(os.environ, IPIN_HOME=home)
    if env_extra:
        env.update(env_extra)
    return subprocess.run([bin_] + args, capture_output=True, text=True,
                          env=env, timeout=timeout)

def free_port():
    s = socket.socket(); s.bind(("127.0.0.1", 0))
    p = s.getsockname()[1]; s.close(); return p

class HQ:
    def __init__(self, bin_, home, port, approved, env_extra=None):
        env = dict(os.environ, IPIN_HOME=home,
                   IPIN_JOIN_APPROVED_IDS=",".join(approved))
        if env_extra:
            env.update(env_extra)
        self.p = subprocess.Popen([bin_, "hq", str(port)], env=env,
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, text=True)
        self.port = port
        deadline = time.time() + 10
        while time.time() < deadline:
            try:
                socket.create_connection(("127.0.0.1", port), 0.3).close()
                return
            except OSError:
                if self.p.poll() is not None:
                    break
                time.sleep(0.1)
        out = ""
        try:
            out = self.p.communicate(timeout=2)[0]
        except Exception:
            pass
        raise RuntimeError("HQ did not start rc=%s out=%s"
                           % (self.p.poll(), out))
    def stop(self):
        self.p.terminate()
        try:
            out, _ = self.p.communicate(timeout=5)
        except subprocess.TimeoutExpired:
            self.p.kill(); out, _ = self.p.communicate()
        return out

HELPER_C = r"""
#include "ipin_core.h"
#include "ipin_proto.h"
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
static int send_all(int fd,const unsigned char*b,size_t n){
  while(n){ ssize_t w=send(fd,b,n,0); if(w<=0) return 0; b+=w; n-=w; }
  return 1; }
static int recv_all(int fd,unsigned char*b,size_t n){
  while(n){ ssize_t r=recv(fd,b,n,0); if(r<=0) return 0; b+=r; n-=r; }
  return 1; }
int main(int argc,char**argv){
  /* raw <seedfile> <port> <type> <payloadfile>; type 0 = send
     payload file bytes as a whole raw frame (announce replay) */
  FILE*f=fopen(argv[1],"rb"); unsigned char seed[32];
  ipin_identity me; int fd,type=atoi(argv[3]);
  struct sockaddr_in a; unsigned char payload[65536],frame[70000];
  size_t pn,fn; struct timeval tv;
  if(!f||fread(seed,1,32,f)!=32) return 9; fclose(f);
  if(!ipin_identity_from_seed(seed,&me)) return 9;
  f=fopen(argv[4],"rb"); if(!f) return 9;
  pn=fread(payload,1,sizeof payload,f); fclose(f);
  fd=socket(AF_INET,SOCK_STREAM,0);
  memset(&a,0,sizeof a); a.sin_family=AF_INET;
  a.sin_port=htons((unsigned short)atoi(argv[2]));
  inet_pton(AF_INET,"127.0.0.1",&a.sin_addr);
  if(connect(fd,(struct sockaddr*)&a,sizeof a)<0) return 9;
  tv.tv_sec=5; tv.tv_usec=0;
  setsockopt(fd,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
  if(type==0){ if(!send_all(fd,payload,pn)) return 9; }
  else { fn=ipin_pack(&me,type,payload,pn,frame,sizeof frame);
         if(!fn||!send_all(fd,frame,fn)) return 9; }
  if(!recv_all(fd,frame,IPIN_FRAME_HEAD)) { printf("NOREPLY\n"); return 0; }
  { size_t pl=((size_t)frame[63]<<24)|((size_t)frame[64]<<16)
             |((size_t)frame[65]<<8)|frame[66];
    if(pl>60000||!recv_all(fd,frame+IPIN_FRAME_HEAD,pl+64)){
      printf("BADREPLY\n"); return 0; }
    { ipin_frame fr;
      if(ipin_unpack(frame,IPIN_FRAME_HEAD+pl+64,&fr))
        printf("%.*s\n",(int)fr.plen,fr.payload);
      else printf("UNVERIFIED\n"); } }
  close(fd); return 0;
}
"""

def eid(node_id, title, text):
    h = hashlib.sha512()
    h.update(node_id.encode()); h.update(b"\0")
    h.update(title.encode()); h.update(b"\0")
    h.update(text.encode())
    return h.hexdigest()[:32]

def main():
    tmp = tempfile.mkdtemp(prefix="ipin-overflow-fs-")
    bin_ = os.path.join(tmp, "ipin")
    helper = os.path.join(tmp, "raw")
    core = ["ipin_core", "ipin_proto", "ipin_keys", "ipin_store",
            "ipin_index", "ipin_cap", "ipin_join", "fe", "ge", "sc",
            "sha512", "verify", "sign", "keypair", "add_scalar",
            "key_exchange"]
    srcs = [os.path.join(ROOT, "shell/linux/ipin.c")] + \
           [os.path.join(ROOT, "core/%s.c" % c) for c in core] + \
           [os.path.join(ROOT, "shell/common/ipin_classify.c"),
            os.path.join(ROOT, "shell/common/ipin_backup.c")]
    r = subprocess.run(["gcc", "-O2", "-w", "-pthread", "-o", bin_] + srcs,
                       capture_output=True, text=True)
    check("build linux shell", r.returncode == 0, r.stderr[-300:])
    if r.returncode:
        return 1
    with open(os.path.join(tmp, "raw.c"), "w") as f:
        f.write(HELPER_C)
    r = subprocess.run(["gcc", "-O2", "-w", "-I",
                        os.path.join(ROOT, "core"), "-o", helper,
                        os.path.join(tmp, "raw.c")] +
                       [os.path.join(ROOT, "core/%s.c" % c) for c in core],
                       capture_output=True, text=True)
    check("build raw-frame helper", r.returncode == 0, r.stderr[-300:])
    if r.returncode:
        return 1

    homes, ids = {}, {}
    for name in ("hq", "alice", "bob", "carol", "sender", "sender2",
                 "recip", "stranger"):
        homes[name] = os.path.join(tmp, name)
        out = run(bin_, ["init", name], homes[name]).stdout
        ids[name] = [l.split()[1] for l in out.splitlines()
                     if l.startswith("id:")][0]

    def raw(who, port, typ, payload):
        pf = os.path.join(tmp, "payload.bin")
        with open(pf, "wb") as f:
            f.write(payload if isinstance(payload, bytes)
                    else payload.encode())
        r = subprocess.run([helper, os.path.join(homes[who], "seed"),
                            str(port), str(typ), pf],
                           capture_output=True, text=True, timeout=15)
        return r.stdout.strip()

    def seed_store(home, nodes, entries):
        with open(os.path.join(home, "store.txt"), "w") as f:
            for nm, nid in nodes:
                f.write("N\t%s\t%s\taddr\tcaps\t1700000000\n" % (nm, nid))
            for nid, t, x in entries:
                f.write("E\t%s\t%s\t%s\n" % (nid, t, x))

    def sha(path):
        return hashlib.sha256(open(path, "rb").read()).hexdigest()

    approved = [ids[n] for n in
                ("alice", "bob", "carol", "sender", "sender2", "recip")]

    # ---- A: REGISTER at 256 nodes ----
    ha = os.path.join(tmp, "hqA"); shutil.copytree(homes["hq"], ha)
    nodes = [("alice", ids["alice"])] + \
            [("fake%03d" % i, "ipin1fake%03d" % i) for i in range(255)]
    seed_store(ha, nodes, [])
    port = free_port(); hq = HQ(bin_, ha, port, approved)
    out = raw("alice", port, 1, "alice\naddr2\ncaps2")
    check("register existing node at cap ok",
          out.startswith("ok registered") and "nodes=256/256" in out, out)
    out = raw("bob", port, 1, "bob\naddr\ncaps")
    check("register new node at cap err store_full",
          out.startswith("err store_full") and "nodes=256/256" in out
          and "code=STORE_FULL" in out, out)
    out = raw("carol", port, 1, "alice\naddr\ncaps")
    check("register name conflict explicit err",
          out.startswith("err name_conflict")
          and "code=NAME_CONFLICT" in out, out)
    hq.stop()
    txt = open(os.path.join(ha, "store.txt")).read()
    check("rejected registers not persisted",
          ids["bob"] not in txt and ids["carol"] not in txt
          and txt.count("\nN\t") + txt.startswith("N\t") == 256)

    # ---- B: REPORT at 4096 entries, partial success ----
    hb = os.path.join(tmp, "hqB"); shutil.copytree(homes["hq"], hb)
    seed_store(hb, [("alice", ids["alice"])],
               [(ids["alice"], "title%d" % i, "text%d" % i)
                for i in range(4095)])
    port = free_port(); hq = HQ(bin_, hb, port, approved)
    out = raw("alice", port, 2, "newA\ttextA\nnewB\ttextB\n")
    check("report partial: err store_full +1 rejected=1",
          out.startswith("err store_full") and "+1" in out
          and "rejected=1" in out and "total=4096" in out
          and "code=STORE_FULL" in out, out)
    seen = open(os.path.join(hb, "seen.txt")).read()
    check("seen only for stored entry, not rejected",
          eid(ids["alice"], "newA", "textA") in seen
          and eid(ids["alice"], "newB", "textB") not in seen)
    out = raw("alice", port, 2, "newB\ttextB\n")
    check("report new at cap +0 rejected=1",
          out.startswith("err store_full") and "+0" in out
          and "rejected=1" in out, out)
    out = raw("alice", port, 2, "title0\ttext0\n")
    check("report true duplicate at cap ok dedup",
          out.startswith("ok reported") and "dedup=1" in out, out)
    out = raw("alice", port, 2, "newA\ttextA\n")
    check("report seen duplicate at cap ok dedup",
          out.startswith("ok reported") and "dedup=1" in out, out)
    hq.stop()
    txt = open(os.path.join(hb, "store.txt")).read()
    check("partial report persisted exactly 4096, rejected absent",
          txt.count("\nE\t") == 4096 and "newA" in txt
          and "newB" not in txt)

    # ---- C: seen table full ----
    hc = os.path.join(tmp, "hqC"); shutil.copytree(homes["hq"], hc)
    seed_store(hc, [("alice", ids["alice"])], [])
    with open(os.path.join(hc, "seen.txt"), "w") as f:
        for i in range(8192):
            f.write("%032x\n" % i)
    port = free_port(); hq = HQ(bin_, hc, port, approved)
    out = raw("alice", port, 2, "seenfulltitle\tseenfulltext\n")
    check("seen full: ok reported seen_full=1",
          out.startswith("ok reported") and "+1" in out
          and "seen_full=1" in out, out)
    r = run(bin_, ["search", "127.0.0.1:%d" % port, "seenfulltitle"],
            homes["alice"])
    check("seen-full entry actually stored/searchable",
          "hits=1" in r.stdout, r.stdout)
    hq.stop()

    # ---- D: join table 512 full ----
    hd = os.path.join(tmp, "hqD"); shutil.copytree(homes["hq"], hd)
    seed_store(hd, [], [])
    with open(os.path.join(hd, "join.state"), "w") as f:
        for i in range(512):
            f.write("ipin1join%03d\tnode\tmid\treg-%03d\tpending\tfake%d\n"
                    % (i, i, i))
    port = free_port(); hq = HQ(bin_, hd, port, approved)
    out = raw("stranger", port, 1, "stranger\naddr\ncaps")
    check("register stranger join full err",
          out.startswith("err join_table_full")
          and "code=JOIN_TABLE_FULL" in out, out)
    out = raw("stranger", port, 30, "join-x123\nnode\nmid\nstranger")
    check("join request join full err",
          out.startswith("err join_table_full"), out)
    hq.stop()
    hd2 = os.path.join(tmp, "hqD2"); shutil.copytree(homes["hq"], hd2)
    seed_store(hd2, [], [])
    with open(os.path.join(hd2, "join.state"), "w") as f:
        for i in range(512):
            f.write("-\t-\t-\tkey%d\tdecided\t-\n" % i)
    before = sha(os.path.join(hd2, "join.state"))
    port = free_port(); hq = HQ(bin_, hd2, port, approved)
    out = raw("hq", port, 31,
              "join-y123\n%s\nnode\nmid\napprove\n1" % ids["alice"])
    check("join decision decided-table full err",
          out.startswith("err join_table_full")
          and "decided=512/512" in out, out)
    hq.stop()
    check("join decision full: join.state rows unchanged",
          open(os.path.join(hd2, "join.state")).read().count("decided")
          == 512)

    # ---- E: store_load refuses, file untouched ----
    def refuse_case(name, setup):
        home = os.path.join(tmp, name)
        shutil.copytree(homes["hq"], home)
        setup(home)
        target = os.path.join(home, "store.enc")
        if not os.path.exists(target):
            target = os.path.join(home, "store.txt")
        before = sha(target)
        r = run(bin_, ["hq", str(free_port())], home, timeout=10)
        check(name + ": HQ refuses rc2", r.returncode == 2, r.stdout)
        check(name + ": file untouched", sha(target) == before)
        return r
    refuse_case("hqE1-overcap-txt", lambda h: seed_store(
        h, [], [(ids["alice"], "t%d" % i, "x") for i in range(4097)]))
    def big(h):
        with open(os.path.join(h, "store.txt"), "wb") as f:
            f.write(b"x" * ((8 << 20) + 16))
    r = refuse_case("hqE2-oversize-txt", big)
    check("oversize txt not treated as fresh",
          "oversized" in r.stdout, r.stdout)
    def corrupt(h):
        with open(os.path.join(h, "store.txt"), "w") as f:
            f.write("N\talice\t%s\taddr\tcaps\tNOTANUMBER\n" % ids["alice"])
    refuse_case("hqE3-corrupt-txt", corrupt)
    def enc_overcap(h):
        seed_store(h, [], [(ids["alice"], "t%d" % i, "x")
                           for i in range(4097)])
        run(bin_, ["store-migrate"], h)
    r = refuse_case("hqE4-overcap-enc", enc_overcap)
    check("over-cap enc deserialize refusal named",
          "store.enc content invalid/over caps" in r.stdout, r.stdout)
    # absent store still starts fresh
    hf0 = os.path.join(tmp, "hqFresh"); shutil.copytree(homes["hq"], hf0)
    port = free_port(); hq = HQ(bin_, hf0, port, approved); hq.stop()
    check("absent store.txt still starts fresh", True)
    # SYNC over-cap snapshot keeps live store
    hs = os.path.join(tmp, "hqSync"); shutil.copytree(homes["hq"], hs)
    seed_store(hs, [("alice", ids["alice"])],
               [(ids["alice"], "keepme", "keeptext")])
    port = free_port(); hq = HQ(bin_, hs, port, approved)
    snap = "".join("E\tx\tt%d\ty\n" % i for i in range(4097))
    # F1: authorization is checked before snapshot validity, so an
    # approved-but-not-sync-authorized node gets sync_unauthorized
    # even for an over-cap snapshot; store must stay untouched.
    out = raw("alice", port, 11, snap)
    check("sync unauthorized node refused first, store kept",
          out.startswith("err sync_unauthorized")
          and "code=SYNC_UNAUTHORIZED" in out
          and "entries=1/4096" in out, out)
    # Authorized sender (HQ identity itself) reaches validity check.
    out = raw("hq", port, 11, snap)
    check("sync authorized over-cap err sync_invalid, store kept",
          out.startswith("err sync_invalid")
          and "code=SYNC_INVALID" in out
          and "entries=1/4096" in out, out)
    r = run(bin_, ["search", "127.0.0.1:%d" % port, "keepme"],
            homes["alice"])
    check("sync refusal: old entry still searchable",
          "hits=1" in r.stdout, r.stdout)
    hq.stop()

    # ---- F: forward secrecy shell wiring ----
    def fs_announce_of(out):
        for line in out.splitlines():
            if line.startswith("announce="):
                return line.split("=", 1)[1].strip()
        return ""
    def fs_epoch_of(out):
        for tok in out.replace("\n", " ").split():
            if tok.startswith("epoch="):
                return int(tok.split("=", 1)[1])
        return -1
    r = run(bin_, ["fs-announce"], homes["recip"])
    ann1 = fs_announce_of(r.stdout)
    check("fs-announce epoch1 + announce hex",
          r.returncode == 0 and fs_epoch_of(r.stdout) == 1
          and len(ann1) > 100, r.stdout)
    fs_state = os.path.join(homes["recip"], "fs.state")
    check("fs.state mode 0600",
          stat.S_IMODE(os.stat(fs_state).st_mode) == 0o600)
    state1 = open(fs_state).read()
    seed_line = [l for l in state1.splitlines()
                 if l.startswith("seed=")][0][5:]
    id_seed_hex = open(os.path.join(homes["recip"], "seed"),
                       "rb").read().hex()
    check("session seed persisted, not identity seed",
          len(seed_line) == 64 and seed_line != id_seed_hex)
    r = run(bin_, ["fs-import", ann1], homes["sender"])
    check("fs-import announce ok", r.returncode == 0
          and "epoch=1" in r.stdout, r.stdout)
    r = run(bin_, ["fs-peer", ids["recip"]], homes["sender"])
    check("fs-peer persisted epoch1", "epoch=1" in r.stdout, r.stdout)

    hf = os.path.join(tmp, "hqF"); shutil.copytree(homes["hq"], hf)
    port = free_port(); addr = "127.0.0.1:%d" % port
    hq = HQ(bin_, hf, port, approved)
    r = run(bin_, ["enc-send", addr, ids["recip"], "fs-secret-1",
                   "--require-fs"], homes["sender"])
    check("enc-send prefers type33 epoch1",
          "enc frame type=33" in r.stdout and "fs_epoch=1" in r.stdout,
          r.stdout)
    r = run(bin_, ["fs-rotate"], homes["recip"])
    ann2 = fs_announce_of(r.stdout)
    check("fs-rotate epoch2 new announce",
          fs_epoch_of(r.stdout) == 2 and ann2 and ann2 != ann1, r.stdout)
    state2 = open(fs_state).read()
    check("retired session seed overwritten in fs.state",
          seed_line not in state2)
    r = run(bin_, ["enc-listen", addr, "5"], homes["recip"])
    check("old-epoch type33 rejected after rotation",
          r.returncode == 2 and "ENC REJECT" in r.stdout
          and "enc_type=33" in r.stdout
          and "current_epoch=2" in r.stdout, r.stdout)
    r = run(bin_, ["fs-import", ann2], homes["sender"])
    check("fs-import epoch2 ok", r.returncode == 0, r.stdout)
    r = run(bin_, ["fs-import", ann1], homes["sender"])
    check("announce rollback refused locally",
          r.returncode == 2 and "FS_ROLLBACK" in r.stdout, r.stdout)
    r = run(bin_, ["enc-send", addr, ids["recip"], "fs-secret-2",
                   "--require-fs"], homes["sender"])
    check("enc-send type33 epoch2", "type=33" in r.stdout
          and "fs_epoch=2" in r.stdout, r.stdout)
    r = run(bin_, ["enc-listen", addr, "5"], homes["recip"])
    check("new-epoch type33 decrypts",
          r.returncode == 0 and "enc_type=33" in r.stdout
          and "fs-secret-2" in r.stdout, r.stdout)
    r = run(bin_, ["enc-send", addr, ids["recip"], "legacy-secret",
                   "--legacy25"], homes["sender"])
    check("enc-send legacy type25 explicit",
          "type=25" in r.stdout
          and "legacy25_no_forward_secrecy" in r.stdout, r.stdout)
    r = run(bin_, ["enc-listen", addr, "5"], homes["recip"])
    check("legacy type25 still decrypts",
          r.returncode == 0 and "enc_type=25" in r.stdout
          and "legacy-secret" in r.stdout, r.stdout)
    # HQ announce cache: recip announces by listening, sender2 has
    # no imported peer and must fetch it from HQ
    r = run(bin_, ["enc-listen", addr, "3"], homes["recip"])
    check("enc-listen announces to HQ (timeout rc1)",
          r.returncode == 1 and "fs announce epoch=2" in r.stdout,
          r.stdout)
    r = run(bin_, ["enc-send", addr, ids["recip"], "cache-secret",
                   "--require-fs"], homes["sender2"])
    check("enc-send type33 via HQ announce cache",
          "announce from hq cache" in r.stdout
          and "type=33" in r.stdout, r.stdout)
    r = run(bin_, ["enc-listen", addr, "5"], homes["recip"])
    check("HQ-cache type33 decrypts", r.returncode == 0
          and "cache-secret" in r.stdout, r.stdout)
    out = raw("sender", port, 4, "fs-announce:%s" % ids["hq"])
    check("HQ own announce queryable",
          out.startswith("ok session_key") and "announce=" in out, out)
    # announce rollback at HQ cache
    r = run(bin_, ["fs-rotate"], homes["recip"])
    ann3 = fs_announce_of(r.stdout)
    check("fs-rotate epoch3", fs_epoch_of(r.stdout) == 3, r.stdout)
    r = run(bin_, ["fs-announce", addr], homes["recip"])
    check("fs-announce to HQ ok epoch3",
          "ok session_key" in r.stdout and "epoch=3" in r.stdout,
          r.stdout)
    out = raw("recip", port, 0, bytes.fromhex(ann2))
    check("announce rollback refused at HQ",
          out.startswith("err session_key_rollback"), out)
    # node announces on register
    data = os.path.join(tmp, "nodedata"); os.makedirs(data)
    with open(os.path.join(data, "note.txt"), "w") as f:
        f.write("node fs announce probe\n")
    r = run(bin_, ["node", addr, data, "--once"], homes["alice"])
    check("node announces session key to HQ",
          "ok session_key" in r.stdout, r.stdout)
    # auto rotation while enc-listening (rotate cadence 2s)
    r = run(bin_, ["enc-listen", addr, "6"], homes["recip"],
            {"IPIN_FS_ROTATE_SEC": "2"}, timeout=20)
    ep_after = fs_epoch_of(run(bin_, ["fs-status"],
                               homes["recip"]).stdout)
    check("auto rotation in enc-listen (epoch>=4)",
          "fs rotated epoch=" in r.stdout and ep_after >= 4,
          r.stdout + " status_epoch=%d" % ep_after)
    # restart: epoch does not roll back
    r = run(bin_, ["enc-listen", addr, "2"], homes["recip"], timeout=15)
    check("restart enc-listen keeps epoch (no rollback)",
          ("fs announce epoch=%d" % ep_after) in r.stdout, r.stdout)
    log = hq.stop()
    check("HQ log session_key + fs epoch",
          "session_key" in log and "fs: session epoch=" in log)
    # HQ auto rotation thread + restart no rollback
    ep_hq_before = fs_epoch_of(run(bin_, ["fs-status"], hf).stdout)
    port = free_port()
    hq = HQ(bin_, hf, port, approved, {"IPIN_FS_ROTATE_SEC": "2"})
    time.sleep(3.5)
    log = hq.stop()
    ep_hq_after = fs_epoch_of(run(bin_, ["fs-status"], hf).stdout)
    check("HQ auto rotation advances epoch",
          ep_hq_after > ep_hq_before,
          "before=%d after=%d" % (ep_hq_before, ep_hq_after))
    port = free_port(); hq = HQ(bin_, hf, port, approved); hq.stop()
    ep_hq_restart = fs_epoch_of(run(bin_, ["fs-status"], hf).stdout)
    check("HQ restart epoch no rollback",
          ep_hq_restart >= ep_hq_after,
          "after=%d restart=%d" % (ep_hq_after, ep_hq_restart))
    # corrupt fs.state fails closed, file untouched
    bad = os.path.join(tmp, "badfs"); shutil.copytree(homes["recip"], bad)
    with open(os.path.join(bad, "fs.state"), "w") as f:
        f.write("garbage\n")
    before = sha(os.path.join(bad, "fs.state"))
    r = run(bin_, ["fs-status"], bad)
    check("corrupt fs.state refuses rc2, untouched",
          r.returncode == 2
          and sha(os.path.join(bad, "fs.state")) == before, r.stdout)

    print("overflow+fs: %d/%d passed" % (total - len(fails), total))
    if fails:
        print("FAILURES:", fails)
        return 1
    print("PARTIAL: shell wiring verified locally; HQ does not "
          "decrypt relayed type33, resident node decrypt is "
          "enc-listen, current-epoch seed persisted 0600 (see "
          "ipin.c FS comment)")
    return 0

if __name__ == "__main__":
    sys.exit(main())
