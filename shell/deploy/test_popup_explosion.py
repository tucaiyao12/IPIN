"""Regression: worker-explosion / popup storm (2026-12-28).
Bounded: guard respawn cap 5/600s + fuse, single instance,
silent single instance, tool self_cmd reentry. ~50 s (backoff).
PARTIAL: Windows console hiding is static-checked only here.
"""
import importlib.util, json, os, pathlib, signal, sys, tempfile, time
ROOT = pathlib.Path(__file__).resolve().parents[2]  # device-server/
fails=[]
def check(name, cond, extra=""):
    print(("OK " if cond else "FAIL ")+name, extra, flush=True)
    if not cond: fails.append(name)

# static: every resident spawn site hidden + capped
for rel in ["shell/deploy/ipin_deploy.py","shell/tool/ipin_tool.py",
            "shell/scratch-alllive/hold1000.py",
            "shell/scratch-alllive/test_all_live_scale.py"]:
    s=(ROOT/rel).read_text(encoding="utf-8")
    check(rel+" CREATE_NO_WINDOW", "0x08000000" in s)
    check(rel+" pythonw", "pythonw" in s)
for rel in ["shell/scratch-alllive/run1000hold.bat",
            "shell/scratch-v2/run256hold.bat"]:
    s=(ROOT/rel).read_text(encoding="utf-8")
    check(rel+" hidden+pythonw, no loop",
          "IPIN_HIDDEN" in s and "pythonw" in s and "goto loop" not in s)
s=(ROOT/"shell/deploy/ipin_deploy.py").read_text(encoding="utf-8")
check("deploy respawn cap+fuse", "RESPAWN_MAX = 5" in s and "FUSED" in s)
s=(ROOT/"shell/scratch-alllive/hold1000.py").read_text(encoding="utf-8")
check("hold1000 cap+fuse", "RESPAWN_MAX = 5" in s and "FUSED" in s)
s=(ROOT/"shell/tool/ipin_tool.py").read_text(encoding="utf-8")
check("tool self_cmd not argv0",
      "os.path.abspath(sys.argv[0])" not in s.split("def self_cmd")[1].split("def ")[0])

# import deploy isolated
spec=importlib.util.spec_from_file_location(
    "ipin_deploy", ROOT/"shell/deploy/ipin_deploy.py")
D=importlib.util.module_from_spec(spec); spec.loader.exec_module(D)
check("spawn_kw posix session", D._spawn_kw()=={"start_new_session":True})

tmp=tempfile.mkdtemp(prefix="ipin-guard-test-")
root=os.path.join(tmp,"root")
try:
    out=D.guard_start(root); print("guard_start",out,flush=True)
    check("guard A/B alive", out["running"] is True)
    out2=D.guard_start(root)
    check("guard single instance same pids",
          out2["guard_pids"]==out["guard_pids"], str(out2))
    gd=os.path.join(root,"guard")
    # kill B repeatedly: expect 5 respawns w/ backoff, then fuse
    respawns=0
    for i in range(6):
        pid=int(open(os.path.join(gd,"B.pid")).read())
        os.kill(pid, signal.SIGKILL)
        deadline=time.time()+40; newpid=None
        while time.time()<deadline:
            time.sleep(0.5)
            try: cur=int(open(os.path.join(gd,"B.pid")).read())
            except Exception: cur=pid
            if cur!=pid and D.pid_alive(cur): newpid=cur; break
            if os.path.exists(os.path.join(gd,"fused-B")): break
        print(f"kill #{i+1} old={pid} new={newpid} "
              f"fused={os.path.exists(os.path.join(gd,'fused-B'))}",flush=True)
        if newpid: respawns+=1
        else: break
    check("exactly 5 respawns then fuse", respawns==5, f"respawns={respawns}")
    check("fused-B marker", os.path.exists(os.path.join(gd,"fused-B")))
    # B stays dead (no explosion) for 6 more seconds
    time.sleep(6)
    bpid=int(open(os.path.join(gd,"B.pid")).read())
    check("B stays dead after fuse", not D.pid_alive(bpid))
    stop=D.guard_stop(root); print("guard_stop",stop,flush=True)
    check("guard all dead after stop", stop["all_dead"] is True)
finally:
    try: D.guard_stop(root)
    except Exception: pass

# silent single instance (deploy)
home=os.path.join(tmp,"silent-home")
try:
    a=D.silent_start(home,0.5); b=D.silent_start(home,0.5)
    print("silent",a,b,flush=True)
    check("silent single instance",
          a["silent_pid"]==b["silent_pid"] and b.get("already_running"))
    st=D.silent_stop(home); print("silent_stop",st.get("stop_result"),flush=True)
    check("silent stopped", not D.pid_alive(a["silent_pid"]))
finally:
    try: D.silent_stop(home)
    except Exception: pass

# tool self_cmd reentry: argv0 is a fake journey script
sys.argv[0]="/tmp/fake-journey-test.py"
sys.path.insert(0,str(ROOT/"shell/deploy")); sys.path.insert(0,str(ROOT/"shell/tool"))
spec=importlib.util.spec_from_file_location(
    "ipin_tool", ROOT/"shell/tool/ipin_tool.py")
T=importlib.util.module_from_spec(spec); spec.loader.exec_module(T)
cmd=T.self_cmd("--root","/tmp/x","_guard-worker","--name","A")
print("self_cmd",cmd,flush=True)
check("self_cmd reenters tool not caller",
      cmd[1].endswith("ipin_tool.py") and "fake-journey" not in " ".join(cmd))
check("tool spawn_kw has CREATE_NO_WINDOW on nt branch (static)",
      "0x08000000" in (ROOT/"shell/tool/ipin_tool.py").read_text(encoding="utf-8"))

print("RESULT", "FAIL "+",".join(fails) if fails else "ALL OK")
sys.exit(1 if fails else 0)
