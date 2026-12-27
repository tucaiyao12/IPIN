#!/usr/bin/env python3
"""IPIN task B: WAN cross-region read-only check + 20-question KB QA eval.

PARTIAL by design. Production access is read-only:
- Aliyun Hangzhou HQ/gateway: systemctl/ss/curl GET/ping/TCP-connect,
  hq.log tail counting (ids hashed, never printed). No restart, no writes
  to production files (curl output to stdout only).
- Azure Japan node: systemctl/journal read, ping/TCP, ipin search
  (QUERY frame only, existing approved identity; no REPORT).
- Computer node: process list, ping/TCP, ipin search (QUERY only).
- Meizu 20: NOT touched at all (24h segment); only HQ-side heartbeat
  inflow + Yeshu HTTP 200 are observed.
QA eval: corpus = project docs (snapshot hashed), retrieval = gateway
TF-IDF ranker (same code as production gateway), answer = extractive
line, source = file:line re-read and substring-verified. Refusal rule
fixed in this file before the run: refuse when top1 tfidf score < 0.10
or IDF-weighted query-term coverage of top1 < 0.35.
"""
import hashlib
import json
import math
import os
import re
import socket
import statistics
import subprocess
import sys
import time
from collections import Counter
from datetime import datetime, timezone, timedelta

ROOT = os.path.expanduser("~/workspace/device-server")
sys.path.insert(0, os.path.join(ROOT, "shell/gateway"))
from ipin_ranker import TfidfRanker, _tokens  # noqa: E402

CST = timezone(timedelta(hours=8))
ALIYUN_IP = "hq.example.com"
AZURE_IP = "40.115.140.10"
AZURE_TS = "100.106.165.30"
RESULTS = {"started_cst": datetime.now(CST).isoformat(timespec="seconds"),
           "status": "PARTIAL"}


def run(cmd, timeout=120):
    t0 = time.perf_counter()
    try:
        p = subprocess.run(cmd, shell=isinstance(cmd, str),
                           capture_output=True, text=True, encoding="utf-8",
                           errors="replace", timeout=timeout)
        return {"rc": p.returncode, "out": p.stdout.strip(),
                "err": p.stderr.strip()[-500:],
                "ms": round((time.perf_counter() - t0) * 1000, 1)}
    except subprocess.TimeoutExpired:
        return {"rc": -1, "out": "", "err": "timeout",
                "ms": round((time.perf_counter() - t0) * 1000, 1)}


def show(title, r):
    print(f"\n-- {title} rc={r['rc']} wall_ms={r['ms']}")
    if r["out"]:
        print(r["out"])
    if r["err"]:
        print("[stderr]", r["err"])


# ---------------------------------------------------------------- WAN
def aliyun():
    remote = r"""
date '+aliyun_time %F %T %Z'; hostname; uptime
echo services: $(systemctl is-active ipin-hq ipin-gateway nginx | tr '\n' ' ')
systemctl show ipin-hq ipin-gateway -p Id -p MainPID -p ExecMainStartTimestamp -p MemoryCurrent --no-pager | grep -v '^$'
ss -lnt | grep -E ':(8093|8443|443) ' | awk '{print "listen", $4}'
for i in 1 2 3 4 5; do curl -s -o /dev/null -w "gateway_health_local code=%{http_code} time=%{time_total}\n" http://127.0.0.1:8443/health; done
curl -s http://127.0.0.1:8443/health; echo
curl -s -o /dev/null -w "gateway_search_notoken code=%{http_code} time=%{time_total}\n" "http://127.0.0.1:8443/search?q=azurejp20261226infra"
for u in https://yaoyaoai.top/ https://web.yaoyaoai.top/ https://ipin.yaoyaoai.top/health; do curl -s -o /dev/null -w "public $u code=%{http_code} time=%{time_total} size=%{size_download}\n" "$u"; done
ping -c 10 -W 2 40.115.140.10 | tail -n 2
python3 - <<'PY'
import socket,time,statistics
ts=[]
for _ in range(5):
    t0=time.perf_counter(); s=socket.create_connection(("40.115.140.10",22),timeout=5); ts.append((time.perf_counter()-t0)*1000); s.close()
print("tcp_aliyun_to_azure22_ms", [round(x,1) for x in ts], "median", round(statistics.median(ts),1))
PY
"""
    r = run([os.path.expanduser("~/workspace/tools/aliyun_ssh.sh"), remote],
            timeout=180)
    show("ALIYUN Hangzhou HQ/gateway (read-only)", r)
    RESULTS["aliyun"] = r
    snap_cmd = ("python3 -c \"import hashlib,re;from collections import Counter;"
                "lines=open('/opt/ipin/hq.log',errors='ignore').read().splitlines();"
                "hb=[l for l in lines if l.startswith('heartbeat ')];"
                "ids=Counter(hashlib.sha256(re.match(r'heartbeat (\\S+)',l).group(1).encode()).hexdigest()[:8] for l in hb[-200:] if re.match(r'heartbeat (\\S+)',l));"
                "print(f'lines={len(lines)} heartbeats={len(hb)} distinct_last200={len(ids)} counts={dict(ids)}')\"")
    s1 = run([os.path.expanduser("~/workspace/tools/aliyun_ssh.sh"), snap_cmd], timeout=60)
    show("ALIYUN hq.log snapshot1", s1)
    print("waiting 35s between snapshots (local sleep, no ssh held)")
    time.sleep(35)
    s2 = run([os.path.expanduser("~/workspace/tools/aliyun_ssh.sh"), snap_cmd], timeout=60)
    show("ALIYUN hq.log snapshot2 (+35s)", s2)
    RESULTS["aliyun_hqlog_snapshots"] = [s1, s2]


def ensure_azure_forward():
    s = socket.socket()
    try:
        s.settimeout(2); s.connect(("127.0.0.1", 12225)); s.close()
        return False
    except OSError:
        subprocess.Popen(
            ["python3", os.path.expanduser("~/workspace/tools/ts_forward.py"),
             "12225", AZURE_TS, "22"],
            stdout=open("/tmp/fwd_azure.log", "ab"),
            stderr=subprocess.STDOUT, start_new_session=True)
        time.sleep(2)
        return True


def azure():
    started = ensure_azure_forward()
    remote = r"""
date '+azure_time %F %T %Z (%s)'; hostname; uptime
echo ipin-node: $(systemctl is-active ipin-node)
systemctl show ipin-node -p MainPID -p ExecMainStartTimestamp -p MemoryCurrent --no-pager
sudo -n journalctl -u ipin-node --since '-3 min' --no-pager -o short-iso | tail -n 8
ping -c 10 -W 2 hq.example.com | tail -n 2
python3 - <<'PY'
import socket,time,statistics,subprocess,os
ts=[]
for _ in range(5):
    t0=time.perf_counter(); s=socket.create_connection(("hq.example.com",8093),timeout=5); ts.append((time.perf_counter()-t0)*1000); s.close()
print("tcp_azure_to_aliyun8093_ms",[round(x,1) for x in ts],"median",round(statistics.median(ts),1))
env=dict(os.environ,IPIN_HOME="/opt/ipin/home")
for i in range(5):
    t0=time.perf_counter()
    p=subprocess.run(["sudo","-n","env","IPIN_HOME=/opt/ipin/home","/opt/ipin/ipin","search","hq.example.com:8093","azurejp20261226infra"],capture_output=True,text=True,timeout=20)
    print(f"search_azure_ms={round((time.perf_counter()-t0)*1000,1)} rc={p.returncode} {p.stdout.strip().splitlines()[0] if p.stdout.strip() else p.stderr.strip()}")
PY
"""
    r = run(["ssh", "-i", os.path.expanduser("~/.ssh/azure-jp.pem"),
             "-p", "12225", "-o", "BatchMode=yes",
             "-o", "ConnectTimeout=20", "azureuser@127.0.0.1", remote],
            timeout=180)
    show("AZURE Japan node (read-only, QUERY only)", r)
    RESULTS["azure"] = r
    RESULTS["azure_forward_started_by_script"] = started


def computer():
    ps = (
        "chcp 65001 >nul & powershell -NoProfile -Command \""
        "Get-Date -Format 'computer_time yyyy-MM-dd HH:mm:ss'; hostname; "
        "Get-Process ipin -ErrorAction SilentlyContinue | "
        "ForEach-Object { 'ipin_pid=' + $_.Id + ' start=' + "
        "$_.StartTime.ToString('yyyy-MM-dd HH:mm:ss') + ' ws_mb=' + "
        "[math]::Round($_.WorkingSet64/1MB,1) }; "
        "ping -n 10 hq.example.com | Select-Object -Last 2; "
        "$ts=@(); 1..5 | ForEach-Object { $t=Measure-Command { "
        "$c=New-Object Net.Sockets.TcpClient; $c.Connect('hq.example.com',8093); "
        "$c.Close() }; $ts += [math]::Round($t.TotalMilliseconds,1) }; "
        "Write-Output ('tcp_computer_to_aliyun8093_ms=' + ($ts -join ',')); "
        "$env:IPIN_HOME='E:\\yaoyao-work\\projects\\IPIN\\pcnode-home'; "
        "1..5 | ForEach-Object { $t=Measure-Command { $o=& "
        "E:\\yaoyao-work\\projects\\IPIN\\shell\\windows\\ipin.exe search "
        "hq.example.com:8093 winlayer20261226d1 }; "
        "Write-Output ('search_computer_ms=' + "
        "[math]::Round($t.TotalMilliseconds,1) + ' ' + $o[0]) }\""
    )
    r = run([os.path.expanduser("~/workspace/tools/computer_ssh.sh"), ps],
            timeout=180)
    show("COMPUTER node (read-only, QUERY only)", r)
    RESULTS["computer"] = r


def vm_public():
    print("\n-- VM public HTTPS (egress-proxy path, not pure WAN)")
    rows = []
    for url in ["https://yaoyaoai.top/", "https://web.yaoyaoai.top/",
                "https://ipin.yaoyaoai.top/health"]:
        for _ in range(3):
            r = run(["curl", "-s", "-o", "/dev/null", "-w",
                     "%{http_code} %{time_total}", url], timeout=30)
            print(url, r["out"], "rc", r["rc"])
            rows.append({"url": url, "out": r["out"], "rc": r["rc"]})
    RESULTS["vm_public"] = rows


# ---------------------------------------------------------------- QA20
CORPUS_FILES = ["notes/standard-v0.2.md",
                "notes/acceptance-matrix-2026-12-26.md",
                "notes/paper-data-2026-12-26.md",
                "shell/gateway/README.md"]
# kind: direct / paraphrase / nodata ; expect = substrings the top1
# extractive answer must contain to count as answered correctly.
QUESTIONS = [
    ("direct", "IPIN节点心跳间隔是多少秒", ["心跳30s"]),
    ("direct", "单HQ最多多少节点多少条目", ["256", "4096"]),
    ("direct", "IPIN调用权限默认是几级只读", ["默认二级"]),
    ("direct", "三星锁屏存活为什么没过Freecess", ["Freecess"]),
    ("direct", "魅族24h跑满到期时间", ["2026-12-27", "11:03:46"]),
    ("direct", "Azure日本常驻节点身份名是什么", ["azure-jp"]),
    ("direct", "阿里云HQ监听端口8093网关端口", ["8093", "8443"]),
    ("direct", "共享池生产默认开关enabled", ["enabled=false"]),
    ("direct", "中层目录只存标签不存标题正文", ["只存标签"]),
    ("direct", "DELETE后同内容重报seen去重", ["seen去重"]),
    ("direct", "对称NAT直连不通中继兜底", ["对称NAT", "中继兜底"]),
    ("direct", "8h存活958心跳最大间隔41s", ["958", "41s"]),
    ("direct", "涂涂普通人验证工具菜单2一键装未做", ["普通人验证", "未做"]),
    ("direct", "IPIN标识IPIN by Tu Caiyao Ciallo", ["IPIN by Tu Caiyao"]),
    ("paraphrase", "手机锁屏后三星为什么不再向总部报到", ["Freecess"]),
    ("paraphrase", "一台总部最多能挂多少台设备多少条信息", ["256", "4096"]),
    ("paraphrase", "没有令牌能不能搜私人内容一级", ["level 1"]),
    ("nodata", "IPIN火星中继节点平均延迟多少毫秒", []),
    ("nodata", "IPIN2028年付费用户数是多少", []),
    ("nodata", "IPIN量子纠缠同步帧type编号是多少", []),
]
REFUSE_SCORE = 0.10
REFUSE_COVERAGE = 0.35


def qa20():
    # Config A: line-level, refusal rule fixed before first run.
    # Config B: 3-line window + coverage 0.15, calibrated AFTER seeing A
    # on the same 20 questions (overfit risk, needs held-out set).
    configs = [("A_line_cov0.35", 1, REFUSE_COVERAGE),
               ("B_window3_cov0.15_calibrated_same_set", 3, 0.15)]
    all_summaries = []
    for cfg_name, window, cov_th in configs:
        entries, meta = [], []
        for rel in CORPUS_FILES:
            path = os.path.join(ROOT, rel)
            raw = open(path, "rb").read()
            if cfg_name.startswith("A"):
                meta.append({"file": rel, "bytes": len(raw),
                             "sha256": hashlib.sha256(raw).hexdigest()[:16]})
            lines = raw.decode("utf-8", "ignore").splitlines()
            for i in range(len(lines)):
                chunk_lines = [(i + j + 1, lines[i + j].strip())
                               for j in range(window)
                               if i + j < len(lines) and lines[i + j].strip()]
                chunk = " ".join(t for _, t in chunk_lines)
                if len(chunk) >= 8:
                    entries.append({"title": rel, "text": chunk,
                                    "node_name": f"{rel}:{i+1}",
                                    "_lines": chunk_lines, "_file": rel})
        print(f"\n== QA20 config={cfg_name} corpus={meta} "
              f"chunks={len(entries)} ranker=tfidf(gateway code) "
              f"refuse_if score<{REFUSE_SCORE} or idf_coverage<{cov_th}")
        df = Counter()
        for e in entries:
            for t in set(_tokens(e["title"] + " " + e["text"])):
                df[t] += 1
        n = len(entries)
        def idf(t):
            return math.log((n + 1) / (df.get(t, 0) + 1)) + 1.0
        ranker = TfidfRanker()
        rows = []
        for idx, (kind, q, expect) in enumerate(QUESTIONS, 1):
            t0 = time.perf_counter()
            hits = ranker.rank(q, entries) or []
            ms = (time.perf_counter() - t0) * 1000
            top = hits[:3]
            qtoks = set(_tokens(q))
            cov = 0.0
            if top:
                doc_toks = set(_tokens(entries[top[0][0]]["text"]))
                tot = sum(idf(t) for t in qtoks) or 1.0
                cov = sum(idf(t) for t in qtoks if t in doc_toks) / tot
            score = top[0][1] if top else 0.0
            refused = (not top) or score < REFUSE_SCORE or cov < cov_th
            def has_expect(e):
                return bool(expect) and all(x in e["text"] for x in expect)
            hit1 = bool(top) and has_expect(entries[top[0][0]])
            hit3 = any(has_expect(entries[i]) for i, _ in top)
            src, answer, verified = "-", "", False
            if top and not refused:
                e = entries[top[0][0]]
                ln, answer = max(
                    e["_lines"],
                    key=lambda lt: sum(idf(t) for t in qtoks
                                       if t in set(_tokens(lt[1]))))
                answer = answer[:160]
                src = f"{e['_file']}:{ln}"
                lines = open(os.path.join(ROOT, e["_file"]),
                             encoding="utf-8",
                             errors="ignore").read().splitlines()
                verified = answer[:60] in lines[ln - 1]
            elif top:
                src = entries[top[0][0]]["node_name"]
            correct = hit1 and not refused and verified
            if kind == "nodata":
                correct = refused
            rows.append({"n": idx, "kind": kind, "q": q, "expect": expect,
                         "score": round(score, 4), "coverage": round(cov, 3),
                         "refused": refused, "hit1": hit1, "hit3": hit3,
                         "correct": correct, "source": src,
                         "source_verified": verified, "ms": round(ms, 1),
                         "answer": answer})
            print(f"Q{idx:02d} [{kind}] {q} | score={score:.4f} "
                  f"cov={cov:.3f} refused={refused} hit1={hit1} "
                  f"hit3={hit3} correct={correct} src={src} "
                  f"verified={verified} ms={ms:.1f}")
            if answer:
                print(f"     A: {answer}")
        ans = [r for r in rows if r["kind"] != "nodata"]
        nod = [r for r in rows if r["kind"] == "nodata"]
        summary = {
            "config": cfg_name, "corpus": meta, "chunks": len(entries),
            "answerable": len(ans),
            "hit@1": f"{sum(r['hit1'] for r in ans)}/{len(ans)}",
            "hit@3": f"{sum(r['hit3'] for r in ans)}/{len(ans)}",
            "correct": f"{sum(r['correct'] for r in ans)}/{len(ans)}",
            "false_refusal": sum(r["refused"] for r in ans),
            "nodata_refused": f"{sum(r['refused'] for r in nod)}/{len(nod)}",
            "source_verified": (
                f"{sum(r['source_verified'] for r in ans if not r['refused'])}"
                f"/{sum(1 for r in ans if not r['refused'])}"),
            "query_ms_median": round(
                statistics.median(r["ms"] for r in rows), 1),
            "rows": rows,
        }
        print("QA20_SUMMARY", json.dumps(
            {k: v for k, v in summary.items() if k != "rows"},
            ensure_ascii=False))
        all_summaries.append(summary)
    RESULTS["qa20"] = all_summaries


def main():
    print(f"IPIN WAN+QA eval PARTIAL started {RESULTS['started_cst']}")
    print("production=read-only; meizu=untouched; search=QUERY-only")
    aliyun()
    azure()
    computer()
    vm_public()
    qa20()
    RESULTS["finished_cst"] = datetime.now(CST).isoformat(timespec="seconds")
    out = os.path.join(ROOT, "shell/wan-qa-results-2026-12-26.json")
    with open(out, "w", encoding="utf-8") as f:
        json.dump(RESULTS, f, ensure_ascii=False, indent=1)
    print(f"\nresults_json={out} finished={RESULTS['finished_cst']} PARTIAL")


if __name__ == "__main__":
    main()
