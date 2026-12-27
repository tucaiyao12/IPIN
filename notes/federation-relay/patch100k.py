import sys
p = sys.argv[1]
s = open(p, encoding='utf-8').read()
s = s.replace('HERE = os.path.dirname(os.path.abspath(__file__))',
 'HERE = os.environ.get("IPIN_SHELL") or os.path.dirname(os.path.abspath(__file__))')
s = s.replace('for _d in ("midlayer", "gateway", "highlayer"):',
 'for _d in ("midlayer", "gateway", "highlayer", "relay"):')
s = s.replace('from ipin_federation import FedClient',
 'from ipin_federation import FedClient\nimport ipin_relay as R\nfrom runner_shard import shard_id, unique_topic')
s = s.replace('''    high, high_seed = ident_file("i128-high")
    ai, owner, stranger = ident("i128-ai"), ident("i128-owner"), \\
        ident("i128-stranger")''',
'''    high_seed = os.environ["HIGH_SEED"]
    high = Identity(high_seed)
    ai = Identity(os.environ["AI_SEED"])
    owner = Identity(os.environ["OWNER_SEED"])
    stranger = ident("i100k-stranger")
    secret = open(os.environ["SHARD_SECRET_FILE"]).read().strip()
    token = open(os.environ["RELAY_TOKEN_FILE"]).read().strip()
    gh_n = int(os.environ.get("GH_SHARDS", "320"))
    gh_off = int(os.environ.get("GH_OFFSET", "1000"))''')
a = s.index('    hp = free_port()')
b = s.index('    time.sleep(20)')
new = '''    pre = {}
    for i in range(gh_n):
        gs = gh_off + i
        proxy = R.Proxy(18100 + i, "hq.example.com", 8092,
                        "shard%d" % gs, token)
        threading.Thread(target=proxy.serve_forever,
                         daemon=True).start()
        pre[shard_id(secret, gs)] = ["shard%d" % gs, "127.0.0.1",
                                     proxy.port]
    for sh in shards:
        pre[sh["ident"].id] = [sh["name"], "127.0.0.1", sh["port"]]
    hp = 18097
    proc = subprocess.Popen(
        [sys.executable, "-S", "-B", FED, "serve", "--port", str(hp),
         "--seed", high_seed, "--levels", json.dumps({ai.id: 2}),
         "--owners", owner.id, "--join-owners", owner.id,
         "--preapproved-shards", json.dumps(pre),
         "--state", os.path.join(tmp, "fed.json"),
         "--shard-timeout-s", "30", "--shard-fetch-timeout-s", "30",
         "--bloom-refresh-s", "30"],
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
    with procs_lock:
        procs.append(proc)
    log("high", proc.stdout.readline().strip())
    ai_c = FedClient("127.0.0.1", hp, ai)
    owner_c = FedClient("127.0.0.1", hp, owner)
    str_c = FedClient("127.0.0.1", hp, stranger)
    log("READY computer128+proxies%d trigger GitHub now" % gh_n)
    wait_deadline = time.time() + float(os.environ.get("GH_WAIT_S", "1500"))
    gh_ready = False
    while time.time() < wait_deadline:
        try:
            uq = ai_c.query(unique_topic(gh_off), limit=10)
            log("gh poll unique count=%s queried=%s failed=%d" % (
                uq.get("count"), uq.get("shards_queried"),
                len(uq.get("shards_failed") or [])))
            if uq.get("count", 0) >= 512:
                gh_ready = True
                break
        except Exception as e:
            log("gh poll err", repr(e)[:120])
        time.sleep(20)
    check("github shards online", gh_ready, unique_topic(gh_off))
    time.sleep(35)
'''
s = s[:a] + new + s[b + len('    time.sleep(20)  # bloom/route settle, same as 64-shard VM run\n'):]
s = s.replace('q.get("shards_queried") == NS\n          and q.get("count") == NS * NODES',
 'q.get("shards_queried") == NS + gh_n\n          and q.get("count") == NS * NODES + gh_n * NODES * 2')
a = s.index('    ums, cov, eids = [], 0, {}')
b = s.index('    fms, fetched = [], 0')
new2 = '''    ums, cov, eids = [], 0, {}
    for s_ in range(NS):
        t = time.perf_counter()
        uq = ai_c.query(topic_word(s_), limit=NODES + 44)
        ums.append((time.perf_counter() - t) * 1000)
        if len(uq["hits"]) == NODES and \\
                {h["shard"] for h in uq["hits"]} == {"shard%d" % s_}:
            cov += 1
            live = [h for h in uq["hits"] if h["eid"] in live_files[s_][1]]
            if live:
                eids[s_] = live[0]["eid"]
    gh_cov = 0
    gh_eids = []
    for gs in (gh_off, gh_off + gh_n // 2, gh_off + gh_n - 1):
        t = time.perf_counter()
        uq = ai_c.query(unique_topic(gs), limit=600)
        ums.append((time.perf_counter() - t) * 1000)
        log("gh unique shard%d count=%s hits=%d shards=%s" % (
            gs, uq.get("count"), len(uq.get("hits") or []),
            {h["shard"] for h in uq.get("hits") or []}))
        if uq.get("count") == 512 and uq.get("hits"):
            gh_cov += 1
            gh_eids.append(uq["hits"][0]["eid"])
    check("unique topic coverage computer+gh sample",
          cov == NS and gh_cov == 3, "%d/%d gh %d/3" % (cov, NS, gh_cov))
    log("unique query ms p50", pct(ums, 50), "p95", pct(ums, 95),
        "n=", len(ums))

'''
s = s[:a] + new2 + s[b:]
s = s.replace('''    check("AI fetch original via high",
          fetched == len(eids) and len(eids) == NS,
          "%d/%d" % (fetched, len(eids)))''',
'''    gh_fetched = 0
    for eid in gh_eids:
        t = time.perf_counter()
        f = ai_c.fetch(eid)
        fms.append((time.perf_counter() - t) * 1000)
        log("gh fetch ok=%s via=%s text=%s" % (
            f.get("ok"), f.get("via"), str(f.get("text"))[:80]))
        gh_fetched += bool(f.get("ok") and f.get("text"))
    check("AI fetch original via high",
          fetched == len(eids) and len(eids) == NS and gh_fetched == 3,
          "%d/%d gh %d/3" % (fetched, len(eids), gh_fetched))''')
s = s.replace('q.get("count") == (NS - kill_n) * NODES',
 'q.get("count") == (NS - kill_n) * NODES + gh_n * NODES * 2')
s = s.replace('''    log("cap ms", [round(x, 1) for x in cap_ms])''',
'''    gh_node = Identity.from_seed(hashlib.sha256(
        (secret + ":n%d-0" % gh_off).encode()).digest()).id
    t = time.perf_counter()
    r = ai_c.cap_call("i100k-gh1", gh_node, "status")
    cap_ms.append((time.perf_counter() - t) * 1000)
    check("GH L2 cap status via relay federation",
          bool(r.get("ok")), str(r.get("result"))[:120])
    t = time.perf_counter()
    r = ai_c.cap_call("i100k-gh2", gh_node, "light.sim",
                      confirm=1, args="on")
    cap_ms.append((time.perf_counter() - t) * 1000)
    check("GH L2 cap light denied", not r.get("ok"),
          str(r.get("result"))[:120])
    t = time.perf_counter()
    r = owner_c.cap_call("i100k-gh3", gh_node, "light.sim",
                         confirm=1, args="on")
    cap_ms.append((time.perf_counter() - t) * 1000)
    check("GH owner+confirm cap light on (simulated)",
          bool(r.get("ok")), str(r.get("result"))[:120])
    log("cap ms", [round(x, 1) for x in cap_ms])''')
open(p, 'w', encoding='utf-8').write(s)
print('patched', len(s))
