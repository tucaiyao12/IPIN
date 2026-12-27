#!/usr/bin/env python3
"""HQ server: receive node reports, store, keyword index, query API + web page.
Stdlib only. Run: python3 hq.py [--port 8765] [--data hq_data.json]
"""
import argparse, json, os, re, threading, time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlparse, parse_qs

DATA_FILE = "hq_data.json"
_lock = threading.Lock()
_store = {"nodes": {}, "items": []}  # items: reported files

CATEGORY_RULES = [
    ("code", {".py", ".js", ".ts", ".java", ".kt", ".c", ".cpp", ".go", ".rs", ".html", ".css"}),
    ("doc", {".md", ".txt", ".pdf", ".doc", ".docx"}),
    ("image", {".png", ".jpg", ".jpeg", ".gif", ".webp"}),
    ("data", {".json", ".csv", ".xml", ".yaml", ".yml"}),
    ("media", {".mp3", ".mp4", ".wav", ".mkv"}),
]
# Chinese keywords below are classification data (matched against user
# content), not UI text; the product interface is English-only.
KEYWORD_CATEGORY = [
    ("study", ["学习", "英语", "数学", "考试", "study", "exam"]),
    ("finance", ["钱", "账", "基金", "money", "bank"]),
    ("health", ["健康", "医院", "health"]),
]

def classify(name, text=""):
    ext = os.path.splitext(name)[1].lower()
    for cat, exts in CATEGORY_RULES:
        if ext in exts:
            base = cat
            break
    else:
        base = "other"
    hay = (name + " " + text).lower()
    tags = [c for c, kws in KEYWORD_CATEGORY if any(k in hay for k in kws)]
    return base, tags

def tokenize(text):
    # words + CJK chars/bigrams for keyword search
    text = text.lower()
    toks = set(re.findall(r"[a-z0-9_]+", text))
    cjk = re.findall(r"[一-鿿]", text)
    toks.update(cjk)
    toks.update(a + b for a, b in zip(cjk, cjk[1:]))
    return toks

def ai_retrieve(query, items):
    """Retrieval interface placeholder: keyword scoring now, real AI model later.
    Returns items sorted by relevance score desc."""
    qtoks = tokenize(query)
    scored = []
    for it in items:
        itoks = tokenize(it["name"] + " " + it.get("summary", ""))
        score = len(qtoks & itoks)
        if query.lower() in (it["name"] + it.get("summary", "")).lower():
            score += 5
        if score > 0:
            scored.append((score, it))
    scored.sort(key=lambda x: -x[0])
    return [{"score": s, **it} for s, it in scored]

def save():
    with open(DATA_FILE, "w", encoding="utf-8") as f:
        json.dump(_store, f, ensure_ascii=False, indent=1)

def load():
    global _store
    if os.path.exists(DATA_FILE):
        try:
            with open(DATA_FILE, encoding="utf-8") as f:
                _store = json.load(f)
        except Exception:
            pass

class Handler(BaseHTTPRequestHandler):
    def log_message(self, *a):
        pass

    def _json(self, obj, code=200):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        path = urlparse(self.path).path
        length = int(self.headers.get("Content-Length", 0))
        try:
            payload = json.loads(self.rfile.read(length) or b"{}")
        except Exception:
            return self._json({"ok": False, "error": "bad json"}, 400)
        if path == "/report":
            node_id = payload.get("node_id", "unknown")
            with _lock:
                _store["nodes"][node_id] = {
                    "device": payload.get("device", {}),
                    "last_seen": time.time(),
                }
                # replace this node's items
                _store["items"] = [i for i in _store["items"] if i["node_id"] != node_id]
                for f in payload.get("files", []):
                    cat, tags = classify(f.get("name", ""), f.get("summary", ""))
                    _store["items"].append({
                        "node_id": node_id, "name": f.get("name", ""),
                        "size": f.get("size", 0), "summary": f.get("summary", "")[:500],
                        "category": cat, "tags": tags,
                    })
                save()
            return self._json({"ok": True, "node_id": node_id,
                                "files": len(payload.get("files", []))})
        if path == "/heartbeat":
            node_id = payload.get("node_id", "unknown")
            with _lock:
                node = _store["nodes"].setdefault(node_id, {"device": {}})
                node["last_seen"] = time.time()
                save()
            return self._json({"ok": True, "node_id": node_id})
        return self._json({"ok": False, "error": "not found"}, 404)

    def do_GET(self):
        u = urlparse(self.path)
        q = parse_qs(u.query)
        if u.path == "/api/search":
            query = q.get("q", [""])[0]
            with _lock:
                items = list(_store["items"])
            return self._json({"ok": True, "query": query,
                                "results": ai_retrieve(query, items)})
        if u.path == "/api/nodes":
            with _lock:
                nodes = {k: {**v, "online": time.time() - v.get("last_seen", 0) < 120}
                         for k, v in _store["nodes"].items()}
            return self._json({"ok": True, "nodes": nodes,
                                "total_items": len(_store["items"])})
        if u.path == "/":
            with _lock:
                n_nodes, n_items = len(_store["nodes"]), len(_store["items"])
            html = f"""<!doctype html><meta charset=utf-8>
<title>Device Server HQ</title>
<h1>Device Server - Headquarters</h1>
<p>{n_nodes} nodes - {n_items} files under unified management</p>
<input id=q placeholder="Search all devices..." size=40>
<button onclick="go()">Search</button><pre id=out></pre>
<script>
async function go(){{
  const r = await fetch('/api/search?q='+encodeURIComponent(q.value));
  out.textContent = JSON.stringify(await r.json(), null, 1);
}}
</script>"""
            body = html.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)
            return
        return self._json({"ok": False, "error": "not found"}, 404)

if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=8765)
    ap.add_argument("--data", default="hq_data.json")
    args = ap.parse_args()
    DATA_FILE = args.data
    load()
    print(f"HQ listening on http://127.0.0.1:{args.port} data={DATA_FILE}", flush=True)
    ThreadingHTTPServer(("127.0.0.1", args.port), Handler).serve_forever()
