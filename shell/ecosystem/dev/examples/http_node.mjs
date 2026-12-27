#!/usr/bin/env node
// IPIN HTTP API example (Node 18+, built-in fetch, no dependencies).
//   IPIN_BASE=http://127.0.0.1:18443 IPIN_TOKEN=<level2> node http_node.mjs keyword
const base = process.env.IPIN_BASE || "http://127.0.0.1:18443";
const token = process.env.IPIN_TOKEN || "";
const q = process.argv[2] || "sample";

async function call(path) {
  const r = await fetch(base + path, {
    headers: token ? { Authorization: `Bearer ${token}` } : {},
  });
  if (!r.ok) throw new Error(`${path} -> HTTP ${r.status}`);
  return r.json();
}

console.log("health:", await call("/health"));
try {
  console.log("search:", await call(`/search?q=${encodeURIComponent(q)}`));
} catch (e) {
  console.log("search: refused (" + e.message + "; set IPIN_TOKEN to a level-2 reader token)");
}
console.log("public (no token):",
  await call(`/public/search?q=${encodeURIComponent(q)}`));
