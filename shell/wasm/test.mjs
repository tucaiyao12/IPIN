// Node verification of ipin.wasm (same ABI as index.html).
// Run: node test.mjs   (exit 0 = all checks ok; still PARTIAL overall)
import { readFileSync } from "node:fs";
import { fileURLToPath } from "node:url";
import { dirname, join } from "node:path";

const dir = dirname(fileURLToPath(import.meta.url));
const bytes = readFileSync(join(dir, "ipin.wasm"));
const { instance } = await WebAssembly.instantiate(bytes, {});
const W = instance.exports;
const enc = new TextEncoder(), dec = new TextDecoder();
const mem = () => new Uint8Array(W.memory.buffer);
const writeIn = (b, off = 0) => mem().set(b, W.in_ptr() + off);
const readOut = n => mem().slice(W.out_ptr(), W.out_ptr() + n);
const outText = n => (n < 0 ? null : dec.decode(readOut(n)));

let fail = 0;
const check = (name, cond, extra = "") => {
  console.log(`${cond ? "ok" : "FAIL"} ${name}${extra ? " — " + extra : ""}`);
  if (!cond) fail++;
};

// 1. identity: deterministic from seed, ipin1 prefix, 57 chars
const seed = new Uint8Array(32).map((_, i) => i + 1);
writeIn(seed);
const id1 = outText(W.identity_new());
writeIn(seed);
const id2 = outText(W.identity_new());
check("identity ipin1/57", /^ipin1[0-9a-z]{52}$/.test(id1), id1);
check("identity deterministic", id1 === id2);

// 2. frame pack/unpack roundtrip + tamper rejected
const payload = enc.encode("hello from the sandbox");
writeIn(payload);
const flen = W.pack_frame(2, payload.length);
check("pack frame", flen === 67 + payload.length + 64, `${flen} bytes`);
const frame = readOut(flen);
writeIn(frame);
const v = outText(W.unpack_frame(flen));
check("unpack verifies", v !== null && v.includes("type=2") &&
  v.includes("sender=" + id1) && v.endsWith("hello from the sandbox"), v);
const bad = frame.slice(); bad[bad.length - 1] ^= 1;
writeIn(bad);
check("tampered frame rejected", W.unpack_frame(bad.length) === -1);
const bad2 = frame.slice(); bad2[70] ^= 1; // payload byte
writeIn(bad2);
check("tampered payload rejected", W.unpack_frame(bad2.length) === -1);

// 3. classify
const t = enc.encode("english-plan.txt"),
      x = enc.encode("English study plan and exam notes");
writeIn(t); writeIn(x, t.length);
const cls = outText(W.classify(t.length, x.length));
check("classify study", cls !== null && cls.startsWith("class=study"), cls);

// 4. simulated HQ: register/report/heartbeat/search/dedup/stats
console.log(outText(W.sim_reset()));
const name = enc.encode("sandbox-node");
writeIn(name);
const reg = outText(W.sim_register(name.length));
check("sim register", reg === "ok registered nodes=1 entries=0", reg);
const report = (title, text) => {
  const tb = enc.encode(title), xb = enc.encode(text);
  writeIn(tb); writeIn(xb, tb.length);
  return outText(W.sim_report(tb.length, xb.length));
};
const r1 = report("english-plan.txt", "English study plan and exam notes");
check("sim report", r1 === "ok reported entries=1 class=study dedup=0", r1);
const r2 = report("english-plan.txt", "English study plan and exam notes");
check("sim report dedup", r2 === "ok reported entries=1 class=study dedup=1", r2);
report("money.txt", "salary, bank fund and money notes");
const hb = outText(W.sim_heartbeat());
check("sim heartbeat", hb === "ok alive nodes=1", hb);
const q = enc.encode("English");
writeIn(q);
const s = outText(W.sim_search(q.length));
check("sim search hit", s !== null && s.startsWith("hits=1 nodes=1 entries=2") &&
  s.includes("[sandbox-node] english-plan.txt"), s);
const stats = outText(W.sim_stats());
check("sim stats", stats !== null && stats.includes("study=1") &&
  stats.includes("money=1"), stats);

console.log(fail ? `RESULT ${fail} FAIL` : "RESULT all checks ok (PARTIAL: browser UI not verified here)");
process.exit(fail ? 1 : 0);
