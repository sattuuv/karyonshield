import { createShield } from "../src/index.mjs";
const s = createShield({ mode: "block", rate: { normal: 1e9, strict: 1e9, api: 1e9, windowMs: 60000 } });
const req = { method: "GET", url: "/api/products?page=2", ip: "203.0.113.1", headers: { "user-agent": "Mozilla/5.0 Chrome/140" } };
for (let i = 0; i < 1000; i++) s.evaluate(req); // warmup
const times = [];
for (let i = 0; i < 20000; i++) { const t = performance.now(); s.evaluate(req); times.push(performance.now() - t); }
times.sort((a, b) => a - b);
const pct = (p) => times[Math.floor(times.length * p)].toFixed(3);
console.log(`Karyon Shield evaluate(): p50 ${pct(0.5)} ms · p95 ${pct(0.95)} ms · p99 ${pct(0.99)} ms (20k requests, local)`);
