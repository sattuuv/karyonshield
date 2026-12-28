// Cloudflare Worker proxy (blueprint Phase 2, early): put Shield in front of
// ANY stack — PHP, Python, WordPress — with zero code change in the app.
//   export default shieldWorker({ mode: "block" }, "https://origin.example.com");
import { createShield } from "./index.mjs";

// Read at most cap+1 bytes for inspection: a giant upload must never be
// fully buffered in the Worker (blueprint §16). Oversize is reported via
// bodyBytes so KS-12 still fires without holding the whole body in memory.
async function readBodyCapped(req, cap) {
  const declared = Number(req.headers.get("content-length")) || 0;
  if (declared > cap) return { body: "", bodyBytes: declared };
  try {
    const reader = req.clone().body?.getReader();
    if (!reader) { const t = await req.clone().text(); return { body: t.slice(0, cap + 1), bodyBytes: t.length }; }
    const chunks = []; let total = 0;
    for (;;) {
      const { done, value } = await reader.read();
      if (done) break;
      total += value.length;
      if (total > cap) { reader.cancel().catch(() => {}); /* never await: tee cancel can hang */ return { body: "", bodyBytes: total }; }
      chunks.push(value);
    }
    const buf = new Uint8Array(total); let off = 0;
    for (const c of chunks) { buf.set(c, off); off += c.length; }
    return { body: new TextDecoder().decode(buf), bodyBytes: total };
  } catch { return { body: null, bodyBytes: declared || undefined }; }
}

export function shieldWorker(config = {}, origin) {
  const engine = createShield(config);
  return {
    async fetch(req) {
      let verdict = { action: "allow", headers: {} };
      try {
        const { body, bodyBytes } = ["GET", "HEAD"].includes(req.method)
          ? { body: null, bodyBytes: undefined }
          : await readBodyCapped(req, engine.config.maxBodyBytes);
        verdict = engine.evaluate({
          method: req.method, url: req.url,
          headers: Object.fromEntries(req.headers.entries()),
          ip: req.headers.get("cf-connecting-ip") || undefined, body, bodyBytes,
        });
      } catch { /* fail-open (§16): fall through to origin */ }
      if (verdict.action !== "allow")
        return new Response(JSON.stringify({ error: "Blocked by Karyon Shield", rules: verdict.reasons.map((r) => r.rule) }),
          { status: verdict.status, headers: { "content-type": "application/json", ...verdict.headers } });
      const target = origin ? new URL(new URL(req.url).pathname + new URL(req.url).search, origin) : req.url;
      const res = await fetch(target, req);
      const out = new Response(res.body, res);
      for (const [k, v] of Object.entries(verdict.headers)) out.headers.set(k, v);
      return out;
    },
  };
}
export default shieldWorker;
