// Cloudflare Worker proxy (blueprint Phase 2, early): put Shield in front of
// ANY stack — PHP, Python, WordPress — with zero code change in the app.
//   export default shieldWorker({ mode: "block" }, "https://origin.example.com");
import { createShield } from "./index.mjs";

export function shieldWorker(config = {}, origin) {
  const engine = createShield(config);
  return {
    async fetch(req) {
      let body = null;
      if (!["GET", "HEAD"].includes(req.method)) { try { body = await req.clone().text(); } catch {} }
      const verdict = engine.evaluate({
        method: req.method, url: req.url,
        headers: Object.fromEntries(req.headers.entries()),
        ip: req.headers.get("cf-connecting-ip") || undefined, body,
      });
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
