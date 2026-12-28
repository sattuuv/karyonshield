// Express adapter. Usage: app.use(shield({ mode: "monitor" }));
// Note: mount AFTER your body parser (express.json()) if you want body
// inspection; mounted before it, req.body is empty and only URL/headers
// are checked.
import { createShield } from "./index.mjs";

export function shield(config = {}) {
  const engine = createShield(config);
  return function karyonShield(req, res, next) {
    let verdict;
    try {
      verdict = engine.evaluate({
        method: req.method, url: req.originalUrl || req.url,
        headers: req.headers, ip: req.ip, body: req.body,
        bodyBytes: Number(req.headers?.["content-length"]) || undefined,
      });
    } catch { return next(); } // fail-open: Shield must never 500 the app (§16)
    for (const [k, v] of Object.entries(verdict.headers)) res.setHeader(k, v);
    if (verdict.action === "allow") return next();
    return res.status(verdict.status).json({ error: "Blocked by Karyon Shield", rules: verdict.reasons.map((r) => r.rule) });
  };
}
export default shield;
