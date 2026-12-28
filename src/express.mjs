// Express adapter. Usage: app.use(shield({ mode: "monitor" }));
import { createShield } from "./index.mjs";

export function shield(config = {}) {
  const engine = createShield(config);
  return function karyonShield(req, res, next) {
    const verdict = engine.evaluate({
      method: req.method, url: req.originalUrl || req.url,
      headers: req.headers, ip: req.ip, body: req.body,
    });
    for (const [k, v] of Object.entries(verdict.headers)) res.setHeader(k, v);
    if (verdict.action === "allow") return next();
    return res.status(verdict.status).json({ error: "Blocked by Karyon Shield", rules: verdict.reasons.map((r) => r.rule) });
  };
}
export default shield;
