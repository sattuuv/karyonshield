// Next.js adapter. Usage (middleware.ts):
//   import { shield } from "@karyon/shield/next";
//   export default shield({ mode: "monitor" });
//   export const config = { matcher: ["/((?!_next/static|favicon.ico).*)"] };
import { createShield } from "./index.mjs";

export function shield(config = {}) {
  const engine = createShield(config);
  return async function middleware(req) {
    let body = null;
    if (!["GET", "HEAD"].includes(req.method)) {
      try { body = await req.clone().text(); } catch {}
    }
    const verdict = engine.evaluate({
      method: req.method, url: req.url,
      headers: Object.fromEntries(req.headers.entries()),
      ip: req.headers.get("x-forwarded-for")?.split(",")[0]?.trim(),
      body,
    });
    if (verdict.action === "allow") {
      try {
        const { NextResponse } = await import("next/server");
        const res = NextResponse.next();
        for (const [k, v] of Object.entries(verdict.headers)) res.headers.set(k, v);
        return res;
      } catch { return undefined; } // outside Next: allow
    }
    return new Response(JSON.stringify({ error: "Blocked by Karyon Shield", rules: verdict.reasons.map((r) => r.rule) }),
      { status: verdict.status, headers: { "content-type": "application/json", ...verdict.headers } });
  };
}
export default shield;
