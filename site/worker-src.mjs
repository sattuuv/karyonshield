// Demo site worker. Bundled by scripts/build-site.mjs with the real Shield
// engine + scanner inlined, so the simulator runs production code.
const shield = createShield({ mode: "block" });

function json(data, status = 200) {
  return new Response(JSON.stringify(data), { status, headers: { "content-type": "application/json", ...SECURITY_HEADERS } });
}

async function simulate(path) {
  if (path.replace(/^\//, "") === "__stuffing__") {
    const s = createShield({ mode: "block" });
    let v;
    for (let i = 0; i < 15; i++)
      v = s.evaluate({ method: "POST", url: "/login", ip: "203.0.113.66", body: { email: "victim@example.com", password: "guess" + i }, headers: { "content-type": "application/json", "user-agent": "Mozilla/5.0" } });
    return { ...v, summary: "15 rapid login attempts from one IP (credential stuffing)" };
  }
  if (path.replace(/^\//, "") === "__scanner__") {
    const v = shield.evaluate({ method: "GET", url: "/?id=1", ip: "203.0.113.67", headers: { "user-agent": "sqlmap/1.8" } });
    return { ...v, summary: "GET /?id=1 with sqlmap user-agent" };
  }
  const p = path.startsWith("/") ? path : "/" + path;
  const v = shield.evaluate({ method: "GET", url: p, ip: "203.0.113.68", headers: { "user-agent": "Mozilla/5.0 (demo visitor)" } });
  return { ...v, summary: "GET " + p };
}

const SCAN_PRIVATE_HOST = /^(localhost|127\.|10\.|192\.168\.|169\.254\.|172\.(1[6-9]|2\d|3[01])\.|0\.|\[::1\]|.*\.local|.*\.internal)$/i;
async function scanSite(raw) {
  let u;
  try { u = new URL(raw); } catch { return { findings: [{ type: "Invalid URL", fix: "Enter a full https:// address." }] }; }
  if (u.protocol !== "https:" || SCAN_PRIVATE_HOST.test(u.hostname))
    return { findings: [{ type: "Only public https websites can be scanned", fix: "Enter a public https:// address." }] };
  try {
    const res = await fetch(u.toString(), { redirect: "follow", signal: AbortSignal.timeout(8000), headers: { "user-agent": "KaryonShield-Scanner/0.1" } });
    const headers = Object.fromEntries(res.headers.entries());
    const { score, findings } = scanHeaders(headers);
    return { score, findings, status: res.status };
  } catch {
    return { findings: [{ type: "Could not reach that website", fix: "Check the address is public and online, then retry." }] };
  }
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    // Shield protects this site itself (API routes evaluate payloads inside).
    if (!url.pathname.startsWith("/api/")) {
      const v = shield.evaluate({ method: req.method, url: req.url, headers: Object.fromEntries(req.headers.entries()), ip: req.headers.get("cf-connecting-ip") || "demo" });
      if (v.action !== "allow")
        return json({ error: "Blocked by Karyon Shield", rules: v.reasons.map((r) => r.rule) }, v.status);
    }
    if (url.pathname === "/api/simulate" && req.method === "POST") {
      const { path = "/" } = await req.json().catch(() => ({}));
      return json(await simulate(String(path).slice(0, 500)));
    }
    if (url.pathname === "/api/scan" && req.method === "POST") {
      const body = await req.json().catch(() => ({}));
      if (body.url) return json(await scanSite(String(body.url).slice(0, 300)));
      return json({ findings: scanTextForSecrets(String(body.text || "").slice(0, 50000), "pasted text") });
    }
    if (url.pathname.startsWith("/assets/") && env?.ASSETS) {
      const img = await env.ASSETS.get(url.pathname.slice(8), { type: "arrayBuffer" });
      if (img) return new Response(img, { headers: { "content-type": "image/jpeg", "cache-control": "public, max-age=86400" } });
      return new Response("not found", { status: 404 });
    }
    if (url.pathname === "/health") return json({ ok: true, service: "karyon-shield-demo", version: "0.1.1" });
    return new Response(HTML, { headers: { "content-type": "text/html; charset=utf-8", ...SECURITY_HEADERS,
      "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'" } });
  },
};
