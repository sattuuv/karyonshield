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
    const v = createShield({ mode: "block" }).evaluate({ method: "GET", url: "/?id=1", ip: "203.0.113.67", headers: { "user-agent": "sqlmap/1.8" } });
    return { ...v, summary: "GET /?id=1 with sqlmap user-agent" };
  }
  const p = path.startsWith("/") ? path : "/" + path;
  // Fresh engine per simulation: reusing the site shield with one fixed
  // demo IP meant 5 probe simulations (by anyone) auto-banned that IP and
  // the simulator then blocked even normal paths for every visitor, and
  // 300 sims/min tripped the shared rate limit.
  const v = createShield({ mode: "block" }).evaluate({ method: "GET", url: p, ip: "203.0.113.68", headers: { "user-agent": "Mozilla/5.0 (demo visitor)" } });
  return { ...v, summary: "GET " + p };
}

// The old regex /^(127\.|10\.|...)$/ anchored the $ to the whole group, so
// "127.0.0.1" never matched and the scanner fetched private addresses
// (verified live: scan of https://127.0.0.1/ returned a scored response).
// URL parsing normalises 127.1 / 0x7f000001 / decimal forms to dotted
// quad, so a numeric range check on the parsed hostname covers them.
function isPrivateHost(hostname) {
  const h = String(hostname || "").toLowerCase().replace(/\.$/, "");
  if (h === "localhost" || h.endsWith(".localhost") || h.endsWith(".local") ||
      h.endsWith(".internal") || h.endsWith(".home.arpa")) return true;
  const v4 = h.match(/^(\d+)\.(\d+)\.(\d+)\.(\d+)$/);
  if (v4) {
    const [a, b] = [Number(v4[1]), Number(v4[2])];
    return a === 0 || a === 10 || a === 127 || a >= 240 ||
      (a === 100 && b >= 64 && b <= 127) || (a === 169 && b === 254) ||
      (a === 172 && b >= 16 && b <= 31) || (a === 192 && (b === 168 || b === 0)) ||
      (a === 198 && (b === 18 || b === 19));
  }
  if (h.startsWith("[")) {
    const ip6 = h.slice(1, -1);
    if (ip6 === "::1" || ip6 === "::") return true;
    if (/^(f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):/.test(ip6)) return true; // ULA fc00::/7 + link-local fe80::/10
    const mapped = ip6.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mapped) {
      const hi = parseInt(mapped[1], 16);
      return isPrivateHost(`${hi >> 8}.${hi & 255}.0.0`);
    }
    if (ip6.startsWith("::ffff:")) return isPrivateHost(ip6.slice(7));
    return false;
  }
  return false;
}
async function scanSite(raw) {
  let u;
  try { u = new URL(raw); } catch { return { findings: [{ type: "Invalid URL", fix: "Enter a full https:// address." }] }; }
  // Follow redirects manually, re-validating every hop: redirect:"follow"
  // let a public URL bounce the scanner onto a private address.
  for (let hop = 0; hop <= 3; hop++) {
    if (u.protocol !== "https:" || isPrivateHost(u.hostname))
      return { findings: [{ type: "Only public https websites can be scanned", fix: "Enter a public https:// address." }] };
    let res;
    try {
      res = await fetch(u.toString(), { redirect: "manual", signal: AbortSignal.timeout(8000), headers: { "user-agent": "KaryonShield-Scanner/0.1" } });
    } catch {
      return { findings: [{ type: "Could not reach that website", fix: "Check the address is public and online, then retry." }] };
    }
    const location = res.headers.get("location");
    if (res.status >= 300 && res.status < 400 && location) {
      try { u = new URL(location, u); } catch { break; }
      continue;
    }
    const headers = Object.fromEntries(res.headers.entries());
    const { score, findings } = scanHeaders(headers);
    // Scoring an error page's headers as the site's is misleading (a 522
    // from scanning this very domain scored 55): flag it explicitly.
    if (res.status >= 400)
      findings.unshift({ severity: "high", type: `Site returned HTTP ${res.status}`, fix: "Headers below may come from an error/bot-check page, not the real site. Retry or check the URL." });
    return { score, findings, status: res.status };
  }
  return { findings: [{ type: "Too many redirects", fix: "Enter the final https:// address directly." }] };
}

const apiBuckets = new Map(); // ip -> {count, reset}; demo API abuse guard
function apiRateLimited(ip) {
  const now = Date.now();
  if (apiBuckets.size > 10000) for (const [k, b] of apiBuckets) if (now > b.reset) apiBuckets.delete(k);
  let b = apiBuckets.get(ip);
  if (!b || now > b.reset) { b = { count: 0, reset: now + 60_000 }; apiBuckets.set(ip, b); }
  return ++b.count > 60;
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
    if (url.pathname.startsWith("/api/") && apiRateLimited(req.headers.get("cf-connecting-ip") || "demo"))
      return json({ error: "Rate limit exceeded. Please try again later." }, 429);
    if (url.pathname === "/api/simulate" && req.method === "POST") {
      const { path = "/" } = await req.json().catch(() => ({}));
      return json(await simulate(String(path).slice(0, 500)));
    }
    if (url.pathname === "/api/scan" && req.method === "POST") {
      const body = await req.json().catch(() => ({}));
      if (body.url) return json(await scanSite(String(body.url).slice(0, 300)));
      return json({ findings: scanTextForSecrets(String(body.text || "").slice(0, 50000), "pasted text") });
    }
    if (url.pathname.startsWith("/api/"))
      return json({ error: "Not found" }, url.pathname === "/api/simulate" || url.pathname === "/api/scan" ? 405 : 404);
    if (url.pathname.startsWith("/assets/") && env?.ASSETS) {
      const img = await env.ASSETS.get(url.pathname.slice(8), { type: "arrayBuffer" });
      const type = url.pathname.endsWith(".png") ? "image/png" : url.pathname.endsWith(".webp") ? "image/webp" : "image/jpeg";
      if (img) return new Response(img, { headers: { "content-type": type, "cache-control": "public, max-age=86400", ...SECURITY_HEADERS } });
      return new Response("not found", { status: 404 });
    }
    if (url.pathname === "/health") return json({ ok: true, service: "karyon-shield-demo", version: "0.1.1" });
    return new Response(HTML, { headers: { "content-type": "text/html; charset=utf-8", ...SECURITY_HEADERS,
      "Content-Security-Policy": "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'self'" } });
  },
};
