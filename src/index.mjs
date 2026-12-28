// Karyon Shield core — local rule engine, no network call on the hot path.
// Blueprint: ../BLUEPRINT.md (§0 one blueprint: security + crypto + performance)

const PROBE_PATHS = [
  /\/\.env(\.|$|\/)/i, /\/\.git(\/|$)/i, /\/\.aws(\/|$)/i, /\/\.ssh(\/|$)/i,
  /\.(sql|bak|backup|old|swp|pem|key|p12|pfx)$/i,
  /\/(wp-admin|wp-login\.php|phpmyadmin|adminer|xmlrpc\.php)(\/|$|\?)/i,
  /\/(config|configuration|settings)\.(php|json|ya?ml|ini|xml)$/i,
  /\/(actuator|debug|trace|heapdump|metrics)(\/|$)/i,
  /\/\.well-known\/security\.txt$/i, // handled below: allowed, removed from probes
];
const PROBES = PROBE_PATHS.slice(0, -1);

const INJECTION = [
  // SQLi
  /\bunion\s+(all\s+)?select\b/i, /\bselect\b.+\bfrom\b.+\bwhere\b/i,
  /'\s*or\s+'?\d+'?\s*=\s*'?\d+/i, /\bor\s+1\s*=\s*1\b/i,
  /;\s*(drop|delete|truncate|alter)\s+table\b/i, /\binsert\s+into\b.+\bvalues\b/i,
  /\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(/i,
  /'\s*;\s*--/, /\bexec(\s|\+)+(xp_|sp_)/i,
  // XSS
  /<\s*script\b/i, /javascript\s*:/i, /\bon(error|load|click|mouseover|focus)\s*=/i,
  /<\s*(iframe|object|embed|svg|math)\b[^>]*\bon\w+\s*=/i, /document\s*\.\s*cookie/i,
  // Command / template injection
  /[;&|`]\s*(cat|ls|id|whoami|curl|wget|bash|sh|powershell|nc|ncat)\b/i,
  /\$\(\s*(cat|id|whoami|curl|wget)\b/i, /\{\{\s*.*(constructor|__proto__|process|require).*\}\}/i,
  /\$\{\s*.*(process|require|global).*\}/i,
];

const TRAVERSAL = [/\.\.[/\\]/, /%2e%2e/i, /\.\.%2f/i, /\/etc\/passwd\b/i, /\/proc\/self\b/i, /\0/];
const SSRF = [
  /169\.254\.169\.254/, /metadata\.google\.internal/i, /100\.100\.100\.200/,
  /\bfile:\/\//i, /\bgopher:\/\//i, /\bdict:\/\//i,
  /(url|uri|target|redirect|callback|fetch|proxy|dest|host)=https?:\/\/(localhost|127\.|10\.|192\.168\.|172\.(1[6-9]|2\d|3[01])\.)/i,
];
const SCANNER_UA = /(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|ffuf|hydra|acunetix|nessus|openvas|wpscan|nuclei|python-requests\/|go-http-client\/|curl\/7|libwww-perl)/i;
const STATIC = /\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|map|txt|xml|mp4|webm)$/i;
const STRICT_ROUTES = [/\/login\b/i, /\/signin\b/i, /\/auth\b/i, /\/otp\b/i, /\/verify\b/i, /\/password\b/i, /\/reset\b/i, /\/signup\b/i, /\/register\b/i];
const ADMIN_ROUTES = [/\/admin\b/i, /\/dashboard\/admin\b/i, /\/wp-admin\b/i];

export const SECURITY_HEADERS = {
  "Content-Security-Policy": "default-src 'self'; frame-ancestors 'self'; base-uri 'self'; form-action 'self'",
  "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "strict-origin-when-cross-origin",
  "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
  "X-Frame-Options": "SAMEORIGIN",
  "Cross-Origin-Opener-Policy": "same-origin",
};

function normalize(s = "") {
  let out = String(s);
  for (let i = 0; i < 3; i++) {
    try { const d = decodeURIComponent(out.replace(/\+/g, " ")); if (d === out) break; out = d; }
    catch { break; }
  }
  return out.replace(/\/\*.*?\*\//g, " ").replace(/\s+/g, " ");
}
function hashIp(ip = "") { // logs never store raw IP by default (blueprint §4)
  let h = 0; for (const c of String(ip)) h = ((h << 5) - h + c.charCodeAt(0)) | 0;
  return "ip_" + (h >>> 0).toString(16);
}
function jsonDepth(v, d = 0) {
  if (d > 12 || v === null || typeof v !== "object") return d;
  return Math.max(d, ...Object.values(v).map((x) => jsonDepth(x, d + 1)), d);
}

export function createShield(config = {}) {
  const cfg = {
    mode: "monitor",            // monitor | block  (blueprint: monitor first)
    enabled: true,              // kill switch
    preset: "saas",
    blockAt: 50, challengeAt: 30,
    maxBodyBytes: 1_000_000,
    rate: { normal: 300, strict: 10, api: 600, windowMs: 60_000 },
    autoBan: { afterBlocks: 5, banMs: 15 * 60_000 },
    allowIps: [], allowPaths: [], honeypotPaths: ["/wp-login.php", "/.env.bak", "/admin-login"],
    corsOrigins: null,          // array = allowlist enforced
    onEvent: null,              // async logger, never blocks response
    ...config,
  };
  if (process.env.KARYON_SHIELD === "off") cfg.enabled = false;

  const buckets = new Map();    // ip|class -> {count, reset}
  const strikes = new Map();    // ip -> {blocks, bannedUntil}

  function rateHit(ip, cls) {
    const limit = cfg.rate[cls] ?? cfg.rate.normal;
    const key = ip + "|" + cls, now = Date.now();
    let b = buckets.get(key);
    if (!b || now > b.reset) { b = { count: 0, reset: now + cfg.rate.windowMs }; buckets.set(key, b); }
    b.count++;
    return b.count > limit;
  }

  function evaluate(req = {}) {
    const started = performance.now();
    const method = (req.method || "GET").toUpperCase();
    const rawUrl = req.url || "/";
    let pathname = rawUrl, search = "";
    try { const u = new URL(rawUrl, "http://shield.local"); pathname = u.pathname; search = u.search; } catch {}
    const ip = req.ip || req.headers?.["x-forwarded-for"]?.split(",")[0]?.trim() || "unknown";
    const headers = Object.fromEntries(Object.entries(req.headers || {}).map(([k, v]) => [k.toLowerCase(), String(v)]));
    const reasons = []; let score = 0;
    const add = (rule, pts, detail) => { score += pts; reasons.push({ rule, pts, detail }); };

    const finish = (action) => {
      const wouldBlock = score >= cfg.blockAt;
      const finalAction = !cfg.enabled ? "allow"
        : cfg.mode === "monitor" && action !== "allow" ? "allow" : action;
      const event = {
        ts: new Date().toISOString(), ip: hashIp(ip), method, path: pathname,
        score, reasons, action: finalAction, wouldBlock,
        mode: cfg.mode, ms: +(performance.now() - started).toFixed(3),
        alert: reasons.some((r) => ["KS-01", "KS-11"].includes(r.rule)) && wouldBlock,
      };
      if (cfg.onEvent && (score > 0)) queueMicrotask(() => { try { cfg.onEvent(event); } catch {} });
      return { ...event, headers: SECURITY_HEADERS, status: finalAction === "block" ? 403 : finalAction === "challenge" ? 429 : 200 };
    };

    if (!cfg.enabled) return finish("allow");
    if (cfg.allowIps.includes(ip) || cfg.allowPaths.some((p) => pathname.startsWith(p))) return finish("allow");
    if (STATIC.test(pathname) || pathname.startsWith("/_next/static") || pathname === "/favicon.ico") return finish("allow");

    const st = strikes.get(ip);
    if (st?.bannedUntil > Date.now()) { add("KS-07", 100, "auto-banned IP"); return finish("block"); }

    // KS-01 probes + honeypot
    if (cfg.honeypotPaths.some((p) => p.toLowerCase() === pathname.toLowerCase())) add("KS-01", 100, "honeypot path");
    else if (PROBES.some((r) => r.test(pathname))) add("KS-01", 100, "secret/config probe");

    const haystack = normalize(rawUrl + " " + (typeof req.body === "string" ? req.body.slice(0, 65536)
      : req.body ? JSON.stringify(req.body).slice(0, 65536) : ""));
    // KS-02 injection, KS-03 traversal, KS-04 SSRF
    if (INJECTION.some((r) => r.test(haystack))) add("KS-02", 80, "injection pattern");
    if (TRAVERSAL.some((r) => r.test(haystack))) add("KS-03", 80, "path traversal");
    if (SSRF.some((r) => r.test(haystack))) add("KS-04", 80, "SSRF target");
    // KS-07 scanner fingerprint
    if (SCANNER_UA.test(headers["user-agent"] || "")) add("KS-07", 40, "scanner user-agent");
    if (method !== "GET" && method !== "HEAD" && !headers["content-type"] && req.body) add("KS-12", 20, "missing content-type");
    // KS-12 payload guard
    const bodyBytes = req.bodyBytes ?? (typeof req.body === "string" ? Buffer.byteLength(req.body) : req.body ? JSON.stringify(req.body).length : 0);
    if (bodyBytes > cfg.maxBodyBytes) add("KS-12", 60, "oversized body");
    if (req.body && typeof req.body === "object" && jsonDepth(req.body) > 10) add("KS-12", 40, "JSON too deep");
    // KS-10 CORS allowlist
    if (cfg.corsOrigins && headers.origin && !cfg.corsOrigins.includes(headers.origin)) add("KS-10", 50, "CORS origin not allowed");
    // KS-11 admin surface (flag; block only combined with other signals)
    if (ADMIN_ROUTES.some((r) => r.test(pathname))) add("KS-11", 10, "admin route");
    // KS-05/06/08 rate limits
    const cls = STRICT_ROUTES.some((r) => r.test(pathname)) ? "strict"
      : pathname.startsWith("/api/") ? "api" : "normal";
    if (rateHit(ip, cls)) add(cls === "strict" ? "KS-05" : "KS-08", 60, `rate limit (${cls})`);

    const action = score >= cfg.blockAt ? "block" : score >= cfg.challengeAt ? "challenge" : "allow";
    if (action === "block") {
      const s = strikes.get(ip) || { blocks: 0, bannedUntil: 0 };
      s.blocks++; if (s.blocks >= cfg.autoBan.afterBlocks) s.bannedUntil = Date.now() + cfg.autoBan.banMs;
      strikes.set(ip, s);
    }
    return finish(action);
  }

  return { evaluate, config: cfg, unban: (ip) => strikes.delete(ip) };
}

// KS-09 upload guard — extension + declared MIME + magic bytes when provided
const UPLOAD_OK = {
  png: ["image/png", [0x89, 0x50, 0x4e, 0x47]], jpg: ["image/jpeg", [0xff, 0xd8, 0xff]],
  jpeg: ["image/jpeg", [0xff, 0xd8, 0xff]], gif: ["image/gif", [0x47, 0x49, 0x46]],
  webp: ["image/webp", [0x52, 0x49, 0x46, 0x46]], pdf: ["application/pdf", [0x25, 0x50, 0x44, 0x46]],
  txt: ["text/plain", null], csv: ["text/csv", null], mp4: ["video/mp4", null], webm: ["video/webm", null],
};
export function checkUpload({ filename = "", mime = "", size = 0, head = null, maxBytes = 25_000_000 } = {}) {
  const ext = filename.split(".").pop()?.toLowerCase();
  if (/\.(php|phtml|exe|sh|bat|cmd|js|mjs|html?|svg|jsp|asp|aspx|py|rb|pl)$/i.test(filename))
    return { ok: false, rule: "KS-09", reason: "executable/script upload rejected" };
  if (size > maxBytes) return { ok: false, rule: "KS-09", reason: "file too large" };
  const spec = UPLOAD_OK[ext];
  if (!spec) return { ok: false, rule: "KS-09", reason: `extension .${ext} not allowed` };
  if (mime && mime !== spec[0] && !(ext === "csv" && mime === "text/plain"))
    return { ok: false, rule: "KS-09", reason: "MIME does not match extension" };
  if (head && spec[1] && !spec[1].every((b, i) => head[i] === b))
    return { ok: false, rule: "KS-09", reason: "file content does not match extension (magic bytes)" };
  return { ok: true };
}
export default createShield;
