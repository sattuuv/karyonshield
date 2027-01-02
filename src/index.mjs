// Karyon Shield core — local rule engine, no network call on the hot path.
// Blueprint: ../BLUEPRINT.md (§0 one blueprint: security + crypto + performance)

const PROBES = [
  /\/\.env(\.|$|\/)/i, /\/\.git(\/|$)/i, /\/\.aws(\/|$)/i, /\/\.ssh(\/|$)/i,
  /\/\.(svn|hg|npmrc|pypirc|netrc|dockerenv)(\/|$)/i, /\/(id_rsa|id_ed25519|id_ecdsa)(\.|$)/i,
  /\.(sql|bak|backup|old|swp|pem|key|p12|pfx)(\.(gz|zip|tar|xz|7z))?(\/|$)/i,
  /\/(wp-admin|wp-login\.php|phpmyadmin|adminer|xmlrpc\.php)(\/|$|\?)/i,
  /\/(wp-config|config|configuration|settings|credentials|secrets|service-account)\.(php|json|ya?ml|ini|xml)$/i,
  /\/(actuator|debug|trace|heapdump|metrics)(\/|$)/i,
];

const INJECTION = [
  // SQLi (bounded quantifiers: a crafted 64 KB body must not backtrack for
  // hundreds of ms — performance budget is p95 < 10 ms, blueprint §16)
  /\bunion[\s(]+(all[\s(]+)?select\b/i,
  /\bselect\b.{0,200}?\bfrom\b.{0,200}?\bwhere\b.{0,100}?[=<>]|\bselect\b.{0,200}?\bfrom\b.{0,200}?\bwhere\b.{0,100}?\b(like|in)\s*\(/i,
  /'\s*or\s+'?\d+'?\s*=\s*'?\d+/i, /\bor\s+1\s*=\s*1\b/i,
  /;\s*(drop|delete|truncate|alter)\s+table\b/i, /\binsert\s+into\b.{0,200}?\bvalues\b/i,
  /\b(sleep|benchmark|pg_sleep|waitfor\s+delay)\s*\(/i,
  /'\s*;\s*--/, /'--/, /'\/\*/, /'\s*#(?![0-9])/, /\bexec(\s|\+)+(xp_|sp_)/i,
  // XSS. `javascript:` requires code right after the colon so prose like
  // "JavaScript: The Good Parts" in a comment/title is not blocked.
  /<\s*script\b/i, /javascript:[^\s'"]/i,
  /<[^>]{0,300}\bon\w+\s*=/i,
  /\bon\w+\s*=\s*["']?\s*(alert|prompt|confirm|fetch|eval|document|window|location|this\.|javascript:)/i,
  /<\s*(iframe|object|embed|svg|math)\b[^>]*\bon\w+\s*=/i,
  // document.cookie in an operator position ending a value (exfil shape),
  // not a docs/search query like ?topic=document.cookie+explained.
  /(?:^|[=+(\[,;])\s*document\s*\.\s*cookie\s*(?:$|[;)\]},&])|document\s*\.\s*cookie\s*[=;+\])]/i,
  // Command / template injection. A bare `&` is a query separator, not a
  // shell operator here: `?page=2&id=5` and `&cat=shoes` are normal traffic
  // and must never match. Commands also need an argument shape, so prose
  // like "my dog; cat is cute" passes while `;cat /etc/passwd` blocks.
  /(?:;|&&|\|\|?|`)\s*(cat\s+[/~.]|ls(\s+-|\s+\/|\s*(?=$|[\s;&|"'}]))|id\s*(?=$|[\s;&|"'}])|whoami\b|curl\s|wget\s|bash\b|sh\s+-|powershell\b|ncat?\s+-)/i,
  /\$\(\s*(cat|id|whoami|curl|wget)\b/i, /\{\{.{0,200}?(constructor|__proto__|process|require).{0,200}?\}\}/i,
  /\$\{.{0,200}?(process|require|global).{0,200}?\}/i,
  /\$\{[^}]{0,100}?(jndi|ldap|rmi|dns)\s*:/i, // Log4Shell-style lookup, usually in headers
];

const TRAVERSAL = [/\.\.[/\\]/, /%2e%2e/i, /\.\.%2f/i, /\.\.;/, /%c0%(af|9c)/i, /\/etc\/passwd\b/i, /\/proc\/self\b/i, /\0/];
// Includes the short/encoded loopback spellings resolvers accept:
// 127.1, 0x7f.1, 0x7f000001, decimal 2130706433+, 0177.0.0.1, localhost.,
// IPv4-mapped IPv6, ULA/link-local IPv6, CGNAT 100.64/10, benchmarking 198.18/15.
const PRIVATE_HOST = String.raw`(?:localhost\.?|127(?:\.\d+){1,3}|0\.0\.0\.0|0|\[(?:(?:::1|0:0:0:0:0:0:0:1|(?:0*:){2,7}0*1)|::ffff:(?:7f[0-9a-f]{2}:[0-9a-f]{1,4}|127\.\d+\.\d+\.\d+)|(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):[^\]]*)\]|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+|169\.254\.\d+\.\d+|100\.(?:6[4-9]|[7-9]\d|1[01]\d|12[0-7])\.\d+\.\d+|198\.(?:1[89])\.\d+\.\d+|21[3-4]\d{7}|2852039166|167772161|3232235521|0x7f(?:\.[0-9a-f]{1,6})?|0x7f[0-9a-f]{6}|0177(?:\.0+){2}\.0*1|017700000001)`;
const SSRF = [
  /169\.254\.169\.254/, /metadata\.google\.internal/i, /100\.100\.100\.200/,
  /\bfile:\/\//i, /\bgopher:\/\//i, /\bdict:\/\//i,
  // Param pointing at a private host. Covers query (`?next=http://127.…`),
  // form (`url=http://…`) and JSON bodies (`{"url":"http://localhost…"}`),
  // while a comment merely mentioning http://localhost:3000 passes.
  // Optional scheme (protocol-relative //127.0.0.1) and optional userinfo
  // (http://example.com@127.0.0.1) must not hide the real host.
  new RegExp(String.raw`\b\w*(url|uri|target|redirect|callback|fetch|proxy|dest|host|next|return|continue|goto|endpoint|webhook|image|src|link)["']?\s*[:=]\s*["']?(?:https?:)?//(?:[^@\s/'"]+@)?${PRIVATE_HOST}`, "i"),
];
// True scanners vs generic HTTP clients: curl/python-requests/go-http-client
// are normal API clients, so they only add a weak signal (blueprint §5: one
// weak signal never blocks/challenges a real user on its own).
const SCANNER_UA = /(sqlmap|nikto|nmap|masscan|zgrab|dirbuster|gobuster|ffuf|hydra|acunetix|nessus|openvas|wpscan|nuclei)/i;
const GENERIC_CLIENT_UA = /(python-requests\/|go-http-client\/|curl\/7|libwww-perl)/i;
// txt/xml/map are NOT static-bypassed: config.xml/settings.xml are probes,
// .txt endpoints are often dynamic, and source maps leak source code.
const STATIC = /\.(css|js|mjs|png|jpe?g|gif|svg|webp|avif|ico|woff2?|ttf|mp4|webm)$/i;
// Segment-boundary match: /password-strength-check and /admin-guide are
// normal pages, not credential/admin surfaces.
const STRICT_ROUTES = [/\/(login|signin|auth|otp|verify|password|reset|signup|register)(\.php)?(\/|$|\?)/i];
const ADMIN_ROUTES = [/\/admin(\.php)?(\/|$|\?)/i, /\/dashboard\/admin(\/|$|\?)/i, /\/wp-admin(\/|$|\?)/i];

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
  // JSON unicode escapes (\u003cscript, http://\u006cocalhost) decode in
  // the downstream JSON parser, so inspect the decoded form too.
  let out = String(s).replace(/\\u([0-9a-fA-F]{4})/g, (_, h) => String.fromCharCode(parseInt(h, 16)));
  for (let i = 0; i < 5; i++) {
    try { const d = decodeURIComponent(out.replace(/\+/g, " ")); if (d === out) break; out = d; }
    catch { break; }
  }
  return out.replace(/\/\*[\s\S]{0,2000}?\*\//g, " ").replace(/\s+/g, " ");
}
// Path used for probe/route classification: percent-decoded (repeatedly, so
// /%2eenv, /.%65nv and /%252eenv all classify as /.env), backslashes folded,
// `;path-params` (Tomcat-style) and trailing dots (Windows/IIS) stripped.
function classifyPath(pathname) {
  // Overlong UTF-8 (%c0%ae = '.', %c0%af = '/') is decoded by some legacy
  // stacks; fold it before classification.
  let out = String(pathname).replace(/%c0%ae/gi, ".").replace(/%c0%(af|9c)/gi, "/");
  for (let i = 0; i < 5; i++) {
    try { const d = decodeURIComponent(out); if (d === out) break; out = d; }
    catch { break; }
  }
  return out.split("\0")[0]              // /.env%00.jpg classifies as /.env
    .replace(/\\/g, "/").replace(/;[^/]*/g, "")
    .replace(/::\$DATA$/i, "")          // Windows NTFS ADS: /.env::$DATA
    .replace(/[\s.]+$/, "");            // trailing space/tab/dot (IIS/Windows)
}
function hashIp(ip = "") { // logs never store raw IP by default (blueprint §4)
  let h = 0; for (const c of String(ip)) h = ((h << 5) - h + c.charCodeAt(0)) | 0;
  return "ip_" + (h >>> 0).toString(16);
}
function jsonDepth(v, d = 0, ancestors = new Set(), budget = { n: 100000 }) {
  if (d > 12 || v === null || typeof v !== "object" || ancestors.has(v) || budget.n-- <= 0) return d;
  ancestors.add(v);
  let max = d;
  // Iterate without Object.values(): that allocates a copy of a huge
  // array before the budget can stop the walk (2M-element body: ~136 ms).
  const values = Array.isArray(v) ? v : Object.values(v);
  for (let i = 0; i < values.length; i++) {
    if (budget.n <= 0) break; // budget must stop the whole walk, not one call
    max = Math.max(max, jsonDepth(values[i], d + 1, ancestors, budget));
  }
  ancestors.delete(v);
  return max;
}
// Body -> text without ever throwing: circular refs and BigInt values in a
// parsed body must not crash evaluate() (fail-open, blueprint §16).
function bodyText(body) {
  if (typeof body === "string") return { text: body, approxLength: body.length };
  if (!body) return { text: "", approxLength: 0 };
  const seen = new WeakSet();
  let approxLength = 0;
  try {
    // Inspection only reads the first 64 KB, so cap what stringify walks:
    // a 2M-element array body must not cost hundreds of ms here. The
    // approxLength still reflects the full body for the KS-12 size guard.
    const text = JSON.stringify(body, (k, val) => {
      approxLength += String(k).length + 2;
      if (typeof val === "bigint") return String(val);
      if (typeof val === "string") { approxLength += val.length; return val.length > 65536 ? val.slice(0, 65536) : val; }
      if (Array.isArray(val)) { approxLength += val.length * 2; return val.length > 1000 ? val.slice(0, 1000) : val; }
      if (val && typeof val === "object") {
        if (seen.has(val)) return "[circular]";
        seen.add(val);
      }
      return val;
    }) || "";
    return { text, approxLength: Math.max(approxLength, text.length) };
  } catch { return { text: "", approxLength: 0 }; }
}
const utf8 = new TextEncoder(); // Buffer does not exist on edge runtimes
function byteLength(s) { return s.length > 1_000_000 ? s.length : utf8.encode(s).length; }
// `process` does not exist on plain Cloudflare Workers; guard it, and read
// the kill switch per request so toggling the env var works without
// recreating the shield. Accepts off/false/0, any case.
function envKillSwitch() {
  try {
    const v = typeof process !== "undefined" ? process.env?.KARYON_SHIELD : undefined;
    return typeof v === "string" && ["off", "false", "0"].includes(v.trim().toLowerCase());
  } catch { return false; }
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
    corsOrigins: null,          // array = allowlist enforced ("*" allows any)
    onEvent: null,              // async logger, never blocks response
    ...config,
  };
  // Nested config merges instead of replacing: {rate:{strict:5}} must not
  // silently disable the normal/api limits (undefined limit = never hit).
  cfg.rate = { normal: 300, strict: 10, api: 600, windowMs: 60_000, ...(config.rate || {}) };
  cfg.autoBan = { afterBlocks: 5, banMs: 15 * 60_000, ...(config.autoBan || {}) };
  cfg.mode = String(cfg.mode).toLowerCase() === "block" ? "block" : "monitor";
  for (const k of ["allowIps", "allowPaths", "honeypotPaths", "corsOrigins"])
    if (typeof cfg[k] === "string") cfg[k] = [cfg[k]];

  const buckets = new Map();    // ip|class -> {count, reset}
  const strikes = new Map();    // ip -> {blocks, bannedUntil, lastBlock}

  function prune(now) { // rotating IPs must not grow these maps forever
    if (buckets.size > 10000) for (const [k, b] of buckets) if (now > b.reset) buckets.delete(k);
    if (strikes.size > 10000) for (const [k, s] of strikes) if (s.bannedUntil < now && now - s.lastBlock > cfg.autoBan.banMs) strikes.delete(k);
  }
  function rateHit(ip, cls) {
    const limit = cfg.rate[cls] ?? cfg.rate.normal;
    const key = ip + "|" + cls, now = Date.now();
    prune(now);
    let b = buckets.get(key);
    if (!b || now > b.reset) { b = { count: 0, reset: now + cfg.rate.windowMs }; buckets.set(key, b); }
    b.count++;
    return b.count > limit;
  }

  function evaluate(req = {}) {
    if (!req || typeof req !== "object") req = {};
    const started = performance.now();
    // Malformed caller input (numeric method, array header) must degrade
    // to a verdict, never throw out of evaluate() (fail-open, §16).
    const method = String(req.method || "GET").toUpperCase();
    const rawUrl = String(req.url || "/");
    let pathname = rawUrl, search = "";
    try { const u = new URL(rawUrl, "http://shield.local"); pathname = u.pathname; search = u.search; } catch {}
    const path = classifyPath(pathname);
    const xff = req.headers?.["x-forwarded-for"];
    const ip = String(req.ip || (Array.isArray(xff) ? xff[0] : xff) || "").split(",")[0].trim() || "unknown";
    const headers = Object.fromEntries(Object.entries(req.headers || {}).map(([k, v]) => [String(k).toLowerCase(), Array.isArray(v) ? v.join(", ") : String(v)]));
    const reasons = []; let score = 0;
    const add = (rule, pts, detail) => { score += pts; reasons.push({ rule, pts, detail }); };
    const disabled = !cfg.enabled || envKillSwitch();

    const finish = (action) => {
      const wouldBlock = score >= cfg.blockAt;
      const finalAction = disabled ? "allow"
        : cfg.mode === "monitor" && action !== "allow" ? "allow" : action;
      const event = {
        ts: new Date().toISOString(), ip: hashIp(ip), method, path: pathname,
        score, reasons, action: finalAction, wouldBlock,
        mode: cfg.mode, ms: +(performance.now() - started).toFixed(3),
        alert: reasons.some((r) => ["KS-01", "KS-11"].includes(r.rule)) && wouldBlock,
      };
      if (cfg.onEvent && (score > 0)) queueMicrotask(() => {
        // Async logger: a rejected promise must not become an unhandled
        // rejection that crashes the host process.
        try { Promise.resolve(cfg.onEvent(event)).catch(() => {}); } catch {}
      });
      // Kill switch means fully off: no security headers either, so a CSP
      // that broke the app stops being applied the moment Shield is off.
      const outHeaders = disabled ? {}
        : finalAction === "challenge" ? { ...SECURITY_HEADERS, "Retry-After": "60" }
        : SECURITY_HEADERS;
      return { ...event, headers: outHeaders, status: finalAction === "block" ? 403 : finalAction === "challenge" ? 429 : 200 };
    };

    if (disabled) return finish("allow");
    if (cfg.allowIps.includes(ip)) return finish("allow");
    // allowPaths match on a segment boundary: "/health" must not also
    // allow "/health-admin".
    if (cfg.allowPaths.some((p) => path === p || path.startsWith(p.endsWith("/") ? p : p + "/"))) return finish("allow");

    const st = strikes.get(ip);
    if (st?.bannedUntil > Date.now()) { add("KS-07", 100, "auto-banned IP"); return finish("block"); }

    // KS-01 probes + honeypot — checked BEFORE the static bypass, so
    // /.env.css, /config.xml and /wp-admin/x.css cannot slip through as
    // "static assets". Path-override headers are probe-checked too.
    const overridePath = headers["x-original-url"] || headers["x-rewrite-url"] || "";
    if (cfg.honeypotPaths.some((p) => p.toLowerCase().replace(/\/+$/, "") === path.toLowerCase().replace(/\/+$/, ""))) add("KS-01", 100, "honeypot path");
    else if (PROBES.some((r) => r.test(path)) || (overridePath && PROBES.some((r) => r.test(classifyPath(overridePath.split("?")[0])))))
      add("KS-01", 100, "secret/config probe");
    if (score === 0 && (STATIC.test(path) || path.startsWith("/_next/static") || path === "/favicon.ico")) {
      // Static assets skip rate/body checks, but a payload in the query
      // string (/app.js?q=<script>…, /logo.png?next=http://169.254.169.254)
      // is still inspected; clean cache-busters (?v=123) pass untouched.
      if (search) {
        const q = normalize(search.slice(0, 8192));
        if (INJECTION.some((r) => r.test(q))) add("KS-02", 80, "injection pattern");
        if (TRAVERSAL.some((r) => r.test(q))) add("KS-03", 80, "path traversal");
        if (SSRF.some((r) => r.test(q))) add("KS-04", 80, "SSRF target");
        if (score > 0) return finish(score >= cfg.blockAt ? "block" : "challenge");
      }
      return finish("allow");
    }

    const { text, approxLength } = bodyText(req.body);
    // KS-02 covers URL/query/headers/body (blueprint §6): header-borne
    // payloads (Log4Shell UA, XSS referer, SQLi cookie) are inspected too.
    const headerText = ["user-agent", "referer", "cookie", "x-forwarded-for", "x-original-url", "x-rewrite-url", "host", "x-forwarded-host"]
      .map((h) => (headers[h] || "").slice(0, 2048)).join(" ");
    // Inspect URL, headers and body as separate segments: joining them
    // with spaces makes end-of-value patterns (document.cookie exfil vs
    // ?topic=document.cookie+explained) indistinguishable.
    const segments = [normalize(rawUrl.slice(0, 8192)), normalize(headerText),
      normalize(text.slice(0, 65536))];
    // KS-02 injection, KS-03 traversal, KS-04 SSRF. The SELECT…FROM…WHERE
    // pattern is the one expensive regex on crafted input ("select x from
    // y " repeated, no WHERE: ~88 ms); it cannot match without WHERE, so
    // skip it (and INSERT…VALUES) when the cheap keyword is absent.
    const injectionHit = segments.some((seg) => {
      const lower = seg.toLowerCase();
      return INJECTION.some((r, i) =>
        (i === 1 && !lower.includes("where")) || (i === 5 && !lower.includes("values")) ? false : r.test(seg));
    });
    if (injectionHit) add("KS-02", 80, "injection pattern");
    if (segments.some((seg) => TRAVERSAL.some((r) => r.test(seg)))) add("KS-03", 80, "path traversal");
    if (segments.some((seg) => SSRF.some((r) => r.test(seg)))) add("KS-04", 80, "SSRF target");
    // KS-07 scanner fingerprint
    const ua = headers["user-agent"] || "";
    if (SCANNER_UA.test(ua)) add("KS-07", 40, "scanner user-agent");
    else if (GENERIC_CLIENT_UA.test(ua)) add("KS-07", 10, "generic HTTP client");
    if (method !== "GET" && method !== "HEAD" && !headers["content-type"] && req.body) add("KS-12", 20, "missing content-type");
    // KS-12 payload guard
    const bodyBytes = req.bodyBytes ?? (typeof req.body === "string" ? byteLength(req.body) : approxLength);
    if (bodyBytes > cfg.maxBodyBytes) add("KS-12", 60, "oversized body");
    if (req.body && typeof req.body === "object" && jsonDepth(req.body) > 10) add("KS-12", 40, "JSON too deep");
    // KS-10 CORS allowlist
    if (cfg.corsOrigins && headers.origin && !cfg.corsOrigins.includes("*") && !cfg.corsOrigins.includes(headers.origin)) add("KS-10", 50, "CORS origin not allowed");
    // KS-11 admin surface (flag; block only combined with other signals)
    if (ADMIN_ROUTES.some((r) => r.test(path))) add("KS-11", 10, "admin route");
    // KS-05/06/08 rate limits. Strict (login/OTP/…) counting is for
    // credential submissions, not page views: GET /login must not consume
    // the budget or a shared NAT (hostel/office/CGNAT) locks everyone out.
    const cls = method !== "GET" && method !== "HEAD" && STRICT_ROUTES.some((r) => r.test(path)) ? "strict"
      : path === "/api" || path.startsWith("/api/") ? "api" : "normal";
    const rateLimited = rateHit(ip, cls);
    if (rateLimited) add(cls === "strict" ? "KS-05" : "KS-08", 60, `rate limit (${cls})`);

    // Rate limiting alone is a 429 (slow down), not a 403 attack block.
    let action = score >= cfg.blockAt ? "block" : score >= cfg.challengeAt ? "challenge" : "allow";
    if (action === "block" && rateLimited && score - 60 < cfg.blockAt) action = "challenge";
    // Strikes/auto-ban: block mode only (monitor must have no side effects),
    // never for rate-limit-only blocks, and old strikes decay so one block
    // long after a ban does not instantly re-ban.
    if (action === "block" && cfg.mode === "block") {
      const now = Date.now();
      const s = strikes.get(ip) || { blocks: 0, bannedUntil: 0, lastBlock: 0 };
      if (now - s.lastBlock > cfg.autoBan.banMs) s.blocks = 0;
      s.blocks++; s.lastBlock = now;
      if (s.blocks >= cfg.autoBan.afterBlocks) s.bannedUntil = now + cfg.autoBan.banMs;
      strikes.set(ip, s);
      prune(now);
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
  txt: ["text/plain", null], csv: ["text/csv", null],
  mp4: ["video/mp4", null], webm: ["video/webm", [0x1a, 0x45, 0xdf, 0xa3]], // EBML
};
export function checkUpload({ filename = "", mime = "", size = 0, head = null, maxBytes = 25_000_000 } = {}) {
  const name = String(filename).trim();
  const ext = name.split(".").pop()?.toLowerCase();
  // shell.php.png: a dangerous inner extension is rejected even when the
  // final extension and magic bytes look like an image.
  if (name.split(".").slice(1, -1).some((e) => /^(php|phtml|exe|sh|bat|cmd|js|mjs|html?|svg|jsp|asp|aspx|py|rb|pl)$/i.test(e)))
    return { ok: false, rule: "KS-09", reason: "executable/script upload rejected" };
  if (/\.(php|phtml|exe|sh|bat|cmd|js|mjs|html?|svg|jsp|asp|aspx|py|rb|pl)$/i.test(name))
    return { ok: false, rule: "KS-09", reason: "executable/script upload rejected" };
  if (!Number.isFinite(size) || size < 0) return { ok: false, rule: "KS-09", reason: "invalid file size" };
  if (size > maxBytes) return { ok: false, rule: "KS-09", reason: "file too large" };
  const spec = UPLOAD_OK[ext];
  if (!spec) return { ok: false, rule: "KS-09", reason: `extension .${ext} not allowed` };
  const cleanMime = String(mime).split(";")[0].trim().toLowerCase();
  if (cleanMime && cleanMime !== spec[0] &&
      !(ext === "csv" && ["text/plain", "application/vnd.ms-excel"].includes(cleanMime)))
    return { ok: false, rule: "KS-09", reason: "MIME does not match extension" };
  if (head && spec[1] && !spec[1].every((b, i) => head[i] === b))
    return { ok: false, rule: "KS-09", reason: "file content does not match extension (magic bytes)" };
  // MP4 carries "ftyp" at bytes 4-7; an .exe renamed .mp4 must not pass.
  if (head && ext === "mp4" && !(head.length >= 8 && [0x66, 0x74, 0x79, 0x70].every((b, i) => head[4 + i] === b)))
    return { ok: false, rule: "KS-09", reason: "file content does not match extension (magic bytes)" };
  // A .txt/.csv that is really HTML/script markup is a stored-XSS shape
  // when later served inline.
  if (head && (ext === "txt" || ext === "csv")) {
    const headText = String.fromCharCode(...[...head].slice(0, 64)).toLowerCase();
    if (/^\s*<(script|html|!doctype|svg|iframe)\b/.test(headText))
      return { ok: false, rule: "KS-09", reason: "file content does not match extension (markup in text file)" };
  }
  // RIFF alone is also WAV/AVI; a real WebP carries "WEBP" at bytes 8-11.
  if (head && ext === "webp" && !(head.length >= 12 && [0x57, 0x45, 0x42, 0x50].every((b, i) => head[8 + i] === b)))
    return { ok: false, rule: "KS-09", reason: "file content does not match extension (magic bytes)" };
  return { ok: true };
}
export default createShield;
