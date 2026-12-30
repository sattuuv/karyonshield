// Shield Scanner (blueprint §7) — runs outside the app, zero runtime cost.
// Secrets are always reported masked, never in full.
const SECRET_PATTERNS = [
  ["OpenAI/AI API key", /\bsk-(proj-)?[A-Za-z0-9_-]{20,}\b/g],
  ["Groq API key", /\bgsk_[A-Za-z0-9]{20,}\b/g],
  ["Google API key", /\bAIza[0-9A-Za-z_-]{35}\b/g],
  ["AWS access key", /\bAKIA[0-9A-Z]{16}\b/g],
  ["GitHub token", /\bgh[pousr]_[A-Za-z0-9]{30,}\b/g],
  ["Slack token", /\bxox[baprs]-[A-Za-z0-9-]{10,}\b/g],
  ["Stripe live key", /\bsk_live_[A-Za-z0-9]{16,}\b/g],
  ["npm token", /\bnpm_[A-Za-z0-9]{36}\b/g],
  ["Telegram bot token", /\b\d{8,10}:[A-Za-z0-9_-]{35}\b/g],
  ["JWT (possible service-role key)", /\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b/g],
  ["Database connection string with password", /\b(postgres(ql)?|mysql|mongodb(\+srv)?|redis|amqp):\/\/[^:\s/'"]+:[^@\s/'"]+@/gi],
  ["Private key block", /-----BEGIN (RSA |EC |OPENSSH |ENCRYPTED )?PRIVATE KEY-----/g],
  // Quoted assignment, and unquoted .env-style assignment (the common leak
  // shape: `API_KEY=abcd…` with no quotes). Placeholder-ish values are
  // filtered in scanTextForSecrets.
  ["Resend API key", /\bre_[A-Za-z0-9]{24,}\b/g],
  ["Generic secret assignment", /\b(api[_-]?key|secret|password|token)\s*[:=]\s*['"][^'"]{12,}['"]/gi],
  // Unquoted .env value: base64 (+/=) and password punctuation included,
  // so API_KEY=abcd+efgh/…== and password=P@ss…#… are not missed.
  ["Generic secret assignment", /\b(api[_-]?key|secret|password|token)\s*[:=]\s*[A-Za-z0-9_+\/=\-]{16,}/gi],
  ["Generic secret assignment", /\b(password)\s*[:=]\s*\S{12,}/gi],
];
// Placeholder only when the VALUE starts with it: a real secret that merely
// contains "your" later in the string must still be reported.
const PLACEHOLDER = /(process\.env|import\.meta|<[^>]+>|\$\{|xxxx)|[:=]\s*['"]?(your|example|placeholder|changeme)[-_ ]/i;
const mask = (s) => s.length <= 8 ? "••••" : s.slice(0, 4) + "••••" + s.slice(-2);

export function scanTextForSecrets(text = "", source = "text") {
  const findings = [];
  const spans = []; // one secret = one finding, even if two patterns match it
  for (const [name, re] of SECRET_PATTERNS) {
    for (const m of String(text).matchAll(re)) {
      if (PLACEHOLDER.test(m[0])) continue;
      const start = m.index, end = m.index + m[0].length;
      if (spans.some(([a, b]) => start < b && end > a)) continue;
      spans.push([start, end]);
      findings.push({ severity: "critical", type: name, source, masked: mask(m[0]),
        fix: "Rotate this key now, move it to platform secret store, purge from git history." });
    }
  }
  return findings;
}

export function scanHeaders(headers = {}) {
  const h = Object.fromEntries(Object.entries(headers).map(([k, v]) => [k.toLowerCase(), v]));
  const checks = [
    ["content-security-policy", "Add a Content-Security-Policy header (Shield sets one by default)."],
    ["strict-transport-security", "Enable HSTS so browsers never downgrade to HTTP."],
    ["x-content-type-options", "Set X-Content-Type-Options: nosniff."],
    ["referrer-policy", "Set a Referrer-Policy."],
    ["x-frame-options", "Prevent clickjacking with X-Frame-Options or CSP frame-ancestors."],
  ];
  const findings = checks.filter(([name]) => !h[name] && !(name === "x-frame-options" && /frame-ancestors/.test(h["content-security-policy"] || "")))
    .map(([name, fix]) => ({ severity: "medium", type: `Missing header: ${name}`, fix }));
  const score = Math.max(0, 100 - findings.length * 15);
  return { score, findings };
}

/** PQ Transport Guard assessment from observed TLS facts (§15.1). */
export function assessTransport({ tlsVersion = "", keyExchange = "", certDaysLeft = null } = {}) {
  const findings = [];
  const tls13 = /1\.3(?!\d)/.test(tlsVersion); // "TLSv1.30" is not 1.3
  // Accept both spellings: "X25519MLKEM768" and "X25519+ML-KEM-768".
  const pq = /ml-?kem|kyber/i.test(keyExchange);
  if (!tls13) findings.push({ severity: "high", type: "TLS below 1.3", fix: "Enable TLS 1.3 on your host/CDN." });
  if (!pq) findings.push({ severity: "medium", type: "No post-quantum key exchange",
    fix: "Enable hybrid X25519+ML-KEM-768 (Cloudflare: SSL/TLS → Edge Certificates → Post-quantum; or update your TLS stack). Protects against harvest-now-decrypt-later." });
  if (certDaysLeft !== null && !Number.isFinite(certDaysLeft)) findings.push({ severity: "medium",
    type: "Certificate expiry unknown", fix: "Check the certificate expiry date." });
  else if (certDaysLeft !== null && certDaysLeft < 14) findings.push({ severity: "high",
    type: certDaysLeft < 0 ? `Certificate expired ${-certDaysLeft} days ago` : `Certificate expires in ${certDaysLeft} days`,
    fix: "Renew/auto-renew the certificate now." });
  return { postQuantumReady: tls13 && pq, findings };
}
