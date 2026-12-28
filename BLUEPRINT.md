# Karyon Shield — FINAL Blueprint (Locked)
Status: FINAL — blueprint only, no code built yet (owner decision 2026-12-26)
Date: 2026-12-26 · Owner: Satyendra Kumar / Karyon AI Labs
Repo (to create): `sattuuv/karyonshield` · Site: `shield.karyonailabs.org`
Package: `@karyon/shield` · Licence: MIT · Price: free, open-source first

## 0. ONE blueprint, two halves (clarified 2026-12-26)
Crypto and security are NOT separate blueprints or separate products.
This single file is the whole plan, and build will follow it as one:
- Security half (§1–13): attack-blocking rules KS-01..13, scanner,
  dashboard/alerts, build phases, repo structure.
- Crypto half (§14–15): PQ transport, secrets vault, auth crypto,
  signed rule packs/logs — the centre the security half wraps around.
- Performance guardrails (§16): the mix must not slow or break the app.
One repo (`karyonshield`), one package (`@karyon/shield`), modules in
separate folders inside it, one install for the user.

## 1. What it is
A free, open-source, drop-in security shield for any web app. One install
blocks common hacking attempts, watches login/API abuse, scans for leaked
secrets, and alerts the owner in plain language. Self-hostable, no request
cap, no paid WAF bill, no DNS move required.

Tagline: "Paid WAF ka bill band. 2 line mein apni app ke aage shield lagao."

## 2. Honest limits (public promise, never overclaim)
Shield stops automated, high-volume attacks behind most small-app breaches
and alerts early on the rest. It does NOT replace patching, MFA,
least-privilege API keys, backups, or fixing broken access control in app
code. It cannot by itself stop a framework zero-day, a stolen valid
session, a compromised dependency, or social engineering. Marketing copy
must say "blocks common attacks", never "100% hack-proof".

## 3. Why this wins (competitor gap, checked 2026-12-26)
- SDK tools (e.g. Arcjet): run inside the app with route/user context, but
  paid plans start ~$25/month and free tiers cap requests, after which
  protection stops.
- Edge WAFs (e.g. Cloudflare): strong at the network edge, but need traffic
  routed through them and richer rules sit in paid plans; they cannot see
  app session/user context.
- Scanners (Snyk/Semgrep class): find code/dependency/secret problems before
  shipping, but block nothing at runtime.
Karyon Shield = all three layers in one free open-source product, tuned for
indie devs and small teams, with a simple dashboard and Hinglish-friendly
plain-language alerts. That combination is the differentiator.

## 4. Locked decisions
| Decision | Locked choice |
|---|---|
| Name | Karyon Shield |
| Model | Open-source first (MIT), self-hostable; paid hosted dashboard only after users join |
| First stacks | Next.js + Express/Node middleware; Cloudflare Worker proxy for any other stack (PHP, Python, WordPress…) |
| Default mode | `monitor` (log only) → owner switches to `block` after reviewing logs |
| Storage | Pluggable: in-memory (dev) / Redis-Upstash / Supabase / Cloudflare KV-D1 |
| Privacy | No request-body logging by default; IPs hashed in logs; secrets redacted everywhere |
| Failure behaviour | Fail-open for normal pages, fail-closed option for login/admin/payment routes |
| Performance budget | <5 ms added locally per request; no external call on the hot path by default |
| Palette | Deep slate + emerald (safe) + amber (warning) + red (attack) — its own scheme, not journal B/W, not ClipVault navy/red |
| First real users | ClipVault + karyonailabs.org in monitor mode |
| Showcase | Forge + main site listing only after live and verified |

## 5. Architecture
```
Visitor / Attacker
        │
        ▼
┌─────────────────────────────┐   rules.json (signed, auto-updated)
│  Karyon Shield Middleware   │◄── virtual patches for new CVEs
│  risk score per request     │
└──────┬───────────────┬──────┘
  allow│          block/challenge (403 / delay / Turnstile)
       ▼
   Your Web App        └──► Event log ──► Dashboard + Alerts
                                              (Telegram/Discord/email/webhook)
Scanner (CLI + web) ──► URL scan + repo secret/dependency scan ──► score + fixes
```

Risk scoring: each rule adds points; thresholds decide allow / challenge /
block. One weak signal never blocks a real user; combined signals do.
Repeated attacks from one IP → temporary auto-ban with owner unban.

## 6. Rule catalogue (MVP)
- KS-01 Secret/config probes: `/.env`, `/.git/*`, `*.sql`, backups, config
  files, `/wp-admin`, `/phpmyadmin` on non-WordPress apps → block + alert.
- KS-02 Injection: SQLi, XSS, command injection, template injection patterns
  in URL/query/headers/body (decoded + normalised before matching).
- KS-03 Path traversal & LFI/RFI: `../`, encoded variants, null byte.
- KS-04 SSRF: requests/params pointing at 169.254.169.254, localhost,
  private IP ranges, cloud metadata hostnames.
- KS-05 Credential stuffing: per-IP + per-account login throttling,
  progressive delay, breached-password check hook, new-device/country flag.
- KS-06 OTP/signup abuse: strict per-IP/per-phone/per-email limits, disposable
  email flag, honeypot field.
- KS-07 Bot/scanner: known scanner user-agents, headless signals, impossible
  header combos, honeypot routes; challenge only when risk is high.
- KS-08 Rate limiting: per IP/account/route/API-key token bucket; stricter
  presets for login, OTP, reset, search, AI endpoints (cost protection).
- KS-09 Upload guard: extension + MIME + magic-byte checks, size limits,
  executable/script rejection, zip-bomb guard.
- KS-10 Headers & CORS: auto CSP/HSTS/X-Content-Type-Options/Referrer/
  Permissions/frame headers; CORS allowlist enforcement; cookie flag audit.
- KS-11 Admin protection: IP allowlist option, extra challenge, instant
  alert on admin login from a new place.
- KS-12 Payload guard: body-size caps, content-type enforcement, JSON depth/
  size limits (DoS via giant payloads).
- KS-13 Virtual patching: signed rule updates for newly exploited CVEs
  (CISA KEV-driven) so apps are protected before they patch.

## 7. Scanner (MVP)
- URL scan: exposed `.env`/`.git`, missing headers, open admin, directory
  listing, cookie flags, CORS misconfig, mixed content → score /100 +
  copy-paste fixes in plain language.
- Repo scan: committed secrets and API keys (including AI provider keys),
  `.env` tracked in git, vulnerable dependencies, lockfile problems.
- Output: terminal report + shareable web report; re-scan alerts on new
  critical findings. Secrets found are shown masked, never in full.

## 8. Dashboard & alerts (MVP)
- Live attack feed: time, route, rule, severity, country, action taken.
- Summaries: attacks blocked today/week, top targeted routes, top attacker
  IPs, login-abuse attempts, scanner score trend.
- Instant alerts (Telegram/Discord/email/webhook) only for critical events:
  secret probe, admin anomaly, mass login failures, scanner critical.
  Daily digest for the rest — no alert spam.
- One-click actions: ban/unban IP, switch monitor/block, edit allowlist.

## 9. Developer experience
```ts
// Next.js — middleware.ts
import { shield } from "@karyon/shield/next";
export default shield({ mode: "monitor" });
```
```js
// Express
app.use(shield({ mode: "monitor", routes: { "/login": "strict" } }));
```
Presets: `blog`, `saas`, `ecommerce`, `api`, `ai-app` (AI endpoint cost +
prompt-abuse limits). Sensible defaults; every rule can be tuned or disabled
per route. Docs with copy-paste setup for Vercel, Cloudflare, Railway, VPS.

## 10. Build phases & acceptance criteria
Phase 1 — Core middleware (Next.js + Express): KS-01…KS-10, KS-12,
monitor/block, structured logs. Done when: 100+ attack payloads blocked in
block mode, 50+ normal requests pass untouched, <5 ms overhead measured.
Phase 2 — Cloudflare Worker proxy (any stack) + presets + docs.
Done when: a plain PHP/HTML demo site is protected with zero code change.
Phase 3 — Scanner CLI + web scan at shield.karyonailabs.org with live
attack-simulator demo (safe payloads against our own demo app only).
Done when: scanner catches planted `.env`/key/header issues in a test repo
and site, with masked secrets and correct fixes.
Phase 4 — Dashboard + alerts + signed rule updates (KS-13).
Done when: critical test attack produces a Telegram/Discord alert within
1 minute and appears in the feed; daily digest works.
Phase 5 — Real rollout: ClipVault + karyonailabs.org monitor mode → review
false positives → block mode → Forge/main listing → launch reel.
Done when: 7 days of logs reviewed, no real user blocked, owner sign-off.

Later (v2+): Python/PHP packages, AI anomaly scoring (free-tier, optional),
IDOR/authz audit helper, supply-chain typosquat monitor, hosted dashboard.

## 11. Repo structure (when building starts)
```
karyonshield/
  packages/core        rule engine, risk scoring, presets
  packages/next        Next.js middleware adapter
  packages/express     Express adapter
  packages/worker      Cloudflare Worker proxy
  packages/scanner     CLI + URL/repo checks
  apps/site            shield.karyonailabs.org (demo, docs, scan box)
  apps/dashboard       attack feed, alerts config
  rules/               signed rule packs + CVE virtual patches
  tests/               attack payload suite + false-positive suite
```

## 12. Content angle (@karyonailabs)
Hooks: live `.env` attack blocked on screen; scanner finding a leaked AI
key; credential-stuffing bot dying at login; "Arcjet/Cloudflare paid rules
vs free open-source Shield". Style rules apply: real UI, pain + price + ₹0
in first 3 seconds, karyon_bot thumbnail.

## 13. Owner-only steps (batched, when build is ordered)
1. Create public GitHub repo `karyonshield` (connector cannot create repos).
2. Tap Allow on deploy/push cards.
3. Approve switch from monitor → block on ClipVault after log review.
Everything else Muse builds, tests and proves live. No code until owner
orders the build — blueprint finalised first, per 2026-12-26 decision.

## 14. Crypto stack (added 2026-12-26, owner asked beyond RSA/ECC/lattice)
Rule zero: never invent our own encryption. Use standard, audited libraries.
- Transport: TLS 1.3 with hybrid post-quantum key exchange
  X25519 + ML-KEM-768 where the platform supports it (ML-KEM = FIPS 203,
  lattice-based, NIST primary post-quantum standard). Hybrid = secure even
  if one half breaks.
- Data at rest: AES-256-GCM or ChaCha20-Poly1305 (authenticated encryption),
  per-record random nonce, keys in platform secret store / KMS, never in code.
- Passwords: Argon2id hashing (never encryption, never plain, never MD5/SHA1).
- Signatures (rule packs, webhooks, updates): Ed25519 today; ML-DSA-65
  (FIPS 204, lattice) as post-quantum path; SLH-DSA (FIPS 205, hash-based)
  as conservative backup for long-lived signing keys.
- Tokens/sessions: short-lived, rotating, httpOnly + Secure + SameSite
  cookies; refresh-token reuse detection.
- Randomness: OS CSPRNG only. No Math.random for anything security-related.
Harder-than-lattice options exist (code-based HQC/McEliece, hash-based
signatures, one-time pad, QKD, FHE/MPC) but are either backup standards,
impractical for web apps, or research-grade. Shield's edge is correct
standard crypto + blocking attacks, not exotic math. See chat explanation
2026-12-26.

## 15. Crypto-centred architecture (owner direction 2026-12-26)
Shield is built AROUND the crypto stack, not just beside it. New positioning:
"Karyon Shield — post-quantum-ready security layer for any web app."
Four crypto modules wrap the blocking rules (KS-01..13):
1. PQ Transport Guard — scanner + middleware check TLS version, cipher
   strength, certificate expiry, and whether hybrid X25519+ML-KEM-768
   post-quantum key exchange is active; plain-language fix guide per host
   (Cloudflare/Vercel/Nginx). Protects against harvest-now-decrypt-later.
2. Secrets Vault — envelope encryption for app secrets/API keys:
   AES-256-GCM data keys wrapped by a master key in platform secret store,
   automatic rotation schedule, leaked-key instant revoke + alert. Directly
   targets the .env/AI-key harvesting behind recent breaches.
3. Auth Crypto — Argon2id password hashing preset, breached-password check,
   short rotating session tokens with reuse detection, WebAuthn/passkey
   ready hooks, login anomaly alerts.
4. Signed Everything — rule packs, webhooks and updates signed (Ed25519 now,
   ML-DSA-65 post-quantum path); dashboard logs hash-chained so tampering
   with attack history is detectable; alerts carry a verifiable signature.
Honest boundary stays: crypto protects data and keys; the KS rules block
attacks; neither alone stops broken access control or a stolen session.
Together they are the product. Demo/reel hook: "RSA/ECC quantum se tootenge,
tumhari app post-quantum ready hai kya? Shield free mein check + fix karta hai."

## 16. Performance guardrails — Shield must not hinder the app
Owner concern 2026-12-26: mixed crypto + blocking must not slow or break
the host web app. Locked budgets, measured in Phase 1 acceptance tests:
- Normal page/API request: target 1–5 ms added, p95 < 10 ms, local rule
  evaluation only, no external network call on the hot path.
- Static assets, health checks, webhooks on allowlist: bypass, ~0 ms.
- Body inspection only on sensitive routes (login, upload, admin, forms)
  with a size cap; large uploads streamed, never fully buffered.
- Rate-limit counters in memory/edge KV with async sync; dashboard logging
  and alerts fully async (queue), never blocking the response.
- PQ hybrid TLS: slightly larger handshake (~1 KB extra) once per
  connection, then normal speed; session resumption keeps repeat visits fast.
- AES-256-GCM vault: hardware-accelerated, negligible for secret-size data;
  decrypt on demand + short in-memory cache, never per-request for all keys.
- Argon2id: intentionally ~200–300 ms, ONLY at login/password change —
  that slowness is the defence against password guessing, not a bug.
- Scanner runs outside the app (CLI/cron), zero runtime cost.
- Fail-open on normal routes if Shield errors; fail-closed only where owner
  opts in (login/admin/payment). Kill switch: one env var disables Shield
  instantly without redeploy of app logic.
- False-positive guard: monitor mode first, per-route presets, allowlist,
  one-click unban. Biggest real-world hindrance is wrongly blocking users,
  not milliseconds — design and testing treat it that way.
Acceptance: load test demo app with/without Shield; publish p50/p95 numbers
in README; no launch claim without measured numbers.
