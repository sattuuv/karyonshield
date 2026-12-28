# 🛡️ Karyon Shield

**Post-quantum-ready, open-source security layer for any web app.**
Attack blocking + secrets vault + auth crypto + scanner, in one free package.
No request cap, no paid WAF bill, no DNS move required.

> Honest promise: Shield blocks the common automated attacks behind most
> small-app breaches and alerts early on the rest. It does not replace
> patching, MFA, least-privilege keys, or fixing broken access control.
> Nothing is "100% hack-proof" — anyone claiming that is selling something.

## Install (Next.js)
```ts
// middleware.ts
import { shield } from "@karyon/shield/next";
export default shield({ mode: "monitor" }); // watch first, block after review
export const config = { matcher: ["/((?!_next/static|favicon.ico).*)"] };
```
Express: `app.use(shield({ mode: "monitor" }))` from `@karyon/shield/express`.
Any other stack (PHP/Python/WordPress): Cloudflare Worker proxy from
`@karyon/shield/worker` — zero code change in your app.

## What it blocks (KS rules)
`.env`/`.git`/config probes · SQLi/XSS/command/template injection · path
traversal · SSRF to cloud metadata · credential stuffing (login throttling) ·
OTP/signup abuse · scanner bots · rate limiting · malicious uploads ·
missing security headers/CORS · admin-surface alerts · oversized payloads.
Monitor mode first (log only), then block mode. Kill switch:
`KARYON_SHIELD=off`. Static assets bypass; normal routes fail open.

## Crypto half
- **Secrets Vault** — AES-256-GCM envelope encryption with master-key rotation.
- **Auth Crypto** — Argon2id password hashing (scrypt fallback), session tokens.
- **Signed rule packs** — Ed25519 today, ML-DSA-65 post-quantum path.
- **PQ Transport Guard** — checks TLS 1.3 + hybrid X25519+ML-KEM-768 readiness.
Standard audited primitives only. We never invent our own encryption.

## Scanner
Finds leaked API keys (masked in reports), missing security headers, and
post-quantum transport gaps, with plain-language fixes.

## Measured (v0.1, local)
- 102 attack payloads blocked, 60+ normal requests allowed (test suite).
- Rule engine: p50 ~0.010 ms, p95 ~0.017 ms per request (20k requests, re-measured 2026-12-28).
  Full middleware overhead in your app will be higher but still sub-ms class;
  run `npm run bench` and measure in your own stack before quoting numbers.

## Develop
```bash
npm test     # attack + false-positive + crypto suite
npm run bench
npm run demo # http://localhost:8787 — try /.env
```
Full design: [BLUEPRINT.md](./BLUEPRINT.md) — one merged blueprint
(security + crypto + performance), locked 2026-12-26.

MIT © Satyendra Kumar / Karyon AI Labs
