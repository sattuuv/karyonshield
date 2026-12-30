// Karyon Shield crypto half (blueprint §14–15). Standard audited primitives
// only — never invent our own encryption.
import { randomBytes, createCipheriv, createDecipheriv, generateKeyPairSync, sign, verify, scrypt, timingSafeEqual } from "node:crypto";
import { promisify } from "node:util";
const scryptAsync = promisify(scrypt);

// ---- Secrets Vault: AES-256-GCM envelope encryption -----------------------
function masterKey(key) {
  const buf = Buffer.isBuffer(key) ? key : Buffer.from(String(key), /^[0-9a-f]{64}$/i.test(String(key)) ? "hex" : "base64");
  if (buf.length !== 32) throw new Error("master key must be 32 bytes (64 hex chars or base64)");
  return buf;
}
function gcmEncrypt(key, plaintext) {
  const nonce = randomBytes(12);
  const c = createCipheriv("aes-256-gcm", key, nonce);
  const ct = Buffer.concat([c.update(plaintext), c.final()]);
  return { nonce: nonce.toString("base64"), tag: c.getAuthTag().toString("base64"), ct: ct.toString("base64") };
}
function gcmDecrypt(key, { nonce, tag, ct }) {
  const nonceBuf = Buffer.from(String(nonce || ""), "base64");
  const tagBuf = Buffer.from(String(tag || ""), "base64");
  // Reject truncated tags/nonces: Node accepts a 4-byte GCM tag, which
  // would silently weaken tamper resistance to ~2^32 if a record is edited.
  if (nonceBuf.length !== 12 || tagBuf.length !== 16)
    throw new Error("invalid vault record (nonce/tag length)");
  const d = createDecipheriv("aes-256-gcm", key, nonceBuf);
  d.setAuthTag(tagBuf);
  return Buffer.concat([d.update(Buffer.from(ct, "base64")), d.final()]);
}
/** Encrypt a secret. Store the returned object anywhere; master key stays in platform secret store. */
export function encryptSecret(plaintext, key) {
  const mk = masterKey(key), dek = randomBytes(32);
  return { v: 1, alg: "AES-256-GCM", data: gcmEncrypt(dek, Buffer.from(String(plaintext))), wrappedKey: gcmEncrypt(mk, dek) };
}
export function decryptSecret(record, key) {
  const dek = gcmDecrypt(masterKey(key), record.wrappedKey);
  return gcmDecrypt(dek, record.data).toString("utf8");
}
/** Key rotation: re-wrap the data key under a new master key, data untouched. */
export function rotateMasterKey(record, oldKey, newKey) {
  const dek = gcmDecrypt(masterKey(oldKey), record.wrappedKey);
  return { ...record, wrappedKey: gcmEncrypt(masterKey(newKey), dek) };
}
export const generateMasterKey = () => randomBytes(32).toString("hex");

// ---- Signed Everything: Ed25519 now, ML-DSA-65 is the PQ path (§15.4) -----
export function generateSigningKeys() {
  const { publicKey, privateKey } = generateKeyPairSync("ed25519");
  return {
    publicKey: publicKey.export({ type: "spki", format: "pem" }),
    privateKey: privateKey.export({ type: "pkcs8", format: "pem" }),
  };
}
// Canonical JSON (sorted keys, recursively): a pack that round-trips
// through a store that reorders keys (e.g. Postgres JSONB) must still
// verify. Signing uses canonical form; verification also accepts the
// legacy plain-JSON.stringify form so packs signed by v0.1 keep working.
function canonicalJson(v) {
  // NaN/Infinity must not canonicalize to "null" (a signed {a:null} pack
  // would otherwise verify after tampering a to NaN in-process).
  if (typeof v === "number" && !Number.isFinite(v)) return JSON.stringify("__" + String(v) + "__");
  if (v === null || typeof v !== "object") return JSON.stringify(v);
  if (Array.isArray(v)) return "[" + v.map(canonicalJson).join(",") + "]";
  return "{" + Object.keys(v).sort().map((k) => JSON.stringify(k) + ":" + canonicalJson(v[k])).join(",") + "}";
}
export function signRulePack(pack, privateKeyPem) {
  const body = Buffer.from(canonicalJson(pack));
  return { pack, alg: "Ed25519", signature: sign(null, body, privateKeyPem).toString("base64") };
}
export function verifyRulePack(signed, publicKeyPem) {
  try {
    if (!signed || typeof signed !== "object" || signed.pack === undefined) return false;
    if (signed.alg !== undefined && signed.alg !== "Ed25519") return false; // no alg confusion/downgrade
    const sig = Buffer.from(String(signed.signature || ""), "base64");
    if (verify(null, Buffer.from(canonicalJson(signed.pack)), publicKeyPem, sig)) return true;
    // Legacy fallback only for plain-JSON packs: JSON.stringify collapses
    // NaN/Infinity to null, so a tampered {a:NaN} must not verify against
    // a signature over {a:null} through the legacy form.
    const hasNonJson = (v) => typeof v === "number" ? !Number.isFinite(v)
      : v && typeof v === "object" ? Object.values(v).some(hasNonJson) : false;
    return !hasNonJson(signed.pack) &&
      verify(null, Buffer.from(JSON.stringify(signed.pack)), publicKeyPem, sig);
  } catch { return false; }
}

// ---- Auth Crypto: Argon2id when @node-rs/argon2 is installed, else scrypt -
export async function hashPassword(password) {
  let argon = null;
  try { argon = await import("@node-rs/argon2"); } catch { /* not installed: scrypt fallback */ }
  // If Argon2id is installed but hashing fails, surface the error instead
  // of silently downgrading the stored hash to scrypt.
  if (argon) return argon.hash(password, { algorithm: argon.Algorithm.Argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
  const salt = randomBytes(16);
  const hash = await scryptAsync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `scrypt$32768$8$1$${salt.toString("base64")}$${hash.toString("base64")}`;
}
export async function verifyPassword(password, stored) {
  // A malformed/corrupt stored hash is a failed login, never a 500, and
  // attacker-influenced cost params must not turn verify into a memory DoS.
  try {
    if (typeof stored !== "string" || !stored) return false;
    if (stored.startsWith("$argon2")) {
      const argon = await import("@node-rs/argon2");
      return await argon.verify(stored, password);
    }
    const [kind, Ns, rs, ps, salt, hash] = stored.split("$");
    const N = +Ns, r = +rs, p = +ps;
    if (kind !== "scrypt" || !salt || !hash) return false;
    if (!Number.isInteger(N) || N < 1024 || N > 1048576 || (N & (N - 1)) !== 0) return false;
    if (!Number.isInteger(r) || r < 1 || r > 32 || !Number.isInteger(p) || p < 1 || p > 16) return false;
    const expected = Buffer.from(hash, "base64");
    if (expected.length !== 64) return false;
    const calc = await scryptAsync(password, Buffer.from(salt, "base64"), 64,
      { N, r, p, maxmem: 64 * 1024 * 1024 });
    return timingSafeEqual(calc, expected);
  } catch { return false; }
}
export const newSessionToken = () => randomBytes(32).toString("base64url");
