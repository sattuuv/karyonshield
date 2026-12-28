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
  const d = createDecipheriv("aes-256-gcm", key, Buffer.from(nonce, "base64"));
  d.setAuthTag(Buffer.from(tag, "base64"));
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
export function signRulePack(pack, privateKeyPem) {
  const body = Buffer.from(JSON.stringify(pack));
  return { pack, alg: "Ed25519", signature: sign(null, body, privateKeyPem).toString("base64") };
}
export function verifyRulePack(signed, publicKeyPem) {
  try {
    return verify(null, Buffer.from(JSON.stringify(signed.pack)), publicKeyPem, Buffer.from(signed.signature, "base64"));
  } catch { return false; }
}

// ---- Auth Crypto: Argon2id when @node-rs/argon2 is installed, else scrypt -
export async function hashPassword(password) {
  try {
    const argon = await import("@node-rs/argon2");
    return await argon.hash(password, { algorithm: argon.Algorithm.Argon2id, memoryCost: 19456, timeCost: 2, parallelism: 1 });
  } catch {
    const salt = randomBytes(16);
    const hash = await scryptAsync(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
    return `scrypt$32768$8$1$${salt.toString("base64")}$${hash.toString("base64")}`;
  }
}
export async function verifyPassword(password, stored) {
  if (stored.startsWith("$argon2")) {
    const argon = await import("@node-rs/argon2");
    return argon.verify(stored, password);
  }
  const [, N, r, p, salt, hash] = stored.split("$");
  const calc = await scryptAsync(password, Buffer.from(salt, "base64"), 64,
    { N: +N, r: +r, p: +p, maxmem: 64 * 1024 * 1024 });
  const expected = Buffer.from(hash, "base64");
  return calc.length === expected.length && timingSafeEqual(calc, expected);
}
export const newSessionToken = () => randomBytes(32).toString("base64url");
