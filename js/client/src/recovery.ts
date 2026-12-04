import { b64, type Bytes, concat, labelled, random, unb64 } from "./encoding.js";
import { AuthError } from "./errors.js";

const DIGITS = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";

function digits(bytes: Uint8Array): string {
  let acc = 0;
  let bits = 0;
  let out = "";
  for (const b of bytes) {
    acc = ((acc << 8) | b) & 0xffff;
    for (bits += 8; bits >= 5; ) out += DIGITS[(acc >> (bits -= 5)) & 31];
  }
  return bits ? out + DIGITS[(acc << (5 - bits)) & 31] : out;
}

function undigits(text: string, length: number): Bytes {
  const out: number[] = [];
  let acc = 0;
  let bits = 0;
  for (const c of text) {
    acc = ((acc << 5) | DIGITS.indexOf(c)) & 0xfff;
    if ((bits += 5) >= 8) out.push((acc >> (bits -= 8)) & 255);
  }
  if (out.length !== length || acc & ((1 << bits) - 1)) throw new AuthError("recovery_key_invalid");
  return Uint8Array.from(out);
}

const checksum = async (key: Bytes) => new Uint8Array(await crypto.subtle.digest("SHA-256", key)).slice(0, 2);

/** A new recovery key: 32 random bytes. */
export const newRecoveryKeyBytes = (): Bytes => random(32);

/** The text of a recovery key: 56 characters in groups of four. Show it once. */
export async function recoveryKeyText(key: Bytes): Promise<string> {
  return (digits(key) + digits(await checksum(key))).match(/.{4}/g)?.join("-") ?? "";
}

/** The bytes of a recovery key that a person typed. Case, dashes and spaces do not matter; O reads as 0, I and L as 1. */
export async function parseRecoveryKey(text: string): Promise<Bytes> {
  const clean = text.toUpperCase().replace(/[-\s]/g, "").replace(/O/g, "0").replace(/[IL]/g, "1");
  if (clean.length !== 56 || [...clean].some((c) => !DIGITS.includes(c))) throw new AuthError("recovery_key_invalid");
  const key = undigits(clean.slice(0, 52), 32);
  if (digits(await checksum(key)) !== clean.slice(52)) throw new AuthError("recovery_key_invalid");
  return key;
}

const PKCS8_ED25519 = Uint8Array.from([48, 46, 2, 1, 0, 48, 5, 6, 3, 43, 101, 112, 4, 34, 4, 32]);

async function derive(namespace: string, key: Bytes, purpose: string): Promise<Bytes> {
  const ikm = await crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveBits"]);
  const info = labelled([namespace, purpose], []);
  return new Uint8Array(await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info }, ikm, 256));
}

/** The Ed25519 key of a recovery key: HKDF-SHA256 with the info `<namespace>/recovery-key` (spec 06). */
async function signer(namespace: string, key: Bytes): Promise<CryptoKey> {
  const seed = await derive(namespace, key, "/recovery-key");
  return crypto.subtle.importKey("pkcs8", concat(PKCS8_ED25519, seed), "Ed25519", true, ["sign"]);
}

/** The ML-DSA-65 key pair of a recovery key: FIPS 204 key generation from the seed HKDF-SHA256 with the info
 * `<namespace>/recovery-key-mldsa` (spec 06). WebCrypto has no ML-DSA: `@noble/post-quantum` does it, loaded on first
 * use. */
async function mldsaKeys(namespace: string, key: Bytes): Promise<{ publicKey: Uint8Array; secretKey: Uint8Array }> {
  const seed = await derive(namespace, key, "/recovery-key-mldsa");
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  try {
    return ml_dsa65.keygen(seed);
  } finally {
    seed.fill(0);
  }
}

/** The verifier of a recovery key, as the server stores it: the signer's Ed25519 public key, base64url. */
export async function recoveryVerifier(namespace: string, key: Bytes): Promise<string> {
  const jwk = await crypto.subtle.exportKey("jwk", await signer(namespace, key));
  if (!jwk.x) throw new AuthError("key");
  return jwk.x;
}

/** The ML-DSA-65 public key of the composite verifier, base64url. */
export async function recoveryVerifierMldsa(namespace: string, key: Bytes): Promise<string> {
  const { publicKey, secretKey } = await mldsaKeys(namespace, key);
  secretKey.fill(0);
  return b64(publicKey);
}

/** What a recovery with the key signs: `<namespace>/recovery-proof`, the challenge and the user ID. */
export const recoveryMessage = (namespace: string, challenge: string, user: string): Bytes =>
  labelled([namespace, "/recovery-proof"], [unb64(challenge), unb64(user)]);

/** What a signed-in client signs to make the verifier composite: `<namespace>/recovery-upgrade`. */
export const upgradeMessage = (namespace: string, challenge: string, user: string): Bytes =>
  labelled([namespace, "/recovery-upgrade"], [unb64(challenge), unb64(user)]);

/** The Ed25519 signature of a recovery key over `message`. */
export async function ed25519Signature(namespace: string, key: Bytes, message: Bytes): Promise<string> {
  return b64(await crypto.subtle.sign("Ed25519", await signer(namespace, key), message));
}

/** The signature of a recovery with the key: Ed25519 over {@link recoveryMessage}. */
export async function recoverySignature(namespace: string, key: Bytes, challenge: string, user: string): Promise<string> {
  return ed25519Signature(namespace, key, recoveryMessage(namespace, challenge, user));
}

/** Signs `message` with the ML-DSA-65 key pair: pure ML-DSA, empty context, hedged unless `deterministic`. Zeroes the
 * secret key. */
async function mldsaSign(keys: { publicKey: Uint8Array; secretKey: Uint8Array }, message: Bytes, deterministic: boolean): Promise<string> {
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  try {
    return b64(ml_dsa65.sign(message, keys.secretKey, deterministic ? { extraEntropy: false } : {}));
  } finally {
    keys.secretKey.fill(0);
  }
}

/** The ML-DSA-65 signature of a recovery key over `message`: pure ML-DSA, empty context, hedged unless
 * `deterministic` (for test vectors). */
export async function mldsaSignature(namespace: string, key: Bytes, message: Bytes, deterministic = false): Promise<string> {
  return mldsaSign(await mldsaKeys(namespace, key), message, deterministic);
}

/** The fields of a composite proof with the recovery key over `message`: both signatures and the ML-DSA-65 key. */
export async function compositeProof(
  namespace: string,
  key: Bytes,
  message: Bytes,
): Promise<{ signature: string; verifier_mldsa: string; signature_mldsa: string }> {
  const keys = await mldsaKeys(namespace, key);
  return {
    signature: await ed25519Signature(namespace, key, message),
    verifier_mldsa: b64(keys.publicKey),
    signature_mldsa: await mldsaSign(keys, message, false),
  };
}
