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

/** The Ed25519 key of a recovery key: HKDF-SHA256 with the info `<namespace>/recovery-key` (spec 06). */
async function signer(namespace: string, key: Bytes): Promise<CryptoKey> {
  const ikm = await crypto.subtle.importKey("raw", key, "HKDF", false, ["deriveBits"]);
  const info = labelled([namespace, "/recovery-key"], []);
  const seed = await crypto.subtle.deriveBits({ name: "HKDF", hash: "SHA-256", salt: new Uint8Array(), info }, ikm, 256);
  return crypto.subtle.importKey("pkcs8", concat(PKCS8_ED25519, new Uint8Array(seed)), "Ed25519", true, ["sign"]);
}

/** The verifier of a recovery key, as the server stores it: the signer's public key, base64url. */
export async function recoveryVerifier(namespace: string, key: Bytes): Promise<string> {
  const jwk = await crypto.subtle.exportKey("jwk", await signer(namespace, key));
  if (!jwk.x) throw new AuthError("key");
  return jwk.x;
}

/** The signature of a recovery with the key, over `<namespace>/recovery-proof`, the challenge and the user ID. */
export async function recoverySignature(namespace: string, key: Bytes, challenge: string, user: string): Promise<string> {
  const message = labelled([namespace, "/recovery-proof"], [unb64(challenge), unb64(user)]);
  return b64(await crypto.subtle.sign("Ed25519", await signer(namespace, key), message));
}

