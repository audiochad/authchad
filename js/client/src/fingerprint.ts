import { type Bytes, concat, unb64, utf8 } from "./encoding.js";
import { AuthError } from "./errors.js";

/** The canonical JWK of a public key (RFC 7638 members, sorted, no spaces), or an error if `text` is not one. */
async function canonical(text: string): Promise<string> {
  let jwk: Record<string, unknown>;
  try {
    jwk = JSON.parse(text) as Record<string, unknown>;
  } catch {
    throw new AuthError("malformed");
  }
  const str = (k: string) => (typeof jwk[k] === "string" ? (jwk[k] as string) : "");
  let made: string;
  if (jwk.kty === "EC" && jwk.crv === "P-256") {
    made = JSON.stringify({ crv: "P-256", kty: "EC", x: str("x"), y: str("y") });
    await check({ kty: "EC", crv: "P-256", x: str("x"), y: str("y") }, { name: "ECDSA", namedCurve: "P-256" });
  } else if (jwk.kty === "OKP" && jwk.crv === "Ed25519") {
    made = JSON.stringify({ crv: "Ed25519", kty: "OKP", x: str("x") });
    await check({ kty: "OKP", crv: "Ed25519", x: str("x") }, { name: "Ed25519" });
  } else {
    throw new AuthError("malformed");
  }
  if (made !== text) throw new AuthError("malformed");
  return made;
}

async function check(jwk: JsonWebKey, algorithm: EcKeyImportParams | Algorithm): Promise<void> {
  try {
    await crypto.subtle.importKey("jwk", jwk, algorithm, true, ["verify"]);
  } catch {
    throw new AuthError("malformed");
  }
}

/** The fingerprint of a device's keys (spec 07): the first 80 bits of SHA-256 over the canonical JWK, followed by the
 * X25519 key if the device sent one, as upper-case hex in groups of four. */
export async function deviceFingerprint(publicKey: string, encKey?: string | null): Promise<string> {
  const enc: Bytes = encKey ? unb64(encKey) : new Uint8Array();
  if (encKey && enc.length !== 32) throw new AuthError("malformed");
  const hash = new Uint8Array(await crypto.subtle.digest("SHA-256", concat(utf8(await canonical(publicKey)), enc)));
  const hex = Array.from(hash.slice(0, 10), (b) => b.toString(16).padStart(2, "0").toUpperCase());
  return [0, 2, 4, 6, 8].map((i) => `${hex[i]}${hex[i + 1]}`).join("-");
}
