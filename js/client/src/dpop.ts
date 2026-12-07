import { b64, random, utf8 } from "./encoding.js";

/** The public part of a session key, as the proof's header carries it. */
export interface PublicJwk {
  kty: "EC";
  crv: "P-256";
  x: string;
  y: string;
}

/** A new session key: ES256, non-extractable. A script on the page can use it but cannot copy it. */
export async function newSessionKey(): Promise<CryptoKeyPair> {
  return crypto.subtle.generateKey({ name: "ECDSA", namedCurve: "P-256" }, false, ["sign", "verify"]);
}

async function publicJwk(key: CryptoKey): Promise<PublicJwk> {
  const { x, y } = await crypto.subtle.exportKey("jwk", key);
  return { kty: "EC", crv: "P-256", x: x ?? "", y: y ?? "" };
}

/** `ath`: the hash of the access token. */
export async function ath(token: string): Promise<string> {
  return b64(await crypto.subtle.digest("SHA-256", utf8(token)));
}

/** A DPoP proof (RFC 9449, spec 04) for one request. `htu` is the URL without query and fragment. */
export async function prove(
  keys: CryptoKeyPair,
  method: string,
  htu: string,
  nonce: string | undefined,
  token: string | undefined,
): Promise<string> {
  const header = { alg: "ES256", typ: "dpop+jwt", jwk: await publicJwk(keys.publicKey) };
  const claims: Record<string, string | number> = {
    jti: b64(random(16)),
    htm: method,
    htu,
    iat: Math.floor(Date.now() / 1000),
  };
  if (token !== undefined) claims.ath = await ath(token);
  if (nonce !== undefined) claims.nonce = nonce;
  const input = `${b64(utf8(JSON.stringify(header)))}.${b64(utf8(JSON.stringify(claims)))}`;
  const signature = await crypto.subtle.sign({ name: "ECDSA", hash: "SHA-256" }, keys.privateKey, utf8(input));
  return `${input}.${b64(signature)}`;
}
