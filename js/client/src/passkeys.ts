import { b64, type Bytes, random, unb64 } from "./encoding.js";
import { AuthError } from "./errors.js";

/** The options of a new passkey, as the server sends them. Binary values are base64url. */
export interface CreationOptions {
  ceremony: string;
  challenge: string;
  user_id: string;
  user_name: string;
  display_name: string;
  rp_id: string;
  rp_name: string;
  algorithms: number[];
  exclude: string[];
}

/** The options of a passkey prompt, as the server sends them. */
export interface RequestOptions {
  ceremony: string;
  challenge: string;
  rp_id: string;
}

/** A new passkey, as the server reads it. */
export interface NewCredential {
  id: string;
  client_data_json: string;
  attestation_object: string;
}

/** A used passkey, as the server reads it. */
export interface Assertion {
  id: string;
  user_handle: string;
  client_data_json: string;
  authenticator_data: string;
  signature: string;
}

/** A passkey prompt's answer, and the PRF output if it was asked for and the authenticator gave one. */
export interface Created {
  credential: NewCredential;
  prf?: Bytes | undefined;
}

export interface Used {
  credential: Assertion;
  prf?: Bytes | undefined;
}

/** Makes and uses passkeys. The default uses `navigator.credentials`; tests and other hosts give their own. `prf` is
 * the input of the PRF extension, when the identity key must be unlocked. */
export interface Passkeys {
  create(options: CreationOptions, prf?: Uint8Array): Promise<Created>;
  get(options: RequestOptions, prf?: Uint8Array): Promise<Used>;
  /** The PRF output of one passkey, for an authenticator that gave none at creation. `rpId` is the one of the
   * ceremony's options, so that the browser finds the passkey when the page's host is not the RP ID. */
  prf(credential: Uint8Array, input: Uint8Array, rpId: string): Promise<Bytes>;
}

const buf = (bytes: Uint8Array): Bytes => new Uint8Array(bytes);

async function prompt(kind: "create" | "get", publicKey: object): Promise<PublicKeyCredential> {
  let found: Credential | null;
  try {
    found = await navigator.credentials[kind]({ publicKey } as CredentialCreationOptions & CredentialRequestOptions);
  } catch (e) {
    const name = (e as { name?: unknown }).name;
    if (name === "InvalidStateError") throw new AuthError("already_registered");
    if (name === "NotAllowedError" || name === "AbortError") throw new AuthError("cancelled");
    throw new AuthError("passkey_failed");
  }
  if (!found) throw new AuthError("passkey_failed");
  return found as PublicKeyCredential;
}

const extension = (prf?: Uint8Array) => (prf ? { extensions: { prf: { eval: { first: buf(prf) } } } } : {});

function prfOutput(c: PublicKeyCredential): Bytes | undefined {
  const results = c.getClientExtensionResults() as { prf?: { results?: { first?: BufferSource } } };
  const first = results.prf?.results?.first;
  if (!first) return undefined;
  const out = new Uint8Array(first instanceof ArrayBuffer ? first : first.buffer.slice(first.byteOffset, first.byteOffset + first.byteLength));
  return out.length === 32 ? out : undefined;
}

async function assert(challenge: Bytes, rpId: string | undefined, only: Uint8Array | undefined, prf?: Uint8Array) {
  return prompt("get", {
    challenge,
    userVerification: "required",
    ...(rpId ? { rpId } : {}),
    ...(only ? { allowCredentials: [{ type: "public-key", id: buf(only) }] } : {}),
    ...extension(prf),
  });
}

/** The browser's passkeys. Call each flow that uses them from a click: a browser can refuse a prompt without one. */
export const browserPasskeys: Passkeys = {
  async create(o, prf) {
    const c = await prompt("create", {
      challenge: unb64(o.challenge),
      rp: { id: o.rp_id, name: o.rp_name },
      user: { id: unb64(o.user_id), name: o.user_name, displayName: o.display_name },
      pubKeyCredParams: o.algorithms.map((alg) => ({ type: "public-key", alg })),
      excludeCredentials: o.exclude.map((id) => ({ type: "public-key", id: unb64(id) })),
      attestation: "none",
      authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
      ...extension(prf),
    });
    const r = c.response as AuthenticatorAttestationResponse;
    const credential = { id: b64(c.rawId), client_data_json: b64(r.clientDataJSON), attestation_object: b64(r.attestationObject) };
    return { credential, prf: prf ? prfOutput(c) : undefined };
  },

  async get(o, prf) {
    const c = await assert(unb64(o.challenge), o.rp_id, undefined, prf);
    const r = c.response as AuthenticatorAssertionResponse;
    if (!r.userHandle) throw new AuthError("passkey_failed");
    const credential = {
      id: b64(c.rawId),
      user_handle: b64(r.userHandle),
      client_data_json: b64(r.clientDataJSON),
      authenticator_data: b64(r.authenticatorData),
      signature: b64(r.signature),
    };
    return { credential, prf: prf ? prfOutput(c) : undefined };
  },

  async prf(credential, input, rpId) {
    const out = prfOutput(await assert(random(32), rpId, credential, input));
    if (!out) throw new AuthError("no_prf");
    return out;
  },
};
