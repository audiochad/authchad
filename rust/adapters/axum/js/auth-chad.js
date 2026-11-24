// Passkeys in the browser. Every function returns a promise and throws an Error with `code`.
const BASE = new URL(".", import.meta.url).pathname;

const enc = (b) => btoa(String.fromCharCode(...new Uint8Array(b))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
const dec = (t) => Uint8Array.from(atob(t.replace(/-/g, "+").replace(/_/g, "/")), (c) => c.charCodeAt(0));

export class AuthError extends Error {
  constructor(code) {
    super(code);
    this.code = code;
  }
}

export async function call(method, path, body) {
  const res = await fetch(BASE + path, {
    method,
    credentials: "same-origin",
    headers: body === undefined ? {} : { "content-type": "application/json" },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
  if (res.status === 204 || res.status === 201) return null;
  const answer = await res.json().catch(() => ({}));
  if (!res.ok) throw new AuthError(answer.error ?? "unavailable");
  return answer;
}

async function prompt(kind, publicKey) {
  try {
    return await navigator.credentials[kind]({ publicKey });
  } catch (e) {
    throw new AuthError(e.name === "InvalidStateError" ? "already_registered" : "cancelled");
  }
}

async function create(o) {
  const c = await prompt("create", {
    challenge: dec(o.challenge),
    rp: { id: o.rp_id, name: o.rp_name },
    user: { id: dec(o.user_id), name: o.user_name, displayName: o.display_name },
    pubKeyCredParams: o.algorithms.map((alg) => ({ type: "public-key", alg })),
    excludeCredentials: o.exclude.map((id) => ({ type: "public-key", id: dec(id) })),
    attestation: "none",
    authenticatorSelection: { residentKey: "required", requireResidentKey: true, userVerification: "required" },
  });
  const r = c.response;
  const credential = { id: enc(c.rawId), client_data_json: enc(r.clientDataJSON), attestation_object: enc(r.attestationObject) };
  return { ceremony: o.ceremony, credential };
}

async function get(o) {
  const c = await prompt("get", { challenge: dec(o.challenge), rpId: o.rp_id, userVerification: "required" });
  const r = c.response;
  const credential = {
    id: enc(c.rawId),
    user_handle: enc(r.userHandle),
    client_data_json: enc(r.clientDataJSON),
    authenticator_data: enc(r.authenticatorData),
    signature: enc(r.signature),
  };
  return { ceremony: o.ceremony, credential };
}

// Creates an account. Call it from a click.
export async function signup({ displayName, identifier, invite }) {
  const options = await call("POST", "signup/start", { display_name: displayName, identifier, invite });
  return call("POST", "signup/finish", await create(options));
}

// Logs in. Call it from a click.
export async function login() {
  return call("POST", "login/finish", await get(await call("POST", "login/start", {})));
}

// Proves the user again, for one named action. Call it from a click.
export async function stepUp(action) {
  const answer = await get(await call("POST", "step-up/start", { action }));
  return call("POST", "step-up/finish", { action, ...answer });
}

export async function addPasskey({ userName, displayName }) {
  const options = await call("POST", "passkeys/start", { user_name: userName, display_name: displayName });
  return call("POST", "passkeys", await create(options));
}

// The logged-in user, or null.
export async function session() {
  try {
    return await call("GET", "session");
  } catch (e) {
    if (e.code === "unauthenticated") return null;
    throw e;
  }
}

export const logout = () => call("DELETE", "session");
